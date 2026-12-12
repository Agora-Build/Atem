# Agent workspaces: profile, workspace and route

**Status: Stage 1 built** (§8, "Stages"): `runtime.toml` version 2,
launches into existing workspaces (`{id}` or `{root, path}`), routes that
cover any workspace, local launches inside a root, launch on message into
an existing workspace, `workspace_list` and `workspace_browse` (feature
`host.workspaces`). The Stage 1 wire was agreed
with Astation on #120 comment 7476817767, with `host_routes` gaining the
opt-in form `include_workspace: true`. Stage 2 (created workspaces) isn't
built: `{create}` and `workspace_delete` answer `busy`. The owner's
decisions of 2026-12-06 and 2026-12-07 are marked **(owner)**; the wire is
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §3,
"Workspaces", which marks Atem's readings for Astation.

Related designs:

- [agent-hosting.md](agent-hosting.md): today's `runtime.toml`, profiles,
  routes and launches.
- [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md): the wire.
- [delegated-host-work.md](delegated-host-work.md): delegated tasks and host
  senders. Its diagrams are in
  [delegated-host-work-flows.html](delegated-host-work-flows.html).

## 1. Why

Before version 2, a profile named one fixed directory (`cwd`) and its
project. A route found its agents by exact `cwd`, provider and project
equality. So every project an agent might work in had to be set up on the
host in advance, one profile per directory.

The owner wants Atem to be a general host-side agent execution runtime
**(owner)**:

| Who | Does what |
|---|---|
| **The host owner** | sets the bounds: the allowed agents, the workspace roots and the allowed Git repositories |
| **Astation** (Desktop, Mobile, Web) | chooses the agent (Codex or Claude), the local path or the Git repository, the branch or tag, the workspace and the task |
| **The Atem runtime** | checks each request against the bounds, prepares the workspace (an existing directory, a new one, or a clone), launches the agent and manages its lifecycle |

Three concepts, kept apart **(owner)**:

| Concept | Meaning | Before version 2 |
|---|---|---|
| **Profile** | how to launch an agent: provider, arguments, environment | a profile, minus its `cwd` and `project` |
| **Workspace** | where the agent works: a directory under one of the owner's roots, a Git checkout or not | a profile's `cwd` |
| **Route** | how the agent is addressed remotely, and who may give it work | a route, covering a profile in any workspace instead of one directory |

A managed execution environment (a sandbox) comes later **(owner)**. It would
attach to a workspace, and nothing here rules it out (§9).

## 2. `runtime.toml`, version 2

```toml
version = 2
enabled = true

[workspaces]
roots = ["~/Dev", "~/atem-workspaces"]    # every workspace lives under one of these; new ones too
idle_days = 14                             # idle expiry of Atem-made Git workspaces; 0 = never
max = 64                                   # Atem-made workspaces
min_free_gb = 10                           # no new workspace below this much free disk

[[repos]]                                  # what may be cloned into a new workspace
repo = "github.com/agora-build/atem"       # the project key (normalized origin)
url = "git@github.com:Agora-Build/Atem.git" # how to clone, with the host's own git credentials
refs = ["release/*", "main", "v2/*"]       # branch and tag name patterns; default ["*"]
agent_config = false                       # load the cloned repo's own agent configuration? default false

[[profiles]]                               # how to launch: no cwd, no project
id = "claude"
revision = 1
label = "Claude Code"
provider = "claude"
args = []
env_names = ["ANTHROPIC_AUTH_TOKEN"]
principals = ["member:astation-…"]         # who may launch it, pick or create its workspace (with the signed `launch` op)

[[routes]]                                 # consent and addressing (§6)
id = "claude-any"
revision = 1
profile_id = "claude"
principals = ["member:astation-…", "project:atem"]
labels = ["agent:claude"]
paths = []                                 # optional narrowing: root-relative path prefixes; default any workspace
launch = "on_message"
```

There are two parts: the owner's bounds (`[workspaces]`, `[[repos]]`), and
profiles and routes as today, without directories.

### Who may do what

Two locks apply to every request, and the caller has to pass both. This
already works this way for profiles and routes.

| | The account's grant (signed) | The host's lists (`runtime.toml`) |
|---|---|---|
| Who sets it | the account's manager, through Astation, signed into the device list | the host's owner, in this host's file |
| Where it applies | every host of the account | this host only |
| What it says | what a member or integration may ever do: a native member's role, and an integration's ops (`launch`, `notify`, `prompt`, …), sessions and projects | what this machine allows: who may launch which profile (`principals`), who may give work through which route, the roots, and the repos Atem may clone |

**Launching an agent, and choosing or creating its workspace.** These need
what launching needs today, and nothing more: the caller in the profile's
`principals`, and the signed `launch` op (a native member needs the `control`
role). Workspaces have no permission list of their own **(owner)**. Whoever
may launch an agent already acts through it with this user's permissions, so
the agent can clone or make directories itself. A separate permission to
create a workspace would be no real boundary. The owner bounds workspaces
with the roots, `[[repos]]` and the limits.

**An integration** only ever uses or creates workspaces whose project key is
in its signed `projects` scope, whatever else it is allowed. An empty
directory's key is `local:<name>`, so an integration scoped to projects can
create one only if its scope names that key.

### Repositories and refs

- **What `[[repos]]` covers.** It bounds what Atem may clone. An existing
  directory under a root is already on the host by the owner's choice, so it
  isn't checked against `[[repos]]`.
- **Which refs.** Only the refs the owner lists **(owner)**. A request names a
  branch or a tag, and Atem matches its name against the repo's `refs`
  patterns.
  - `main` matches exactly.
  - `release/*` matches any name under `release/`, at any depth.
  - `*` matches every name.
  - Several patterns may be listed. The default is `["*"]`, which allows every
    branch and tag **(owner)**.
- **Valid names.** A name must pass `git check-ref-format`, must not start
  with `-`, and must have no `..` component.
- **No commit SHAs (owner).** Requests name refs only. To pin an exact
  commit, name a tag.

### Roots

- **Requirements.** Every root must exist, be a directory owned by this user,
  and contain no symlinked component. `~` is this user's home.

## 3. Workspaces

A workspace is a directory under one of the roots. It may be a Git checkout,
or not **(owner)**.

### Kinds

- **Existing.** Any directory under a root: the owner's own projects, Git or
  not. A request names it by its path relative to a root (§4). Atem records it
  the first time it's used, giving it an id. A root itself is never a
  workspace (**Atem's reading, for Astation**): a session in a root itself
  belongs to no workspace, as one outside every root, and no list names a
  root.
- **Created.** One Atem makes on request, anywhere under a root **(owner)**. It's either:
  - an **empty directory**, or
  - a **fresh worktree of an allowed repo** at an allowed ref. A fresh
    worktree is the default for a new task **(owner)**.

### What Atem records

Every workspace Atem has used or made has:

- an id: `ws-` followed by 12 base32 characters;
- its root and its path relative to the root;
- its kind;
- its project key: from the Git `origin` as today, or `local:<directory
  name>` when it isn't a Git checkout (today's rule). It is read, never
  guessed (**Atem's reading, for Astation**): when a `.git` is on the way
  from the directory up to its root and Git fails or runs out of time, the
  project can't be read. A `workspace_list` then leaves the workspace out
  until it reads, a `workspace_browse` leaves out a checkout whose key
  can't be read (and, to a caller scoped to `projects`, a plain directory
  whose launch key can't be), a scoped caller's launch there is `busy`, and
  one by a caller not scoped to `projects` (a native, an unscoped service,
  a host sender) goes ahead with no project, its session in no `projects`
  scope. Such a session matches routes as any other does, for callers not
  scoped to `projects` and for local collaboration; a scoped caller never
  matches it. Roots bound the search for a `.git`: one above a root is out
  of view. An answer nobody asked for meanwhile may be up to five minutes
  old, its keys too; a launch reads fresh and checks again at the spawn;
- for a created one, the repo and ref it started from (if any), and who
  created it;
- its state: `preparing`, `ready`, `failed` or `deleted`;
- when it was last used.

The records live in `runtime/workspaces.sqlite`, a file of their own (a new
host identity retires `runtime/host-work.sqlite`, never this), and survive
restarts, as sessions and tasks do. A record is bookkeeping: what a directory
is (its project, whether Atem created it) is read from the directory at each
use, never from the record.

### Finding workspaces

There's no background scan. Astation finds workspaces in two ways (§4):

- **`workspace_list`:** the workspaces Atem knows, meaning ones it created or
  ones an agent has run in. This is the picker's recent list.
- **`workspace_browse`:** walks the directories under a root on demand, like a
  file picker. One directory's subdirectories at a time, each marked as a Git
  checkout (with its project key) or not, known to Atem or not, and in use or
  not. Git and non-Git directories alike show up, and the listing is always
  current.

### Who may use which

Any caller allowed to launch a profile may pick any workspace under the roots,
whoever made it **(owner)**, within a scoped service's projects scope.

A workspace may hold several agent sessions, as an owner's directory can
today. A fresh workspace per task is the default that avoids conflicts.

### Where created workspaces go

- **Where the launch says.** A launch that creates its workspace may name where the new
  workspace goes, as `{root, path}` (§4). The path must not exist yet, and its
  parent must already exist under the root.
- **Otherwise, a default spot.** Without one, it goes in the first root, at
  `<root>/<name>` (or `<root>/<repo-slug>-<ws-id>` without a name).
- **Bare clones.** A Git workspace is a worktree of one bare clone per repo.
  The bare clones are kept in Atem's own state, at
  `<config>/runtime/repos/<repo-slug>.git`. They aren't workspaces, and any
  number of worktrees under any of the roots share them.

- **Preparing a Git workspace:**
  1. Clone the repo bare from the policy's `url`, if not yet cloned.
  2. Fetch only the requested ref.
  3. Check the ref name against the patterns.
  4. Add a worktree at that ref, as a detached checkout by default. With a
     `branch` in the request, add it on that new branch instead: the name
     is checked as refs are, and must not already be checked out in another
     workspace.
- **Two workspaces** never share a working tree or a checked-out branch.
  Git allows a branch checked out in only one worktree at a time, and all of a
  repo's workspaces share one clone. So a workspace starts detached by
  default, and any number of them can start from the same branch or tag. The
  agent creates its own branch when it commits (`git switch -c …`), as coding
  agents usually do.
- **Git runs** with `GIT_TERMINAL_PROMPT=0`, a timeout, and the host's own
  credentials (SSH keys, a credential helper). A clone URL comes only from
  `[[repos]]`, never from a request.
- **At most one clone or fetch job per repo** runs at a time.

### Lifecycle

**(owner)** A created workspace stays after its agent exits, since its work
may not be saved anywhere else. It goes away in one of two ways: deleted
explicitly, or expired.

#### Safe to remove

A Git workspace is safe to remove when all of these hold, judged after a
fetch so the view of the remote is current:

- no session runs in it;
- it has no uncommitted work: no tracked changes, and no untracked files that
  aren't ignored (so `target/` or `node_modules/` don't count);
- every commit reachable from its checkout is on some remote branch (on a
  branch or detached alike).

#### Expiry

Expiry applies to created Git workspaces only. Once a day, each one idle for
`idle_days` (no session in it; any session restarts the count) is checked:

- **Safe to remove:** `git worktree remove` deletes its directory, its local
  branch (if the request named one) is deleted from the shared clone, the
  record becomes `deleted` (expired), and `runtime.log` gets a line naming the
  workspace, path, repo, ref and the principal that created it.
- **Not safe to remove:** it is kept, and nothing is lost. It shows as such in
  `workspace_list`, and in `atem status`'s count, for example `Workspaces: 12
  (2 with unpushed work)`. It's checked again the next day, so it expires once
  its work is pushed.

A created non-Git directory never expires, since Atem can't tell whether its
contents exist anywhere else. It goes only by an explicit delete.

#### Explicit delete

- **`workspace_delete` from Astation** removes a created workspace that is safe
  to remove (`busy`, with the reason, if it isn't).
- **With `discard: true`** it removes the workspace even with uncommitted or
  unpushed work, but never while a session runs in it. Astation asks the user
  to confirm first, and `runtime.log` records what was discarded (the
  uncommitted files and the unpushed commits).
- **A created non-Git directory** is removed by an explicit delete. It needs
  `discard: true` when it isn't empty.
- **The owner can also just delete the directory.** Atem notices and marks
  the record `deleted`. Git's worktree metadata is pruned only by Atem's own
  delete or expiry of a workspace it created (Stage 2), never because a
  record was retired.

#### What Atem never removes

- **The owner's existing directories:** Atem never deletes them. A record
  whose directory disappears becomes `deleted`.
- **A repo's bare clone** is removed only once it has had no worktree for
  `idle_days`; the next workspace of that repo clones again.

#### Limits of the records

- **A moved created workspace.** A created workspace moved within its root
  keeps its record only if a launch (or a lookup by its content) reaches it
  at its new place first. A `workspace_list`, or any other check of its
  record, that reads its old path empty retires the record (`deleted`).
- **An unmounted mount point under a root** reads as directories gone, so
  its records are retired. Nothing on disk is removed because a record was
  retired: Git's worktree metadata is pruned only by Atem's own delete or
  expiry of a workspace it created (Stage 2).

### Limits

- **Count:** at most `max` created workspaces.
- **Disk:** no new workspace while the filesystem it would go on has less than
  `min_free_gb` free.
- **Refusals:** each limit refuses `busy`, with its reason.

## 4. The wire (host-work v1, feature `host.workspaces`)

The welcome lists `host.workspaces` while hosting is on.

### Paths on the wire

A request may now name a local path, as the owner decided Astation chooses it
**(owner)**. It is always a path relative to one of the owner's roots, sent as
`{"root": "<root as configured>", "path": "<relative path>"}`. Atem accepts it
only if all of these hold:

- the root is one of the configured roots;
- the relative path has no `..` and no leading `/`;
- the resolved path is a directory owned by this user, under that root, with
  no symlinked component.

Commands, arguments and environment values still never come over the wire.

### Requests

- **`workspace_list` and `workspace_browse`** are in the `launch` op, and
  need the caller to be allowed to launch some profile.
- **`workspace_delete`** is in the `view` op: anyone the host admits may
  delete a workspace Atem created **(owner)**. That covers a native member, an
  integration and a browser grant. The safety rules below still apply.
- **A scoped integration** sees, uses and deletes only workspaces whose project
  key is in its signed `projects` scope.

| Request | Answer |
|---|---|
| `workspace_list {root?, project?}` | **The host's bounds:** the roots, and the repos Atem may clone, each with its ref patterns. **The workspaces Atem knows** that the caller may use, each with its id, root and path, kind, project, the ref a created Git workspace started from, state, live sessions, last use, and whether it has uncommitted or unpushed work. |
| `workspace_browse {root, path}` | The subdirectories of one directory under a root (the root itself when `path` is empty), at most 256, sorted by name. Each says whether it's a Git checkout (with its project key), whether it's a workspace Atem knows (with its id), and whether an agent runs there. The path follows the rules above; hidden directories are left out. |
| `workspace_delete {request_id, workspace_id, discard?}` | `deleted`; or `busy` with the reason (a live session, or uncommitted or unpushed work without `discard: true`); or `forbidden` for a directory Atem didn't create. Idempotent by `request_id`. |

Creating a workspace happens only through `host_launch`. Astation's flow is
always to pick or make a workspace and then launch an agent in it.

`host_launch` gains a required `workspace` field, in one of three forms:

- `{"id": "ws-…"}`: a recorded workspace.
- `{"root": "…", "path": "…"}`: an existing directory.
- `{"create": {"root"?, "path"?, "name"?, "repo"?, "ref"?, "branch"?}}`:
  create one and launch in it.
  - **Where:** at `{root, path}` if given, a new path under a root. Otherwise
    the default spot (§3).
  - **What:** with `repo` and `ref` (`{"branch": …}` or `{"tag": …}`), a fresh
    worktree, detached at the ref or on a new `branch` if one is named.
    Without them, an empty directory.
  - **Scope:** an integration may create only a workspace whose project is in
    its scope.

The launch stays `starting` while its workspace is prepared.
`host_launch_query`, which already exists, reports that. If preparing fails,
the launch fails with the reason (a clone error, a ref the patterns refuse, a
limit), and the half-made workspace is removed.

`host_profiles` and `work_enqueue` are unchanged. `host_routes` gains each
session's `workspace_id` as an opt-in: a request with `include_workspace:
true` gets `{kind: "workspace_routes"}`, under the existing features
(`host.routes` and `host.workspaces`; Astation, #120 comment 7476817767).
The ordinary reply is unchanged (§8).

## 5. Launching

- **The agent runs in the workspace's directory.** The session's project key is
  the workspace's, checked again at spawn. Service `projects` scopes and
  project grants keep working unchanged.
- **A cloned repo's own agent configuration is not loaded** unless its
  `[[repos]]` entry says `agent_config = true` **(owner)**. The decision is
  made at the launch and checked again at the spawn, and applied as the
  agents' `--help` names their flags:
  - **Claude Code** (2.1.302) is started with `--setting-sources user
    --strict-mcp-config`. `--setting-sources user` loads the user's own
    configuration only (`~/.claude`: its settings, `CLAUDE.md`, skills,
    commands and agents), and with the project's and local sources it also
    leaves out the repo's instructions: its `CLAUDE.md` and `.claude/`
    (settings, hooks, permissions, skills, commands, agents),
    `CLAUDE.local.md` (where Atem Memory writes its per-repo block) and the
    `CLAUDE.md` of every directory above it. `--strict-mcp-config` takes
    MCP servers only from `--mcp-config`, and Atem gives none, so no MCP
    server starts, the user's included. Atem's own hooks still load: they
    come with `--settings`, which no setting source governs. The agent's
    own tool approvals apply.
  - **Codex** (0.173.0) is refused **(owner, 2026-12-12)**: its `--help`
    shows no flag that keeps a project's configuration out of the
    interactive CLI Atem starts (only `codex exec` has
    `--ignore-user-config`, the user's `config.toml`, and `--ignore-rules`,
    the user's and the project's `.rules`). A Codex launch into such a
    clone (a `host_launch` by `{id}`, `{root, path}` or `{create}`, or a
    local `atem agent launch codex` there) is `forbidden`, "this
    repository's agent configuration is off; set agent_config = true for it
    in runtime.toml to run Codex there", and refused again at the spawn.
- **Existing directories load their configuration as usual.** They're the
  owner's own, as today.
- **Local launches.** `atem agent launch` from a directory keeps working. A
  session in a directory under a root belongs to that workspace. One outside
  every root, or in a root itself, runs as before, but no route reaches it.

## 6. Routes (approach A, chosen by the owner)

A route stays what the owner writes: consent (`principals`) and addressing
(`atem:<host>/<route>`, `labels`), pinned by `revision`.

- **What a route covers.** It covers its profile's sessions in any workspace.
  With `paths`, only workspaces whose root-relative path starts with one of
  them. The directory no longer has to match exactly.
- **`work_enqueue`** keeps `route_id` and `route_revision`, so a sender's
  consent stays explicit and pinned.
- **`host_routes`** lists each matching session with its workspace when
  asked with `include_workspace: true` (`workspace_routes`, under the
  existing features; Astation, #120 comment 7476817767). The ordinary reply
  is unchanged.
- **Launch on message** (`launch = "on_message"`) needs a workspace. The send
  names it with `--workspace ws-…` or `--path <root>/<path>` (Stage 1), or
  asks for a new one with `--create [--repo … --ref …]` (Stage 2). A send
  that names none falls back to the route's own: its one `paths` entry,
  the existing directory it names under the first root where it is one. A
  route with no `paths` entry or several refuses such a send (`--launch
  needs --workspace, --path or --create`), and a host sender's `select`,
  which names no workspace, is refused `forbidden` for that recipient. The
  workspace must be one the route reaches.

## 7. Security

| Risk | Answer |
|---|---|
| A path outside the roots | Paths on the wire are root-relative. They're resolved, must stay under the root, must be directories owned by this user with no symlinked component, and are checked again at spawn. Commands, arguments and environment values never come over the wire. |
| A cloned repo running code when its agent starts | The cloned repo's agent configuration is off by default **(owner)** (§5). Instruction files are still read, as from any repo, and the agent's tool approvals apply. |
| Credentials | Clones use the host's own git credentials. No credential or clone URL ever comes from a request. |
| Ref injection | Ref names are validated (`check-ref-format`, no leading `-`) and matched against the patterns before any git command sees them, and git gets them after `--`. |
| Exhausting the host | A limit on created workspaces, a free-disk floor, one git job per repo, and clone and fetch timeouts. |
| Losing work | Atem never deletes an existing directory, nor a created one that has a live session. It removes uncommitted changes or unpushed commits only on `workspace_delete` with `discard: true`. It never expires a non-Git one. |
| Who did what | `runtime.log` gets a line per workspace created, failed, deleted or expired, naming the workspace, path, repo, ref and principal. |

## 8. Rollout

- **A breaking change, released with Astation.** `runtime.toml` version 2
  replaces version 1, with no compatibility shim (as with r8's removal) and no
  migration tool **(owner)**.
- **The new build refuses a file it doesn't support**, such as a version 1
  file or a profile with a `cwd`. Hosting stays off, and `atem runtime check`,
  `atem status` and `runtime.log` say which line or field is wrong and point to
  this design's §2. The owner rewrites the file; Atem never does.
- **Downgrading:** an older build refuses a version 2 file, so hosting stays
  off until the file is put back.
- **The wire needs Astation's agreement before release:** `host_launch`'s
  required `workspace` field, paths on the wire and the new requests.
- **`host_routes` and the strict reader.** The SDK's strict reader refuses
  an unknown field, so `workspace_id` ships as the opt-in form
  `include_workspace: true`, answered `{kind: "workspace_routes"}` with each
  session's `workspace_id`, under the existing features (`host.routes` and
  `host.workspaces`; Astation, #120 comment 7476817767). The ordinary reply
  is unchanged.

### Stages

1. **Existing workspaces and the new file:**
   - `runtime.toml` version 2, refused clearly when it isn't supported;
   - paths and ids on the wire;
   - `workspace_list` and `workspace_browse`;
   - `host_launch` with `{"id"}` or `{"root","path"}`;
   - routes covering any workspace;
   - local launches inside a root;
   - launch on message with an existing workspace: `--workspace` or
     `--path`, else the route's one `paths` entry (a host sender's too).
2. **Created workspaces:**
   - `host_launch` with `{"create"}`, and `--create` for launch on message;
   - `workspace_delete`;
   - empty directories, bare clones and worktrees;
   - the agent flags that keep a clone's own configuration out (§5);
   - idle expiry and limits;
   - the `Workspaces:` line in `atem status`.
3. **Astation's side:** the composer and launcher pick the agent, path or
   repo, ref and workspace. Astation builds it; Atem provides the SDK pin.
4. **Later:** a sandbox per workspace (§9).

Each stage gets its plan, reviews and Astation's agreement on its wire before
it merges.

## 9. Later: the sandbox

A managed execution environment would attach to a workspace. The agent would
run confined to the workspace's directory, with the network and the host's
credentials given only as the owner allows. Keeping the workspace a concept of
its own now is what lets a sandbox fit in without changing profiles or routes.

## 10. Open questions

None at present. Next is Astation's review of the wire (§4, §8).
