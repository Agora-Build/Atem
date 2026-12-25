# Agent workspaces: profile, workspace and route

**Status: Stages 1 and 2 built** (§8, "Stages"): `runtime.toml`'s `folders`
and profiles without directories, launches into existing workspaces (`{id}` or `{root, path}`), routes that
cover any workspace, local launches inside a root, launch on message into
an existing workspace, `workspace_list` and `workspace_browse` (feature
`host.workspaces`). The Stage 1 wire was agreed
with Astation on #120 comment 7476817767, with `host_routes` gaining the
opt-in form `include_workspace: true`. Stage 2 adds created workspaces
(`{create}` in `host_launch`: an empty directory or a worktree of an
allowed repo), `workspace_delete`, idle expiry, the pruning of bare clones
and the `Workspaces:` line in `atem status`; its wire still needs
Astation's agreement before release. Not built: the sandbox (§9) and launch
on message with `{create}` (a local `--create` is refused). The owner's
decisions of 2026-12-06 and 2026-12-07 are marked **(owner)**; the wire is
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §3,
"Workspaces", which marks Atem's readings for Astation.

Related designs:

- [agent-hosting.md](agent-hosting.md): today's `runtime.toml`, profiles,
  routes and launches.
- [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md): the wire.

## 1. Why

A profile that named one fixed directory would need every project an agent
might work in set up on the host in advance, one profile per directory.

The owner wants Atem to be a general host-side agent execution runtime
**(owner)**:

| Who | Does what |
|---|---|
| **The host owner** | sets the bounds: the folders agents may start in (the workspace roots) and the allowed Git repositories |
| **Astation** (Desktop, Mobile, Web) | chooses the agent (Codex or Claude), the local path or the Git repository, the branch or tag, the workspace and the task |
| **The Atem runtime** | checks each request against the bounds, prepares the workspace (an existing directory, a new one, or a clone), launches the agent and manages its lifecycle |

Three concepts, kept apart **(owner)**:

| Concept | Meaning |
|---|---|
| **Profile** | how to launch an agent: provider, arguments, environment; it names no directory and no project |
| **Workspace** | where the agent works: a directory under one of the owner's folders, a Git checkout or not |
| **Route** | how the agent is addressed remotely, and who may give it work; it covers its profile in any workspace |

A managed execution environment (a sandbox) comes later **(owner)**. It would
attach to a workspace, and nothing here rules it out (§9).

## 2. `runtime.toml`

```toml
folders = ["~/Dev", "~/atem-workspaces"]   # where agents may start: every workspace lives under one of these; new ones too

[workspaces]                               # optional limits, with these defaults
idle_days = 14                             # idle expiry of Atem-made Git workspaces; 0 = never
max = 64                                   # Atem-made workspaces
min_free_gb = 10                           # no new workspace below this much free disk

[[repos]]                                  # what may be cloned into a new workspace
repo = "github.com/agora-build/atem"       # the project key (normalized origin)
url = "git@github.com:Agora-Build/Atem.git" # how to clone, with the host's own git credentials
refs = ["release/*", "main", "v2/*"]       # branch and tag name patterns; default ["*"]
agent_config = false                       # load the cloned repo's own agent configuration? default false

[[profiles]]                               # optional: `claude` and `codex` are built in; this one replaces `claude`
id = "claude"
revision = 1
label = "Claude Code"
provider = "claude"
args = []
env_names = ["ANTHROPIC_AUTH_TOKEN"]

[[routes]]                                 # consent and addressing (§6)
id = "claude-any"
revision = 1
profile_id = "claude"
principals = ["member:astation-…"]
labels = ["agent:claude"]
paths = []                                 # optional narrowing: folder-relative path prefixes; default any workspace
launch = "on_message"
```

There are three parts: the owner's bounds (`folders`, `[workspaces]`'
limits, `[[repos]]`), profiles (how to launch, without directories) and
routes. `folders` are the workspace roots: the wire, and the rest of this
design, call them roots. With no `folders` there is no workspace, so
nothing can be launched from outside, and `atem status`'s `Folders:` line
says so.

**Built-in profiles.** Every host has two, `claude` (Claude Code) and
`codex` (Codex), each its provider's minimal profile: no extra arguments,
`auth` its default, the base environment and no `env_names` or `env_file`.
A `[[profiles]]` entry with the id `claude` or `codex` replaces that
built-in whole; another id adds a profile.

**One mistake doesn't turn the host off.** A bad entry (a `[[profiles]]`,
`[[repos]]` or `[[routes]]` entry with an unknown key, a wrong type or a
failed rule; a `folders` path that fails its checks) is skipped whole,
never one key of it, since dropping one key can widen access: a repo
without its `refs` would allow every ref. A built-in profile whose
replacement was skipped is unavailable. An unknown top-level key or table
is skipped; a bad value of a limit is too, and the limit takes its default.
With a file that isn't TOML a running runtime keeps what it last loaded,
and one that starts with it runs with the built-in profiles and no folder.
Each is a problem that names the entry and the rule, never a value that
could be a secret: `atem status` shows one `runtime.toml:` line per problem
(at most 8, then a count), and `runtime.log` gets a line when a problem
first appears ([agent-hosting.md](agent-hosting.md) §2).

### Who may do what

Two locks apply to a request for work, and the caller has to pass both: the
account's grant and a route's consent. A launch needs the first only:
pairing is the consent to launch.

| | The account's grant (signed) | The host's lists (`runtime.toml`) |
|---|---|---|
| Who sets it | the account's manager, through Astation, signed into the device list | the host's owner, in this host's file |
| Where it applies | every host of the account | this host only |
| What it says | what a member or integration may ever do: a native member's role, and an integration's ops (`launch`, `notify`, `prompt`, …), sessions and projects | what this machine allows: who may give work through which route, the folders, and the repos Atem may clone |

**Launching an agent, and choosing or creating its workspace.** These need
the signed `launch` op (a native member needs the `control` role), and
nothing more: a profile has no `principals`, so whoever the device list
lets launch may use any profile. Workspaces have no permission list of
their own **(owner)**. Whoever
may launch an agent already acts through it with this user's permissions, so
the agent can clone or make directories itself. A separate permission to
create a workspace would be no real boundary. The owner bounds workspaces
with the folders, `[[repos]]` and the limits.

**An integration** whose signed scope has `projects` (project ids,
[projects.md](projects.md) §7) only ever uses or creates workspaces whose
sessions belong to a listed project (§4), whatever else it is allowed. A
workspace several projects match is one it sees when any of them is listed;
to launch there it names a listed one.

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

- **Requirements.** Every root (a `folders` path) must exist, be a directory
  owned by this user, and contain no symlinked component. `~` is this user's
  home. One that fails is skipped and reported; the others stay in use.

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

Any caller allowed to launch may pick any workspace under the roots,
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
  `<config>/runtime/repos/<repo-slug>-<8 hex>.git`, the hex the first four
  bytes of the SHA-256 of the repo's key (two repos sharing a last segment
  get clones of their own). They aren't workspaces, and any number of
  worktrees under any of the roots share them. A clone is made under
  `<name>.git.partial` and renamed once whole.

- **Preparing a Git workspace**, in this order:
  1. Check the place: its parent exists under its root, the path is free,
     no `.git` and no created workspace is on its way, and at least
     `min_free_gb` is free there.
  2. Read `runtime.toml` again: the repo must still be listed, at the URL
     the launch was accepted with, and the ref must still be one its
     patterns allow. Otherwise the launch fails with that reason ("its repo
     is no longer one this host may clone", "its repo's URL changed in
     runtime.toml" or "the ref isn't one its repo's patterns allow"). Then check the ref name against the
     patterns and as Git takes it, clone the repo bare from the policy's
     `url` if not yet cloned (its `origin` is that URL), and fetch only the
     requested ref. A named `branch` must not already exist in the clone,
     nor be checked out in another workspace.
  3. Unless the launch was given up meanwhile (past 30 minutes), make the
     directory with one `mkdir` in its parent, and find it again from the
     root as the same directory.
  4. Write its record, `preparing`, within `max`, with the commit the
     worktree starts from (its ref as fetched).
  5. Add the worktree (locked, `git worktree add --lock`) at that ref, as a
     detached checkout by default; with a `branch` in the request, on that
     new branch. The name is checked as ref names are (their format, no
     leading `-`), not against the `refs` patterns (Atem's reading, for
     Astation). An empty directory gets its marker instead (below).
  6. Mark the record `ready`, with what its content proves. A launch given
     up meanwhile never gets a `ready` workspace: the record is `failed`
     and what was made is removed.

  A step after 3 that fails removes what this preparation made (while it is
  still that directory and holds no work) and leaves the record `failed`.
  A step that fails because an orderly stop of the runtime killed its Git
  removes nothing and leaves the record `preparing`: the next start
  settles it (below). The record is written right after the `mkdir`. A
  crash between the two leaves an empty directory no record names, which
  Atem leaves alone as the owner's (the one residual).
- **At a start**, before any preparation, Atem settles what the last run
  left: `*.git.partial` clones removed; each record still `preparing`
  becomes `failed`, and what it made is removed only when it is still the
  recorded directory and clean and proven (empty but for its marker, or a
  worktree of Atem's clone with nothing uncommitted or unpushed), else kept
  and no longer managed; the tombstones a stopped removal left (below) swept.
  A record still `preparing` that a session runs in (at its directory or
  under it, or recorded in it: a worker adopted at the start, or a launch
  in flight) is kept `preparing`, nothing removed, with a `runtime.log`
  line; a later start settles it. A launch that creates its workspace is
  marked handed on in its record before the launcher gets it, so one found
  `starting` at a start that was never handed on fails (its workspace never
  got ready, or it was ready while the launch waited); one handed on is of
  unknown outcome, as any launch.
- **An empty created directory** holds a marker file, `.atem-workspace`,
  naming its record. Only a marker with no `.git` from the directory up to
  its root proves Atem made it, so a repo can't plant one.
- **Two workspaces** never share a working tree or a checked-out branch.
  Git allows a branch checked out in only one worktree at a time, and all of a
  repo's workspaces share one clone. So a workspace starts detached by
  default, and any number of them can start from the same branch or tag. The
  agent creates its own branch when it commits (`git switch -c …`), as coding
  agents usually do.
- **Git runs** with `GIT_TERMINAL_PROMPT=0`, a timeout, and the host's own
  credentials (SSH keys, a credential helper). A clone URL comes only from
  `[[repos]]`, never from a request.
- **At most one clone or fetch job per repo** runs at a time (creates
  behind it share its clone; an empty directory's goes at once), and Atem's
  Git on one clone runs for one job at a time, a removal's and a pruning's
  included. Timeouts: the first clone 10 minutes (it fetches every branch),
  a fetch of one ref 2, the safety fetch of every branch 10 (a delete's, the
  expiry's and a pruning's), a worktree's checkout 2, a removal 5, any
  other Git call 30 seconds; a preparation the pass gives up after 30
  minutes fails its launch. A runtime `restart` is refused while a
  preparation, a delete or an expiry job runs, as while a session starts.
- **Worktrees are added locked**, so neither Git's own prune nor anyone
  else's drops the entry of one whose disk isn't mounted.

### Lifecycle

**(owner)** A created workspace stays after its agent exits, since its work
may not be saved anywhere else. It goes away in one of two ways: deleted
explicitly, or expired.

#### Safe to remove

A Git workspace is safe to remove when all of these hold, judged after
`fetch --prune` of all the branches of its remote, so the view of the
remote is current:

- no session runs in it (an interrupted session counts until its worker
  and its agent are confirmed gone, by the pid and start-time check
  adoption uses);
- it has no uncommitted work: no tracked changes, and no untracked files that
  aren't ignored (so `target/` or `node_modules/` don't count);
- every commit reachable from its checkout is on some remote branch (on a
  branch or detached alike). For a workspace made from a tag, a commit
  reachable from the commit it started from counts as pushed too, while
  that tag, fetched again just before, still names that commit (it came
  from the remote, and a tag on no branch is on no remote branch). So a
  checkout at a tag on no branch, never moved, holds nothing unpushed; a
  tag moved or deleted upstream leaves the rule without it. A workspace
  made from a branch relies on the remote's branches alone. A record from
  before Atem kept that commit is judged without it.

Work Git couldn't tell is unknown, never clean, and counts as not safe, as
does a remote that couldn't be fetched. A plain (non-Git) workspace is safe
to remove when it is empty but for its marker. A listing cut at its bound
(more uncommitted entries than Git's output bound holds, or a plain
workspace with more than 100,000 entries) can't be compared just before the
removal, so it is never removed, with `discard` or not: `busy`, "too much
uncommitted work to list; delete with the owner at the host".

#### Expiry

Expiry applies to created Git workspaces only. Five
minutes after a start (once the last run's workspaces are settled) and then
once a day, each one idle for `idle_days` (no session in it; any session
restarts the count; `idle_days = 0` never) is checked:

- **Safe to remove:** it is removed as an explicit delete is (below), its
  record becomes `deleted` (`expired`), and `runtime.log` gets a line naming
  the workspace, path, repo, ref and the principal that created it.
- **Not safe to remove:** it is kept, and nothing is lost. It shows as such in
  `workspace_list`, and in `atem status`'s count, for example `Workspaces: 12
  (2 with work to save)` (uncommitted, unpushed, or work Git couldn't tell).
  It's checked again the next day, so it expires once its work is pushed.

A created non-Git directory never expires, since Atem can't tell whether its
contents exist anywhere else. It goes only by an explicit delete.

#### Explicit delete

- **`workspace_delete` from Astation** removes a created workspace that is safe
  to remove (`busy`, with the reason, if it isn't). It is idempotent by its
  `request_id`, with one gap: if the runtime dies between the removal and
  the record's write, a retry finds the directory gone and answers
  `forbidden`, "no such workspace", rather than `workspace_deleted`.
- **With `discard: true`** it removes the workspace even with uncommitted or
  unpushed work, but never while a session runs in it. Astation asks the user
  to confirm first. Before anything is removed, `runtime.log` records what
  is discarded: the uncommitted files and the unpushed commits (a plain
  directory's files), the first 32 of each, then "and N more"; and that its
  remote couldn't be fetched, when so. Just before the removal the content
  is listed again, and a change since the listing is `busy`, "it changed
  while being checked", with nothing removed. Nothing is discarded when Git
  couldn't tell what the workspace holds, nor when the listing was cut at
  its bound ("too much uncommitted work to list; delete with the owner at
  the host").
- **A created non-Git directory** is removed by an explicit delete. It needs
  `discard: true` when it isn't empty.
- **The refusals, in the order the code runs them (Atem's reading, for
  Astation):**
  1. *Scope.* A caller scoped to `projects` whose scope doesn't hold the
     workspace's project, read from its directory now, is answered as for a
     missing workspace (`forbidden`, "no such workspace"). A project that
     can't be read is `busy`, never guessed.
  2. *Created, by record, content and identity.* The workspace must be one
     Atem created: by its record (kind `created`, state `ready`;
     `preparing` is `busy`), under a root configured now, its directory the
     recorded one (its identity), and its content proving it: a worktree of
     Atem's clone of its repo whose names are the record's, or the record's
     marker with no `.git` from the directory up to its root. Else
     `forbidden`, "not a workspace Atem created" (an existing directory, a
     record whose content no longer proves it).
  3. *Live.* A session in the workspace or in a directory under it (by
     record, path or identity), a launch waiting for it or starting in it,
     a session whose worker can't be trusted, or an interrupted one whose
     worker or agent isn't confirmed gone, is `busy`, "a session runs in
     it", even with `discard: true`. It is checked before the clone is
     held, so a delete that will refuse waits for no preparation.
  4. *Created, by the worktree registry.* Under the clone's hold, the
     clone's worktree registry must list a Git workspace at its path
     (`forbidden`, "not a workspace Atem created", else).
  5. *Safety.* Without `discard`, work it holds is `busy`, with its counts;
     with it or without, a listing cut at its bound is `busy`.
- **What a client can see.** `forbidden`: "no such workspace", "not a
  workspace Atem created". `busy`, each with its text: "a session runs in
  it"; the work counted ("3 uncommitted files, 2 unpushed commits", "3
  files in it"), "its Git state couldn't be read", "its remote couldn't be
  fetched to check its work", "its content couldn't be read", "too much
  uncommitted work to list; delete with the owner at the host"; "it changed
  while being checked", "the workspace changed while it was checked", "a
  filesystem is mounted in it", "it couldn't be removed"; "the workspace is
  being prepared", "the workspace is being deleted", "the workspace can't
  be checked now", "its project changed" (a scoped caller's, since its
  scope was compared), "reading the workspace's project", "the workspace's
  project couldn't be read"; "the last run's workspaces are being settled",
  "the workspace is being checked and deleted", "its delete didn't end",
  "too many workspaces are being deleted", "too many workspace jobs",
  "workspace records unavailable", "the workspace records are
  unavailable", "workspace roots unavailable".
- **Holds and jobs.** The workspace is held from the first ask, so no
  launch goes in while it is checked and removed (`busy`, "the workspace is
  being deleted"; a launch waiting for the workspace it creates counts as a
  session in it). No delete runs before the last run's workspaces are
  settled (`busy`, "the last run's workspaces are being settled"). The
  first ask starts the job and is `busy`, "the workspace is being checked
  and deleted"; asked again with the same `request_id` it gets the job's
  answer, kept 10 seconds after it was first given. At most 16 deletes are
  kept at once.
- **The owner can also just delete the directory.** Atem notices and marks
  the record `deleted`. Git's worktree metadata is never pruned because a
  record was retired (see "What Atem never removes").

#### How a workspace is removed

- **A Git workspace:** its worktree is unlocked and removed by Git
  (`--force` only for a discard of uncommitted work); its branch is deleted
  when the create named one, its tip still the workspace's commit and no
  other worktree on it.
- **A plain directory** is renamed to a hidden tombstone beside it,
  `.atem-removing-<id>`, then removed, its marker last, so a removal stopped
  half way never reads as a workspace. A start sweeps a tombstone whose
  content proves Atem made it. A directory that changed while being removed
  and can't be put back where it was is kept as `.atem-kept-<id>` beside
  it, never swept.
- **Mounts.** A removal is refused (`busy`, "a filesystem is mounted in
  it") when a mount point lies at or under the workspace; the check reads
  `/proc/self/mountinfo` and so exists on Linux only. Elsewhere, a plain
  directory's removal still stops at a device boundary (it never enters a
  directory on another filesystem), but a Git workspace is removed by `git
  worktree remove`, which has no such guard: on macOS a filesystem mounted
  inside a Git workspace isn't seen, so unmount it before deleting.
- **A partial removal** (what it set aside couldn't be removed whole) is
  recorded as "partly removed", with a `runtime.log` line.
- **The record** is marked `deleted` (`deleted`, `discarded`, `expired` or
  `partly removed`) in one transaction after the disk's work, with the
  request that asked for it, and one `runtime.log` line names the
  workspace, its place, repo, ref and who.

#### What Atem never removes

- **The owner's existing directories:** Atem never deletes them. A record
  whose directory disappears becomes `deleted`.
- **What a retired record leaves.** A directory the owner removed leaves its
  worktree's metadata in the clone, locked (an unmounted disk keeps its
  link to the clone's objects), and that entry keeps the clone. This is a
  deliberate disk leak: nothing is pruned because a record was retired.
- **A repo's bare clone** is pruned (with the daily expiry) only after its
  worktree registry has been empty for `idle_days`, tracked in the
  `bare_clones` table, and never while a local branch has commits on no
  remote or a stash exists (kept, with a `runtime.log` line naming what it
  holds). A clone with a local branch is judged after every branch of its
  remote is fetched, gone ones pruned, so a branch deleted upstream unmerged
  or force-pushed never reads as pushed; one whose fetch fails is kept,
  with a `runtime.log` line. The trade-off: a branch squash-merged and
  deleted upstream keeps its clone until the owner deletes the branch. A
  clone with no local branch is judged without a fetch. The clone is
  renamed to a tombstone in the store, then removed; the next workspace of
  that repo clones again. `idle_days = 0` never prunes.
- **A created empty workspace in which an agent ran `git init`** no longer
  proves Atem made it (a `.git` on its way). It can't be deleted through
  Atem (`forbidden`, "not a workspace Atem created"); the owner removes it.

#### Limits of the records

- **A moved created workspace.** A created workspace moved within its root
  keeps its record only if a launch (or a lookup by its content) reaches it
  at its new place first. A `workspace_list`, or any other check of its
  record, that reads its old path empty retires the record (`deleted`).
- **An unmounted mount point under a root** reads as directories gone, so
  its records are retired. Nothing on disk is removed because a record was
  retired.

#### `atem status`

`Workspaces:` shows the created workspaces being prepared or ready, then
those not safe to remove and those due at the next expiry, when there are
any: `Workspaces: 3 (1 with work to save, 1 expiring)`, "work to save"
being uncommitted, unpushed, or work Git couldn't tell. It counts from the
records and what the expiry and the lists last read of each workspace's
work (no Git runs for it), refreshed at most every 10 seconds. There is no
line without a pinned device list or with no created workspace.

### Limits

- **Count:** at most `max` created workspaces, those being prepared
  included. A `host_launch` over it is refused `busy` at the request, "the
  most workspaces Atem may create exist".
- **Disk:** no new workspace while the filesystem it would go on has less than
  `min_free_gb` free. This is checked in the preparation, so the launch
  fails (`failed`, with `detail` "its workspace couldn't be created: too
  little free disk space for a new workspace"); a free space that can't be
  read fails it too.

## 4. The wire (host-work v1, feature `host.workspaces`)

The welcome lists `host.workspaces`.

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
- **A scoped integration** sees, uses and deletes only workspaces whose
  sessions belong to a project its signed `projects` scope lists
  ([projects.md](projects.md) §4, §7), judged from the workspace's repo
  key; one several projects match is in scope when any of them is listed.

| Request | Answer |
|---|---|
| `workspace_list {root?, project?}` | **The host's bounds:** the roots, and the repos Atem may clone, each with its ref patterns. **The workspaces Atem knows** that the caller may use, each with its id, root and path, kind, project, the ref a created Git workspace started from, state, live sessions, last use, and whether it has uncommitted or unpushed work. |
| `workspace_browse {root, path}` | The subdirectories of one directory under a root (the root itself when `path` is empty), at most 256, sorted by name. Each says whether it's a Git checkout (with its project key), whether it's a workspace Atem knows (with its id), and whether an agent runs there. The path follows the rules above; hidden directories are left out. |
| `workspace_delete {request_id, workspace_id, discard?}` | `workspace_deleted`; or `busy` with the reason (a live session, or uncommitted or unpushed work without `discard: true`, a first ask while the job runs, and the others in §3, "Explicit delete"); or `forbidden` for a directory Atem didn't create or one out of the caller's scope. Idempotent by `request_id` (the same id with another workspace, `discard` or sender is `request_id_reused`). `discard` is `true` or absent. |

Creating a workspace happens only through `host_launch`. Astation's flow is
always to pick or make a workspace and then launch an agent in it.

`host_launch` has an optional `project_id`, the project its session is to
belong to ([projects.md](projects.md) §4), and a required `workspace` field,
in one of three forms:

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
    its scope. An empty directory the host would name by its new id (no
    `name`, no `{root, path}`) is in no `projects` scope, so a scoped
    caller's create of one is `forbidden` (Atem's reading, for Astation).
  - **Refused at the request**, before anything is made: `forbidden` for a
    repo `[[repos]]` doesn't list, a ref its patterns don't allow, a place
    that the path rules of "Paths on the wire" refuse, a path that exists
    or one out of scope (a place inside a Git checkout or a workspace Atem
    created fails the launch in its preparation), and a Codex launch into a repo whose agent configuration is
    off (§5); `busy` when `max` created workspaces exist.

The launch stays `starting` while its workspace is prepared.
`host_launch_query`, which already exists, reports that. If preparing fails,
the launch becomes `failed` with a `detail`, why (a fixed text naming no path
or URL: "its workspace couldn't be created: the repo couldn't be cloned", a
ref the patterns refuse, `min_free_gb`); the half-made workspace is
removed, and Git's own words go to `runtime.log` only. A launch whose
workspace isn't ready by its expiry fails too. The `detail` is on
`LaunchStatus` of a `failed` launch only (at most 1024 bytes, not blank, no
control or Cf character; Atem's reading, for Astation).

**Once the workspace is ready (Atem's reading, for Astation).** A clone
can take minutes, and a phone may background or poll on a new channel
meanwhile. A launch by a sender that isn't a delegated one (design I.4.3)
is handed on over its principal's current authority on any live channel:
the one it came on, or another after a reconnect, checked again as at a
new launch (a service not refused for its control standing, the profile
as approved and allowed to that authority, the scope over the workspace's
project). Its principal's control generation must still be the one the
launch was accepted under: a §H fence during the preparation (`control`
removed and given back, a service held and released, or unchecked then
checked) fails it, "its sender's control changed while its workspace was
prepared", whatever channel it would go on, as it rejects a launch waiting
for its spawn. With no channel, the launch stays `starting` and goes once
the principal connects again, until its expiry; then it is `failed`, "its
sender wasn't connected when its workspace was ready", never
`outcome_unknown`. Another principal's channel never takes it. A ready
workspace's launch that expires waiting for anything else (its class, a
removal's hold) fails "it expired before it could
start". A delegated sender's launch is unchanged: it needs no channel.

`host_profiles` and `work_enqueue` are unchanged. `host_routes` gains each
session's `workspace_id` as an opt-in: a request with `include_workspace:
true` gets `{kind: "workspace_routes"}`, under the existing features
(`host.routes` and `host.workspaces`; Astation, #120 comment 7476817767).
The ordinary reply is unchanged (§8).

## 5. Launching

- **The agent runs in the workspace's directory.** The session's project key is
  the workspace's, checked again at spawn. Which project the session
  belongs to, and so which services' `projects` scopes hold it, is
  [projects.md](projects.md) §4's: judged from that key again at each use,
  and named by the launch when several match.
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
    own tool approvals apply. The flags go before the profile's own `args`,
    which can override them: that is the owner's choice, since the owner
    wrote the profile.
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
  names it with `--workspace ws-…` or `--path <root>/<path>`. `--create` is
  refused (`--create isn't available for a launch on message yet`): a
  created workspace comes only from `host_launch`. A send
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
| Git running repo-supplied code | Every Git call runs with hooks off (the clone's own and the user's `core.hooksPath`), fsmonitor off, no askpass, no terminal prompt and no stdin, `--git-dir` for a bare clone, the runtime's own `GIT_*` removed, and, on Linux, `PR_SET_PDEATHSIG` so a call dies with the thread that started it. Git LFS filters come from the owner's own Git configuration, and a repo's `.lfsconfig` can point LFS at another server (Atem's reading, for Astation). |
| Exhausting the host | A limit on created workspaces, a free-disk floor, one git job per repo, and clone and fetch timeouts. |
| A repo planting a marker | A marker proves Atem made a directory only with no `.git` from it up to its root, so a cloned repo that carries a marker file proves nothing. |
| Losing work | Atem never deletes an existing directory, nor a created one that has a live session. It removes uncommitted changes or unpushed commits only on `workspace_delete` with `discard: true`, and logs what it discards first. It never expires a non-Git one. A workspace is removed only when its record, content, identity and the clone's worktree registry agree that Atem made it. |
| Who did what | `runtime.log` gets a line per workspace created, failed, deleted or expired, naming the workspace, path, repo, ref and principal. |

## 8. Rollout

- **A breaking change, released with Astation**, with no compatibility shim
  (as with r8's removal) and no migration tool **(owner)**.
- **Downgrading:** an older build can't read a launch
  record that carries a `detail` (no backward compatibility): move
  `runtime/host-work.sqlite` aside to downgrade.
- **Compatibility of `LaunchStatus.detail`.** There is no gate: Atem and
  Astation update together (the project's rule of no backward
  compatibility). A reader built before `detail` (the SDK pin
  `atem-client-sdk-caa75156e9ad` and earlier) refuses a `failed` launch
  that carries one and drops the channel. A host of this build writes it
  on a create's failure (its workspace couldn't be created, wasn't ready
  by the launch's expiry, its sender wasn't connected then, its sender's
  control changed meanwhile, or it couldn't start before its expiry), on a launch
  the runtime refused to start (`launch_refused`: the live-session limit, a
  restart), on a delegated launch failed before its spawn, and at a
  start's recovery of a create's launch that was never handed on (its
  workspace never ready, or ready while it waited). So Astation's SDK must
  ship from this merge before, or with, a host of this build
  (host-work-v1 §3, "Compatibility").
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
   - `runtime.toml` without directories in its profiles;
   - paths and ids on the wire;
   - `workspace_list` and `workspace_browse`;
   - `host_launch` with `{"id"}` or `{"root","path"}`;
   - routes covering any workspace;
   - local launches inside a root;
   - launch on message with an existing workspace: `--workspace` or
     `--path`, else the route's one `paths` entry (a host sender's too).
2. **Created workspaces (built):**
   - `host_launch` with `{"create"}`;
   - `workspace_delete`;
   - empty directories, bare clones and worktrees;
   - the agent flags that keep a clone's own configuration out (§5);
   - idle expiry, the pruning of bare clones and limits;
   - the `Workspaces:` line in `atem status`;
   - not built: launch on message with a created workspace (`--create`),
     which stays refused.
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
