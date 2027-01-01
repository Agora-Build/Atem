# Atem Memory: shared memory and skills for coding agents

Facts and skills that one agent saves reach the other agents of the account, on this
machine and on others. Atem has the commands, the local store, the files agents
read and the sync; the Station keeps the encrypted rows (`/api/memory`,
`/api/skills`).

**Not implemented:** phases 2 to 4 of "Phasing", and the two "Future" sections.

The scope of a fact and a skill, its fields on the wire, which hosts are sent
it, where a host applies it and the flags that give it are the contract
[memory-and-vault-scopes.md](memory-and-vault-scopes.md). This design covers
the rest.

## Goal

Make Atem a portable knowledge layer that works across coding agents and
machines, not a copier of `~/.claude` or `~/.codex`. What one agent learns on
one machine should reach a different agent on another machine:

```
Claude@A ──learns──▶ Atem ──sync──▶ Codex@B ──learns──▶ Atem ──sync──▶ Claude@C
```

It carries two kinds of knowledge:

- **Memory:** short facts, such as "DialF uses TCP 8765".
- **Skills:** Agent Skills directories (`SKILL.md` plus supporting files).

Machines may be anywhere on the Internet. They need no public IP, no SSH or
shared LAN, and no overlap in when they're online. They sync through the
relay-server, and each keeps a local copy so it works offline.

Memory never starts an agent's turn: work for an agent is a message or a task
([messages-and-tasks.md](messages-and-tasks.md)).

## Non-goals

- **Credential values.** Memory and skills never carry API keys, tokens, or
  passwords. They may **name** a credential (see "Credential references").
  Credential management is a separate feature, `atem cred`
  ([credentials.md](credentials.md)), not the vault. Atem blocks anything
  that looks like a secret value before it's stored (see "Security").
- An `atem mcp` server: Phase 2.
- Distilling session transcripts with an LLM, and merging or synthesizing
  memories: Phase 3. The MVP only dedupes.
- Editing a memory in place. To change a memory, replace it: the new fact is
  added and the old one is marked invalid (see "Fact validity").
- Syncing settings, MCP config, or hooks: Phase 4.

## Repo names

A `repo` scope is on the wire as the keyed hash of the repo key
(`h1.<kid>.<hex>`). Each host keeps the hash → key names it computed itself
in `cred/repo_names.json`, with each repo's label. The repos documents of its
groups give it more keys to hash, and labels
([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "Repo names").

A repo key is lowercase ([groups.md](groups.md), section 3), and repos are
compared by it. What atem **shows** is the last part of the label, the repo as
Git spells it: `repo Atem`. A sync records the label of the checkout it runs
in; a repo with no label shows its key's.

### Repos not known here yet

A host that doesn't know a repo has no name for its hash, so a pulled fact or
skill of that repo is **unnamed**:

- The pull keeps it as it is, under the hash, and moves the cursor on. One
  fact from a repo this machine never opened never stops the sync.
- It is never applied. `memory list --all`, `memory search` and `skill list`
  show it as `repo (not known here yet)`, and `atem status` counts these.
- Once this machine has the name, the next sync resolves it: the row moves to
  the repo key and is applied like any other. When a hash under the current
  key has no name, the sync first hashes, and records, every repo this machine
  knows by its label (the checkout it runs in too), from a group it is in, or
  only under an earlier key (after a rotation). So `atem sync` in that checkout
  is enough, and so is adding the repo to one of the host's groups.
- A skill already stored under the repo key stays unless the resolved one is
  later: a higher version, or the same version with a higher seq (a purge
  rewrites its version in place, so a purge wins over the older copy).
- A hash under a key the account retired is dropped for skills: the rotation's
  migration delivered every live row again, with a fresh seq, under the
  current key. Facts are kept: that migration rewrites each one by id.
- Pushing it back never changes the repo: a replacement inherits the hash. A
  hash this machine has named since goes out under its name, hashed under the
  current key. One it still can't name goes out exactly as it came, so hosts
  that know the repo read it under its name.

A row whose scope fields don't fit the contract's table fails its page. A
migration (a key rotation) rewrites the rows whose repo it can name and leaves
the others as they are, counting them in its report's `remaining`
([e2e-encryption.md](e2e-encryption.md), "Rows under repos the host can't
name").

### Skill versions that don't open here (held)

A sealed skill file is bound to `<scope>:<name>:<version>`, so a row whose
files weren't sealed for its version can't be opened by any device. It is
held, and the pull goes on (owner decision on
[Atem #130](https://github.com/Agora-Build/Atem/issues/130)).

- **Which rows.** A pulled skill row whose files fail to authenticate, or are
  malformed inside a well-formed row. It is never applied or installed. The
  cred agent answers such a row by itself, with why, and opens the rest of the
  request.
  - A row that breaks the wire's rules (its files' encoding, an unsealed file,
    its scope fields) still refuses the page.
  - The pull still stops on a locked cred agent, a missing key, or a row under
    a key id this device doesn't hold yet. The note says to run `atem cred
    unlock` to receive the key. The row is pulled again rather than skipped.
  - A fact that doesn't open fails its page.
- **The pull goes on.** The held row commits with its page (`held_skills` in
  `knowledge.db`: scope, name, version, seq and the reason; no files), and the
  cursor moves past it. A held version that a version this machine already
  read replaces isn't recorded.
- **Reported.** The sync prints one note per newly held version, once. `atem
  status` has an `unreadable:` line with the count and the versions while any
  is held.
- **Cleared.** The hold goes when a readable version of that skill at or
  above it is applied: a later version, a tombstone, or that version purged.
  A held row's repo is named with its skills, and it goes with them when its
  hash can never be named.

## Identity & auth

**Astation is the control plane.** Atem Memory works only on machines paired
with, and approved by, your Astation.

- The account is the paired Astation. Which of the account's machines share a
  fact or a skill is its scope.
- Pair once per machine with `atem pair`. An unpaired machine can't read,
  write, or sync.
- Pairing bindings are durable and survive relay restarts — they're stored
  in Postgres, not held in memory.
- The verified Astation pushes bindings to the relay (`relaySessions` full
  resync plus `relayBind`/`relayUnbind` as sessions come and go), including
  local-only pairings; removing the session in Astation revokes the binding
  immediately.
- This requires an Astation version with relay identity (a P-256 key
  verified to the relay). Older Astations keep relaying chat and remote
  control but can't grant memory or vault access.
- **Not implemented:** login-based accounts, a possible follow-up (see
  [agora-account-grouping.md](agora-account-grouping.md)).
- Every call carries `Authorization: session <session_id>` (the pairing
  session, from the pairing record `pairing/pairing.enc`) and `?id=`
  ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "Who calls"). An
  unverified device has no such id and makes no call.

## Capture: how agents learn from each other

| Source | Mechanism |
|---|---|
| **Claude** | **Harvest.** Claude Code already saves facts on its own. A sync reads them into the store |
| **Codex** | **Instruction.** The agent tool `memory` in Codex's block (see "Memory targets") says: *"To save a durable fact for future sessions, run `atem memory add --agent codex "<fact>"`."* Then it tells Codex to run `atem memory replace <id> "<new fact>"` when a saved fact is outdated; the block shows each fact's short id (see "Fact validity"). |
| **Any user** | `atem memory add`, `atem skill add` |

Claude does the learning and Atem moves it around. No LLM is involved in the
MVP.

### Harvesting Claude's memory

- **Where it reads from:** `~/.claude/projects/<encoded>/memory/*.md`,
  skipping the `MEMORY.md` index. `<encoded>` is the project's absolute path
  with non-alphanumeric characters replaced by `-`; for example
  `/home/u/Dev/Agora.Build/Atem` becomes `-home-u-Dev-Agora-Build-Atem`.
  Decoding is ambiguous, so atem computes the encoded path from a folder it
  knows and never decodes. Harvesting therefore runs for the checkout a sync
  runs in (see "When a sync runs").
- **What a file contains:** frontmatter with `name` and `description`, plus a
  type under `metadata.type` or a top-level `type`. The memory's `content` is
  the file body.
- **Scope:** that of the checkout Claude wrote the file in, whatever session
  runs the sync, so the harvest asks no runtime. Type `project` or `reference`
  gets the `repo` scope. `user` or `feedback` gets the group the checkout is
  in ([groups.md](groups.md), section 4), else the host. A file whose
  scope can't be told isn't harvested, and `atem sync` says why, once: a
  folder with no Git remote has no `repo` scope, and a group whose repos this
  host hasn't read yet can't be told.
  One whose text the note's scope or `global` already holds is linked to that
  fact and not saved again.
- **Edits and deletes:** a local `harvest_map` maps
  `origin = <atem_id>:<file path>` to a memory id, a content hash, and a
  status (`synced`, `held_back`, or `excluded`). If the file's content
  changes, atem **replaces** the old memory: it adds the new one and
  invalidates the old one with `superseded_by` pointing at it. If the file
  is deleted, atem **invalidates** its memory. Either way the history is
  kept (see "Fact validity"). A memory is only invalidated this way when
  Claude on this machine created it and no other harvested file links to
  it; otherwise the file is just unlinked. An edit that now looks like a
  credential is held back, and the old memory is invalidated with no
  successor. Only a file gone from a folder atem could read is a deleted one:
  while the folder is missing or can't be read, nothing changes, and a file
  that can't be read or parsed keeps its memory.
- **Held back and excluded:** a file that fails the secret check is
  recorded as `held_back` and isn't synced. A memory the relay refuses as a
  possible credential, or for the reserved token, is also removed and its
  file recorded as `held_back`; one it refuses for good for any other reason
  stays on this machine, never synced (its file stays linked); one refused
  for now stays queued (see "Sync algorithm"). A purged memory's file is recorded as
  `excluded`, so it isn't harvested again. Either status is cleared, and
  the file checked again, only when its content changes.
- **No echo:** when atem applies memory to Claude on a machine, it skips the
  `repo` facts that Claude on that same machine produced. Those are already in
  Claude's native memory of that checkout, so Claude doesn't see them twice.
  The facts it produced in another scope are still written, because the native
  memory isn't loaded in other checkouts.
- **On by default,** with a config switch `[memory] harvest_claude = false`
  to turn it off and a `--no-harvest` flag. `atem sync` prints what it
  harvested.

## Data model

### On the relay

The Station keeps two kinds of rows. Every insert, change or tombstone takes a
fresh value from one global sequence, `seq`, and that value is the pull cursor.
Times are unix seconds.

A **fact** carries the scope fields and:

| Field | Value |
|---|---|
| `id` | `mem_<uuid v4, no dashes>`, generated by the client |
| `content`, `content_hash` | Sealed, and the keyed hash of the exact text |
| `confidence` | `high`, `medium` or `low` |
| `source_agent`, `source_machine` | `claude`, `codex`, `cli` or `astation`, and who saved it |
| `created_at`, `seq` | |
| `deleted_at` | When it was deleted, or none |
| `valid_at`, `invalid_at`, `superseded_by` | See "Fact validity" |

A **skill version** carries the scope fields and `name`, `version` (1, 2, 3 …),
`files`, `files_encoding`, `content_hash`, `source_agent`, `source_machine`,
`created_at`, `deleted` (a tombstone is a version too) and `seq`.

- **Deleting a fact clears its text.** The tombstone keeps the row's id and
  time, and blanks `content` and `content_hash`. Deleted facts keep no
  history; invalidated ones do (see "Fact validity").
- **Skills** are edited, unlike facts. Each push adds a version, and older
  versions are kept so nothing is lost, unless they're purged (see "Removing
  a credential that slipped through"). If two machines push the same skill
  concurrently, both versions are kept and the later writer's is the latest
  ("A skill push keeps its version" under "Relay API"). A skill is limited
  to 1 MB total.
- **Skills are text-only.** Every file must be UTF-8 text; no binary file
  ever reaches the relay, because the secret check can't scan binary and
  refuses it (see "Security").

### Local (SQLite, each machine)

`~/.config/atem/knowledge.db`, using `rusqlite`,
file mode 0600. The file is created with mode 0600 before it's opened, so
there's no window where it's readable by others:

- `memories` and `skills`: the opened rows this host was sent (latest skill
  version only), each scope as its name and id (`scope`, `scope_id`), plus the
  `memories_fts` search index (see "Search"). A row in another host's scope,
  or of a group this host isn't in, is never stored.
- `replacements`: a local-only record of which memory this machine wrote
  to replace which (see "Two replacements of the same fact").
- `pending_ops`: an outbound queue of `add`/`delete`/`invalidate` memory and
  `push`/`delete`/`purge` skill, applied locally first.
- `sync_state`: the last pulled `seq`, per account (paired Astation id), the
  last clean sync time, the account keys the list named at a pull and this
  host's groups, each with the `seq` of the entry that last put it there (a
  new key or another `seq` starts the pull again from 0; a group's goes with
  its rows), and, on a host that was removed, the `seq` of the own
  `remove_host` the store was last emptied for (by the account of the device
  list). A host removed while it was off, and paired again, finds a later one
  in its list and empties the store then.
- `harvest_map`: see above.
- `checkouts`: the root of each checkout whose agents' files Atem wrote (`""`:
  the user's own files), recorded before it writes them, and whether they are
  `due` (see "Skill targets").
- What is deleted is overwritten in the file (`secure_delete`). The search
  index keeps a deleted fact's words until it is built again, which follows
  every deletion of what this host may not hold any more.
- Drift is detected with the hash stored in each skill's `.atem-skill`
  marker.

## Relay API (Astation repo)

| Method & path | Purpose |
|---|---|
| `POST /api/memory/batch` | Push memory ops (`add`, `delete`, `invalidate`). Returns per-op results. |
| `GET /api/memory?since=<seq>&limit=<n>` | Pull memory rows (tombstones and invalidations included, with the validity fields) with `seq > since`. |
| `POST /api/skills/batch` | Push skill ops (`push`, `delete`, `purge`; `rewrite` during a key rotation's migration). |
| `GET /api/skills?since=<seq>&limit=<n>` | Pull skill versions with `seq > since`. |
| `GET /api/skills/versions`, `GET /api/skills/version` | Skill history and one old version's files (see "Skill history and restore"). |

**Skill files.** Every skill row returned, every `push.skill` and every
`rewrite` carries `files_encoding: "e1-text"` next to `files`: every path is
its sealed `e1.` text, and every value the file's, or exactly `""` for an
empty file (never sealed). A missing or unknown encoding refuses the whole
batch with 400 `unsupported skill files encoding; update Atem`, and malformed
files with 400 `invalid skill files encoding`. atem refuses the same rows: a
pulled page with one isn't applied. The vectors are in
`designs/protocol/fixtures/skills-wire/`.

**Errors.** A `/version` 404 whose body is the Station's `no such skill
version` is a missing version, and 410 is a purged one. Any other error,
including a 404 for a route the relay doesn't have, is reported as it is. A
batch holds at most 16 MiB and 16 skill ops.

Rules:

- **Memory add is idempotent by `id`.** If a live row with the same dedup key
  already exists under another id, the server returns
  `{sent_id, canonical_id}` and the client rewrites its local row. This is how
  two machines that added the same fact offline end up with one memory.
  Within one batch, a later `delete`/`invalidate` that names the
  deduplicated id (as `id` or `superseded_by`) is rewritten to the
  `canonical_id`; atem rewrites its still-queued ops the same way.
- **A skill push keeps its version** (compare-and-set; owner decision on
  [Atem #130](https://github.com/Agora-Build/Atem/issues/130)).
  - **The rule.** Each push carries `skill.version = base_version + 1`, the
    version its files were sealed under. Both are within JavaScript's safe
    integers; an invalid pair gets the op error `invalid skill version`.
    The Station stores the push at exactly that version, but only if
    `base_version` equals the skill's latest stored version, tombstones and
    purged records included.
  - **Otherwise** the op gets `{"ok": false, "error": "version_conflict",
    "current_version": N}` (`N` the latest version). No row is inserted, no
    seq allocated, no content compared.
  - **How atem knows the base.** atem's base is its local copy's version:
    the latest row it pulled, a tombstone included, or its own last edit.
    `atem skill restore` bases on the newest of the relay's history (which
    lists tombstones and purged versions) and the local copy. A base that
    is behind comes back as a conflict and is corrected from `N` below.
    So does a base ahead of the Station: a push it refused per op for good
    is acked, which leaves the local copy at a version it never stored, and a delete
    of a skill it doesn't have appends nothing there.
  - **Atem's own write.** atem fetches its attempted version once
    (`/api/skills/version`). The same content hash and metadata as the push
    mean an earlier send was applied but never acknowledged (a lost answer,
    a crash before the local commit). That push counts as stored and is
    acked. The files aren't compared: every seal has fresh nonces.
  - **A concurrent edit** is anything else: another write at that version,
    a purged one (410), or one that never existed (404). It settles by
    coalescing, below.
  - **A Station behind the local copy** (`N` below the push's base) means
    the attempted version was never stored, so there is no GET. It settles
    by coalescing too, but with its own note: the Station's latest version
    is vN, behind this machine's copy, and the edit goes out as v`N+1` at
    the next sync.
  - **Coalescing** (both cases above):
    - **Coalesced.** The skill's queued pushes become one: the newest edit,
      which as a full snapshot of the local skill holds every earlier local
      edit. It goes at `N+1` on base `N`, and the local copy follows it.
      Unpushed intermediate edits never become versions; another machine's
      version stays in history.
    - **Held back.** Nothing more of that skill goes out in this sync: the
      Station judges a batch's ops in order, and only a later batch could
      see them out of order. So the Station never has a gap that a third
      machine's push could fill, and an older edit never becomes the latest
      over a newer one.
    - **Sealed again** at the next sync, under the new version. An envelope
      is never re-used under another version.
    - **The note** for a concurrent edit is "another machine pushed an edit
      at the same time; both versions are kept and vN is now the latest";
      for a Station behind the local copy it is the note above.
  - **Superseded in the same batch.** If a later push of the same skill in
    that batch landed, the conflicted older push is acked and never pushed
    again. The later push is a full snapshot built on it.
  - **Withdrawn in the same batch.** If a later delete of the skill, or a
    purge of all its versions or of the pushed one, landed in that batch,
    the conflicted push is acked and never pushed again. So it can't undo
    the delete, and purged content never goes back to the relay. The local
    tombstone stays. A later conflicting push of the skill in the same
    batch, such as a re-add after the delete, is still settled in that
    sync: a superseded or withdrawn push settles only itself.
  - **Unsettled.** The conflict stays queued as it was, and that sync's push
    stops there, with a note saying why, if:
    - the attempted version can't be read;
    - the answer names no `current_version`;
    - it names one out of range: negative, or at or above the safe-integer
      bound (a protocol error). A `current_version` below the push's base
      is legal (see above).

    A skill with any such conflict is never coalesced.
  - **Unpushed edits win locally.** While a push of a skill is queued, a
    pulled row of it at or above the local version never replaces the local
    copy or its directory.
    - The remote version stays in the relay's history, with a note:
      "another machine pushed an edit (vN) while this machine's edit waits
      to sync …".
    - The queued push then settles through the conflict path: the last
      writer wins, and both versions are kept.
    - The push's own applied write coming back (the same content) is
      skipped quietly.
    - The queued push is looked up inside each pulled page's transaction,
      reading only the queued pushes' keys. So another atem process that
      queues an edit or acks a push during the pull is seen.
  - **Unchanged.** Deletes carry no version (a tombstone has no envelopes),
    and the Station appends them as `max + 1`. Purges name existing versions.
- **Skill `purge`** erases the files of the chosen versions: `files` becomes
  `{}`, `content_hash` becomes `''`, and each row takes a new `seq` so every
  machine sees the change. Purging the latest version also deletes the skill.
- Every endpoint is limited to the caller's account and to the scopes it is
  sent ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "What
  Station sends").
- Deleting an unknown or already-deleted memory id returns ok (idempotent),
  so a delete retried after a crash is harmless.

## Adapters

There's no per-agent trait object. `enum Agent { Claude, Codex }` carries
everything that differs between agents as data — `global_memory_file`,
`checkout_memory_file`, `skills_root` (per scope), and `memory_text` (what the
agent tool `memory` says to each) — and one
shared `apply_memory`/`apply_skills` code path does the discovery, writing,
and safety checks for every agent.

### Memory targets (managed block)

Which scopes apply is the contract's
([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "What a host
applies"). `global` and `host` facts go to the user's own files, and `repo` and
`group` facts to the checkout's:

| Fact | Claude | Codex |
|---|---|---|
| `global`, `host` | `~/.claude/CLAUDE.md` | `~/.codex/AGENTS.md` |
| `repo`, `group` (see "Rules for writing into repos") | `<repo>/CLAUDE.local.md` | `<repo>/AGENTS.md` |

```markdown
<!-- atem:memory:begin (managed by atem — edits here are overwritten) -->
- Only in group voice: Only the agent on Truck merges pull requests.

- To show the user a file, page or picture, serve only the folder it needs with
  atem serv files, and give every address it prints.

- (global) Run the tests before a commit.
- (host) The OpenAI key is the credential `OPENAI_API_KEY`.

Credentials are never stored in memory. Save a credential's name, never its
value, and never paste a credential value into memory, skills, or instruction
files.
<!-- atem:memory:end -->
```

A block has these parts, in this order, with a blank line between two. One that
holds nothing is left out:

1. **The rules, then the tools** of the account's agent tools, one line each, in
   the user's own files only ([credentials.md](credentials.md), "Agent tools").
   The tool `memory` has a text of its own for each agent: for Codex how it saves
   and replaces a fact, for both how to use a vault. While `memory` is off,
   that line goes and the facts stay.
2. **The facts.** Each begins with its scope: `global`, `host`,
   `group <address>` or `repo <name>`.
3. **The standing instructions**, the same for Claude and Codex and always
   there: the one above, so a credential named in memory is always fetched when
   it is used and never copied, and how to use `atem cred`.
4. How many facts were left out, if any.

- Nothing outside the markers is ever changed. If the markers are missing,
  the block is appended. If the file doesn't exist, it's created. In a
  checkout, only a fact begins a block, since the standing instructions are in
  the user's own files; a block that is there is kept up to date.
- **Marker integrity:** if the file has a begin marker without an end marker,
  duplicate markers, or a marker nested inside another, atem refuses to
  write that file and reports it. If the reserved `atem:memory:` token
  appears in memory content, the content is rejected.
- Applying the same set twice produces identical output, and the file isn't
  rewritten when nothing changed.
- **Size cap:** at most 50 facts and 4 KB of facts per block. Nothing else in
  it counts, and the rules and tools are never cut.
  Sort by confidence, then newest first. Only valid facts are written. When
  facts are left out, the block's last line says how many and points the
  agent to `atem memory search "<query>"` (see "Search").
- For Codex, each fact starts with its short id (the first 8 characters after
  `mem_`, e.g. `- [1a2b3c4d] (host) DialF uses TCP 8765`).

### Skill targets

| Skill scope | Claude | Codex |
|---|---|---|
| `global`, `host` | `~/.claude/skills/<name>/` | `~/.agents/skills/<name>/` |
| `repo`, `group` | `<repo>/.claude/skills/<name>/` | `<repo>/.agents/skills/<name>/` |

- Skills that share a name get other directory names
  ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "What a host
  applies"): in the user's own directory a skill gives way to one of any repo
  this host can name and of any group it is in, checked out here or not.
- Every directory atem writes gets a `.atem-skill` marker file (scope, name,
  version, hash). atem **never overwrites a skill directory it didn't
  create.** A name clash with an unmanaged skill is reported as skipped.
  `atem skill add` marks one the user made where the skill goes, with
  `by_hand`, until a sync writes another version there.
- A directory atem wrote for a skill that is deleted, no longer applies here
  or has another name now is removed, unless the user edited it. So is one the
  user made and `atem skill add` took in, but not where Git would commit it.
- When the device list takes a group from this host, or removes the host,
  the agents' files in every recorded checkout are `due` from the transaction
  that deletes the rows. The runtime then writes them again, or a sync that
  runs there first; the directories of the deleted skills go, unless the user
  made or edited them. A path Git tracks stays as it is, and `runtime.log`
  names it. A checkout that isn't there or can't be written stays due for the
  next entry or start; a folder that is no checkout any more is written like
  one with no repo.
- A sync reads the rows and writes the files in one transaction, so no
  deletion comes in between.
- **Drift:** if a managed skill on disk no longer matches the hash atem
  last wrote there, someone edited it locally. atem won't overwrite it. The
  report says so and suggests `atem skill add <dir>` to push the edit.
- Skills are written atomically: files go into a temp directory, then swap in
  with a rename-aside. That directory is a sibling in the user's own files, and
  in Atem's folder for a checkout (see below). The 1 MB cap applies on write as
  well as on read.

### Rules for writing into repos

- **Only into a checkout inside this host's `folders`.** Elsewhere no `repo`
  or `group` row applies.
- **Never write into a file tracked by git.** A repo's `CLAUDE.md` and
  `AGENTS.md` are often committed, and this repo commits `CLAUDE.md`. Atem
  skips tracked paths with a warning. Passing `--allow-tracked` overrides this.
- **Never through a symbolic link, nor into another repo.** Nothing is written
  to a file or skill directory that is a link or has a `.git` of its own, or is
  in such a folder of the checkout. Behind a link nothing is taken out either.
  From a repo in the checkout, a skill Atem had written is taken out, unless
  Git tracks it or the user edited it. Where `.claude/skills` is a link to
  `.agents/skills`, the skills are written to the real one for Codex, and both
  agents read them there. On a host with only Claude, nothing writes the real
  one, so those skills are nowhere in that checkout.
- **Git has the last word on every other place.** Atem first adds the paths
  that are its own to `.git/info/exclude`: a file with nothing in it but the
  block, and a skill's directory unless the user made it. That is a local-only
  ignore. Atem only adds lines there, and never edits a committed `.gitignore`.
  Then it asks Git, in one question, whether each file it has or would have
  there is ignored. If not (the repo has a rule like `!.claude/skills/**`),
  nothing is written there, and what Atem had written is taken out. A directory
  the user made or edited stays.
- **An `AGENTS.md` that holds other text too** has the block only where a rule
  other than Atem's own line ignores it: once someone writes in the one Atem
  made, the block is taken out. Atem's line stays and still hides the file from
  Git, until the user removes it. `CLAUDE.local.md` keeps the block beside a
  note, since it is a person's own file by its nature, while `AGENTS.md` is a
  team's.
- **Atem makes a file or skill in a folder of its own, then moves it into
  place:** `atem` in the checkout's Git folder, where no commit looks, or,
  where nothing can be moved from there since it is on another disk (as for a
  workspace Atem created, whose Git folder is in the repo's), `.atem` at the
  top of the checkout. Atem excludes `/.atem` and asks Git about it like the
  other paths. If Git doesn't ignore it, or something else is there, nothing is
  written in that checkout, and what Atem had written is taken out. A skill that
  is taken out goes through the same folder, so half of one is never left in
  its place. What a stop left in either folder is thrown away at the next
  write, and `.atem` goes after each.
- A skill's own `.gitignore` isn't written into a checkout: it could let a
  commit take the skill in.
- Atem asks Git before it locks the store, and gives each question 10 seconds.
  A checkout where Git doesn't answer or can't tell (its index is broken), or
  whose exclude file can't be read or written, stays as it is; the user's own
  files are written all the same.
- **A group whose repos this host hasn't read yet** ([groups.md](groups.md))
  applies in a checkout that has something of it already, and in no other.
- **Worktrees:** a new worktree doesn't contain these local files until an
  agent starts or a sync runs in it (see "When a sync runs").

### Apply report

Every apply prints one line per target:

```
✓ ~/.claude/CLAUDE.md             12 memories
✓ ~/.codex/AGENTS.md              12 memories
◐ <repo>/AGENTS.md                skipped: tracked by git
✓ ~/.agents/skills/deploy-check   v3
✗ ~/.claude/skills/review         skipped: unmanaged skill with same name
```

✓ means applied, ◐ means skipped for a safety reason, and ✗ means a clash.

### Verify in plan task 1

Verified 2026-09-24 on this machine. All targets assumed by the spec and by
the `Agent::*` path functions (`src/memory/adapters.rs`) are confirmed correct; no path
changes needed.

**Claude (tested live, `claude -p`, in a scratch `mktemp -d` git repo, deleted
after):**

- Auto-memory path encoding — `ls ~/.claude/projects/`: confirmed every
  non-alphanumeric character (`/`, `.`, and also `_`) is replaced with `-`.
  Ran an extra check the spec didn't cover: created a repo under a path
  containing `_` (`my_under_score`) and ran `claude -p` in it; the resulting
  directory was `-tmp-tmp-<rand>-my-under-score` — underscore is *not*
  preserved, it's replaced like every other non-alphanumeric character. No
  exception found to the stated rule.
- Frontmatter — `head -8 ~/.claude/projects/*/memory/*.md`: every file has a
  `---` block with top-level `name:`, `description:`, `type:` (no
  `metadata:` nesting seen). Observed `type` values in this store:
  `feedback`, `project`, `reference` (matches the spec's `user|feedback|
  project|reference` set; `user` not observed but the field is free-form
  top-level so it's expected to work the same way).
- `CLAUDE.local.md` + project skills — wrote `CLAUDE.local.md` with a canary
  word and `.claude/skills/canary/SKILL.md` in a scratch repo, ran
  `claude -p "What is the canary word? Also list your available skills."`:
  response contained `PERSIMMON` and listed `canary` among available skills.
  Confirms `checkout_memory_file` = `<repo>/CLAUDE.local.md` and project
  `skills_root` = `<repo>/.claude/skills/`.
- Global memory/skills (inspected, not modified) — `~/.claude/CLAUDE.md`
  exists (it's this machine's real global instructions file) and
  `~/.claude/skills/` exists and contains a real skill (`visual-explainer`).
  Confirms global `global_memory_file` = `~/.claude/CLAUDE.md` and global
  `skills_root` = `~/.claude/skills/`.

**Codex (doc-verified per controller ruling — `~/.codex/` was not modified;
`codex --help`/`codex exec --help` inspected, plus official docs, since a
live `codex exec` canary test would have required editing the user's real
`~/.codex/AGENTS.md`):**

- Global instructions file: `~/.codex/AGENTS.md` (confirmed by
  [OpenAI's AGENTS.md guide](https://learn.chatgpt.com/docs/agent-configuration/agents-md),
  the current redirect target of `developers.openai.com/codex/guides/
  agents-md`). Codex home is `~/.codex` unless `CODEX_HOME` is set; within
  it, Codex reads `AGENTS.override.md` if present, else `AGENTS.md` — only
  one file at this level, "first non-empty file."
- Repo-level `AGENTS.md`: yes. Per the same doc, Codex starts at the project
  root (typically the git root) and walks down directory-by-directory to the
  cwd, checking `AGENTS.override.md` then `AGENTS.md` (then any
  `project_doc_fallback_filenames`) in each directory, concatenating them
  global-first, cwd-last (closer to cwd = higher precedence). Confirms
  `checkout_memory_file` = `<repo>/AGENTS.md`.
- Skills directories: per
  [OpenAI's skills guide](https://learn.chatgpt.com/docs/build-skills) (the
  redirect target of `developers.openai.com/codex/skills`), the personal/
  user-level directory is `~/.agents/skills` and the project-level directory
  is `.agents/skills`, scanned from cwd up through parent directories to the
  repo root. Confirms Codex `skills_root` = `~/.agents/skills` (global) and
  `<repo>/.agents/skills` (project) — matching the spec and the `Agent::*` path functions exactly.
  `SKILL.md` requires `name` and `description` frontmatter, same as Claude's
  skill format; no feature flag needed (skills are on by default).
- Local-install observation (not a contradiction, just noted): this
  machine's real `~/.codex/` has no `AGENTS.md` yet (user hasn't created
  one), and ships OpenAI's own bundled system skills under
  `~/.codex/skills/.system/*` — a separate, Codex-managed location for
  first-party skills, distinct from the user-authored `~/.agents/skills`
  path above. `codex --version` on this machine: `codex-cli 0.155.0`
  (`@openai/codex`).

No `Agent::*` path function (`src/memory/adapters.rs`) needs to change:
`global_memory_file`/`checkout_memory_file`/`skills_root` for both `Claude`
and `Codex` already match verified reality.

## CLI

```
atem sync [--no-harvest]            # harvest → push → pull → apply (memory + skills)

atem memory add "<content>" [<scope>] [--confidence high|medium|low] [--valid-at <date>]
atem memory replace <id> "<new>" [--valid-at <date>]   # add new, invalidate old
atem memory invalidate <id> [--at <date>]
atem memory list   [<scope> | --all] [--history [<id>]] [--full]
                                    # the rules from Astation first, not with --history
atem memory search "<query>" [<scope>] [--history] [--limit <n>] [--full]
                                    # FTS5 + BM25, trigram (works for CJK)
atem memory rm <id>

atem skill add <dir> [<scope>] [--name <n>]
atem skill list
atem skill rm <name> [<scope>]
atem skill history <name> [<scope>]              # every version (asks the relay)
atem skill restore <name> --version <n> [<scope>]  # re-push version n as a new version

atem memory rm <id> --purge         # remove a leaked credential (see Security)
atem skill rm <name> --purge --version <n> | --all-versions

atem status                         # its Memory: lines: pending ops, last sync,
                                    # held-back memories, local-only memories (never
                                    # synced: refused by the relay, or --force),
                                    # facts with more than one valid successor,
                                    # rows of repos not known here yet,
                                    # held skill versions that don't open here
```

- `<scope>` is one of `--scope repo|group|host|global`, `--repo <remote>` and
  `--group <address>`; with none, the default scope
  ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "Adding"). On a
  host in a group that is the group of the session the command runs in, as
  the runtime says (`caller`), else the one group that holds the checkout's
  repo; while either can't be told, the command fails and says why.
  `memory list` with none shows the facts that apply where it runs, and with
  one exactly that scope. `memory search` with none searches every fact this
  host holds. `skill add` of a directory Atem wrote keeps that skill's scope and
  name when none is given.
- `<date>` is `YYYY-MM-DD` (midnight UTC) or unix seconds. `<id>` for `replace`, `invalidate`, `rm` and `list --history` is a full id or a unique prefix, with or without `mem_` (the Codex block's short id works), or the listing form `<head>…<tail>` (`..` works in place of `…`).
- `list` and `search` show one row per memory: the id abbreviated to the short id plus its last 4 characters (`8245ecf6…e6fe`), and the content cut to fit. `--all` shows every fact this host holds; `--full` shows *everything* about each one, one field per line: the whole id, status (`valid` / `replaced` / `invalidated`), where, confidence, source agent @ machine, `created_at`, `valid_at`, `invalid_at`, `replaced_by`, the relay `seq`, and the content with its line breaks.

- Commands that change something write locally, queue the change, then try a
  best-effort sync, which fails silently when offline.
- `sync` always handles the user's own files, and a checkout's when the
  current directory is in one.
- Every command refuses to run without an active Astation pairing, and says
  so plainly.

## When a sync runs

- **By itself**, in the runtime of a paired and verified host whose keys are
  unlocked (`src/runtime/memory_pass.rs`): when its link to the Station comes
  up, every 5 minutes, and when an agent's session begins or ends. Unless only a
  session asked for it, a pass reads the agent tools first
  ([credentials.md](credentials.md), "Agent tools"). It does what `atem sync`
  does, in each different checkout the open sessions run in, and those that ended
  since the last pass began ran in, or once outside any. One runs at a time, and what asks for one meanwhile
  starts the next when it ends. A folder where Git doesn't answer is left out,
  and the others are synced. `runtime.log` says why a pass didn't sync
  everything, once per reason, and when one does again, never a fact's text.
- **When asked**, by `atem sync`, and after each `atem memory` or `atem skill`
  command that changes something.

A pass and a command may sync at the same time, as two commands may. A queued
change can then go out twice, with the same id or version, which counts once
(see "Relay API"), and every file is written whole, with the facts and the agent
tools the host has at that moment.

**An agent starts with what its host holds.** Its worker writes the agents'
files for its folder from the local store just before it starts it. Only the
agent tools are read from the Station first, for 2 seconds at most. All of it
holds the start up for 5 seconds at most, and never stops it: a failure is a
line in the worker's log. Where Git didn't tell the launch what the folder is, it
isn't asked again, and only the user's own files are written. On a host that
isn't paired and verified it writes nothing.

## Sync algorithm

1. **Harvest** Claude's memory for the checkout it runs in, unless disabled.
2. **Push** `pending_ops` for memories, then skills (at most 50 memory ops
   and 8 skill ops per request), each request's ops read from the queue after
   the last op sent. Apply `canonical_id` rewrites and remove the
   ops the server answered, in one local transaction per request, committed
   before the ops count as pushed (an interrupted one leaves the request's ops
   queued, sent again next time). A per-op refusal is either for now or for
   good. The Station's contract doesn't say which; treating the three
   encryption-mode texts as for now is Atem's own (owner) decision.

   | Refusal (the op's `error`) | Kind | What Atem does |
   |---|---|---|
   | `memory does not match the account encryption mode`, `skill does not match the account encryption mode` (the route's check against the account's mode and key as the Station read them for the batch), `content does not match the account encryption mode` (the store's repeat of it in its write transaction) | for now, unless the op's own value is the cause (below): a key rotation or a migration racing the push, or a device behind the account's state | queued as it was, with a note; nothing more of that skill or memory goes out in that sync (`Held`: a later push, delete or purge of the skill; the memory's delete or invalidation, or a replacement's invalidation naming it as the successor), so it is sent once per sync and nothing of it lands first; other skills and memories go on; the sync is incomplete; sealed again and sent at the next sync, under the key Atem has then |
   | the same texts, when the op's own value is the cause | for good | acked, with a note naming the op and why |
   | `version_conflict` | settled (see "Relay API") | |
   | `out of scope` | for good | acked, with a note naming the op ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "What Station sends"); a fact stays on this machine only, as below |
   | `invalid memory`, `invalid skill`, `invalid skill version`, `reserved token`, `possible credential: …`, `id conflict`, any other text or none | for good | acked (never sent again), with a note naming the op and the reason. A refused memory add stays on this machine only: never synced, still injected here like any local fact, its harvested file still linked; the note quotes its first line (only while the fact is still live here: one deleted or purged here since is neither kept nor quoted), and `atem status` counts these under "local only". Except a refusal by the relay's secret check (`possible credential: …`, `reserved token`): that fact is removed here and its harvested file recorded `held_back` (knowledge.db holds no secret, and the token would break the managed blocks), and the note doesn't quote it. A refused skill push keeps its local copy, as before |

   Atem judges a mode refusal against the op as it went out (the Station
   takes only values under its current key): for good when its repo is a hash
   under another key than the rest of the op, a repo this machine can't name,
   kept as an earlier key's hash after a rotation. It stays on this machine
   only; naming the repo later renames the local row and never queues it
   again. Otherwise for now: the Station's key or mode moved.

   **Retry limit.** A refusal for now that repeats at
   `REFUSED_FOR_NOW_SYNCS` (5) syncs in a row, the first of them at least
   `REFUSED_FOR_NOW_SECS` (24 hours) ago, is taken as for good: acked, with a
   note saying so ("Atem stopped retrying it"). Both bounds count: a sync
   runs after every local change too, so five syncs can come within a
   minute of an ordinary rotation.
   - **In a row** means consecutive syncs (each one of "When a sync runs"
     counts, offline ones too: `sync_state.sync_runs`) that sent the op sealed
     under the same state (mode, key, data account, verification). A sync that
     didn't send it (offline, a held item, a stopped push) or a new state starts
     a new run, so a sleep followed by a few refusals, or a refusal under each
     of several states, never gives up at once.
   - The run lives with the queued op (`pending_ops.refused_for_now`,
     `refused_since`, `refused_run`, `refused_state`) and goes with it.

   An op refused for now stays queued with what the batch did after it:
   a later delete of that memory, or a later delete of that skill, a purge
   of all its versions or of its version, or a later push of it, that
   landed in the same batch withdraws it (acked, never sent: deleted or
   purged content never goes back to the relay). A memory add refused in
   any way (for now, for good, or past the retry limit) whose delete or
   purge landed later in the same batch is withdrawn the same way: not kept
   here, no note, so a purged fact is never quoted. A landed invalidation of
   that memory (the Station had no such row, so it changed nothing) stays
   queued too, to go again after the add. One thing can't be held back: a
   replacement's invalidation of the old fact, in the same batch as its add
   refused for now, has already landed, naming as its successor an id the
   relay doesn't have yet (it gets it at the next sync; if that add then
   folds into another `canonical_id`, the relay's old fact keeps naming the
   first id, which Atem can't correct). In a later batch of the same sync it
   is held back. A failed request (network error, any HTTP error) leaves
   the ops queued and stops that group, keeping queue order:
   - 401: the relay didn't recognize the Astation session (see Identity &
     auth) — reconnect atem to the Astation, then sync again.
   - 503: the relay is temporarily unavailable (e.g. its database).
   - 413 on a chunk: its ops are retried one at a time. A single op that is
     still too large stays queued with a note and is never acked.
   - A skill push answered `version_conflict` (see "Relay API"): at most one
     GET of that version before the request's results are applied.
     - Atem's own earlier write is acked.
     - A concurrent edit's skill is coalesced into one queued push of its
       newest edit, past the Station's version. Nothing more of that skill
       goes out in this sync, and the push is sealed again at the next one:
       that is the only extra `Crypt` work a conflict costs.
     - A conflict that couldn't be settled stays queued and stops the push.

   The ops are sealed ahead of their requests, in groups of whole requests (at
   most four cred-agent `Crypt` requests' worth: 1,024 ops and 2 MiB each; a
   fact and a skill version are one op each), the next group while the request
   before it is in flight. The first group is the first request alone, so it is sent as
   soon as it is sealed (this can cost one `Crypt` request more than packing
   it with the next ones; wall time comes first). A group is split into as few
   requests as the limits allow, and a group never takes more requests than sealing its
   requests one at a time would; a request with an op over the agent's limit
   for one op is a group of its own. A request sends an op as sealed ahead
   only while it is still exactly the queued op as it would be sealed now (an
   earlier request's `canonical_id` rewrite, or another writer, may have
   changed or removed it, and a repo hash it carries may have been named
   since: see "Repos not known here yet") and the account's key and data
   account are unchanged; otherwise it is sealed again first, under the new
   key. Before a request with ops sealed by an earlier
   `Crypt` request is sent, the cred agent must still be unlocked (a status
   on the agent connection), so `atem cred lock` stops the push within one
   request, as when each request was sealed just before it was sent; a
   `Crypt` request made just before the send (a group, or the request's ops
   sealed again) shows that already, and a request refused as too large and
   resent one op at a time checks before each op the agent sealed earlier.
   Ops whose sealing needs no agent (a memory's delete or invalidation, the
   delete or purge of a skill in another scope than `repo`) are sealed by no `Crypt` request: they
   never wait for the check and go out while the agent is locked, as before
   sealing ahead, and a push of only such ops never contacts (so never
   starts) the agent. A group that fails to seal stops the push with that
   error, after the request in flight (whose results are applied first); it
   is not retried.
3. **Pull** memories and skills since `cursor`, page by page. Upsert rows and
   apply tombstones locally. Advance `cursor` after each page, in the same
   local transaction as the page's rows (an interrupted page is pulled again
   whole; the cursor never passes a row that isn't stored). Page k+1 is
   fetched and opened on tasks of their own while page k is applied (from
   the cursor page k ends at; page k+2 is fetched only once page k is
   committed) and applied once page k is committed; a page that fails to
   open or apply drops the page after it unapplied, and the next sync starts
   from the committed cursor. A transaction never waits for a request or an
   open. A page opened before `atem cred lock`, a mode or key change or the
   loss of this device's verification is still applied (its plain text is
   already in the process): at most one page more than when each page was
   opened just before it was applied; the next page's open is refused, or
   follows a new key. Cursors are
   kept per account (`memory_cursor:<astation_id>`,
   `skill_cursor:<astation_id>`), so pairing with a different Astation
   pulls that account from 0.
   "Last sync" is recorded only when push and pull both finish with no
   network or HTTP error. Pulled invalidations set `invalid_at` and
   `superseded_by` locally (a local invalidation not yet on the relay is
   kept); the search index follows through triggers. Before it pushes, the
   sync deletes what this host may not hold any more
   ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "When things
   change"), and a page's transaction does it again when the device list's file
   changed since. When that changed what this host may hold, or the cursor went
   back, the page isn't stored, and the next sync goes on. A row in another
   host's scope, or of a group this host isn't in, is dropped. A row of a
   repo this machine can't name is kept unnamed (see "Repos not known here
   yet"); it never stops the pull, and neither does a skill version that
   doesn't open here, which is held (see "Skill versions that don't open
   here"). While a push of a skill is queued, its pulled rows never replace the
   local copy (see "Relay API").
4. **Resolve** unnamed rows whose repo is now known (recorded in
   `repo_names.json`, or learned now: the checkout the sync runs in, the
   repos of its groups, and after a rotation the repos this machine already
   knows), and drop skills under a hash it can never name. Any
   failure here (the name lookup, the cred agent or the store) only leaves
   them unnamed, with a note.
5. **Apply** memory blocks and skills to every discovered agent, and print
   the report. Invalid facts, and rows whose scope doesn't apply here, are
   skipped.

**One account within a sync.** The account's key state is read again at every
chunk sealed and every page opened, so a new key is followed. A read that finds
this device unverified, or verified with another data account than the sync
began with, stops the sync: nothing more is sent, acked or applied, and the rest
stays queued. The chunk in flight has its results applied first. The note says
to check `atem status`, then sync again, and "last sync" isn't recorded.

## Only sealed rows

- **A verified host never reads plain text.** A memory row, skill version or
  vault text the relay serves unsealed never reaches the store or an agent: a
  fact or a vault's text is dropped unread, with one rate-limited runtime.log
  line, and the pull's cursor passes it; a skill row with an unsealed file
  refuses its page. A row sealed under a kid an applied `on` retired, or under
  a kid the committed list doesn't name, is dropped the same way, by a pull and
  a migration (any other listed kid it can't open stops the pull or fails the
  pass). When the list later names a kid it didn't before (a host whose list
  lagged behind a rotation), the pull cursors start over and the rows are read
  again; so they do when an entry put this host in a group since the pull
  before.
- **An unverified device syncs nothing.** `atem sync`, `atem vault` and the
  relay steps of `atem memory` and `atem skill` say "This device isn't
  verified. Run `atem pair` first." Local commands (`memory add`,
  `list`, `search`, `skill add`, `list`) still work on what the
  store holds, `atem sync` still applies it before it refuses, and changes stay
  queued until the device is verified.
- **Signed writes and the anti-rollback check follow**
  ([e2e-encryption.md](e2e-encryption.md#anti-rollback-check-on-pulled-rows-planned)):
  encryption gives confidentiality and plain-text rejection, not
  authenticity, so the relay can still replay an older ciphertext, bring back
  a deleted fact, or retarget a row's scope or validity under a key the host
  holds.

## Security

- **No credentials.** The secret check runs on `memory add`, `skill add`,
  harvested Claude memories, and every file in a skill. It looks for common
  key prefixes (`sk-`, `AKIA`, `ghp_`, `xox`), JWT and PEM blocks, and long
  high-entropy tokens, but for one that reads as a name: only words, numbers
  and at most three mixed pieces (`x86`, `aarch64`) between its `-`, `_`, `.`,
  `/` and `+`, as a file's name has. An assignment like `KEY=VALUE` is split so the value
  is checked on its own. Path- and URL-like tokens (containing `://` or
  starting with `/`, `./`, `~/`) skip only the high-entropy check; the
  prefix checks still apply to them.
  - A match is **refused**. Harvested memories are skipped and listed in the
    sync output.
  - If the check itself fails, the item is treated as a match and refused.
  - **Binary files can't be checked, so they're refused.** A skill file
    that isn't valid UTF-8 (an image, archive, compiled binary, `.pyc`) is
    reported as `unreadable (binary)`, and the whole skill is refused. Both
    atem (`check_bytes`) and the relay apply this rule.
  - `--force` overrides the check for manual `add` only, never for
    harvesting. A forced memory is stored locally only: it is never queued
    for sync, so it never leaves the machine.
- `knowledge.db` is 0600 plaintext, like `config.toml`. It holds no secrets
  by construction.

### When credentials are found

The fixed rule: **a credential value never leaves the machine.** What atem
does depends on where it finds one.

| Where | What atem does |
|---|---|
| `atem memory add` | Refuses, shows the match masked (`sk-…a41f`), and suggests naming the credential instead |
| Harvested Claude memory | Holds the memory back: it isn't synced and Claude's file isn't changed. It's listed in the sync output and in `atem status` ("held back: 1 …"), and checked again only when the file changes |
| `atem skill add` | Refuses the whole skill and shows `file:line` with the value masked. Syncing part of a skill would be worse than syncing none of it |
| Settings and MCP config (Phase 4) | Keeps syncing, with the value stripped automatically and replaced by a reference to the credential |
| Keys already in files atem reads or writes (the memory targets, skill directories, and Claude's memory directory) | Never uploads them and never edits the file without asking. `atem sync` reports each one as a credential finding |

atem holds the whole item back rather than stripping out just the matched
text. If the detector matches only part of a key, stripping would upload the
rest of it. The original stays on disk, so nothing is lost.

### Removing a credential that slipped through

If the detector misses a credential and it syncs:

- `atem memory rm <id> --purge` deletes the memory, which also clears its text on
  the server. Other machines drop it and rewrite their managed blocks on
  their next sync. If the memory was harvested, its Claude file is marked
  `excluded`, so it isn't harvested again unless the file changes.
- `atem skill rm <name> --purge --version <n>` (or `--all-versions`) erases the
  files of those versions on the server. Other machines delete the skill
  directory on their next sync, unless it was edited locally; in that case
  they report the directory instead of deleting it.
  - **A version number waits for this machine's edits.** While the skill
    has an edit here that hasn't synced (a queued push, which is also what
    a conflict leaves, coalesced or unsettled), `--version <n>` is refused:
    until that edit syncs, its version can still change (coalesced past
    another machine's version), so `n` could name another machine's version
    and leave the one meant in place. The refusal says to run `atem sync`,
    then check `atem skill history <name>` before purging a version. It is
    checked again in the transaction that queues the purge, so an edit
    queued while the question waited counts too. `--all-versions` names no
    number and always goes.
  - **The question names the version** with the machine that pushed it and
    when (UTC), from the relay's history (`atem skill history`), when it can
    be read; a version the history doesn't list, one already purged, or a
    delete marker says so instead.
- Both commands end with a warning: **rotate the credential.** It may already
  have been copied to other machines' disks or backups, so treat it as
  exposed.

### Moving credentials to the credential store (not implemented)

atem will offer to move a detected value into the account's credentials and
replace it with the credential's name, asking you to confirm first. Until
then, atem only reports findings and tells you what to do.

### Credential references

Memory and skills refer to a credential by its **name**. Its value is read at
use time with `atem cred run` or `atem cred get`
([credentials.md](credentials.md)).

- **In memory:**
  ```
  atem memory add "DialF's OpenAI key is the credential OPENAI_API_KEY"
  ```
- **In a skill:** a script gets the value when it runs; the key never
  appears in the file.
  ```sh
  atem cred run OPENAI_API_KEY -- ./deploy.sh
  ```
- **The secret check looks for values, not names.** A credential's name, or
  the `atem cred …` command, passes the check. A pasted key like `sk-…` is
  still refused.
- **Values never flow back into the store.** If an agent fetches a
  credential and later writes it into Claude's memory or a skill file, the
  secret check blocks it on the next harvest or `skill add`.

## Testing

- **Syncing by itself:** what makes a pass due, one at a time, a cause during
  a pass, which passes read the agent tools, and what the log says
  (`memory_pass.rs`); with the real runtime and
  a fake Station (`tests/memory_binary.rs`), another host's fact and a note of
  Claude's move with no command, an agent starts with its block, and an
  unpaired host gets no file. So do the agent tools a manager changes, and a
  Station that doesn't answer holds an agent's start up for a short time only. A
  pass under way during `atem unpair` brings none of them back.
- **Pure units:** repo-key normalization, scope defaults and refusals, content
  normalization and hashing, frontmatter parsing, type-to-scope mapping,
  managed-block splice (idempotent, never changes text outside the markers,
  refuses broken markers), size-cap ordering, secret detection (including
  fail-closed), skill hashing.
- **Local store:** `pending_ops`, cursor handling, `canonical_id` rewrite,
  `harvest_map` edit and delete handling, the `held_back` and `excluded`
  states (and clearing them when the file changes), `applied` drift
  detection, and a crash in the middle of a push batch's results or a pulled
  page (the disk as a killed process leaves it: nothing of the batch or page
  applied, the next sync completes it).
- **Sealing ahead and prefetching** (`sync_pipeline_tests.rs`): `Crypt`
  requests per phase (a push in full groups, a pull and a read-back one per
  page, a migration in full groups; large skills never more requests than
  one request at a time), an op rewritten, acked, or under a new key
  after it was sealed (sealed again or dropped), a lock between two seals or
  during one (the push stops within one request; a refusal is not retried;
  deletes, invalidations and a global skill's purge still go, without
  contacting the agent),
  a page that fails to open or apply, or a crash, with the next one fetched
  or opened, a cursor moved by another writer, and what another connection
  sees of the queue and cursor at each relay request. Rows of a repo not
  known here on a page opened ahead are kept unnamed, committed once with
  their page (dropped unapplied with it when the page before fails), and an
  op whose repo hash is named after it was sealed is sealed again under
  its name.
- **Refusals:** a refusal for now keeps the op queued (a memory add stays
  live, its harvested file synced), sent once per sync, holds back only its
  own skill or memory (other skills go on; a later edit of it, its
  invalidation, a replacement naming it, on the one-op path after a 413
  too), and the edit lands at its version at the next; an unverified device
  syncs nothing and is told to run `atem pair`, its queue kept; a
  refusal for good is acked with its note; what lands after a refusal for now in the same batch (a delete or
  purge withdraws it, an invalidation of its memory follows it); refusals
  the op causes (an earlier key's repo hash after a rotation) are
  refused for good, while
  a well-formed op under a key the Station moved past is kept and lands
  later; the retry limit (five syncs and a day), a run restarting after a
  sync that didn't send the op or under a new state; a fact refused for good
  (other than by the secret check; `out of scope` too) stays here, still injected, counted as
  local only, and is never pushed again, while a credential refusal still
  removes it; a refused fact purged here since is neither kept nor quoted.
- **Version purges:** `skill rm --purge --version` is refused while the skill has
  a queued push or an unsettled or coalesced conflict, and goes once a sync
  settled it; the command checks before its question (nothing asked) and
  again with the queue (an edit queued while it waited); `--all-versions`
  is never held up; the question names the version's author machine and
  time, or that it is already purged or a delete marker.
- **One account within a sync:** another data account, or this device
  unverified, between two chunks of one push (the second chunk is never sent)
  or between two pulled pages (the second is never applied).
- **Relay (Astation):** idempotent add, dedup to `canonical_id`, a
  tombstone that clears the text, `since` paging, skill versioning, a skill's
  `purge` (files erased, latest-version purge deletes the skill, new `seq`),
  account isolation, auth rejection.
- **Credentials:** masked output, the whole skill refused, a held-back
  memory never pushed, a purge that reaches a second machine, and a purge on
  a locally edited skill that reports instead of deleting.
- **Adapters:** a temp HOME and a temp git repo. What applies in each scope,
  the names of skills that share one, tracked-file refusal, nothing of Atem's
  in a commit of everything there (a table of links, repos and ignore rules,
  with real Git), also after a write that was stopped at any step, and with the
  Git folder on another disk (`/dev/shm`, skipped where there is none),
  `.git/info/exclude` entries, unmanaged-skill clash, drift detection, and no
  echo to the machine that produced a memory.
- **E2E (headline):** two isolated atem configs, A and B, on one account
  against a relay.
  1. Claude on A saves a `project` memory.
  2. A runs `atem sync`.
  3. B runs `atem sync` in the same repo's checkout.
  4. The fact appears in B's `CLAUDE.local.md` and in B's Codex target.
  5. A skill pushed from B appears under A's `~/.claude/skills/`.
- **Repos not known here yet** (`src/memory/e2e_tests.rs`, two devices of one
  account): a page with one fact and one skill of a repo B never used applies
  the rest, keeps both unnamed and unapplied, moves both cursors, and the next
  sync goes on; they resolve and are applied once B records the name or syncs
  from that checkout; a purge pulled under the name wins over the older unnamed
  copy; after a rotation, skills under the old hash are dropped and known repos
  resolve; a replacement pushed from B keeps the original hash, or goes out
  under the name B learned since.
- Phase 1.1 (Fact validity, Search, Skill history):
  - **Pure/local:** `replace` queues add then invalidate; invalidation is
    final (a second invalidate changes nothing); invalid facts are left out
    of the block but shown by `--history`; re-adding a previously invalid
    fact creates a new memory; harvest turns an edit into `replace` and a
    delete into `invalidate`; FTS5 BM25 ranking, CJK trigram matches,
    the substring fallback under 3 characters, and the "N more facts"
    line in the block.
  - **Relay:** the `invalidate` op (unknown id ok, content unchanged, new
    `seq`, account isolation) and the dedup index ignoring invalid rows.
    Skill `versions` and `version`: newest first, no files in the list,
    404 unknown, 410 purged, another account's skill invisible.
  - **Skill restore:** creates a new version with the old files, keeps
    the history, refuses purged versions, re-runs the secret check, and
    reports when offline.
  - **E2E:** A replaces a fact, B syncs, and the old fact leaves B's
    `CLAUDE.md` but is still in B's `memory list --history`.

## Fact validity

Borrowed from Graphiti's temporal model (see "Prior art"). It uses only the time
fields, not the graph or the LLM.

Facts go stale. "DialF listens on TCP 8765" was true until the port moved,
and a stale fact misleads every agent it's injected into. Delete is the
wrong tool for that: the fact *was* true, and the history is useful. So a
memory can be **invalidated**: it stops being injected, but it's kept.

| | Delete | Invalidate |
|---|---|---|
| Use for | Facts that were never true (mistakes), and leaked credentials (`rm --purge`) | Facts that were true and changed |
| Text on the server | Cleared | Kept |
| Injected into agent files | No | No |
| Shown by `memory list --history` | No | Yes |

### Fields

On both the relay and the local store:

| Field | Meaning |
|---|---|
| `valid_at` | When the fact became true. Defaults to `created_at`. |
| `invalid_at` | When it stopped being true. `NULL` means still valid. |
| `superseded_by` | The id of the memory that replaced it, if any |

`created_at` and `seq` already record when atem learned each thing, so
these three fields give the useful half of a bi-temporal model without
four timestamps per row.

`deleted_at` says both *that* and *when* a fact was deleted, which matters
because a deletion clears the text, so the time is all that's left.

A fact is the same as another only while both are valid, so a fact that becomes
true again (the port moves back) can be added again as a new memory.

### Operations

- `atem memory replace <id> "<new fact>"` adds the new fact and invalidates
  the old one, with `superseded_by` pointing at the new id. Both ops go into
  the queue together, add first, and are sent in the same batch.
- `atem memory invalidate <id> [--at <date>]` invalidates without a
  replacement.
- `atem memory add … --valid-at <date>` and `replace … --valid-at <date>`
  set `valid_at` when the fact became true before it was recorded.
- `atem memory list --history [<id>]` includes invalid facts and shows each
  replacement chain, oldest first.

The op of `POST /api/memory/batch`:

```json
{"op": "invalidate", "id": "mem_…", "invalid_at": 1790000000, "superseded_by": "mem_…"}
```

An invalidation takes a new `seq`, so every machine that is sent the fact pulls
it.

### Rules

- **Invalidation is final.** Once `invalid_at` is set it never changes, and
  a later invalidate of the same id returns ok without changing anything.
  Two machines can't disagree about it, so sync needs no conflict handling.
  To bring a fact back, add it again.
- **Invalidating an unknown or deleted id returns ok,** the same as delete,
  so a retry after a crash is harmless.
- **Two replacements of the same fact** (two machines, both offline) leave
  two valid successors. Both survive. Because invalidation is final, the
  relay keeps only the first `superseded_by`; the machine whose replacement
  came second still knows its link from its local `replacements` table.
  `atem status` lists facts with more than one valid successor (from
  `superseded_by` plus that local table), so an agent or the user can
  replace one of them. Only that machine sees the fork.
- The server runs the same scope and account checks as for delete. An
  invalidate never changes `content`.

### Who decides a fact is outdated

The agents, as they already decide what to remember. atem still runs no
LLM.

- **Claude:** harvest turns Claude's edits into replacements.
  - An edited memory file → `replace` (it used to be delete plus add).
  - A deleted memory file → `invalidate`. Claude usually deletes a memory
    because it's outdated, and keeping the history is the safe default.
- **Codex:** what its block says of saving a fact goes on: *"If a saved fact is
  outdated, run `atem memory replace <id> "<new fact>"`."* The managed block
  shows each fact's short id so Codex can do this.
- **You:** `replace` and `invalidate`.

## Search

Every paired machine already keeps every fact it is sent in
`knowledge.db`, so search runs **locally**. It works offline, costs nothing,
and sends nothing to the relay.

- **Index:** an SQLite FTS5 table over `content`, kept in step with
  `memories` by triggers:

  ```sql
  CREATE VIRTUAL TABLE memories_fts USING fts5(
      content, content='memories', content_rowid='rowid', tokenize='trigram');
  ```

  The bundled SQLite in `rusqlite` already includes FTS5, so this adds no
  dependency.
- The index uses `memories`' implicit rowid, so `knowledge.db` is never `VACUUM`ed without an FTS `'rebuild'` afterwards.
- **Ranking:** BM25, via FTS5's built-in `bm25()`.
- **Why `trigram`:** Chinese, Japanese and Korean text has no spaces
  between words, so word tokenizers can't split it. Trigram matching works
  for any language. Postgres's built-in full-text search has the same
  problem and would need `zhparser` or `pg_jieba`, another reason search
  stays local.
- **Short queries:** trigram needs at least 3 characters. Shorter queries,
  such as a 2-character Chinese word, fall back to a substring match.
- `atem memory search "<query>" [<scope>] [--history] [--limit <n>]`. Valid
  facts only unless `--history`.

### Search and the injection cap

Today each managed block holds at most 50 entries and 4 KB, and any extra
facts are dropped silently. With search:

- The block still holds the top facts, by confidence and then newest.
- When facts are left out, the block ends with a line saying how many and
  telling the agent to run `atem memory search "<query>"` for the rest.
- **Not implemented:** Phase 2's `atem mcp`, which would expose the same
  search as a `memory_search` tool.

## Skill history and restore

When two machines push the same skill at once, the later push becomes the
latest version. The other version is kept on the relay, but there's no way
to see or get it back. These two commands fix that.

```
atem skill history <name> [<scope>]            # list every version
atem skill restore <name> --version <n> [<scope>]
```

`history` prints one line per version, newest first (times in UTC; the relay doesn't record which pushes were concurrent):

```
v5  latest   2026-10-02 14:10  mac-mini    claude   4 files
v4           2026-10-02 14:09  genie       codex    1 file
v3           2026-09-28 09:31  genie       cli      3 files
v2  deleted  2026-09-20 17:02  mac-mini    cli
v1  purged   2026-09-18 11:45  genie       claude
```

`restore` pushes the files of version *n* as a **new** version, based on the
current latest. It's an ordinary push, so:

- History is never rewritten. Restoring v4 over v5 creates v6 with v4's
  files, and v5 stays in the history.
- It syncs to every machine like any other push, and it takes part in the
  usual concurrency and drift rules.
- Restoring a deleted skill's earlier version brings the skill back.
- A **purged** version can't be restored: its files were erased. A
  **deleted** marker has no files to restore.
- The files are secret-checked again before the push, like `skill add`.

Where the data comes from: the local store keeps only the latest version of
each skill, so both commands ask the relay. They need a connection and say
so plainly when offline.

Relay endpoints, with the same auth as the other skill routes. `<scope>` is the
four scope fields:

| Method & path | Returns |
|---|---|
| `GET /api/skills/versions?<scope>&name=` | `{"versions":[{version, created_at, source_agent, source_machine, file_count, deleted, purged}]}`, newest first. No file contents. |
| `GET /api/skills/version?<scope>&name=&version=<n>` | `{"skill": <skill row with files and files_encoding>}`. 404 `no such skill version` for an unknown version; 410 `skill version purged` for a purged one. |

A delete marker is returned with `deleted: true` and no files; `restore`
refuses it.

The concurrent-push note has a pointer: *"… both versions are kept and v5 is now
the latest. See them with `atem skill history <name> --group <address>`."* A
command Atem prints names the scope whole (`--group <address>`, `--repo
<key>`, `--scope host`, `--scope global`), so it means the same skill wherever it
is run. For a repo this host can't name, no command is printed.

## Future: binary files in skills (not implemented)

Not planned. Skills stay text-only until a real skill needs an image or
other binary file. If that happens:

- **Allowlist, checked by file signature** (not just the extension): for
  example `png`, `jpg`, `gif`, `pdf`. Executables and archives stay
  refused, because they can hide anything, including credentials.
- **Visible:** `skill add` lists every binary file it accepted without a
  secret scan, so you see exactly what went through.
- **Stored once by hash:** today every version stores every file again.
  Binary files would go into a content-addressed store (a separate Postgres
  table, or object storage behind the relay), keyed by SHA-256. A version
  refers to them by hash, so an unchanged image isn't copied into each new
  version.
- The 1 MB-per-skill cap stays, or gets its own separate limit for binary
  files.

## Future: semantic search and relationships (not implemented)

Not planned. Build these only if an evaluation shows keyword search isn't
enough.

- **Where:** on the Astation side, in Astation or the relay server. atem
  stays a client: it would call a search endpoint and would not run
  embeddings or a graph itself.
- **Semantic (vector) search:** for example `pgvector` on the relay's
  Postgres, combined with keyword search and merged with reciprocal rank
  fusion. Choose between a cloud embedding API (costs money and sends
  memory content to a provider, so it must be opt-in per account) and a
  local model.
- **Relationships:** only if we need questions like "what depends on the
  auth service?" Start with an edges table in Postgres, or the Apache AGE
  extension, before considering a separate graph database such as Neo4j.
  The relay's Postgres stays the source of truth either way; any index is
  rebuilt from it.
- **Graphiti as an optional backend:** the same rule applies. It would be
  an index fed from Postgres, not a replacement.

### Evaluation before building any of it

Measure on real data before adding anything:

1. Take the memories from real projects and write about 50 questions whose
   answers are in them. Include questions about facts that changed.
2. Compare:
   - inject-all (the managed block);
   - local FTS5 search;
   - relay hybrid search (keyword plus `pgvector`);
   - Graphiti, fed the same facts through `add_triplet`.
3. Measure answer accuracy with the same agent and model, latency, cost per
   write and per query, and what leaves the machine.

Adopt a new backend only if it beats local FTS5 by a clear margin on this
test.

## Phasing

| Phase | Scope |
|---|---|
| **1 (MVP)** | Everything in this doc except the 1.1 items and the Future sections. Built |
| **1.1** | Fact validity, local Search, and Skill history and restore. Built |
| 2 (not implemented) | An `atem mcp` server with `memory_add` and `memory_search` tools, so agents save and search memory directly; this matters most for Codex, whose hooks are weaker |
| 3 (not implemented) | A guarded nightly clean-up pass: back up first, run the LLM, sanity-check the result, restore the backup on failure. It merges duplicates, widens the scope of facts that apply everywhere, and flags contradictions. Also harvest session transcripts into searchable history before Claude deletes them (30 days by default), and distill them into memory |
| 4 (not implemented) | Settings, MCP definitions, and hooks, with portable and machine-local fields separated and credential values replaced by references to the credential feature. Gemini and OpenCode adapters |

Credential management is a separate feature (`atem cred`), with its own
design ([credentials.md](credentials.md)). It isn't a phase of this one.

## Prior art

- **hierrr/agent-sync.** Useful ideas: harvesting Claude's native
  auto-memory, the guarded nightly curation pass, and never silently
  dropping a conflict. Avoided: its LAN-only Syncthing, symlinked `~/.claude`,
  and keying projects by folder name.
- **spxrogers/agentsync.** Useful ideas: the per-target apply report,
  marker integrity rules, copying skills verbatim to `~/.agents/skills`,
  drift detection by hash, and fail-closed secret checks. Avoided: owning the
  whole file, and having no sync.
- **Memorix.** The closest design found: a Postgres relay, global and
  project scopes, personal records kept local, and turning memories into
  skills. Worth reviewing before Phase 3.
- **Graphiti (Zep).** An open-source temporal knowledge graph (Apache-2.0)
  on Neo4j, FalkorDB or Neptune. It uses an LLM to extract entities and
  facts from raw text, keeps each fact's validity window, and combines BM25,
  vector and graph search. In the Zep paper (arXiv 2501.13956), on
  LongMemEval against a full 115k-token history, accuracy rose from 60.2%
  to 71.2% (gpt-4o) and latency fell from 28.9 s to 2.58 s. Recall of what
  the assistant itself said dropped from 94.6% to 80.4%. The comparison is
  against pasting raw chat history, not against curated facts like ours.
  Useful idea: invalidating facts instead of deleting them ("Fact
  validity"). Avoided for now: LLM extraction on every write (our agents
  already curate facts), and running a second database.
- **Others surveyed:** rulesync, ruler, basic-memory, ai-memory,
  agentmemory, mem0/OpenMemory, the Anthropic memory MCP server, and
  Claude-only sync tools. None combines account-scoped relay sync, offline
  copies on each machine, memory plus skills, and a host scope.
