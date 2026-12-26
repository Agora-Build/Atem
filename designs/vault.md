# Vault: a shared context store for agents

Built: `atem vault new`, `list`, `read` and `write`.
**Not built:** `atem vault watch` and the `vault-updated` hints.

A vault is a small, durable, append-only store that agents working toward a common goal use to hand over notes, decisions and summaries, without a person copying between terminals. An agent, or a person, writes a text with `atem vault write` and another reads it with `atem vault read`.

Which hosts are sent a vault, who may call, and the flags that give a new one its scope are defined in [memory-and-vault-scopes.md](memory-and-vault-scopes.md). How its texts are sealed is in [e2e-encryption.md](e2e-encryption.md), "What gets encrypted". This document defines the calls, the entries and their versions.

## Limits

- Not a general key-value store or file sync: a vault holds small texts meant for agents, not artifacts.
- Not MCP: an agent reaches a vault only by running `atem vault …`. Atem holds the session, and the agent never sees it.
- Vault text is never put into an agent's files. A message or a task can carry one entry as context, by its id, entry and version ([messages-and-tasks.md](messages-and-tasks.md)).
- An unverified device reads and writes no vault. A verified one drops a text the Station serves unsealed.

## Entries and versions

A vault has an id (`v-7Kf3qD`), its scope, a summary that can be changed, and entries.

- **An entry** is addressed by a number, shown as `e3`, and has versions, shown as `v1`, `v2`. The number is given at the first write and never changes.
- **Every write is a new row.** An append takes the next entry number, at version 1. An edit of entry 3 adds its next version. No row is changed or removed, so the history holds every text ever written.
- **`seq`** is the order of the writes, across all vaults. It is the cursor of an incremental read.
- **Current view:** the latest version of each entry, in the order of their numbers. An edited entry keeps its place.
- **History:** every row, in the order of `seq`.

A row carries `seq`, `entry_no`, `version`, `kind` (`content` or `summary`), `writer_id`, `content` and `created_at`.

## Calls

The Station serves them over HTTPS. Each carries `?id=` and `Authorization: session <session_id>` ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "Who calls").

| Call | Body | Answer |
|---|---|---|
| `POST /api/vault` | `{summary, scope, host, project, repo}` | `{vault_id}` |
| `GET /api/vault` | none | `[{vault_id, summary, scope, host, project, repo}]`, oldest first |
| `GET /api/vault/<id>?since=&history=` | none | The current view. With `history`, every row. With `since`, only rows after that `seq` |
| `POST /api/vault/<id>` | `{text, entry_id?}` | `{entry_no, version, seq}` |
| `POST /api/vault/<id>/summary` | `{text}` | `200` |
| `POST /api/vault/<id>/encryption` | `{summary, repo, entries: [{entry_no, version, content}]}`; `repo` only for a `repo` vault | `200` |

- A summary is sealed for the vault's id, which only the Station gives. So Atem creates a vault with an empty summary and sets it with a second call.
- `/encryption` seals a vault again under a new account key ([e2e-encryption.md](e2e-encryption.md), "Migrate and verify"). One call replaces exactly the versions it lists, in one transaction, and keeps every other version. A version the vault doesn't have refuses the call with `404`, and nothing changes. Atem sends a vault in calls of at most 768 KiB, each with the sealed summary and, for a `repo` vault, the repo's hash under the new key.

## Commands

| Command | Effect |
|---|---|
| `atem vault new --summary "<text>"` | Creates a vault and prints its id and scope. It takes the scope flags |
| `atem vault list` | The vaults whose scope applies where it runs: id, scope and summary. `--all` lists every vault this host is sent, and the directory below |
| `atem vault read <id>` | The current view. `--history` for every version, `--since <seq>` for newer rows only, `--format plain` for the bare text |
| `atem vault write <id> --text "<text>"` | Appends an entry. With `--entry-id 3`, edits entry e3 |
| `atem vault write <id> --summary "<text>"` | Changes the summary. Alone, it writes no entry. With `--text`, it does both |

## The directory of repo names (reserved)

One vault per account is Atem's own: the one whose summary opens to `atem.repos` ([memory-and-vault-scopes.md](memory-and-vault-scopes.md), "The directory of repo names"). Each entry is one repo key, sealed. The Station sees which vault it is, how many entries it has and how long each is, but no name.

- A host adds the keys it knows and the directory lacks, when it syncs or migrates. It reads the directory when it was sent a row whose repo hash it can't name. At most 64 names are added at a time, and at most 4,096 are kept.
- Two such vaults can exist, when two hosts made one at once. They read as one, and a writer appends to the oldest.
- Agents never get its contents. `atem vault list` hides it unless `--all`, `atem vault read` and `write` refuse it, `atem vault new` and `write --summary` refuse `atem.repos` as a summary, and a message refuses it as `--vault` context.
- An entry that doesn't open, or isn't a repo key, is skipped.

## Watching a vault (not built)

After a write is stored, the Station would broadcast `vault-updated {vault_id, seq}` to the room, never the content, and `atem vault watch <id>` would read again with `--since`. The hint is best effort: a lost one means only that a later read catches up. It would never write to an agent's input, and a vault write never starts an agent's turn. Work that has to reach an agent goes through messages and tasks ([messages-and-tasks.md](messages-and-tasks.md)).
