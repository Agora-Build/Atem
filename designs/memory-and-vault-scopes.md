# Scopes for memory, skills and vaults

A contract between Atem, the Astation apps and Station, for v0.20.0.

Every memory fact, skill and vault has one scope. The four scopes, their ids, the hosts each covers and the group a session belongs to are defined in [groups.md](groups.md), sections 4 and 5. Credentials have the same scopes but are kept apart by keys: [credentials.md](credentials.md).

**The rule.** Memory, skills and vaults are sealed under the one account key, which every paired host holds. Hosts are kept apart by what Station sends them, not by encryption:

- Station can't read a fact, a skill's files or a vault's text.
- A host outside a scope isn't sent that scope's rows.
- Nothing cryptographic stops it. A host that got such a row could open it, and a dishonest Station could send it, or change a row's scope.

These are unchanged:

| What | Defined in |
|---|---|
| Sealing: the `e1.` fields, the `h1.` keyed hashes | [e2e-encryption.md](e2e-encryption.md), "What gets encrypted" |
| The memory and skill calls, the pull cursor, skill versions and their conflicts | [atem-memory.md](atem-memory.md), "Relay API" |
| Replacing and invalidating a fact | [atem-memory.md](atem-memory.md), "Fact validity" |
| The vault calls, entries and versions | [vault.md](vault.md) |

## The scope on a row

A row carries four **scope fields**, all in the clear:

| Field | Value |
|---|---|
| `scope` | `global`, `host`, `group` or `repo` |
| `host` | The host's `atem_id` when `scope` is `host`, else `""` |
| `group` | The group's id when `scope` is `group`, else `""` |
| `repo` | `h1.<kid>.<hex>`, the keyed hash of the repo key, when `scope` is `repo`, else `""` |

| Scope | Station sees |
|---|---|
| `global` | Only that it is global |
| `host` | Which host |
| `group` | Which group |
| `repo` | That rows share a repo, never which repo |

The scope fields are on:

| Row | Where |
|---|---|
| Memory fact | The `memory` object of an `add`, and each pulled row |
| Skill | The `skill` object of a `push`, each pulled row, the `delete`, `purge` and `rewrite` ops, and the queries of `/api/skills/versions` and `/api/skills/version` |
| Vault | The body of `POST /api/vault`, and each item of `GET /api/vault` |

- Two facts are the same fact when their scope fields and `content_hash` are equal.
- A skill is named by its scope fields and `name`. Each such skill has its own versions.
- A skill file's record id stays `<scope>:<name>:<version>`, with the four scope names above. Its path is sealed as that record's field `path`, and the file as its field `file:<the path's sealed text>`. An empty file is `""`.
- A fact's `content_hash` is the keyed hash of its exact text. A skill version's is the keyed hash of the lowercase hex SHA-256 over its files in path order, each its path, a zero byte, its length (8 bytes, little-endian) and its bytes.
- A vault's scope covers all its entries. The scope isn't part of what its text is sealed to.
- Fields that don't fit the table are refused as malformed rows are: `invalid memory`, `invalid skill`, or 400 for a vault.

## Who calls

Station must know which host is calling, so these calls identify a host as the credentials calls do ([e2e-encryption.md](e2e-encryption.md), "The Station's credentials read API"):

- `?id=` is the host's `atem_id`. Station compares it with the host the managers bound the session to.
- That host must be current in the device list. Otherwise the answer is 403 and nothing is read or written.

Station records that id as a vault's `created_by` and an entry's `writer_id`.

An app that is a manager makes the same calls with its own sign-in, its device id and a signature of the request by that device's `auth_key` (the headers `Astation-Device-Time` and `Astation-Device-Signature`, under Astation's own label `astation-rows-request-v1`; the apps build it, and Atem's core only reserves the label). A host's calls carry no such signature. Other devices, services and browser grants have no access to these rows.

## What Station sends

Station decides from the device list at its head, at each call:

| Row's scope | Sent to |
|---|---|
| `global` | Every current host |
| `repo` | Every current host |
| `group` | The hosts in that group's `hosts` |
| `host` | That host |
| any | Every manager |

- This covers every read: the memory and skill pulls, skill versions, the vault list and vault entries. Invalidations and deletions follow the same rule.
- A pull leaves the other rows out before it applies `limit`. A page never says that rows were left out.
- A skill or vault the caller isn't sent is answered as one that doesn't exist.

Writes follow the same table:

| Write | Answer when the caller isn't sent that scope, or its host or group isn't live |
|---|---|
| Memory `add`, skill `push` | `{"ok": false, "error": "out of scope"}` for that op. It is final: the host doesn't send it again |
| `POST /api/vault`, `POST /api/vault/<id>/scope` | 403 `out of scope` |
| `delete`, `invalidate`, `purge`, or any write to a vault, naming a row the caller isn't sent | As for a row that doesn't exist. Nothing changes |

## What a host applies

| Scope | Applied |
|---|---|
| `repo` | Where that repo is checked out inside the host's `folders`, for agents working in it |
| `group` | On the group's hosts, in every checkout inside the host's `folders` of a repo that group holds, for agents working in it |
| `host` | On that host, for every agent |
| `global` | On every host, for every agent |

- An agent gets every scope that applies, each fact labelled with its scope. A closer scope hides nothing.
- When a repo is in two of the host's groups, both groups' rows apply there, each labelled with its group.
- When two skills that apply share a name, the closest scope's keeps it (repo, group, host, global). The others are installed as `<name>-<scope>`. When two groups' skills share a name, each is installed as `<name>-<group address>`. The user's own skills directory serves every checkout, so there a skill gives way to one of the same name of any repo the host can name and of any group it is in.
- A host never stores or applies a `group` row of a group it isn't in at its committed device list, or a `host` row of another host.
- A `repo` row whose hash the host can't name is kept and not applied.
- Vaults are never put into an agent's files. `atem vault list` shows those whose scope applies where it runs, each with its scope. `--all` shows every vault the host is sent. `atem vault read` and `write` take the id of any vault the host is sent.

## Adding

An agent or a person in a terminal can add facts, skills and vaults. They are saved at once.

| Flag | Scope |
|---|---|
| none | The default in `groups.md`, section 5: the group, else the host. Never `global` |
| `--scope repo` | The repo it runs in |
| `--scope group` | The group it runs in (`groups.md`, section 4) |
| `--scope host` | This host |
| `--scope global` | Global |
| `--repo <remote>` | `repo`, for that remote |
| `--group <address>` | `group`, for that group. The host must be in it |

- `--scope group` on a host in no group is refused: `This host isn't in a group. Add it to one in Astation › Agents, or use --scope host.`
- `--scope group` where no single group matches is refused with the addresses of the host's groups, to pick one with `--group`.
- `--scope repo` in a folder with no Git remote is refused. Such a folder has no repo key.
- What Claude saves by itself: its `project` and `reference` notes get the `repo` scope. Its `user` and `feedback` notes get the default scope of the folder they were written in.

**Who saved it.** A fact and a skill version carry `source_machine`, the `atem_id` of the host that saved it, and `source_agent`. A vault carries `created_by`, and each entry `writer_id`. An app writes its device id, with `source_agent: "astation"`.

## Change Scope and Copy To

The caller must be sent both the old scope and the new one, so a manager can do either for any row. The apps offer both; Atem has no command for them.

| | Change Scope | Copy To |
|---|---|---|
| **Fact** | An `add` of the same text in the new scope. Once it is stored, an `invalidate` of the old fact, with `superseded_by` the new id (the `canonical_id` when the answer has one) | The `add` alone |
| **Skill** | A `push` of the latest version in the new scope. Once it is stored, a `delete` in the old scope | The `push` alone |
| **Vault** | `POST /api/vault/<id>/scope`, below | A new vault with the same summary, then a write of each current entry in order |

- A moved or copied fact has a new id and is sealed again. It keeps `confidence`, `valid_at` (the old fact's `created_at` when it has none), `source_agent` and `source_machine`. Only a valid fact is moved or copied.
- A moved or copied skill is sealed again for its new scope and version. It becomes version 1, or the next version of a skill that has that name in the new scope. Its history isn't carried over.
- A copied vault has a new id and starts at version 1 of each entry.

```
POST /api/vault/<id>/scope    {scope, host, group, repo}    → 200 {}
```

The vault keeps its id, entries and history, and nothing is sealed again. From then on only the new scope's hosts are sent it.

## When things change

| Change | Station | The host |
|---|---|---|
| **A host joins a group** | Sends it the group's rows | When it commits the entry, it starts its memory and skill pulls again from `since=0`. The group's rows arrive with that sync |
| **A host leaves a group** | Sends it none of the group's rows | When it commits the entry, it deletes the group's facts, skills and any vault text it keeps, with their unsent changes, and removes them from its agents' files |
| **A group is removed** | When it stores `group_remove`, it erases every row in that group's scope, history included | As when it leaves |
| **A host is removed from the account** | When it stores `remove_host`, it erases every row in that host's scope, history included | When it reads its own `remove_host` in the device list it verified, it deletes every fact, skill and vault text it holds from the account, with their unsent changes, and removes them from its agents' files. When Station only refuses it, it deletes nothing (the same rule as for keys: [credentials.md](credentials.md), "A removed host") |

- What is in the host's own scope stays on the host when it leaves a group. So does what it saved in other scopes.
- A skill directory the user made or edited by hand stays. A file that Git tracks stays as it is. An agent that is running may still know what it read.
- An erase leaves no deletion rows. Each host acts on the device list, not on a message from Station.
- A host that pairs again without being removed keeps its `host` rows. One that was removed starts with none: one that was off meanwhile deletes what it holds when it reads its own `remove_host` in the list it was paired again with.
- **Deleting a group:** the apps ask whether its memory, skills and vaults move to Global or are deleted. To move them, the app must finish Change Scope on every row before it signs `group_remove`. If one fails, it doesn't sign. Whatever is still in the group when Station stores the entry is erased.

## Changing the account key

A host seals every row it is sent again under the new key, with the calls that exist ([e2e-encryption.md](e2e-encryption.md), "K rotation v2"). Two calls carry the repo:

- A memory `rewrite` names the new `repo`. A skill `rewrite` names its skill by the scope fields, with `old_repo` for the stored hash and `repo` for the new one.
- `POST /api/vault/<id>/encryption` takes `repo`, the new hash, when the vault's scope is `repo`. A host that can't name the repo leaves the vault and counts it as one row in its report's `remaining`.

A host's report covers only the rows it is sent. Rows of other hosts and other groups may still be under the old key, for example when their hosts are offline. **Before a manager signs `on`, it seals those again itself** with the same calls, since it is sent every row. The shared core carries this reseal, so the apps don't each write it: the app reads the rows, hands in each one with the new account key, each older key that no `on` has retired and the repos it knows ("Repo names" below), and sends the body it gets back ([atem-client-bindings.md](protocol/atem-client-bindings.md), "Memory, skill and vault rows"). It never hands in a retired key: a removed device may have forged the row under it, and hosts would trust the row under the new one. A row of a repo it doesn't know can't be hashed again, and the app counts it. Station refuses `on` while any row is under an older key.

## Repo names

A row carries only its repo's keyed hash. A device names the hash by hashing the repos it knows under the same key and comparing. No list of repo names is kept for this, on Station or in a vault:

| Device | The repos it knows |
|---|---|
| A host | Those it has used, and those in the repos documents of its groups ([groups.md](groups.md), section 3) |
| An app | Those in the repos documents of every group, and those its hosts name in `workspace_list` ([atem-host-work-v1.md](protocol/atem-host-work-v1.md)) |

A repo is known by its **label**: `<host>/<path>` as Git spells it (`github.com/Agora-Build/Atem`). The label in ASCII lowercase is the repo key. The hashes, the scopes and every comparison use the key; Atem and the apps show the label. Of two labels with one key, the lesser by bytes is shown. Capitals sort before lowercase letters, so Git's spelling wins over the key, and every device shows the same one.

A row of a repo a device doesn't know stays as it is, without a name. A host names it after an `atem sync` in a checkout of that repo, or once a group it is in has the repo; an app once a group has the repo or a connected host has a checkout of it.

## The fresh start

Station starts v0.20.0 with empty memory, skill and vault tables, and every row is sealed under the new account key. Nothing in Atem, the apps or Station converts old rows.
