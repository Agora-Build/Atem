# Credentials

A contract between Atem, the Astation apps and Station, for v0.20.0.

A credential is a secret the owner keeps in Astation for agents to use. Each row has one of the four scopes of [groups.md](groups.md): `global`, `host`, `group` or `repo`. Credentials are added, changed, moved and deleted only in the apps. A host reads them and never writes one.

**The rule.** Scopes are kept apart by encryption. Each scope has its own key, and only the hosts that scope covers are given it. Station holds ciphertext and can't read a name or a value.

## What stays

These stay as defined. This document says only what differs.

| What | Defined in |
|---|---|
| The index key, `scope_hmac`, `name_hmac`, the `c1.` seal, `ct_hash` | [e2e-encryption.md](e2e-encryption.md), "Credentials formats" |
| `atem-cred-row-v1`, `atem-cred-manifest-v1`, `atem-scope-directory-v1`, `atem-cred-grant-v1`, with their counters, bounds and refusals | The same |
| Who signs (any current manager with a P-256 `auth_key`), the floor, the checks of a read | `e2e-encryption.md`, "Reading" |
| What a writing manager keeps to, and how it checks a host's device key before it seals a grant | `e2e-encryption.md`, "Writing" |
| `GET /api/cred/v1/device`, `POST /api/cred/v1/read`, the fetch log | `e2e-encryption.md`, "The Station's credentials read API" |
| The `credentials` launch mode and its key proxy | `e2e-encryption.md`, "The `credentials` launch mode" |
| Unlock custody: custodians, the custody copies, `atem-unlock-request-v1`, `atem-unlock-grant-v2`, a custodian's checks, the 7-day window | `e2e-encryption.md`, "Unlock custody" |
| The unlock hint, `unlock_get`, `unlock_answer` | [atem-session-v1.md](protocol/atem-session-v1.md), R9.9 and R9.15 |

## Scopes and keys

| Scope | `scope_hmac` is `HMAC-SHA256(I_scope, x)`, with `x` | Its key is granted to |
|---|---|---|
| `global` | `enc("global")` | Every current host |
| `host` | `enc("host", host_id)` | That host |
| `group` | `enc("group", group_id)` | The group's hosts |
| `repo` | `enc("repo", repo_key)` | The hosts of every live group that holds the repo |

- The ids are those of `groups.md`: the device list's host id, the group's id, the repo key in its lowercase form.
- A grant is `atem-cred-grant-v1` with type `scope`, for every kind of scope. Every current host also holds the index grant.
- A manager signs the grants that a device-list change calls for under the same confirmation as that change: at pairing, the index key and `global`; a host's own scope with its first row; when a host joins a group, the group's scope and the scope of each repo the group holds.
- **A host leaves a group.** A manager gives the group's scope, and each repo scope the host doesn't reach through another group, a new key (a new `kid`, with each row sealed again at its version, as "Credentials formats" says), and grants it to the hosts that stay. The apps list what the leaving host could read, so the owner can change those values at their provider.
- **`group_remove`:** the manager deletes the group's scope and its rows. **`remove_host`:** the manager deletes that host's scope and rotates the index key and every scope key the host held (`e2e-encryption.md`, "Revoking a device", step 3). The new index key renames every scope and every row, so the rotation is one commit for the whole account, in one request to Station: every row is sealed again at its version, and every key is granted again. When the list of names still names that host's scope, a commit before it deletes the scope and writes the list without it.
- **A commit's size.** A manager builds no commit over 15 MiB (15,728,640 bytes), which leaves 1 MiB of the 16 MiB that Station takes in one request for the JSON around it. What counts is each part as the text in that JSON: each statement as base64 with its signature's 88 characters, each `c1.` text as it is, and each key's grant to every host it may go to (its statement, its signature, and its two sealed parts as base64). A repo's key is counted for every current host, since the device list doesn't say which groups hold a repo.

## The two kinds

| | Named value | Connection |
|---|---|---|
| Comes from | Typed into Astation | A service the owner signs in to, whose API hands over the key |
| Reference | `NAME`, by the name rule of "Credentials formats" | `Service:name` |
| Scopes | One | One or more |
| Sealed value | `{"v":1,"kind":"value","value":"…"}` | `{"v":1,"kind":"connection","public":{…},"secret":{…}}` |
| An agent gets | The value, in a command or printed | The public fields, and what the host makes with the secret. Never `secret` |

**The reference** is the row's name: what `name_hmac` hashes (after `ascii_lowercase`) and what the display name seals.

- In `Service:name`, the first `:` ends the service. `Service` is 1 to 32 characters of `[A-Za-z0-9 ._-]`, the first and last a letter or digit. `name` follows the display-name rule of [atem-identity.md](atem-identity.md): NFC, 1 to 64 characters.
- Two references that differ only in ASCII case are the same. A rename is a delete and an add.
- `atem.names` and `atem.tools` are reserved for the two lists below, in any case. No credential has either name.

**The sealed value** is strict JSON with exactly the members shown, at most 65,536 bytes in all.

- `value` is the secret: UTF-8, at least 1 byte, with no NUL.
- `public` and `secret` each hold 0 to 16 members. A member's name is 1 to 32 of `[a-z0-9_]`, and its value is a string of 1 to 4,096 bytes.
- A row whose `kind` doesn't match its reference is refused as `mismatch` (exit 6). A `:` means a connection, `atem.names` the list of names and `atem.tools` the agent tools.

| Service | `public` | `secret` |
|---|---|---|
| `Agora` | `app_id`: 32 lowercase hex | `certificate`: 32 lowercase hex. Absent when the Agora project has none |
| A service called from code, such as `OpenRouter` | `base_url`: an `https` URL, by the base-URL rule of "The `credentials` launch mode" | `api_key` |
| `MCP`: a server whose tools agents use ("MCP servers") | `url`, or `command` and `args`; `off` | `headers` and `query` with a `url`, `env` with a `command`. Each absent when the server needs none |

**A connection in several scopes** is one row per scope, each with the same reference and sealed content. No object links them. The manager writes them, their manifests and one directory in one commit, so Station's commit takes rows and manifests of several scopes at once, all or nothing.

**A named value is in one scope.** Copy To makes a separate credential in another scope, with its own row and its own entry in the list. The same name may so exist in several scopes with different values.

**A new key from the service.** When a service hands over a new key, the manager signs the new version of the connection's rows with no confirmation. That holds only while nothing but the secret changes: the same reference, the same scopes and the same public fields, and, for a row with `sessions`, the same sessions. A new version that changes a public field, such as `base_url` or `app_id`, asks for a fresh confirmation: it changes where the key is sent or which app it belongs to. It isn't for an MCP server: its secret is typed by the owner, so a new one asks for a confirmation. Every other credential write asks for a fresh confirmation, except the three below.

**A connection ticked as a whole.** A commit that only adds entries with no scope to the list of names, each for a connection, needs no confirmation. It writes the list and changes nothing else: no other row, no manifest of another scope, no default, and no entry the list already holds. It gives no host access ("The list of names").

**A tick of the agent tools or of an MCP server.** Two commits need no confirmation. One writes only `atem.tools`, and only changes `on`, `scopes` and the order of entries it holds, removes entries or a built-in entry's `text`, or adds a built-in entry with nothing but `id`, `on` and `scopes`. The other changes only `off`, in the rows of one MCP server. A new entry of the owner's, and any new or changed `name`, `command` or `text`, ask for one: every agent the entry is for follows it from then on.

**For one session.** A row in a `host` scope may carry one more member, `"sessions": ["ses-…", …]`, with 1 to 32 session ids. The host uses that row only for those sessions while they run, and treats it as absent for everything else. It is a rule the host applies, not a barrier against the user's other processes.

- A manager removes the ids of ended sessions from such a row, or deletes the row when none is left, with no confirmation: it only takes access away. The shared core builds that write from the committed row and the ids to remove, and changes nothing else.

## The list of names

Every paired host can list, by service, name and description, each named value and each connection the owner ticked in Astation, whether or not it has access. A connection that isn't ticked has no row and no entry, and no host learns that it exists.

The list is one row in the `global` scope, named `atem.names`. It is signed, sealed, pinned and read as any row is. Its sealed value:

```json
{"v":1,"kind":"names",
 "entries":[
  {"ref":"Agora:Astation dev","description":"Test calls for Astation","scopes":[{"scope":"group","id":"<group id>"}]},
  {"ref":"FISH_AUDIO_API_KEY","service":"Fish Audio","description":"Voices for the demo page","scopes":[{"scope":"global"}]}],
 "defaults":[
  {"service":"Agora","ref":"Agora:Astation dev"},
  {"service":"Agora","ref":"Agora:Playground","group_id":"<group id>"}]}
```

| Field | Rule |
|---|---|
| `entries` | 0 to 1,024. No two entries with the same `ref` share a scope, and an entry with no scope is its `ref`'s only entry |
| `ref` | The reference |
| `service` | Only on a named value, and optional. A connection's service is in its `ref` |
| `description` | 0 to 256 bytes of UTF-8, with no control or format character. Every host reads it, so it holds no secret |
| `scopes` | 0 to 64 scopes, each once: where the credential's rows are. Each is written `{"scope": <kind>, "id": <id>}`, with the kind and the id of `groups.md`, section 5. `id` is absent for `global`. A named value has exactly one; a connection may have none. A `sessions` row isn't listed |
| `defaults` | 0 to 256. `service`, the `ref` of an entry, and an optional `group_id`. At most one for each service and group, and one for each service with no group |

- A connection's entry with no scope has no row anywhere: every host sees its name and description, none can use it, and an agent can ask for it.
- The list holds no value and no key. The whole of it fits the sealed value's 65,536 bytes.
- A manager writes it in the same commit as the rows it describes.
- A host that finds no such row, or no directory yet, reads an empty list. A list that doesn't read strictly is refused as any row is (exit 6).

## Agent tools

What agents know from their start: the commands they may use on their host (tools) and how they work with each other (rules). The owner sets both in Astation, on the page Agent Tools.

They are one row in the `global` scope, named `atem.tools`. It is signed, sealed, pinned and read as any row is, so no host and no agent can write it, and Station can't read it. Its sealed value:

```json
{"v":1,"kind":"tools",
 "tools":[
  {"id":"files","on":true,"scopes":[{"scope":"global"}]},
  {"id":"memory","on":true,"scopes":[{"scope":"global"}]},
  {"id":"dialf","on":true,"scopes":[{"scope":"host","id":"<host id>"}]},
  {"id":"my-gh","name":"GitHub command line","command":"gh","on":true,"scopes":[{"scope":"global"}],
   "text":"For issues and pull requests on GitHub, use gh. Start with gh --help."}],
 "rules":[
  {"id":"review","on":true,"scopes":[{"scope":"global"}]},
  {"id":"my-merges","name":"One agent merges","on":true,"scopes":[{"scope":"group","id":"<group id>"}],
   "text":"Only the agent on Truck merges pull requests."}]}
```

| Field | Rule |
|---|---|
| `tools`, `rules` | 0 to 32 entries each, shown to agents in this order |
| `id` | 1 to 32 of `[a-z0-9-]`, unique in the row. That of an entry the owner made begins with `my-`, and no built-in one's does |
| `on` | The tick. An entry that is off is kept and shown to no agent |
| `scopes` | 1 to 64 scopes, each once, written as in the list of names: where it applies |
| `name` | The display-name rule of [atem-identity.md](atem-identity.md). For the apps. Absent on a built-in entry |
| `command` | Only on a tool: the program's name, 1 to 64 of `[A-Za-z0-9._+-]`, with no path and no arguments. Absent on a built-in entry |
| `text` | What agents read, in Unicode NFC: 1 to 300 Unicode scalars for a tool, 1 to 1,000 for a rule, on one line, with no control or format character and no `atem:memory:`. Absent on a built-in entry whose words the owner didn't change |

- **Built-in entries.** The shared core holds their names, commands, texts and defaults, so the apps show what agents read:

  | `id` | Kind | What it is | `command` | By default |
  |---|---|---|---|---|
  | `files` | Tool | Show files: `atem serv files` | | On |
  | `memory` | Tool | Memory and vaults: `atem memory`, `atem vault` | | On |
  | `dialf` | Tool | Phone control | `dialf` | Off |
  | `audictl` | Tool | Audio devices | `audictl` | Off |
  | `review` | Rule | Review on a web page | | On |

  - One the row doesn't hold has its default, everywhere, and comes before the row's own entries, in the order above. So has each one while there is no such row. A built-in entry added later is off by default.
  - One whose words the owner didn't change is written with `id`, `on` and `scopes` only, so a newer core improves its text with no write. To put the original words back, an app removes `text`.
  - `memory` never has a `text`: Atem writes it for each agent, because Claude and Codex keep memory in different ways.
- **The order** is the row's: an app moves an entry by writing the list in another order, with no confirmation.
- **Read strictly.** An `id` with no `my-` that isn't a built-in one, or anything else that isn't in the table, makes the row refused. The host keeps using its last verified copy. An app writes nothing over such a row and says it needs an update.
- **The limit for all of them.** The texts of the entries that are on, built-in ones included, are at most 8,192 bytes of UTF-8 together, with `memory` counted as 600. The shared core counts them when a row is written, not when it is read. Every session reads them, and none is ever cut.

**On the host:**

- **Where agents read them.** Atem writes them into the block it keeps in the agents' own instruction files for the user (`atem-memory.md`), so an agent reads them however it was started. The rules come first, then the tools, then the memory facts.
- **An entry applies** on a host when one of its scopes is `global`, that host, a group the host is in, or a repo that a group of the host holds. One that isn't for the whole host begins with its place: `Only in group Portal: …`, `Only in Agora-Build/Portal: …`, a group by its address, several places with a comma between them. Agents working elsewhere on that host see it too, marked as not for them.
- **A tool is written only where its command is.** Atem looks for `command` on the PATH that the host's runtime gives the agents it starts, and keeps that PATH beside its copy of the row, so every `atem` command that writes the block there finds the same tools.
- **When a host reads it.** When its link to Station comes up, every 5 minutes, and before it starts an agent, for which it waits at most 2 seconds. A locked host uses its last verified copy. An agent that runs keeps what it read at its start. A host that isn't paired and verified shows none of it: `atem unpair` takes it out of the block.
- `atem memory list` shows the rules first, marked as from Astation. No `atem memory` command changes one.
- The text is advice. It gives an agent no permission and takes none away.
- The block's sentence that no credential goes into memory, skills or instruction files stays, whatever is ticked.

## Lookup

A session runs in one workspace on one host. Its scopes, in order:

1. `repo`: the repo of its workspace, when this host is in a live group that holds it.
2. `group`: the group the session belongs to (`groups.md`), when it has one.
3. `host`: this host.
4. `global`.

- The host looks for the reference in each scope's manifest, in that order, and stops at the first scope that has it. This is the read of "Reading", with four scopes.
- A scope in that order that the directory lists, and for which the host has no grant at the pinned kid, ends the lookup with exit 3. The host never goes on to the next scope.
- Outside a session, the scopes are those of the current folder's repo and group, by the same rule. `--repo <remote>` and `--group <address>` put that repo or group in place of the folder's. `--global` looks in `global` only.
- **A service alone** (`Agora`) means its default. The closest default wins:

  | Order | Default for | Set |
  |---|---|---|
  | 1 | This session | On the host, by the session's agent |
  | 2 | This group, on this host | On the host |
  | 3 | This group, on all its hosts | In the apps: the list's `defaults`, with `group_id` |
  | 4 | This host | On the host |
  | 5 | Everywhere | In the apps: the list's `defaults`, with no `group_id` |

  With no default, a service that has exactly one credential in the list means that one. Otherwise the host refuses and lists the choices. It never picks another one by itself.
- A word with no `:` is a named value when the list has that name, else a service.

| Result | Exit | The agent is told |
|---|---|---|
| Found | 0 | |
| Not in the list | 2 | `No such credential` |
| In the list, but in none of the session's scopes; or a scope with no grant | 3 | `No access here`, with the scopes the list names |
| The owner denied a request for it in this session | 3 | `Denied` |
| The host is locked | 4 | `Locked` |
| Not paired, or no usable device list | 5 | `Not paired` |
| A statement or a value fails a check | 6 | |
| Anything else, such as Station out of reach | 1 | |

## What an agent may do

| Command | What it does |
|---|---|
| `atem cred list [NAME or Service]` | The list, with each entry's description, whether it can be used here, and the defaults. It works while locked |
| `atem cred get NAME` | A named value: prints the value. An Agora connection: prints its App ID. Another connection: prints nothing and points to `cred run` |
| `atem cred run NAME… -- COMMAND` | Runs the command with the credentials (below) |
| `atem cred request NAME --why "…"` | Asks the managers for access (below) |
| `atem cred default Service[:name]` | Sets a default on this host. With the service alone it shows the choices. `--clear` removes it |
| `atem cred lock`, `atem cred unlock` | Locks this host, or asks its custodians to unlock it |

- The **Credentials** page of the `atem` screen shows a person what `atem cred list` shows in that folder, and asks for one that can't be used there as `atem cred request` does.
- An agent, or a person in a terminal, can't add, change, move or delete a credential.
- To ask for something that has no name yet, an agent sends an ordinary message to `astation` ([messages-and-tasks.md](messages-and-tasks.md)).

## Connections on the host

- **The host uses the secret, and the agent never gets it.** `atem token`, `atem serv rtc` and `atem serv convo` sign with the certificate of the default Agora connection for the session's group on this host. They give the agent the token and the App ID, and say which connection they used.
- **`atem cred default`** sets a default for the group the command runs in, on this host, or for the host itself in a folder with no group. Run by an agent, it sets the default for that agent's session only. It needs no approval and works while locked, because it only chooses among credentials. The host reports its defaults to the apps in its `cred` state (below).
- **A settings file or an env file names a credential and never holds its value:** `credential:NAME`, `credential:Service:name`, or `credential:Service` for the default. For Agora, an App ID in place of a reference names the connection with that `app_id` among those the host can use.
- **From code.** For a connection with a `base_url`, the host gives the command a local address on 127.0.0.1 and a temporary token that ends with the command. It forwards each call to `base_url` with `Authorization: Bearer <api_key>`, and sends the key nowhere else. Station isn't on this path.
- **A voice agent.** `atem serv convo` resolves each `credential:` reference in its settings when the voice agent starts. The values go in the start request to the environment the settings name, Agora's own unless a custom one is set, which needs them to call the other services. Atem shows them nowhere, but it doesn't check a custom environment: whoever writes the settings chooses who gets the values, a connection's `api_key` included.
- The host keeps a connection's secret only in the cred agent's memory, as it does a value.

## MCP servers

An MCP server is a connection `MCP:<name>`: its access, its rows and its place in the list of names are those of any connection. Atem gives it to the Claude and Codex sessions it starts. An agent started without Atem doesn't get it.

| Member | Rule |
|---|---|
| `<name>` | 1 to 32 of `[A-Za-z0-9 _-]`, the first and last a letter or digit. Agents see `atem_` and the name in lowercase, with `_` for a space: `MCP:GitHub Copilot` is `atem_github_copilot`. Two connections whose names agents would see as the same are refused |
| `public.url` | The address of a server over streamable HTTP, by the base-URL rule. With no `headers` and no `query`, also `http` to `localhost` or `127.0.0.1` |
| `public.command`, `public.args` | A program the host starts, a bare program name or an absolute path with no control character, and its arguments: a JSON array, as text, of at least one string, none with a NUL. `args` is absent when there are none |
| `public.off` | `"1"`: not ticked. The rows stay, and no agent gets the server |
| `secret.headers` | With `url`: a JSON object, as text, of 1 to 16 header names and their values. A name is an HTTP token, there once whatever its case; a value is printable ASCII |
| `secret.query` | With `url`: what stands after the `?` of the address, without it, in visible ASCII with no `#`. An app splits the address when it saves, so `public.url` never has one |
| `secret.env` | With `command`: a JSON object, as text, of 1 to 16 variable names and their values. A name is `[A-Za-z_][A-Za-z0-9_]*`; a value is any text without a NUL, line breaks (a private key has them) and the empty value included |

- Exactly one of `url` and `command` is there, and any other member is refused, by its name. All that a server's own instructions put under `headers` or `env`, or after the address's `?`, goes into `secret`, so nobody has to tell a key from a setting.
- **Pasted settings.** An app also takes the settings that a server's own instructions print: strict JSON, `{"mcpServers": {…}}`, `{"servers": {…}}`, the servers by name, or one server alone, for which the app asks a name.
  - `type` may be `stdio`, `http`, `streamable-http` or `streamableHttp`. `sse` has a refusal of its own; any other `type`, or one that doesn't fit the rest (`stdio` with a `url`), is refused as the member `type`. A member other than `type`, `url`, `headers`, `command`, `args` and `env` is refused by its name, which can be as long as the text: an app shortens it.
  - A value with a placeholder, such as `${API_KEY}`, is refused too: only the program the settings were written for fills it in. The refusal names the member, and the header or variable. A value typed into the app's own form may hold such text.
  - A server whose name isn't allowed, or that agents would see as an earlier one's, keeps its settings: the app asks only for another name.
  - A refused server, or one that isn't an object, doesn't stop the others.
- **At least one scope.** The secret lives only in the connection's rows, so an app refuses to save an MCP server with no scope. When its last scope goes, with a group or a host that is removed, the change that takes that scope out of the list of names removes the entry too.
- **The agent never gets the secret.** For a `url` with `headers` or a `query`, the session's key proxy listens on 127.0.0.1, takes a temporary token from the agent and puts them in, to that address only. For a `command`, the agent starts `atem` with the server's name, and `atem` starts the program with `env` in that program's environment alone. The address and its token end with the session, and a redirect by the server is refused: the agent is told where it points, without the query, so the address can be corrected. Nothing secret stands on a command line, in the agent's environment or in a file. `args` are public and do stand on the program's command line, so a key belongs in `env`.
- **What that doesn't stop.** Agents run as the host's own user. One that sets out to find a key could ask the cred agent for it as Atem does, or read it from the program's environment. The owner should give each key few rights.
- **At the start of a session** the host looks up each `MCP` connection of the list in the session's scopes ("Lookup"). That takes 5 seconds at most: those Station hasn't given by then are left out. It passes the ones it finds with settings for that session only. Claude's and Codex's own files stay as they are, and servers the user added there go on working.
- A server that can't be given, because the host is locked, a check fails or its program isn't there, is left out. The agent starts without it, and the session says which one and why: a line for each, in the terminal that opens the session first and in the host's log. Where a company manages Claude Code's servers (a `managed-mcp.json` in its system folder), Claude Code gets none, and one line says so.
- `atem cred list` shows it with its description. `atem cred get` and `atem cred run` refuse it (exit 1) and say that agents started by Atem get the server by themselves. `atem cred request MCP:<name>` asks for access; it counts for sessions started after the answer.
- Whether an agent asks before it uses a server's tool is the agent's own setting.

## `atem cred run`

- Each `NAME` that is a named value becomes an environment variable of that name, for that command only. A name that isn't a valid variable name is refused. Use an env file for it.
- `--env-file FILE`: each line `VAR=credential:REF` is filled in, and other lines go through as they are. Atem never writes a value into the file.
- A connection never gives its secret to a command. `credential:Agora` gives the App ID. An Agora connection named on the command line is the one `atem token` and `atem serv` use inside that command. Outside a session, that holds for the `atem` commands run in folders of the same group. A connection with a `base_url` gives `<SERVICE>_BASE_URL` (the local address) and `<SERVICE>_API_KEY` (the temporary token). `<SERVICE>` is the service with its letters in upper case, its digits as they are and `_` for every other character. A name that starts with a digit gets `_` in front: `S3 Storage` gives `S3_STORAGE_API_KEY`, and `11Labs` gives `_11LABS_API_KEY`.
- Where the command's output is relayed to a chat, a terminal viewer or a log, each value is replaced by `[NAME hidden by Atem]`.
- It needs access and an unlocked host. If any name fails, the command doesn't start, Atem says which name, and the exit code is the one in the table above. Once the command starts, the exit code is the command's.

## Requests

`atem cred request NAME --why "…"` asks the managers for access to a credential the list names. For Agora, `NAME` may be an App ID.

```json
{"request_id":"<uuid v4>","ref":"FISH_AUDIO_DEMO_KEY","why":"Run the audio test",
 "session_id":"ses-…","group_id":"<group id>","repo":"github.com/agora-build/atem",
 "created_at":1793264007000,"expires_at":1793350407000}
```

| Field | Rule |
|---|---|
| `request_id` | A UUID v4 the host makes |
| `ref` | A reference, a service, or an App ID |
| `why` | 1 to 256 bytes, not blank, with no control or format character |
| `session_id` | The asking session. Absent from a terminal |
| `group_id`, `repo` | The session's group and repo key, when it has them |
| `expires_at` | `created_at` + 24 hours. A request also ends when its session ends |

It is strict JSON with exactly these members, the optional ones absent when they don't apply. The host is the hint's `host_id`.

**The carrier** is a push hint of kind `cred_requested`, one for each custodian at the host's committed head, built and handled as the `unlock_requested` hint is (R9.9), with these differences:

- Its id field is `request_id`, in the body, in the seal's `info` and in the `push_ack` entry.
- The sealed plaintext is the request above, as `jcs`. Station can't read the name or the reason.
- An open hint's window is 900,000 ms. The request itself stays open on the host until it is answered or ends.
- The resolved hint's `reason` is `approved`, `denied` or `ended`.
- It isn't the `astation_message` hint of `messages-and-tasks.md`, section 4.3. Both are sealed push hints, but this one goes to custodians only and has a `state` and a resolved hint.

**Over a custodian's r9 channel** the requests are read and answered, under the feature `host.creds`, which a host with a pinned device list puts in every welcome. Who may call, and the order of refusals, are `unlock_get`'s. The requests in this document are session-v1 messages, written by their `op` and fields.

| Request | Answer |
|---|---|
| `cred_requests {id}` | `cred_requests_result {re, requests}`: the open requests, oldest first, at most 64 |
| `cred_answer {id, request_id, answer}`, with `answer` one of `session`, `repo`, `group`, `host`, `global`, `denied` | `cred_answer_result {re, request_id, outcome}`: `recorded`, or `ended` when the request already has an answer or has ended. The first answer stays. `busy` when the host can't keep the answer now: nothing is recorded, and it is sent again |

**Approving** is an ordinary credential write, under the owner's confirmation. The owner picks where, and `answer` names it:

| Choice | `answer` | The manager writes |
|---|---|---|
| This session (picked first) | `session` | A row in the asking host's scope with `sessions` naming the session, or that id added to such a row |
| This repo, this group, this host, every host | `repo`, `group`, `host`, `global` | A row in that scope, with the list entry, and the scope's grants where a host lacks them |

- The manager commits the write to Station first, then sends `cred_answer`. On an approval the host reads again.
- The host gives the asking session one line of Atem's own, as it gives a task's answer (`messages-and-tasks.md`, section 8): as data, when the agent can take it. The line is `REF: approved for this session` (or `this repo`, `this group`, `this host`, `every host`), or `REF: denied`.
- A session has one open request for each reference. After `denied`, the host sends no further request for that reference from that session.
- **A `sessions` row ends** when its session ends or the host restarts: the host drops what it opened. A manager removes the id from the row, or the row, when it sees the session is gone (with no confirmation, "The two kinds") or when the owner ends the access.

## Lock states

| State | `state` | Meaning |
|---|---|---|
| Locked | `locked` | The host's keys are sealed. Agents see the names and can use no credential. No new Agora token is made |
| Unlocked | `unlocked` | The keys are open in the cred agent's memory. Agents use what their scopes give them |
| Locked, except for one session | `session` | The keys are open, and the host serves only the sessions in `sessions` |

- A host is Locked when it starts. A restart of Atem's runtime alone isn't a start: the cred agent keeps the keys of an unlocked host. Keys open for sessions only are locked then.
- While Locked, tokens and values already handed out go on working, and so do `cred list` and `cred default`.

**The host reports its state** to native members in the `cred` member of every r9 welcome. When it changes, each attached native member gets `cred_changed {id, cred}`.

```json
"cred":{"state":"locked","since":1793264007000,"cause":"manager","by":"dev-phone","lock":3,
        "defaults":[{"service":"Agora","ref":"Agora:Playground","group_id":"<group id>"}],
        "tools":{"version":7,"missing":["dialf"]}}
```

| Field | Rule |
|---|---|
| `since` | When the state began, in ms on the host's clock |
| `cause` | `start`, `command` (`atem cred lock`), `manager` (a lock statement), `session_end`, `removed`, or `grant` for the two open states |
| `by` | The device id of the manager whose lock statement or grant caused it. Absent otherwise |
| `sessions` | With `session`: the session ids served |
| `lock` | The counter of the newest lock statement the host applied, or 0 |
| `defaults` | The defaults set on this host: `service`, `ref`, and `group_id` or `session_id`, or neither for the host's own |
| `tools` | `version`: the version of the `atem.tools` row the host uses, or 0. `missing`: the ids of the tools whose command isn't on the host, in the order agents see them, ticked or not. Built-in entries with a command count too, also at version 0. While `version` is lower than the committed row's, the host hasn't looked yet. A change sends `cred_changed` |

## Unlock

**By a person.** Unlock custody as it is: the host signs `atem-unlock-request-v1`, hints its custodians, and one of them signs `atem-unlock-grant-v2` under a fresh confirmation. The statements and the checks don't change. Two things are added.

1. **`ask`**, beside the request in `unlock_pending` and in the Astation link's `unlockRequest`. Every unlock carries it:

   | Field | Rule |
   |---|---|
   | `by` | `auto`: the host asks by itself after it starts. `person`: `atem cred unlock` in a terminal outside a session, or a manager's `unlock_begin`. `session`: a session needs a credential, or `atem cred unlock` was run in it |
   | `session_id` | With `session`: the session the unlock is for |
   | `machine` | The machine proof (below) |

2. **`unlock_begin {id}`**, for Unlock Host in the apps. A custodian calls it, and the host opens an unlock for the whole host with `by: person`, or returns the one that is open, as `unlock_pending`. Who may call, and the refusals, are `unlock_get`'s. A host that is `unlocked` answers `stale_target`.

- A host has at most one unlock open for the whole host, and one for each session, each with the one retry that unlock custody defines.
- A `cred get` or `cred run` in a session on a Locked host opens a session unlock, waits for it, and exits 4 if it ends without a grant. After the owner's denial, that session opens no other. From a terminal outside a session, the unlock is for the whole host.

**For one session.** A grant for a request whose `ask.by` is `session` opens the keys for that session only, and the state is `session`. It ends when the session ends, the host restarts or the host is locked. It is a rule the host applies: the keys are open meanwhile. The apps end it with a lock by hand: no call ends one session's unlock alone. When the owner picks Until Locked on a session's request, the app calls `unlock_begin` and answers that unlock instead. A grant for the whole host ends every open session unlock as granted.

**Automatic unlock** is on by default. A host that starts opens an unlock with `by: auto`, unless its newest lock statement has `locked` set or `auto` clear, or `atem cred lock` locked it. It opens it once its link to Station is up and it has read its newest lock statement there. A statement with `auto` clear that comes later ends one that is open. A custodian's app that is online reads the request with `unlock_get`, runs "A custodian's checks of an unlock request", and signs the grant with no confirmation (those checks' `auto_release` verdict) only when all of these hold:

| # | Condition |
|---|---|
| 1 | `ask.by` is `auto`, and the request came over the custodian's own r9 channel to the host |
| 2 | The host's lock statement, read from Station for this request, has `locked` clear and `auto` set, or the host has none. Its counter isn't below the highest this custodian has seen |
| 3 | Station says the host's link comes from the network of the host's last unlock, and that no other link claims to be this host |
| 4 | `ask.machine` verifies against the `machine` of the host's newest `add_host` at the custodian's head |
| 5 | The copy it would release is inside the 7-day window, so no stale-key confirmation is due |

- The rule is the same for every custodian, a Mac or a phone. An app that isn't open signs nothing. The channel of condition 1 needs no confirmation either (`atem-session-v1.md`, R9.6, rule 3).
- When one fails, or can't be checked, the app asks a person, and says which one. The person's approval is an unlock by a person.
- **The same network** (condition 3) is the same public IPv4 address, or the same IPv6 /64. After a grant the host accepted, the custodian tells Station, which records the network of the host's link then. That report is signed under Astation's own label, `astation-host-unlocked-v1`, which Atem's core reserves and never signs or reads. Station keeps a keyed hash of it, not the address, and compares for equality.
- **A host that got no answer asks again** when a custodian's channel is welcomed, while it is still Locked from its start (`cause: start`), automatic unlock is allowed and no unlock for the whole host is open. After the owner's denial it asks no more until it starts again. For a host that is Locked, the start of Atem's runtime is a start, so it asks again after the next one: a denial means "not now", and an owner who wants the host shut locks it.
- **What the owner accepted:** a copy of the host's disk, started on the same network while the real host is off, isn't stopped when it can give the proof. A copy on another machine can't sign with a hardware key, and can forge a fingerprint. A stolen host started on its own network is unlocked too, until it is locked or removed.

**The machine proof.** A host registers one when it is paired. It reveals `machine` in `verifyReveal`, and the manager copies it unchanged into `host` of the `add_host` it signs. The host pins a list only when its `add_host` carries exactly what it revealed. `machine` is outside the commitment and the safety code. Its form in the entry is `groups.md`'s (section 1): the device-list verifier checks the form only, and a custodian checks the proof.

| `kind` | Registered | In `ask.machine` |
|---|---|---|
| `secure_enclave` | `key {alg: "p256", pub}`, encoded as a member's `auth_key`: a key that can't leave the Mac's Secure Enclave | `{kind, sig}` |
| `tpm2` | The same, for a key in a TPM 2.0, on Linux where one is usable | `{kind, sig}` |
| `fingerprint` | `value`: 64 lowercase hex that Atem computes from the machine | `{kind, value}` |

- `sig` is P-256 ECDSA over SHA-256 of `enc(["atem-machine-proof-v1", account, host_id, request_hash])`, as `r ‖ s`, encoded as the `signature` beside it. `request_hash` is the SHA-256 of the unlock request's statement.
- A host registers the first kind in the table that its machine has. The apps show the kind.
- A fingerprint is the SHA-256 of `enc(["atem-machine-fingerprint-v1", …])` over what names the machine and not only its disk. On Linux: the machine id (`/etc/machine-id`), the DMI names `sys_vendor`, `product_name`, `board_vendor` and `board_name`, the board's serial number in the device tree (each empty where the machine has none), then the MAC addresses of its wired network cards that aren't on USB, sorted, each once, and only permanent ones (`addr_assign_type` 0: not random, nor given by a bond). On a Mac: the platform UUID. A machine whose id doesn't read has its hostname and Atem's user id in its place, so renaming it changes the fingerprint.
- A fingerprint is the host's own word. It catches a moved disk or a restored backup, not a forgery.
- A missing proof, another kind, or one that doesn't verify fails condition 4. A host whose machine changed is paired again.

**Lock by hand, and the off switch.** One statement per host carries both:

`atem-host-lock-v1 = enc(["atem-host-lock-v1", account, signer, host_id, u64(counter), locked, auto, u64(time)])`

| Field | Rule |
|---|---|
| `signer` | A current manager with a P-256 `auth_key`, judged as a credential statement's signer is |
| `counter` | 1 to 2^53-1. Each statement of a host is one above the last |
| `locked` | One byte: `0x01` locked by hand, `0x00` not |
| `auto` | One byte: `0x01` automatic unlock allowed, `0x00` switched off for this host |
| `time` | The signing time, in ms. For display |

- It is signed and put on the wire as a credential statement is: `{"statement", "signature"}`.
- A manager signs `locked` set, or `auto` clear, with no confirmation. The apps also do so by themselves when Station reports a second copy of the host.
- A manager signs `locked` clear, or `auto` set, only under the owner's fresh confirmation. An unlock by a person of a host locked by hand signs the clearing statement under the same confirmation, before the grant.
- **At pairing** the owner's approval is that confirmation. When the stored statement of the host's id has `locked` set, the manager that approves the pairing signs `locked` clear with the next counter. Once the host's link is up it reports the host unlocked, for condition 3: the host is unlocked then, on the network where the owner just paired it.
- **Station** keeps the newest statement of each host. It takes one only from a current P-256 manager, with a counter one above the one it holds. It gives the newest to any manager, and to the host as `lock` in the answer of `GET device` (`null` when there is none). The calls an app makes to Station for the statement, and for condition 3, are Astation's [host-lock-station.md](https://github.com/Agora-Build/Astation/blob/main/designs/groups/host-lock-station.md).
- **A custodian** reads it from Station before it approves by itself (condition 2). A statement whose signer isn't a current manager at the custodian's head can't be checked: the app asks a person, whose approval signs a statement with the same flags and the next counter.
- **The host** gets it over a custodian's channel, `host_lock {id, lock}` → `host_lock_result {re, counter}`, under `host.creds`, and from `GET device`, which it calls each time its Station link comes up and at every read. It checks the signature, that `host_id` is its own and that the counter is above the last one it applied. The signer is a current manager, or, for a statement with `locked` set or `auto` clear, one that was a manager at an earlier entry of the host's list: such a statement only takes access away, and Station stored it while its signer was current. A host keeps a lock it applied. With `locked` set it locks at once. An offline host locks when it is back, and the apps show Locked once the host's `cred` state says so.
- **A grant ahead of its statement.** The app stores the clearing statement at Station before it sends `host_lock` and the grant, but the grant also goes on the Astation link, which isn't ordered with the channel. So a host that refuses a grant only because it is locked by hand reads its newest statement from Station once, applies it as above and checks the same grant once more. It waits at most 10 s for that. The refusal stands when the lock does, or when Station can't be read.
- **`atem cred lock`** on the host locks it at once, with `cause: command`. The host asks for no automatic unlock after it, also after a restart. The first manager's app that reads that state signs `locked` set, so that the lock is kept outside the host. It ends no unlock asked for since the command, while any other lock ends every open one. The host takes a statement with `locked` set for that copy while it is locked by command and its last statement has `locked` clear, or it has none.

## A removed host

| What the host sees | What it does |
|---|---|
| Its own `remove_host`, in the device list it verified | It locks, and deletes its device keys, every scope key and value it holds, its copies of the list and of the agent tools, and its defaults. Its memory, skills and vault text go too (`memory-and-vault-scopes.md`, "When things change") |
| Station refuses it, and its verified list doesn't say why | It locks and keeps its data. It reads the device list as `groups.md`, section 10, says, and then acts on what it verifies |
| An entry it committed takes it out of one group | It drops that group's scope key, the key of each repo scope it doesn't reach through another group, and what it opened under them |

A removed host gets no grant: Station deletes its custody copies and every custodian refuses it ("Unlock custody"). The managers rotate the keys it held ("Scopes and keys").

## What is stored, and what Station sees

| Where | What |
|---|---|
| A host's memory | Scope keys and values, in the cred agent only, while the state is `unlocked` or `session`. A session's key proxy holds its one credential. A command holds what `cred run` gave it |
| A host's disk, sealed | Its device keys, under the storage key its custodians hold |
| A host's disk, in the clear | Its last verified copies of the list and of the agent tools, the public fields of the connections it has opened, its defaults, the floor, and its newest lock statement. No value and no key. In its runtime's store, each open access request, with its reason, until it is answered or ends, and each denial until its session ends; both go when the host leaves the pairing |
| Station | The rows' ciphertext, `scope_hmac`s and `name_hmac`s, kids, versions, counters and sizes; each host's sealed grants; which host fetched which row, and when; the lock statements; a keyed hash of the network of each host's link at its last unlock |
| Station never has | A name, a service, a description, a value, a scope key, or which repo a scope is. From the grants it can tell which hosts hold a scope's key |

## Not in v0.20.0

- An MCP server for credentials.
- An MCP server the owner signs in to through a web page. The agent does that itself, with `/mcp` in its terminal.
- `atem cred add`.
- A service called from code that needs another header than `Authorization: Bearer`.
- `atem login`, `atem logout`, `atem project`, and the saved Agora login and project list. The Agora connection does their work.
