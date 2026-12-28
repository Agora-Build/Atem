# Projects and the device list

The contract between Atem, Astation's apps and Station for v0.20.0: the
account's signed device list, the project entry and its repos document,
which project a session belongs to, the four scopes, what a project grants,
service scopes, the hold at an unknown action, the device check, and
removal. Items, addressing and statuses are `messages-and-tasks.md`'s;
credential keys, lookup and what a removed host deletes are
`credentials.md`'s; memory, skill and vault rows by scope are
`memory-and-vault-scopes.md`'s. "R9.n" is a section of the r9 appendix of
[protocol/atem-session-v1.md](protocol/atem-session-v1.md).

| Word | Meaning |
|---|---|
| current host | A host an `add_host` named, with no `remove_host` since |
| live project | A project a `project_set` set, with no `project_remove` since |
| committed list | The entries a verifier has verified and stored, up to its head |

## 1. The device list

- Every account's list begins at its own v0.20.0 genesis, with an account
  key made for it. No device, host or Station reads a list or an account key
  that an earlier version made.
- The verifier is **version 3**. It knows exactly these fourteen actions and
  reports them as its inventory (R9.2, "How a verifier reports itself"):

  `add`, `add_host`, `genesis`, `host_enc_key`, `k_backup`, `project_remove`,
  `project_set`, `recovery_add`, `recovery_approve`, `recovery_veto`,
  `remove`, `remove_host`, `set_recovery_key`, `set_roles`

- `project_set` and `project_remove` are section 2's. An action a verifier
  doesn't know holds it (section 8). Everything else is unchanged: the entry
  format, encodings and limits (R9.1, R9.2), the other twelve actions (R9.2,
  R9.5), storage and carriage (R9.3), conflicts (R9.4), recovery and the
  Recovery Kit (R9.5, [account-trust.md](account-trust.md)).
- One addition: an `add_host`'s `host` may carry `machine`, the machine proof the
  host revealed at pairing: `{"kind": "secure_enclave" | "tpm2", "key": {"alg": "p256", "pub": …}}`
  (the key encoded as a member's `auth_key`) or `{"kind": "fingerprint", "value": <64 lowercase hex>}`.
  The verifier checks its form only (exactly those members for the kind). What it is
  for and who checks it is `credentials.md`'s ("Unlock", "The machine proof").

## 2. The project entry

A project is the state its newest entry gives it. The body of a `project_set`:

```json
{"type":"atem-membership-entry","v":1,"account_id":"…","genesis_hash":"…","seq":9,
 "prev_hash":"…","action":"project_set","signer":"dev-mac","signed_at":1798761600000,
 "project":{"id":"3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3","name":"Truck and Genie",
   "address":"truck-genie","hosts":["Genie-dc1649f-956631ec","Truck-a81c3e0-4f2b9d17"],
   "messaging":true,"repos_hash":"<64 hex>"}}
```

A `project_remove` carries `"project_id":"<id>"` in place of `project`.

| Field | Rule |
|---|---|
| `id` | UUID v4, lowercase. It never changes. A `project_set` naming a live id replaces that project's whole state, a rename included. An id that was removed is never set again |
| `name` | 1 to 256 bytes of UTF-8 (a JSON string, R9.1) with no control character (U+0000 to U+001F, U+007F to U+009F). The verifier checks nothing more: its verdict must not depend on a Unicode version. The apps apply the display-name rule ([atem-identity.md](atem-identity.md), "`display_name`: any script": 1 to 64 characters, any script) before they sign a name and when they show one |
| `address` | 1 to 32 of `[A-Za-z0-9-]`. Unique among live projects, ignoring ASCII case. `astation` is reserved, in any case. Free again once its project is removed. The apps make it from the name; the verifier checks only this rule |
| `hosts` | 0 to 64 host ids, each a current host at `seq − 1`, each once, sorted by bytes |
| `messaging` | `true` or `false` |
| `repos_hash` | 64 lowercase hex characters: the SHA-256 of the repos document's exact bytes (section 3). Absent: the project has no repos |

`project` holds exactly these fields, and the body stays within R9.1's
4,096-byte cap. A native member holding `manage`, in effect, signs a project
entry, as it signs every manager action (R9.2). The verifier refuses an
entry with `membership_invalid` and one of these details: the first row when
it reads the entry, the others after R9.2's own checks, in this order:

| Rule | Detail |
|---|---|
| Every field follows the table; `address` isn't `astation` | `bad_project` (`hosts` unsorted or repeated: `array_not_canonical`; a member `project` doesn't have: `unknown_field`, as for an extra member of any entry's object) |
| `project_set`: `id` isn't a removed project's | `project_removed` |
| `project_set`: every listed host is current | `not_a_host` |
| `project_set`: no other live project has the address | `address_taken` |
| `project_set`: at most 64 live projects after it | `too_many_projects` |
| `project_remove`: `project_id` names a live project | `not_a_project` |

- `remove_host` takes the host out of `hosts` of every live project, at
  once. No entry is signed for it. A project left with no hosts stays live.
- An `add_host` of a current host at a higher generation (the host paired
  again) changes no project. A host added after its `remove_host` is in no
  project until a `project_set` lists it.
- A project with `messaging: true` may list a host that has no current
  `host_enc_key`. The entry is valid; nothing can be sealed to that host
  until its key is set.
- Signing needs a fresh owner confirmation bound to the body shown (R9.6,
  rule 4). One confirmation may cover one batch: the `host_enc_key` entries
  the listed hosts lack, then the `project_set`, at consecutive `seq`s,
  shown together.
- A host receives project entries as any other entry (R9.3). The list a
  pairing pins is unchanged.

## 3. The repos document

A project's repos are a document that only the account's devices can read.

```json
{"v":1,"project_id":"3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3","salt":"<43 characters>",
 "repos":["github.com/Agora-Build/Astation","github.com/Agora-Build/Atem"]}
```

| Field | Rule |
|---|---|
| `v` | `1` |
| `project_id` | The project's `id` |
| `salt` | 32 random bytes, base64url without padding (R9.1), drawn again whenever `repos` changes |
| `repos` | 1 to 256 repo labels, no two of one repo, sorted by bytes |

- A **repo key** is what the shared core makes of a Git remote: `<host>/<path>`
  in ASCII lowercase, without credentials or port, and with no outer `/` and
  no `.git` ending, stripped until neither applies
  (`git@github.com:Agora-Build/Atem.git` gives `github.com/agora-build/atem`).
  It holds no control or format character and no white space, and none of
  `@`, `:`, `?` and `#`: a remote that would give a key holding one has no
  repo key, and nothing is stripped or guessed
  (`https://github.com/org/repo.git?x=1#frag` has none;
  `https://user:TOKEN@github.com/org/repo.git` gives `github.com/org/repo`,
  its credentials dropped with the rest of what stands before the host).
  A checkout with no usable `origin` has none.
- A repo's **label** is the same with the remote's capitals kept
  (`github.com/Agora-Build/Atem`); in ASCII lowercase it is the key. Atem and
  the apps show the label and compare the key, which is all that hashes,
  scopes and other messages carry. A key is a label too: an app that knows
  only the key writes it.
- The document is strict JSON (R9.1) with exactly these fields, at most
  65,536 bytes. Its bytes are what its writer wrote; nobody encodes it again.
  `repos_hash` is the SHA-256 of those bytes.
- It is sealed under the account key with the field seal of memory and vault
  fields ([e2e-encryption.md](e2e-encryption.md), "What gets encrypted"):
  `e1.<kid>.<base64(nonce ‖ ciphertext)>`. The associated data is the UTF-8
  bytes of `<project_id>`, a newline, then `atem-project-repos-v1`.
- Station keeps one sealed copy per account and digest, serves it by the
  digest, and can't read or check it. It keeps a copy at least while a live
  project names its digest.

| Call | Body | Answer |
|---|---|---|
| `PUT /api/project-repos/<repos_hash>` | The `e1.` text, at most 128 KiB | `204`. Stores the copy, or replaces the one stored for that digest |
| `GET /api/project-repos/<repos_hash>` | none | `200` with the `e1.` text, or `404` |

- Any host or app of the account may `GET`. A host authenticates as its
  vault calls do ([memory-and-vault-scopes.md](memory-and-vault-scopes.md),
  "Who calls"), an app as its other
  Station calls do. Only a manager's app may `PUT`, and it does so before it
  appends the `project_set` that names the digest.
- A host accepts a document it opened only when, in this order: the SHA-256
  of the plaintext equals the entry's `repos_hash`; it is strict JSON of at
  most 65,536 bytes; `v` is `1` (another integer is a later version, whatever
  the other fields; a missing `v`, or one that isn't an integer, is
  malformed); it has exactly the fields, within their rules; `project_id`
  equals the entry's `id`. Otherwise, or
  when it can't fetch or open the copy, the project has no repos on that
  host, `atem status` says so, and the host tries again. A host may keep a
  document it accepted: the digest fixes the plaintext.
- **On a host** (`src/runtime/project_documents.rs`): the running cred agent
  opens the copy (its `project_repos` request), so the account key never
  leaves it. An accepted plaintext is kept in
  `<config>/runtime/project-repos/<repos_hash>` (0600), checked against its
  name when read, never fetched again, and removed once no live project
  names it. A missing one is tried again when the committed head
  moves, when the cred agent holds an account key it didn't (it is
  unlocked, or the key arrived), and every 10 minutes; none is fetched
  while the list is held at an unknown action (§8). Work whose sender's
  `projects` scope may hold the session or launch once a missing document
  is read waits for it, within its own deadline, instead of being refused
  as out of scope (host-work-v1 §11.6). `atem
  status`'s `Projects:` line lists the running runtime's projects:
  `truck-genie (2 repos)`, `(no repos)` without a `repos_hash`, and `(no
  repos: <why>)`, why being `locked`, `not fetched: <reason>` or `refused:
  <code>`; `none` for a host in no project.
- **Changing the account key.** Before a manager signs the `on` of a new
  account key (e2e-encryption.md, "K rotation v2 (#234)"), it seals every
  live project's document again under that key and `PUT`s it. The plaintext
  and the digest don't change, so no entry is signed.

## 4. Which project a session belongs to

One, or none. The host decides, against its committed list. A live project
**matches** a session when this host is in its `hosts` and the repo key of
the session's workspace is the key of one of its repos.

| Matches | The session's project |
|---|---|
| None, or the workspace has no repo key | None |
| One | That project |
| Several | The one its launch named |

- A launch names a project with `host_launch`'s optional `project_id`
  (host-work-v1 §3; it joins the request's digest), or in a terminal with
  `atem agent launch --project <address>`.
- `host_launch` is refused `forbidden` when several projects match and it
  names none (detail `the workspace is in several projects; name one`), and
  when the project it names doesn't match (detail `the workspace isn't in
  that project`). The caller reads the choices from the list and the repos
  documents; a terminal prints their addresses.
- The host judges again at each use. A named project is kept while it still
  matches; once it doesn't, the session is judged as if it had named none,
  and with several matches it then has no project.
- The session descriptor (session-v1 §4) carries the optional `project_id`:
  the project's `id`, omitted when there is none, never `null`. A change is
  a `session_changed`.

## 5. The four scopes

Every credential, memory fact, skill and vault has one scope: a kind and,
for all but `global`, an id.

| Scope | Id | Credentials reach | Memory, skills and vaults reach |
|---|---|---|---|
| `global` | none | Every current host | Every current host |
| `host` | A host id | That host | That host |
| `project` | A project's `id` | The project's `hosts` | The project's `hosts` |
| `repo` | A repo key | The hosts of every live project that has a repo of that key | Every current host; applied where that repo is checked out |

- A `project` scope uses the project's `id`, so a rename changes nothing. A
  host is in a project's scope whether `messaging` is `true` or `false`.
- Where one name is looked up for an agent (credentials), the order is
  `repo` (its workspace's repo key), `project` (its session's project),
  `host`, `global`.
- What an agent or a person in a terminal adds goes by default to the
  session's project when it has one, else to the host. Never to `global`.
- What memory, skills and vaults apply where is `memory-and-vault-scopes.md`'s;
  how a scope is keyed, sealed, routed and deleted is the other documents'.

## 6. What a project grants

- **Messaging.** Two hosts may send each other messages and tasks when both
  are current hosts in one live project whose `messaging` is `true`. Every
  side checks it against its own committed list (`messages-and-tasks.md`).
- **The `project` scope** (section 5) and **a service's reach** (section 7).
- No setting on a host adds to this or takes from it: pairing is the host's
  consent.

## 7. Services

Unchanged: the service member, its `add` and `set_roles`, its ops and expiry
(R9.6), and the Station's control records (host-work-v1 §11.1, §11.4). The
scope is:

`{"hosts": [host id] (1–16), "projects"?: [project id] (1–64), "sessions"?: [session id] (1–64), "ops": […]}`

- `projects` holds project `id`s, a sorted set. The verifier checks their
  form only; an id that names no live project reaches no session.
- A session is in scope when its host is listed, it belongs (section 4) to a
  listed project when `projects` is present, and its id is listed when
  `sessions` is present. The host judges at each use; a session that leaves
  the scope leaves the service's list as session-v1 §4 "Scope gap" says.
- A service whose scope has `projects` launches only a session that belongs
  to one of them.
- Nothing in a scope depends on the account key or on the host being
  unlocked, and no setting on the host gates a service.

## 8. The hold at an unknown action

A verifier **holds** at an entry when the entry is strict JSON within the
size cap, has R9.2's common fields with this list's account and genesis,
links to the verifier's head (`seq` one past it, its hash as `prev_hash`),
is signed by a native member holding `manage`, in effect, with a signature
that verifies, and names an `action` that is well formed (R9.2's grammar)
and that the verifier doesn't know. The verifier reads no other field. Its
result is `unknown_action` with the entry's `seq` and `action`. This is
neither a conflict nor an invalid entry: nothing is frozen, and nobody is
fenced for good. Any other entry is handled as R9.2 to R9.4 say, unchanged.

| Who | What it does while held |
|---|---|
| A host | Commits the entries before it and nothing from it on, and keeps what it received. Proves its route as usual (R9.7b), at its own head as any host behind Station's head does, so every device can open a channel and read the refusal below. On the relay it does only two things: it fetches the device list and refuses every `hello`. It makes no other Station call (no custody put, no mailbox call, no feed read), sends no push hint, and sends and accepts no message or task. A turn that runs when the hold begins runs on; local use goes on. `atem status` names the entry's `seq` and action and says `update Atem` |
| An app | Commits nothing from it on, signs no entry, opens no channel to a host, and says `Update Astation` |
| Station | Verifies every entry with the shared core before it stores it, and stores none it holds at. So Station is updated before any app signs a new action |

- Only a verifier that knows the action ends the hold. An updated Atem
  verifies the entry it kept and reads on from there.
- An entry whose action no version knows never enters the account's list,
  because Station stores none it holds at. It can only reach a host that a
  device holding a manager's key carried it to directly. That host is paired
  again (`atem unpair`, then `atem pair`) and pins the list Station holds,
  which doesn't have the entry.
- A verifier never forgets an action: one that a released version accepted
  stays known to every later version for the life of the list.
- A held host answers `init` as usual and refuses every `hello`, after its
  carriage, with the session `error` `busy`, detail `this host needs an
  update`, and `unknown_action: {seq, action}`: the form of the recovery
  wait's refusal (R9.5, "A host paired during the recovery"). The shared
  core reads a `busy` that carries `unknown_action` as the next step "the
  host needs an update". Channels open when the hold begins close with it.

## 9. The device check

Before an app signs a `project_set` or `project_remove` (with each
`host_enc_key` of its batch), or a service's `add` or `set_roles` whose
scope holds `launch`, `message` or `notify`, every verifier of the account
must have confirmed that it knows the entry's action.

| Verifier | How it confirms | What counts |
|---|---|---|
| A current host | `verifier {version, actions}` in every r9 `welcome` (R9.2, R9.8; unchanged) | Its last answer, remembered |
| A member device | Its signed verifier report (R9.2, "A member's signed verifier report"; unchanged), which its app publishes by itself, at start and after an update | Its last answer, remembered |
| Station | It answers the app when the change is made | A fresh answer only |

- An answer confirms an action when it lists it, at a version at least the
  first that accepts the entry. In v0.20.0 that is version 3 for every action.
- The apps remember each device's last answer, and it keeps counting while
  the device is offline. A newer answer takes its place, also one that
  lists less. A device that never answered blocks the change until it
  answers or is removed.
- Nothing else waits for the check: pairing a host (its `add_host` and
  `host_enc_key`), `remove_host`, `remove` and every other entry.
- Remembering is safe because of section 8: a device whose app went back to
  a build that doesn't know an action holds at it and never carries on with
  the list it had.

## 10. Removal

| Entry | Effect, once a verifier commits it |
|---|---|
| A `project_set` that leaves a host out | The host is out of that project |
| `project_remove` | The project stops being live. Its address is free; its `id` is never set again |
| `remove_host` | The host is out of every project and stops being a current host (R9.2) |

Each host acts on what its own committed list says. What then happens to
messages, credentials, memory and vaults is the other documents'.

**A removed host can read its removal.** Station refuses the route proof of
a host that isn't current with `unknown_host` (R9.7b). When that proof's
signature verifies under a host key the list held for that host id, Station
still answers `membership_fetch` (host-work-v1 §11.4) on that link for 60
seconds, up to and including the entry that removed that host and nothing
newer, and answers nothing else, before it closes the link. The host
verifies the entries as any carriage. What it does on reading its own
`remove_host` is `credentials.md`'s.
