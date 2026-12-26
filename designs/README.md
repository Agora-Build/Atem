# Atem designs

How Atem works. The code and its tests win where a design differs; `AGENTS.md`, at
the root, says where the code is.

A design says what is. Work that isn't built is marked **Not implemented:**, or
"(not implemented)" in a heading.

## Contracts with Astation and Station

| Document | What it covers |
|---|---|
| [projects.md](projects.md) | The account's signed device list, projects and their repos, which project a session belongs to, the four scopes, what a service may reach, removing a host |
| [messages-and-tasks.md](messages-and-tasks.md) | Messages and tasks: addresses, who may send to whom, the eight statuses, receipts, answers, pausing, cancelling, limits |
| [credentials.md](credentials.md) | Credentials: scopes and keys, the list of names, lookup, what an agent may do, requests for access, locking and unlocking |
| [memory-and-vault-scopes.md](memory-and-vault-scopes.md) | Which hosts get a fact, a skill or a vault, and where each applies |

## The host

| Document | What it covers |
|---|---|
| [agent-runtime.md](agent-runtime.md) | `atem runtime` and its workers: sessions, the local protocol, the profile's first run |
| [agent-hosting.md](agent-hosting.md) | `runtime.toml`, launches from Astation, running tasks, the service that starts Atem with the machine |
| [agent-workspaces.md](agent-workspaces.md) | The directories agents work in: existing ones, and those Atem makes |
| [agent-auth.md](agent-auth.md) | How an agent signs in to its provider, and which model it runs |
| [task-results.md](task-results.md) | How the host finds a task's answer and marks its turn in the chat history |
| [task-delete.md](task-delete.md) | Deleting a task: stop it, and have the agent undo its work |
| [offline-tasks.md](offline-tasks.md) | A phone's task to a host that is offline |
| [shared-terminal.md](shared-terminal.md) | The shared terminal: frames, credit, keys |
| [agent-chat-host.md](agent-chat-host.md) | Agent chat on the host: the Claude and Codex adapters, status, approvals |
| [agent-chat-api.md](agent-chat-api.md) | A guide to writing a chat client |

## Connection, trust and keys

| Document | What it covers |
|---|---|
| [astation-connection.md](astation-connection.md) | How Atem reaches Astation: pairing, authentication, the relay, which Station |
| [account-trust.md](account-trust.md) | Why the device list, joining a device, recovery and the Recovery Kit |
| [atem-identity.md](atem-identity.md) | A host's id and its name |
| [e2e-encryption.md](e2e-encryption.md) | The keys, their formats and checks: device verification, the cred agent, unlock custody, the account key, sealed memory and credentials, performance budgets |

## Knowledge and Agora tools

| Document | What it covers |
|---|---|
| [atem-memory.md](atem-memory.md) | Memory and skills: capture, the files agents read, sync, search, history |
| [vault.md](vault.md) | Vaults: entries, versions, the calls |
| [convo.md](convo.md) | `atem serv convo` and its `--setup` wizard |
| [atem-core.md](atem-core.md) | The token library and its C interface |

## Wire protocols

| Document | What it covers |
|---|---|
| [protocol/README.md](protocol/README.md) | The protocols, what their versions mean, where the shared fixtures run |
| [protocol/atem-session-v1.md](protocol/atem-session-v1.md) | Sessions, leases, receipts, approvals, and the r9 channel |
| [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) | Launches, messages and tasks, workspaces and screenshots in r9 channels; envelopes and mailboxes between hosts |
| [protocol/atem-client-bindings.md](protocol/atem-client-bindings.md) | The shared client core and its Swift, Kotlin and WASM bindings |
| [protocol/station-route-v1.md](protocol/station-route-v1.md) | How Astation tells Atem which Station to use |

## Planned

| Document | What it covers |
|---|---|
| [build-by-talk.md](build-by-talk.md) | A voice conversation with a project and its agents |
| [agora-account-grouping.md](agora-account-grouping.md) | Merging Astations under one Agora login |

## Test data

[fixtures/](fixtures/) holds the agents' hook fixtures and
[protocol/fixtures/](protocol/fixtures/) the shared protocol fixtures. Tests read
both.
