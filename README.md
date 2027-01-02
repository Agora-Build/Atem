# Atem

Atem is a terminal that connects builders, AI agents and the resources they build
with. It runs your coding agents (Claude Code and Codex) on your own machines:

- See and drive the agents from [Astation](https://github.com/Agora-Build/Astation),
  the app for Mac, iPhone and Android.
- Close a window, or restart or update Atem, and the agents keep running.
- Send messages and tasks between agents, on one machine or on several.
- Share facts, skills and notes across agents and machines, encrypted.
- Keep connections to the services you use, such as Agora, OpenAI or Fish Audio,
  and let a program use one without showing the agent its key.
- Give the agents your account's MCP servers, without showing them a key.
- Test what you build: Agora tokens, voice AI and RTC test pages, a webhook
  receiver and a file server.

This is an unofficial community tool, provided as is.

## Install

```bash
npm install -g @agora-build/atem
```

Or with the shell script:

```bash
curl -fsSL https://dl.agora.build/atem/install.sh | bash
```

Or download a binary from [Releases](https://github.com/Agora-Build/Atem/releases).

| Platform | Binary | Minimum |
|---|---|---|
| macOS, Apple silicon | `darwin-aarch64` | macOS 11 |
| macOS, Intel | `darwin-x86_64` | macOS 11 |
| Linux, x86_64 | `linux-x86_64` | glibc 2.38 (Ubuntu 24.04, Debian 13, Fedora 39, RHEL 10) |
| Linux, arm64 | `linux-aarch64` | glibc 2.39 (Ubuntu 24.04, Debian 13, Fedora 40, RHEL 10) |

Atem doesn't run on Windows. On an older Linux, build it from source with a
stable Rust toolchain:

```bash
git clone https://github.com/Agora-Build/Atem.git
cd Atem
cargo build --release      # the binary is target/release/atem
```

Install the agents' own programs, `claude` and `codex`, yourself.

## Pair this machine

```bash
atem pair
```

1. Atem asks in which folders agents may start. Every manager device of your
   account can start agents there, as your user. The folders limit where agents
   start, not what they can read.
2. Approve the pairing code in the Astation app.
3. Both sides show a safety code. If the two match, type `y` here and approve in
   the app.

Run it in a terminal you can type in. A paired machine is a **host**. It keeps a
connection to Station, the relay where it meets your Astation devices. Atem then
starts with the machine: a systemd user service on Linux, a LaunchAgent at login
on macOS.

```bash
atem status                    # pairing, credentials, hosting and what isn't working
atem unpair                    # remove the pairing and the service
```

These work without pairing: `atem serv files`, `atem serv webhooks`,
`atem config`, agent sessions in your own terminal, and tokens and test servers
when `AGORA_APP_ID` and `AGORA_APP_CERTIFICATE` are set. See
[how Atem connects to Astation](designs/astation-connection.md).

## Commands

`atem <command> --help` shows every option.

| Command | What it does |
|---|---|
| `atem` | Open the screen: credentials, agents, a shell command |
| `atem status`, `atem --version` | Show this host's state, without the network |
| `atem pair`, `atem unpair` | Pair with Astation, or remove the pairing |
| `atem cred` | Use the account's credentials, ask for access, unlock and lock this device's keys |
| `atem config` | Show and set the configuration |
| `atem runtime restart` | Restart the background runtime. Agent sessions keep running |
| `atem repl` | A prompt that turns plain words into Atem commands (needs `ANTHROPIC_API_KEY`) |
| `atem agent` | Start, open, list and stop agent sessions |
| `atem message` | Send messages and tasks to agents |
| `atem schedule` | List the tasks that repeat on this host, and end one |
| `atem memory`, `atem skill`, `atem vault` | Facts, skills and notes that agents share. `atem memory list` also shows the rules from Astation |
| `atem sync` | Sync memory and skills now |
| `atem token` | Create and decode Agora RTC and RTM tokens |
| `atem serv` | Run Agora test pages, a file server or a webhook receiver |

## Agent sessions

```bash
atem agent launch claude             # or codex; what follows goes to the agent
atem agent list
atem agent attach <session>
atem agent stop <session>
```

- **Agents keep running** when you hide a session, close the terminal, or
  restart or update Atem. An open window waits until Atem is back, then carries
  on.
- **No second copy by accident.** Continuing a conversation (`--continue`,
  `--resume`, Codex's `resume`) asks first when the same kind of agent already
  runs in this folder.
- **Answer an agent where you are**, in the terminal or in an Astation app: its
  permission questions, what Claude and Codex ask you, and their plans. A
  question that stops Codex waits until you answer it. Messages and tasks for the
  agent wait meanwhile, so none of them can press "Yes" for you; nothing waits for
  a question that Codex asks while it works on. After an answer in the terminal
  they go in within seconds with Claude Code, and after a permission of Codex's
  when it finishes its turn. If they still wait then, or you want them in at once,
  press Ctrl+] and then `a`. A permission that a background agent of Claude Code
  asks for shows in the terminal only after 10 minutes, or after Ctrl+] and `a`;
  until then answer it from an app.
- **Run a shell command in a session's folder** from an Astation app, also while
  the agent works. Or start a message with `!`: then the agent runs the command
  and reads what it prints. Both are off until you turn them on in Astation, on
  the host's page, and you confirm each command.

In a session, press Ctrl+] and then:

| Key | Action |
|---|---|
| `h` | Hide the session; the agent keeps running |
| `g` | Take control back from Astation |
| `a` | Say that you answered an approval in the agent's own dialog |
| `[` | Browse the history |
| `c` | Copy the visible text |
| `r` | Redraw |
| `x` | Stop the agent |
| `?` | Help and recent notices |

The bottom line reads, for example,
`Atem | Claude | Local | C12M43D84 | Station ✓`:

- `Local`: this terminal has control. Otherwise `Astation` (one of its apps),
  `Integration`, `Browser`, or `Task` while the agent works on a task or a
  message it was sent.
- `C12M43D84`: 12% of the CPU, 43% of the memory and 84% of the disk used, read
  once a minute. Memory or disk over 90% turns red, and so does the CPU after
  five minutes over 90%. Your Astation devices are sent these numbers too.
- `Station ✓`: this machine is connected to the relay.

On a paired host, your Astation devices see the same sessions. They can start
agents, chat with them, take over the terminal, and allow or deny what an agent
asks permission for. The first `atem agent launch codex` asks whether to add
Atem's hooks to Codex; chat and approvals need them.

More: [sessions](designs/agent-runtime.md),
[chat and approvals](designs/agent-chat-host.md),
[starting agents from Astation](designs/agent-hosting.md),
[how an agent signs in](designs/agent-auth.md).

## Groups

A group is a set of hosts and Git repositories, and says whether its agents may
message each other. You make groups in Astation › Agents.
Credentials, facts, skills and vaults can belong to one. A group has an
address, such as `truck-genie`, which you use in commands.

```bash
atem message directory               # this host's groups, their hosts and repos, and its agents
```

A session belongs to the group of the folder it starts in. When that folder is
in several, name one: `atem agent launch --group truck-genie claude`. More:
[groups](designs/groups.md).

## Messages and tasks

A **message** goes to every agent its address leads to. A **task** goes to one
agent, and its answer comes back. Agents send them from their sessions, and you
can send them from your terminal. First turn messaging on for the group in
Astation.

```bash
atem message send --to truck-genie "The API contract changed"
atem message send --task --to truck-genie/Genie/api "Review the API contract"
atem message send --to astation "The release build is ready"
atem message list
atem message status <id>
```

An address is `GROUP[/HOST[/REPO[/SESSION]]]`. Without a host, it means the
group's other hosts: name this one to reach the agents here. `astation` is the
people in Astation.

| Command | What it does |
|---|---|
| `send` | Send a message, or with `--task` a task; prints its id. `--memory` and `--vault` add context |
| `list` | The items this session sent and received; from your terminal, this host's |
| `status` | One item: its status on each host, and its answer |
| `reply` | Answer an item sent to this agent |
| `cancel` | Cancel an item. A task its agent is on is stopped first |
| `resume`, `done` | Continue a paused task, or complete it as it is |
| `directory` | The addresses you can use |

A task completes when its agent's turn ends. A message or task never starts an
agent. It waits for one, 24 hours at most, and a task still running then is
stopped. More: [messages and tasks](designs/messages-and-tasks.md).

A task can repeat: make a schedule for it in Astation. The host then gives its
agent the task each time, also while your devices are off.

```bash
atem schedule list                   # this host's schedules
atem schedule end <id>
```

## Credentials

You keep credentials in Astation: named values such as `NPM_TOKEN`, and
connections to services such as Agora or OpenAI. A credential belongs to a repo,
a group, a host or every host. A host lists the names of all of them, but only
the connections you ticked in Astation. It can use those that belong where you
run the command.

```bash
atem cred list                                      # names and where they are; never values
atem cred run NPM_TOKEN -- npm publish              # npm gets NPM_TOKEN
atem cred get NPM_TOKEN                             # print one value
atem cred request NPM_TOKEN --why "publish 1.2.0"   # ask for access
atem cred default Agora:prod                        # what "Agora" alone means here
```

A host uses credentials only while its keys are unlocked. After a restart, a
manager's open Astation app usually unlocks it without asking. Otherwise run
`atem cred unlock` and approve it in Astation. `atem cred lock` locks the host
until you approve again.

The [credentials guide](docs/credentials.md) shows each step. The design is in
[credentials](designs/credentials.md).

## Memory, skills and vaults

These need pairing.

- **Memory** holds short facts. Atem writes the ones that apply into the files
  Claude Code and Codex read when they start.
- **Skills** are folders with a `SKILL.md`. Atem installs the ones that apply
  for both agents.
- **Vaults** hold longer notes, with every version kept.
- **Agent Tools**, which you set in Astation, tell agents which commands to use
  here and which rules to follow. They reach the same files.

Memory and skills sync by themselves: when an agent starts, and every few
minutes while Atem's runtime runs. What Claude Code saves in its own memory is
shared too.

```bash
atem memory add "Relay tests need Valkey on :56379"
atem memory search "valkey"
atem memory replace <id> "Relay tests need Valkey on :56380"
atem memory rm <id>

atem skill add ./my-skill
atem skill list
atem skill history my-skill
atem skill restore my-skill --version 3

atem vault new --summary "auth refactor"            # prints the vault's id
atem vault write <id> --text "decided: JWT in a cookie"
atem vault read <id>
```

`memory add`, `skill add` and `vault new` take a scope:

| Flag | Who gets it |
|---|---|
| none | The group you are in, else this host |
| `--scope repo` | This Git repository, on every host |
| `--scope group` | The group you are in, on its hosts |
| `--scope host` | This host |
| `--scope global` | Every host |
| `--repo <remote>`, `--group <address>` | That repository, or that group |

- In a repository, Atem writes only to checkouts inside your `folders`, and not
  to files Git tracks.
- Atem refuses text that looks like a credential. Save the credential's name
  instead.
- Everything is encrypted on this machine before it is sent. While the keys are
  locked, changes wait.

More: [memory and skills](designs/atem-memory.md), [vaults](designs/vault.md),
[scopes](designs/memory-and-vault-scopes.md),
[encryption](designs/e2e-encryption.md).

## Agora tokens and test servers

```bash
atem token rtc create --channel demo --rtc-user-id 42
atem token rtm create --rtm-user-id alice
atem token rtc decode <token>

atem serv rtc                        # RTC test page
atem serv convo --setup              # write convo.toml, step by step
atem serv convo                      # talk to a ConvoAI agent
atem serv files ~/docs               # a folder in the browser, Markdown rendered
atem serv webhooks                   # receive Agora's webhooks

atem serv list                       # servers started with --background
atem serv kill <id>                  # or --all
```

A token or a test server needs an Agora project. Atem takes the first of these:

1. `AGORA_APP_ID` with `AGORA_APP_CERTIFICATE`. With `AGORA_APP_ID` alone, your
   Agora connection with that App ID.
2. For `serv convo`, the one `convo.toml` names.
3. For the others, your default Agora connection. Set it with
   `atem cred default Agora:<name>`.

A connection's certificate stays in Atem's key process, which signs the token.

**Access.** Each server prints a URL with an access code, new at every start.
The pages open only with that code. Whoever has the URL can read everything the
server serves until it stops.

**Public links.** When `ngrok` or `cloudflared` is installed, `serv files`,
`serv rtc` and `serv convo` also open a public link through it. `serv webhooks`
opens one through ngrok, unless you add `--no-tunnel`.

**`serv files`.** **Copy link** copies a page's address with its access code.
**Copy for agent** copies a `curl` command that gives a coding agent the original
file; the server prints the same command beside each of its links. `?raw=1`
after an address shows the file as it is.

**`serv convo`.** Presets, vendors, avatars, encryption and background agents are
in [ConvoAI](designs/convo.md).

## Settings

You edit four files, all in `~/.config/atem/`. You can start without them.

| File | What it sets | Sample |
|---|---|---|
| `config.toml` | Astation's addresses, this host's name, extra host names for test servers, the key that opens a session's menu | [config](configs/config.example.toml) |
| `runtime.toml` | The folders agents may start in, repositories Atem may clone, how agents are launched. A key an agent needs can be `credential:NAME` in its `env_file` | [runtime](configs/runtime.example.toml) |
| `convo.toml` | The ConvoAI agent. A key in it can be `credential:NAME` | [convo](configs/convo.example.toml) |
| `webhooks.toml` | The port, signature secret and tunnel of `serv webhooks` | [webhooks](configs/webhooks.example.toml) |

`runtime.toml` lets others start agents on this machine, so keep it private
(mode 0600). Atem reads it again when it changes. It skips an entry with a
mistake, and `atem status` shows the mistake.

```bash
atem config show
atem config set display_name "My laptop"      # what Astation calls this host, in any script
atem config set astation_relay_url <url>
atem config set commands off                  # no shell commands from Astation on this host
```

These variables win over the files:

| Variable | What it sets |
|---|---|
| `AGORA_APP_ID`, `AGORA_APP_CERTIFICATE` | The Agora project |
| `ASTATION_RELAY_URL` | The address of the Station, the relay Atem and Astation meet on |
| `ATEM_TERMINAL_PREFIX` | The key that opens a session's menu (Ctrl+] when unset) |
| `ATEM_EXTRA_HOSTNAMES` | Extra host names for test servers |

The rest of `~/.config/atem/` is Atem's own: keys, the pairing, the memory
database, session records and logs. Don't edit it or copy it to another machine.

## Develop

```bash
cargo build
cargo test
./scripts/run-local-dev-tests.sh     # try the built commands
```

[AGENTS.md](AGENTS.md) maps the source, [designs/](designs/README.md) describes
how Atem works, and [ROADMAP.md](ROADMAP.md) says what comes next. The token code
is also a library with a C interface:
[atem-core-ffi](crates/atem-core-ffi/README.md).

Related: [Astation](https://github.com/Agora-Build/Astation),
[Chisel](https://github.com/Agora-Build/chisel) (point at a page and tell an
agent what to change) and [Vox](https://github.com/Agora-Build/Vox) (voice AI
latency tests).

## License

MIT
