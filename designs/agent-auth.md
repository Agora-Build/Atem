# Agent sign-in modes and models

How an agent signs in to its provider, and which model it runs. It extends
[agent-hosting.md](agent-hosting.md) §2 and §5,
[host-work v1](protocol/atem-host-work-v1.md) and
[session v1](protocol/atem-session-v1.md). The `credentials` mode's contract is
in [e2e-encryption.md](e2e-encryption.md), "The `credentials` launch mode".

**Not implemented:** the sign-in of a session that turns out signed out, and its
restart with `--resume` (§4).

A launched agent authenticates to its provider in exactly one way, which
the person launching chooses from what the profile approves. Nothing falls
back from one way to another, so a host signed in with a subscription never
quietly switches to a billed key. The model is chosen separately: a default
per profile, a list a launch may pick from, and a switch after launch.

| Mode | Where authentication comes from |
|---|---|
| `env` | The profile's environment: `env_file`, then the runtime's own environment |
| `oauth` | The provider CLI's own browser sign-in on the host: for Claude a Claude subscription, an Anthropic Console account or SSO; for Codex a ChatGPT sign-in. If it is signed out, the sign-in link goes to Astation |
| `none` | Atem doesn't handle sign-in. The agent runs Claude or Codex exactly as the host has it set up: an existing login, Bedrock, Vertex AI, Microsoft Foundry, or a key in the CLI's own settings. The person running the host takes care of it |
| `credentials` | The account's provider key from Atem Credentials (the session's scopes in order: its repo, its group, this host, then `global`): Claude Code's Anthropic credential, Codex's OpenAI key (`OPENAI_API_KEY`). It goes through a per-session key proxy on the host: the agent never holds it |

## 1. Profile fields (`runtime.toml`)

| Field | Rule |
|---|---|
| `auth` | Optional list of 1–4 distinct modes from `env`, `oauth`, `none` and `credentials`. The first is the default. A `codex` profile listing `credentials` whose `args` pass an argument that mode refuses (§2, `codex_args`) is skipped, the problem naming it. Absent: the same as `["none"]` |
| `model` | Optional model name, the default at launch. Must be in `models` when `models` is set |
| `models` | Optional list of 1–32 distinct model names a launch may pick and a session may switch to. With `model` set and `models` absent, the list is `[model]` |

A model name is 1–128 bytes of `[A-Za-z0-9._:/@\[\]-]` (`opus[1m]` fits).
With `model` or `models` set, `args` may not choose a model itself:
`--model`, `--model=…`, and for Codex `-m` and `-m…`, are refused, and so
are they in the arguments the agent gets first from its environment
(`CLAUDE_CLI_ARGS`, `CODEX_CLI_ARGS`, when the profile approves them: the
environment is refused when it is built, at a launch, naming the variable). Other arguments can still choose a model, and
Atem doesn't look inside them: Codex's `-c model=…` (or a `model` in its
`config.toml`). The descriptor's `model` is then what Atem asked for, not
what runs.

**No `--settings` for Claude Code** (the coordinator's decision of
2026-12-21, on Astation's ask for its own refusal code, #120 7899896242).
Atem passes Claude Code its own settings file (`--settings`, its chat and
approval hooks) before any other argument. Claude Code takes one
`--settings`, so a second would replace Atem's (the session silently
without chat and approvals) or be ignored; Atem merges no settings files.
So, in every mode:
- a `claude` profile whose `args` pass `--settings` or `--settings=…`
  is skipped: the problem names the profile and the field and says why,
  and `atem status` shows it on a `runtime.toml:` line as any problem of
  the file (use `model`/`models`, `env_file` or Claude Code's user
  settings instead);
- a Claude Code launch whose arguments pass one anyway (the agent's
  environment's `CLAUDE_CLI_ARGS`: a profile's environment, or a local
  launch's) is
  refused before its spawn: a remote, delegated or on-message launch with
  `settings_args` (its report `refused` with the code, the launch `failed`
  with a detail), a local `atem agent launch claude --settings …` with a
  message, no worker started.

`settings_key` stays for a key found in Claude Code's settings (§2).

**Codex's arguments in the `credentials` mode** (§2). Atem points Codex at
its key proxy with a model provider of its own, given last with `-c`, and
`--no-daemon`. Arguments that could replace that provider, route around
it or run Codex as anything but its interactive TUI are refused in that
mode only (`-c` is how a user picks Codex's settings in the others): a
`codex` profile listing `credentials` whose `args` pass one is skipped,
and a Codex `credentials` launch whose arguments pass one anyway (the
agent's environment's `CODEX_CLI_ARGS`) is refused before its spawn with
`codex_args` (its report `refused` with the code, the launch `failed` with
a detail).

These fields are launch settings, under the profile `revision` rule of
[agent-hosting.md](agent-hosting.md) §2 ("Reloads"): raise `revision` when
you change them, so clients read the new options and launches named under the
old revision are refused. Any change, raised or not, fences launches that
haven't started (a launch waiting for its sign-in fails `sign_in_canceled`),
and changes nothing for running sessions: a session keeps the `models` its
launch had.

`env_file` whose name ends in `.env` is read as a dotenv file, unless its
first non-whitespace byte is `{`: then it is JSON. Each dotenv line is
blank, a comment (first non-space character `#`), or `NAME=value`. `NAME`
follows the `env_names` rules and must be listed there. The value is the
rest of the line, taken literally; one pair of matching surrounding quotes
(`"` or `'`) is removed. There are no escapes, no expansion, no `export`
(refused, naming the line), and no repeated names. Any other name is read as
JSON, as before. Both follow the same private-file rules.

**A credential in `env_file`.** In either form a value `credential:REF` names a
credential of the account ([credentials.md](credentials.md)) and is filled in
at each launch from Astation (a launch from a shell, `atem agent launch`, keeps
the shell's environment). So is such a value that a name in `env_names` has in
the runtime's own environment. This profile runs `codex --profile oss`, whose
provider reads its key from `OSS_API_KEY`, with
`OSS_API_KEY=credential:OSS_API_KEY` in the file:

```toml
[[profiles]]
id = "codex"
revision = 2
label = "Codex"
provider = "codex"
args = ["--profile", "oss"]
env_names = ["OSS_API_KEY"]
env_file = "/home/me/.config/atem/codex-oss.env"
```

- It is looked up before the launch's checks (§2), in the session's scopes in
  order (its repo, its group, this host, then `global`). A named value gives
  its value and an Agora connection its App ID; any other connection gives
  nothing and is refused.
- Every mode does this, after it removes the names it takes out: a removed
  name isn't looked up.
- The value goes into that agent's environment only, so the agent holds it (in
  `oauth` mode the CLI's status check and sign-in run in that environment
  too). It is never in a file, a log, a report or a `runtime.toml` problem.
- When one can't be filled in, nothing starts: the report is `refused` with
  `no_key`, `cred_locked`, `cred_no_grant`, `cred_integrity` or
  `cred_unavailable` (§3), whatever the mode, and the launch's `detail` names
  the variable and the credential, or says why this host can't look any up
  (it isn't paired, say).

## 2. Modes at launch

Provider key names, removed or required below:

| Provider | Names |
|---|---|
| `claude` | `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY` |
| `codex` | `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `CODEX_API_KEY` |

**`env`.** The environment is built as before. For `claude`, the launch is
refused (`no_key`) unless the agent's environment holds `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN`; the check is `key`.
`env` covers Anthropic keys for now (`credentials` Codex's OpenAI key
too, below). Claude Code's third-party platforms (Bedrock, Microsoft
Foundry, Vertex AI) are not covered by `env` or `oauth`; a host set up for
them uses `none`.
`codex` is not checked (`not_checked`): Codex reads keys through its own
provider configuration.

**`oauth`.** The provider key names are removed from the agent's
environment whatever `env_file` or the runtime's environment holds. No
settings file reaches the agent through its arguments (§1, "No `--settings`
for Claude Code": `settings_args` in every mode). A relative `HOME`,
`CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `XDG_CONFIG_HOME` is made absolute
against the launch's workspace, where the agent resolves it, since the
checks and the login below may run elsewhere.
Then:

1. **Settings check** (`claude`). Claude Code also reads `env` and
   `apiKeyHelper` from its settings files, so the host reads, names only,
   Claude Code's managed settings (`/etc/claude-code/managed-settings.json`
   on Linux, `/Library/Application Support/ClaudeCode/managed-settings.json`
   on macOS), the user settings (`$CLAUDE_CONFIG_DIR/settings.json` when the
   agent's environment sets it, else `$HOME/.claude/settings.json`) and,
   when the workspace's own agent configuration loads, the workspace's
   `.claude/settings.json` and `.claude/settings.local.json`. A file whose
   `env` object names a provider key name, or that sets `apiKeyHelper`,
   refuses the launch (`settings_key`). A missing, unreadable, non-JSON,
   over-1 MiB or not regular file (a FIFO is never opened for a read that
   could wait) is skipped. (A debug build reads the managed settings under
   a test's directory instead, `ATEM_TEST_MANAGED_SETTINGS`, so no test
   reads the host's own.)
2. **Status check.** The host runs the provider binary (`CLAUDE_CLI_BIN` or
   `CODEX_CLI_BIN` from the agent's environment, else `claude` or `codex` on
   its `PATH`) as `auth status --json` or `login status` with exactly the
   agent's environment, stdin closed, a 15 s timeout and output capped at 64
   KiB. It runs in the workspace only when the workspace's own agent
   configuration loads in the agent; for a workspace that keeps it out
   (`no_repo_config`, agent-workspaces.md §5), in a fresh private directory
   under the runtime's state (`<runtime>/sign-in`, mode 0700, removed after),
   so no project's settings (a key helper among them) run with it:
   - `claude`: exit 0 and JSON with `loggedIn: true` is `signed_in`, unless
     its `apiKeySource` is `ANTHROPIC_API_KEY` or `apiKeyHelper` (a key from
     the environment or settings), or it reports `authMethod: "third_party"`
     (a Bedrock, Vertex AI or Foundry setup) (`settings_key`). Any other
     `apiKeySource` (`/login managed key`, a Console sign-in's own key) is
     `signed_in`. JSON with `loggedIn: false` is `signed_out`.
   - `codex` (its status goes to stderr): exit 0 with a first line of
     `Logged in using ChatGPT` is `signed_in`; exit 0 with one that starts
     `Logged in using an API key` is a key the host set up (`settings_key`);
     exit 1 with a first line of `Not logged in` is `signed_out`.
   - Anything else (a timeout, another login, a custom binary that doesn't
     answer) is `not_checked`, and the launch goes ahead.

   Codex providers configured in its own `config.toml` with an `env_key`
   still apply in `oauth`: Atem removes only the key names above, and Codex
   reads a provider's key from whatever variable its `env_key` names. A
   host that wants `oauth` to mean a ChatGPT sign-in keeps such providers
   out of the profile's environment and `CODEX_HOME`.

   The output is reduced to these categories and never stored, logged or
   sent: Codex's status can show part of a key.
3. `signed_out` starts sign-in (§4). `signed_in` and `not_checked` launch.

**`credentials`** (Claude Code) takes the same keys as `env`, under the same
names. Only the source and the delivery differ: the key comes from the
account's Atem Credentials (the session's scopes in order: its repo, its group, this host, then `global`)
instead of the host, and it reaches the agent through a per-session local
proxy instead of its environment. As for `oauth`, the provider key names are
removed from the agent's environment and the settings check runs (a key, a
helper or a base URL in a settings file refuses it `settings_key`; no
settings file reaches it through its arguments, §1). Then the credential
is resolved before the spawn (the
check `key`); a refusal spawns nothing and is one of `no_key`,
`cred_locked` (the host's cred agent locked or not running: refused at
once, no unlock asked), `cred_no_grant`, `cred_integrity` or
`cred_unavailable`. The agent gets `ANTHROPIC_BASE_URL` pointing at the
proxy and a random per-session token; the proxy, held by the session's
worker (so it survives `atem runtime restart`), checks the token, adds the
real key and forwards to the real endpoint. It is the safer of the two: the
key never enters the agent, and a changed or revoked key applies within a
refresh (about a minute; at once after an upstream 401, and after `atem
cred lock` through a running runtime; without one, the worker finds the
cred agent locked at its next refresh). The contract, its refreshes and Atem's readings are in
[e2e-encryption.md](e2e-encryption.md) "The `credentials` launch mode".

**`credentials` for Codex** (owner decision 2026-12-20, #236 7903606597)
takes the account's OpenAI key, `OPENAI_API_KEY`, and its scope's
`OPENAI_BASE_URL`, under the same rules and refusals. `OPENAI_BASE_URL` is
the value as OpenAI's SDKs take it, its `/v1` included (such as
`https://openrouter.ai/api/v1`); without one the base URL is
`https://api.openai.com/v1` (`ANTHROPIC_BASE_URL` keeps Anthropic's
convention, no `/v1`). Codex 0.173 reads no `OPENAI_BASE_URL` for its model calls,
and its built-in `openai` provider uses its stored login, not
`OPENAI_API_KEY`, so the key reaches Codex through a **custom model
provider** (Atem's check report, #236 7904065698), never its built-in one:
- Its arguments end with `--no-daemon` (unless they hold it already) and,
  last, `-c model_provider="atem_<random>"` and that provider's
  `name="Atem key proxy"`, `base_url="http://127.0.0.1:<port>/v1"`,
  `env_key="CODEX_ATEM_PROXY_TOKEN"`, `wire_api="responses"`,
  `requires_openai_auth=false` and `supports_websockets=false`: Codex sends
  every turn as `POST <base_url>/responses` (SSE) with the variable's value
  as `Authorization: Bearer`, ahead of any stored login and with no
  fallback, never a WebSocket and no `/models`.
- Its environment holds `CODEX_ATEM_PROXY_TOKEN` (the session token:
  `CODEX_`-prefixed, because Codex loads `$CODEX_HOME/.env` over its
  environment before it starts, every name but those starting `CODEX_`, so
  that file can't replace it) and `127.0.0.1` in `NO_PROXY` and
  `no_proxy`, and nothing that could carry a
  key, a login or another endpoint: every `OPENAI_*`, `CODEX_API_KEY`,
  `CODEX_ACCESS_TOKEN`, `CODEX_OSS_*`, `CODEX_EXEC_SERVER_URL`,
  `CODEX_GUARDIAN_DECISIONS_API_KEY`, `CODEX_AUTHAPI_BASE_URL`,
  `CODEX_REFRESH_TOKEN_URL_OVERRIDE`, `CODEX_REVOKE_TOKEN_URL_OVERRIDE` and
  `CODEX_AGENT_IDENTITY_*` are removed. Atem never sets
  `forced_login_method` or `CODEX_API_KEY`: on a mismatch with the user's
  stored login Codex deletes it. The user's own `CODEX_HOME` is kept, so
  Atem's hooks and rollout reading work; a login stored there (ChatGPT's
  or an API key) isn't used for the model's requests, and isn't refused
  (see the residuals below).
- Refused before the spawn: arguments that would take Codex past the proxy
  (`codex_args`, §1): `-c`/`--config`, `-p`/`--profile`, `--oss`,
  `--local-provider`, `--remote`, `--remote-auth-token-env`, `--enable`,
  `--disable`, each in any of its forms, `--` (Atem's own arguments go
  last, and after it Codex would read them as its prompt), and a
  subcommand other than the interactive TUI (a lowercase word where Codex
  reads one: `exec`, `login`, `resume`, `fork`, … and any later one; a
  prompt of one lowercase word reads as one too, failing closed). Refused
  `settings_key`: Codex's admin configuration, which outranks `-c`
  (`/etc/codex/requirements.toml`, `/etc/codex/managed_config.toml`; under
  the test directory in a debug build, as Claude Code's managed settings),
  forcing a model provider or a base URL (a key at any depth holding
  `model_provider` or ending in `base_url`; conservative: only
  `model_provider` could replace Atem's provider of a random id), or one
  that is there and can't be judged (unreadable, over 1 MiB, not TOML);
  and Codex's own `.env` (`$CODEX_HOME/.env`, else `$HOME/.codex/.env`)
  naming `NO_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` (any case),
  which would replace Atem's `NO_PROXY` or send the session token through
  a proxy (one that can't be read counts too).
- The proxy speaks OpenAI's API: it forwards `POST /v1/responses` and
  `POST /v1/memories/trace_summarize` (only with Codex's `memories`
  feature on, which the user's own `config.toml` can turn on; the same
  upstream and key), the agent's `/v1/<path>` going to the base URL +
  `/<path>` (`https://api.openai.com/v1/responses`), answers a WebSocket
  upgrade 426 (Codex falls back to HTTP at once), and its own errors take
  OpenAI's shape, `{"error":{"message","type","code"}}`.
- Residuals (none exposes the account's key): Codex's admin configuration
  through macOS's managed preferences (MDM, `com.openai.codex`) and a
  ChatGPT business login's cloud requirements aren't read, and either can
  force another `model_provider` above `-c` (Codex would then use the
  admin's provider with the stored login: a fallback the proxy sees as no
  requests); a login stored in `CODEX_HOME` (ChatGPT's or an API key) is
  used, as without Atem, for Codex's side traffic (analytics to
  `chatgpt_base_url`, ChatGPT-backend calls), never for the model's
  requests; Codex's `respect_system_proxy` feature (macOS's system proxy)
  can put a proxy between Codex and its key proxy, which then sees the
  session token, never the key; OpenAI's own 401 body echoes a masked key
  (its last four characters) through the proxy; FedRAMP keys
  (`sk-proj-fedramp-`, `sk-svcacct-fedramp-`) aren't supported (Codex
  derives their `X-OpenAI-Fedramp: true` header from its own key, here the
  session token).

The same refreshes, `atem cred lock`, `check: "key"` and refusals as for
Claude Code apply. A real-Codex check of the custom provider (an ignored
test, `tests/codex_credentials_real.rs`, against a fake upstream)
runs with `ATEM_REAL_AGENTS=1`.

**`none`** (also a profile without `auth`): the environment is built as
before this design, with no removals and no checks. Whatever the host's CLI
is set up with is what the agent uses.

**Model.** The launch's `model` (one of the profile's `models`) or the
profile's `model` is appended after the profile's `args` as `--model <name>`
(`claude`) or `-m <name>` (`codex`). No model, no argument.

## 3. Wire: host-work v1, feature `host.agent_options`

A host lists `host.agent_options` with its other hosting features (§1 of
host-work v1). Clients use the new ops and fields only with a host that
lists it. Old readers never receive a new shape: nothing is added to an
existing result.

### `host_agent_options`

```json
{"v": 1, "id": "<uuid>", "host": {…}, "op": "host_agent_options"}
```

A read under the `launch` op. The result lists, in `host_profiles`' order,
each profile that `host_profiles` lists to this caller:

```json
{"kind": "agent_options", "options": [
  {"profile_id": "claude-default", "profile_revision": 4,
   "auth": ["oauth", "env"], "model": "sonnet", "models": ["sonnet", "opus"]}
]}
```

`auth` is `["none"]` for a profile without `auth`, and `models` is `[]` with no models;
`model` is omitted with no default.

### `host_launch`: `auth` and `model`

Two optional fields, omitted when absent: `auth` (`env`, `oauth`, `none` or
`credentials`) and `model` (a model name). A launch carrying either needs `host.agent_options`
as well as `host.workspaces`; the client core gates it. A mode or model the
profile doesn't approve (a profile without `auth` approves only `none`), or a
model named for a profile without `models`, is `forbidden` (`auth mode is not approved by the profile`,
`model is not approved by the profile`). A launch whose arguments pass
`--settings` (§1) is accepted and refused before its spawn, its report
`refused` `settings_args`; so is a Codex `credentials` launch whose
arguments pass one of §2's refused ones, `codex_args`. Both enter the
request digest, so a
repeated `request_id` with other values is `request_id_reused`.

### `host_launch_report`

```json
{"v": 1, "id": "<uuid>", "host": {…}, "op": "host_launch_report", "request_id": "<uuid>"}
```

Answered to whoever may query the launch (`host_launch_query`'s rule), and,
under `host_launch_sign_in`'s rule for a manager, to a native manager of the
account holding `control` for any launch that is signing in (or that its
sign-in just failed), so a launch can be signed in from another device:

```json
{"kind": "launch_report", "report": {
  "request_id": "<uuid>",
  "auth": {"mode": "oauth", "check": "signed_in"},
  "model": "sonnet"
}}
```

- `auth.mode`: `none`, `env`, `oauth` or `credentials` (`none` for a launch
  recorded before the host served reports).
- `auth.check`: `pending` (not run yet), `key` (`env`; `credentials`: the
  account's credential resolved), `signed_in`, `signing_in`, `not_checked`,
  or `refused`. There is no `unlocking`: a `credentials` launch never waits
  for an unlock. A launch no longer `starting` whose check
  never ran (it failed or was fenced first) reports `not_checked`, never
  `pending`.
- `model`: the model the launch used; omitted with none.
- `refusal`: with `check: "refused"`, one of `no_key`, `settings_key` (a
  key, a key helper or, for `credentials`, a base URL found in a settings
  file the check reads, or a key the host set up for the CLI; for Codex's
  `credentials`, its admin configuration forcing a model provider or a
  base URL),
  `settings_args` (Claude Code's arguments pass `--settings`: the
  environment's `CLAUDE_CLI_ARGS`, a profile's own not loading; any mode,
  §1; the launch's `detail` says so), `codex_args` (Codex's `credentials`
  mode: its arguments would take it past the key proxy, §1, §2; the
  launch's `detail` says so),
  `sign_in_failed`, `sign_in_expired`, `sign_in_link_rejected`,
  `sign_in_canceled`, and for a credential that didn't resolve
  `cred_locked`, `cred_no_grant`, `cred_integrity`, `cred_unavailable`
  (e2e-encryption.md "The `credentials` launch mode", "Refusals"). These and
  `no_key` come in every mode when `env_file` names a credential (§1).
- `sign_in`: with `check: "signing_in"` (§4). The sign-in's link and
  user code go only to the principal whose launch started it and to native
  managers; a launch of another principal sharing it sees it as `opening`,
  with neither, while it is `open` or `verifying` (§4).

A launch is recorded before `host_launch` answers it with a status, so a
report asked after that answer finds it, and keeps finding it with the
record. An unknown `request_id` (never recorded, or refused before it was),
another principal's launch (but for a manager, above), or a profile removed,
changed or no longer allowing the caller is `forbidden` with no detail,
exactly as for `host_launch_query`. `busy` (the work database not open,
`runtime.toml` not loading) is worth a retry.

A launch that fails for its sign-in carries a `detail` in `host_launch_query`
(host-work §3, Stage 2's): `the agent's sign-in ended (<refusal>)`, or for the
cases below their own. A launch refused for a credential carries `the
account's credential wasn't resolved (<refusal>): <words>` (the read's detail,
such as `both_kinds` or `no_index_grant`, and the scope and name, after
`VAR=credential:REF: ` for one `env_file` names; never a value).

### `host_launch_sign_in`

```json
{"v": 1, "id": "<uuid>", "host": {…}, "op": "host_launch_sign_in",
 "request_id": "<uuid>", "action": "start", "kind": "claudeai"}
```

`action` is `start` (with `kind`: `claudeai`, `console` or `sso`, Claude
only), `code` (with `code`: 1–4096 bytes, no whitespace or control
character), or `cancel`. Taken from the launching principal, over any channel
of it, or a native manager of the account holding `control`; anyone else is
`forbidden`. `start` and `code` drive the sign-in, so they come only from the
launcher whose launch started it, or a native manager; a launcher whose
launch shares that sign-in (§4) gets `forbidden` for them and may `cancel` its
own launch. The result is the `launch_report`.

A repeat of the last `start` (the same `kind`) or `code` (the same code),
after a lost reply, is answered with the current report and does nothing
again, also once the sign-in let the launch through to its status check; so
is a `cancel` of a launch it already canceled. A `start` after a code asks
for the login again (§4). Any other action that doesn't fit the sign-in's
state is `invalid_request`.

## 4. Sign-in (`oauth`, signed out)

The launch stays `starting` in `host_launch_query`, so an old reader sees
a slow start. Its report has `check: "signing_in"` and `sign_in`:

```json
{"provider": "claude", "state": "open", "url": "https://claude.ai/…",
 "domain": "claude.ai", "code": "required", "expires_at": 1765560000000}
```

| `state` | Meaning |
|---|---|
| `choose` | Claude only: waiting for `start` with a `kind`; `kinds` lists `claudeai` (Claude subscription: Individual, Team or Enterprise), `console` (Anthropic Console, API usage billing) and `sso` (a Claude account through the organization's SSO), as Claude Code's own login menu offers them. Its third choice, a third-party platform, isn't offered |
| `opening` | The host started the login and waits for its link |
| `open` | `url` and `domain` are ready. `code` is `required` (Claude: paste the page's code) or `none` (Codex device sign-in, with `user_code` to confirm on the page) |
| `verifying` | The code was written, or the CLI reported completion; the host re-runs the status check |

1. Claude starts in `choose`. Codex starts the device login at once.
2. The host runs `claude auth login --claudeai|--console|--sso` or
   `codex login --device-auth` in a terminal of its own, with the agent's
   environment and HOME, apart from any session, in a fresh private
   directory under the runtime's state (`<runtime>/sign-in`, mode 0700,
   removed with the sign-in), never the workspace: no project's settings
   reach the login. Claude Code may also open a browser on the host's own
   screen (on a Mac, its default browser). Atem doesn't suppress it: `claude
   auth login` has no option for it (its `--help` lists none) and a
   variable such as `BROWSER` isn't pinned to work. Closing that window is
   harmless: the link sent through Astation still works.
3. It takes the first `https://` URL the login prints. The URL's host must
   be on the provider's list (`claude`: `claude.ai`, `console.anthropic.com`,
   `platform.claude.com`; `codex`: `auth.openai.com`), else the launch is
   refused (`sign_in_link_rejected`) and the link is never sent.
4. A `code` action writes the code and Enter into the login terminal. The
   code is never logged or stored: the host keeps only a SHA-256 digest of
   the last one in memory, to answer a repeat. A login that exits without
   success after a code (a wrong code) takes the sign-in back to `choose`,
   its deadline unchanged, for a new `start`; a `start` while the CLI still
   verifies a code (one that waits on, or asks again) starts the login
   again too.
5. When the login exits 0, the status check runs again. `signed_in` launches
   the agent. Anything else is `sign_in_failed`. A login that exits without
   success before any code, or prints no link, is `sign_in_failed` at once.
6. A sign-in runs at most ten minutes. A launch waiting on it still fails at
   its own `expires_at` if that comes first (host-work §3: the host spawns
   nothing after it; a delegated sender's on the delegated clock, see §4's
   readings), so the `sign_in.expires_at` its report shows is the earlier
   of the sign-in's start plus ten minutes and the launch's `expires_at`. Either way the launch fails with `sign_in_expired`. A
   client choosing `oauth` gives its launch room for a sign-in (Astation
   sends `expires_at` 15 minutes ahead for `oauth`, 5 otherwise).
7. `cancel` fails the launch that sent it (`sign_in_canceled`).

One sign-in at a time per provider on a host, shared only within one login
identity: the provider binary and the agent environment's `HOME`,
`CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `XDG_CONFIG_HOME`, which locate the
CLI's credentials. A launch of the same identity waits on the sign-in under
way, whatever its principal or profile, and launches when it completes; only
the launcher whose launch started it (or a native manager) drives it and sees
its link and user code, while a launcher of another principal sees it as
`opening` until it ends (then its outcome, as it happens). A launch that
joins inherits the sign-in's remaining time: one joining near its ten
minutes' end has little left. A launch of another identity never joins: it
waits for the one under way to end (its report shows `opening`, nothing of
the other sign-in), then runs its own. The login is killed once no launch
waits on it.

Only a launch with no channel behind it, a local one, fails at once when it
finds an `oauth` CLI signed out. It fails `sign_in_failed`,
`detail` "the agent's CLI is signed out: sign in on the host (`claude auth
login` / `codex login`) and launch again"; no login starts that nobody could
see. (`atem agent launch` takes no profile, so no mode applies to it.) Every
launch that came over a channel signs in: a native member's, a service's or a
browser's.

A launch waiting on its sign-in is bound to its principal, not the channel it
came on: it outlives that channel closing (a phone backgrounded mid
sign-in), and its actions and reports come over any channel of its
principal; another principal's channel never takes it, as for a created
workspace's launch (agent-workspaces.md §4). Once its sign-in let it through,
it is handed on to its status check again, after which the ordinary launch
rules fence it again, its sign-in's binding over. **Atem's reading:**

- A launch over a channel (not a delegated sender's) is handed on only over
  its principal's current channel, waiting for one to open until its
  `expires_at` (`sign_in_expired`); from then its attachment fences it as
  any launch's, its channel closing before the spawn included.
- While it waits, its principal's control generation moving on (a §H fence:
  a removal, a revoked grant, a changed service grant) fails it at once,
  `sign_in_canceled`, `detail` "its sender's control changed". So does any
  other fence (hosting switched off, the profile's approval changed, a
  channel of its principal whose authority no longer allows the profile or
  whose service a control record revoked). A service whose control state is
  only unchecked for now (`busy`) is no fence: its launch keeps waiting, as
  a created workspace's launch does.
- A delegated sender's launch is fenced while it waits by the delegated
  launch rules, never its control generation or a channel: hosting §5's
  fences, then the spawn boundary's check (host-work-v1 §11.6, "Launches"),
  a reason that can clear keeping it waiting and one that can't failing it
  `sign_in_canceled` with the check's detail. Its `expires_at` is compared
  on the delegated clock only, never the wall clock: past it there,
  `sign_in_expired`; while the delegated clock holds deadlines back, it
  keeps waiting, and its report's `sign_in.expires_at` shows that deadline
  as the wall clock reads it (now plus what remains on the delegated
  clock). Let through, it is handed on with no channel needed, its spawn
  boundary's check deciding as for any delegated launch.
- While the status check runs again after the login exits 0, the report
  stays `signing_in` with `state: "verifying"`; the record holds `pending`.
  A launch whose `expires_at` passes then fails as any expired launch does
  (`failed`), its report keeping the check it reached.
- A runtime restart fails a launch still waiting on its sign-in (or let
  through by it and waiting for its principal's channel): `failed`,
  `sign_in_failed`, `detail` "the agent's sign-in ended (sign_in_failed)".
  Nothing of the sign-in survives it: the private directories a runtime
  that stopped left are removed when the next one starts.
- A `cancel` after the sign-in let the launch through (its status check
  running again, its report still `verifying`) is `invalid_request`, "the
  launch is not signing in": the launch goes on, and `host_launch_query`
  tells how it ends.
- A link that a reader would refuse (`url` and `domain` disagreeing by
  host-work §3's reading) is `sign_in_link_rejected` and never sent.

**A session that turns out signed out.** A signed-out Claude Code still
starts: it shows its banner and answers the first prompt with `Not logged in
· Please run /login`. The status check above keeps an `oauth` launch from
getting there. It can still happen when the check was `not_checked`, in
`none` mode, or when the provider revoked a stored login. A `claude`
session whose output shows that line gets `"sign_in": "needed"` in its
descriptor (optional, ignored by old readers). A manager can then run the
same sign-in through `host_launch_sign_in` naming the session's launch, and
the host restarts the agent with `--resume` once the status check says
`signed_in`. The match is on Claude Code's exact text, tested against the
pinned CLI version. **Not implemented:** a sign-in naming a session's launch
(`host_launch_sign_in` for a launch no longer signing in is `invalid_request`)
and the restart with `--resume`; today the person at the host signs the CLI
in, or the session is launched again.

As built, the worker watches a `claude` session two ways: the screen, where
the line counts only when it appears anew after input (a redraw never flags
it again), and the transcript, where an assistant message that is exactly
the line sets it. Any other assistant answer, text or a tool call, clears
it, and so does a restart (a new worker and process generation). The worker
record keeps it across a runtime restart. Codex sessions aren't watched: no
Codex text is pinned.

## 5. Session v1: feature `session.model`

- **Descriptor.** Two optional fields, omitted when absent: `model` (the
  model as Atem last set it) and `models` (the names a controller may switch
  to). `models` is present for a `claude` session whose profile lists two or
  more. Readers ignore unknown descriptor fields (session v1 §4), so no
  feature gates them.
- **Submission kind `model`**, payload `{"model": "<name>"}`, only to a host
  listing `session.model`. It needs the control lease, like `prompt` (scope
  op `prompt`). It is `rejected` when the name isn't in the session's
  `models` (`model is not offered by this session`), or while a turn runs or
  an approval is open (`the agent is busy`). Otherwise the host writes
  `/model <name>` and Enter as keystrokes, never a paste, and the submission
  completes when the write is acknowledged. The descriptor's `model` changes
  (`session_changed`), and the worker record keeps it across a runtime
  restart.
- Codex sessions offer no `models` until its `/model` takes a name.
- **Readers.** A descriptor value of these fields a reader doesn't know (an
  unknown `sign_in`, a `model` that isn't a model name, a `models` that
  isn't a list of 0–32 distinct model names, `null`) reads as absent; the
  client core never refuses the descriptor for it, so a later host may add
  values.

As built, every session-v1 host lists `session.model`; a session launched
locally, or by a profile with fewer than two `models`, offers none and
rejects every `model` submission. Busy is wider than a running turn or an
open approval: also a chat that isn't `ready` (or no chat-v1 at all), a
prompt still being written, and text typed at the terminal but not sent,
all `the agent is busy`. The keys go as one write held like a prompt (while
Claude shows its approval dialog the receipt is `rejected` with the dialog's
detail, nothing typed): `/model <name>`, then Enter 200 ms later as a write
of its own, both under the lease's fence. Until that Enter is written the
keys count as terminal input for the draft check, so no prompt or second
switch goes in between. If Enter can't follow (the fence moved, a dialog
appeared), the receipt is `outcome_unknown`, `write interrupted`, and the
typed keys stay counted as terminal input: the draft check holds the next
prompt until the input is sent or cleared at the terminal. It completes with no
`detail`, after the descriptor's `model` changed; a `/model <name>` sent in the
chat is the same switch, with a detail and a message of its own
([agent-chat-api.md](agent-chat-api.md) §3.7). That model is the one Atem
typed: a switch typed at the terminal, or a name the CLI turns down, isn't
seen.

## 6. What managers see

Astation shows
the mode picker and model picker on its launch sheet (only with more than one
choice), the report after launch, the sign-in card while `signing_in`, and a
model chip in the chat header for a session with `models`.
