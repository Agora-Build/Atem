# Agent sign-in modes and models

**Status: being implemented** (owner decision, Astation #327, 2026-12-12).
The runtime serves §1 to §4, apart from restarting a session that turns out
signed out (§4); §5 is in progress.
Extends [agent-hosting.md](agent-hosting.md) §2 and §5,
[host-work v1](protocol/atem-host-work-v1.md) and
[session v1](protocol/atem-session-v1.md).

A launched agent authenticates to its provider in exactly one way, which
the person launching chooses from what the profile approves. Nothing falls
back from one way to another, so a host signed in with a subscription never
quietly switches to a billed key. The model is chosen separately: a default
per profile, a list a launch may pick from, and a switch after launch.

| Mode | Where authentication comes from |
|---|---|
| `env` | The profile's environment: `env_file`, then the runtime's own environment, as before this design |
| `oauth` | The provider CLI's own browser sign-in on the host: for Claude a Claude subscription, an Anthropic Console account or SSO; for Codex a ChatGPT sign-in. If it is signed out, the sign-in link goes to Astation |
| `none` | Atem doesn't handle sign-in. The agent runs Claude or Codex exactly as the host has it set up: an existing login, Bedrock, Vertex AI, Microsoft Foundry, or a key in the CLI's own settings. The person running the host takes care of it |
| `credentials` | Reserved for account Credentials through a per-session key proxy. Refused until it exists |

## 1. Profile fields (`runtime.toml`)

| Field | Rule |
|---|---|
| `auth` | Optional list of 1–3 distinct modes from `env`, `oauth` and `none`. The first is the default. `credentials` is refused ("not available yet"). Absent: the same as `["none"]`, which is the behavior from before this design |
| `model` | Optional model name, the default at launch. Must be in `models` when `models` is set |
| `models` | Optional list of 1–32 distinct model names a launch may pick and a session may switch to. With `model` set and `models` absent, the list is `[model]` |

A model name is 1–128 bytes of `[A-Za-z0-9._:/@\[\]-]` (`opus[1m]` fits).
With `model` or `models` set, `args` may not choose a model itself:
`--model`, `--model=…`, and for Codex `-m` and `-m…`, are refused.
These fields are launch settings: change them with a raised `revision`.

`env_file` whose name ends in `.env` is read as a dotenv file, unless its
first non-whitespace byte is `{`: then it is JSON. Each dotenv line is
blank, a comment (first non-space character `#`), or `NAME=value`. `NAME`
follows the `env_names` rules and must be listed there. The value is the
rest of the line, taken literally; one pair of matching surrounding quotes
(`"` or `'`) is removed. There are no escapes, no expansion, no `export`
(refused, naming the line), and no repeated names. Any other name is read as
JSON, as before. Both follow the same private-file rules.

## 2. Modes at launch

Provider key names, removed or required below:

| Provider | Names |
|---|---|
| `claude` | `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY` |
| `codex` | `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `CODEX_API_KEY` |

**`env`.** The environment is built as before. For `claude`, the launch is
refused (`no_key`) unless the agent's environment holds `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN`; the check is `key`.
`env` (and later `credentials`) covers Anthropic keys for now. Claude Code's
third-party platforms (Bedrock, Microsoft Foundry, Vertex AI) are not covered
by `env` or `oauth`; a host set up for them uses `none`.
`codex` is not checked (`not_checked`): Codex reads keys through its own
provider configuration.

**`oauth`.** The provider key names are removed from the agent's
environment whatever `env_file` or the runtime's environment holds. Then:

1. **Settings check** (`claude`). Claude Code also reads `env` and
   `apiKeyHelper` from its settings files, so the host reads, names only,
   the user settings (`$CLAUDE_CONFIG_DIR/settings.json` when the agent's
   environment sets it, else `$HOME/.claude/settings.json`) and, when the
   workspace's own agent configuration loads, the workspace's
   `.claude/settings.json` and `.claude/settings.local.json`. A file whose
   `env` object names a provider key name, or that sets `apiKeyHelper`,
   refuses the launch (`settings_key`). A missing, unreadable, non-JSON or
   over-1 MiB file is skipped.
2. **Status check.** The host runs the provider binary (`CLAUDE_CLI_BIN` or
   `CODEX_CLI_BIN` from the agent's environment, else `claude` or `codex` on
   its `PATH`) as `auth status --json` or `login status`, in the workspace,
   with exactly the agent's environment, stdin closed, a 15 s timeout and
   output capped at 64 KiB:
   - `claude`: exit 0 and JSON with `loggedIn: true` is `signed_in`, unless
     its `apiKeySource` is `ANTHROPIC_API_KEY` or `apiKeyHelper` (a key from
     the environment or settings), or it reports `authMethod: "third_party"`
     (a Bedrock, Vertex AI or Foundry setup) (`settings_key`). Any other
     `apiKeySource` (`/login managed key`, a Console sign-in's own key) is
     `signed_in`. JSON with `loggedIn: false` is `signed_out`.
   - `codex`: exit 0 is `signed_in`; exit 1 with a first line of
     `Not logged in` is `signed_out`.
   - Anything else (a timeout, a custom binary that doesn't answer) is
     `not_checked`, and the launch goes ahead.

   The output is reduced to these categories and never stored, logged or
   sent: Codex's status can show part of a key.
3. `signed_out` starts sign-in (§4). `signed_in` and `not_checked` launch.

**`credentials`** (once it exists) takes the same keys as `env`, under the
same names and with the same `no_key` check. Only the source and the delivery
differ: the key comes from the account's Atem Credentials (the workspace's
project scope, then global) instead of the host, and it reaches the agent
through a per-session local proxy instead of its environment. The agent gets
`ANTHROPIC_BASE_URL` pointing at the proxy and a random per-session token;
the proxy checks the token, adds the real key and forwards to the real
endpoint. It is the safer of the two: the key never enters the agent, and a
changed or revoked key applies at once.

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

Two optional fields, omitted when absent: `auth` (`env`, `oauth` or `none`) and
`model` (a model name). A launch carrying either needs `host.agent_options`
as well as `host.workspaces`; the client core gates it. A mode or model the
profile doesn't approve (a profile without `auth` approves only `none`), or a
model named for a profile without `models`, is `forbidden` (`auth mode is not approved by the profile`,
`model is not approved by the profile`). Both enter the request digest, so a
repeated `request_id` with other values is `request_id_reused`.

### `host_launch_report`

```json
{"v": 1, "id": "<uuid>", "host": {…}, "op": "host_launch_report", "request_id": "<uuid>"}
```

Answered to whoever may query the launch (`host_launch_query`'s rule):

```json
{"kind": "launch_report", "report": {
  "request_id": "<uuid>",
  "auth": {"mode": "oauth", "check": "signed_in"},
  "model": "sonnet"
}}
```

- `auth.mode`: `none`, `env` or `oauth` (`none` for a launch recorded before
  the host served reports).
- `auth.check`: `pending` (not run yet), `key`, `signed_in`, `signing_in`,
  `not_checked`, or `refused`. A launch no longer `starting` whose check
  never ran (it failed or was fenced first) reports `not_checked`, never
  `pending`.
- `model`: the model the launch used; omitted with none.
- `refusal`: with `check: "refused"`, one of `no_key`, `settings_key`,
  `sign_in_failed`, `sign_in_expired`, `sign_in_link_rejected`,
  `sign_in_canceled`.
- `sign_in`: with `check: "signing_in"` (§4).

A launch is recorded before `host_launch` answers it with a status, so a
report asked after that answer finds it, and keeps finding it with the
record. An unknown `request_id` (never recorded, or refused before it was),
another principal's launch, or a profile removed, changed or no longer
allowing the caller is `forbidden` with no detail, exactly as for
`host_launch_query`. `busy` (the work database not open, `runtime.toml` not
loading) is worth a retry.

### `host_launch_sign_in`

```json
{"v": 1, "id": "<uuid>", "host": {…}, "op": "host_launch_sign_in",
 "request_id": "<uuid>", "action": "start", "kind": "claudeai"}
```

`action` is `start` (with `kind`: `claudeai`, `console` or `sso`, Claude
only), `code` (with `code`: 1–4096 bytes, no whitespace or control
character), or `cancel`. Taken from the launching principal or a native
manager of the account; anyone else is `forbidden`. The result is the
`launch_report`. An action that doesn't fit the sign-in's state is
`invalid_request`.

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
   environment and HOME, apart from any session.
3. It takes the first `https://` URL the login prints. The URL's host must
   be on the provider's list (`claude`: `claude.ai`, `console.anthropic.com`,
   `platform.claude.com`; `codex`: `auth.openai.com`), else the launch is
   refused (`sign_in_link_rejected`) and the link is never sent.
4. A `code` action writes the code and Enter into the login terminal. The
   code is never logged or stored.
5. When the login exits 0, the status check runs again. `signed_in` launches
   the agent. Anything else is `sign_in_failed`.
6. A sign-in runs at most ten minutes. A launch waiting on it still fails at
   its own `expires_at` if that comes first (host-work §3: the host spawns
   nothing after it), so the `sign_in.expires_at` its report shows is the
   earlier of the sign-in's start plus ten minutes and the launch's
   `expires_at`. Either way the launch fails with `sign_in_expired`. A
   client choosing `oauth` gives its launch room for a sign-in (Astation
   sends `expires_at` 15 minutes ahead for `oauth`, 5 otherwise).
7. `cancel` fails the launch that sent it (`sign_in_canceled`).

One sign-in at a time per provider on a host; a second launch that needs it
waits on the same one and launches when it completes. The login is killed
once no launch waits on it. **Atem's reading:**

- A waiting launch fenced for another reason (hosting switched off, its
  sender's authority or the profile's approval changed) is
  `sign_in_canceled`.
- While the status check runs again after the login exits 0, the report
  stays `signing_in` with `state: "verifying"`; the record holds `pending`.
  A launch whose `expires_at` passes then fails as any expired launch does
  (`failed`), its report keeping the check it reached.
- A runtime restart fails a launch still waiting on its sign-in: `failed`,
  `sign_in_failed`. Nothing of the sign-in survives it.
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
pinned CLI version.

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

As built, every session-v1 host lists `session.model`; a session launched
locally, or by a profile with fewer than two `models`, offers none and
rejects every `model` submission. Busy is wider than a running turn or an
open approval: also a chat that isn't `ready` (or no chat-v1 at all), a
prompt still being written, and text typed at the terminal but not sent,
all `the agent is busy`. The keys go as one write held like a prompt (not
while Claude shows a dialog) and not counted as terminal input: `/model
<name>`, then Enter 200 ms later as a write of its own, both under the
lease's fence. If Enter can't follow (the fence moved, a dialog appeared),
the receipt is `outcome_unknown`, `write interrupted`. It completes with no
`detail`, after the descriptor's `model` changed. That model is the one Atem
typed: a switch typed at the terminal, or a name the CLI turns down, isn't
seen.

## 6. What managers see

`atem runtime check` adds each profile's modes and models. Astation shows
the mode picker and model picker on its launch sheet (only with more than one
choice), the report after launch, the sign-in card while `signing_in`, and a
model chip in the chat header for a session with `models`.
