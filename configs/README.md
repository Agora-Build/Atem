# atem config examples

Annotated copies of the TOML files atem reads from `~/.config/atem/`.
Copy the one you need, edit, drop it into the config dir.

| File | Where it goes | What it's for |
|------|---------------|---------------|
| [config.example.toml](config.example.toml) | `~/.config/atem/config.toml` | Astation WebSocket / relay URL, BFF / SSO overrides, extra hostnames for the self-signed cert |
| [runtime.example.toml](runtime.example.toml) | `~/.config/atem/runtime.toml` | The folders agents may start in, launch profiles, notification routes and labels for local agent collaboration |
| [convo.example.toml](convo.example.toml) | `~/.config/atem/convo.toml` | `atem serv convo` — agent provider blocks (LLM/ASR/TTS/avatar), preset list, HIPAA / geofence / encryption / `enable_avatar` defaults |
| [webhooks.example.toml](webhooks.example.toml) | `~/.config/atem/webhooks.toml` | `atem serv webhooks` — local port, HMAC secret, ngrok / cloudflared tunnel provider |

Quick copy:

```bash
cp configs/convo.example.toml    ~/.config/atem/convo.toml
chmod 0600                       ~/.config/atem/convo.toml      # has API keys
cp configs/webhooks.example.toml ~/.config/atem/webhooks.toml
```

Each file is heavily commented — open it before editing. Anything not
documented in the example is documented in the per-command `--help`
output (`atem serv convo --help`, etc.)
or the project's main [README](../README.md).

For runtime configuration, write `runtime.toml` yourself (mode 0600); none is
needed, and a paired host hosts agents whatever it says. `folders` lists where
agents may start; the profiles `claude` and `codex` are built in. A mistake
is skipped with its entry, and `atem status` shows it on a `runtime.toml:`
line. Provider environment files are optional private
JSON files referenced by the profile; the samples contain variable names
and placeholders, never credentials.

Local collaboration needs `"local"` in
each receiving route's `principals`. A route's own `principals` replaces the
default, which is the Astation this Atem is paired with: a route with only
`["local"]` no longer serves that Astation, so list its `member:<id>` too
(`atem status` shows the ID on its Pairing line) if it should keep access. Give those routes
owner labels such as `labels = ["tag:backend"]`. Inside an Atem-launched agent:

```bash
atem message directory tag:backend
atem message send --to tag:backend "Review the API contract"
atem message status MESSAGE_ID
atem message reply --task TASK_ID "Contract verified"
```

A task completes when its agent's turn ends; its answer is the agent's reply
if it made one, else the last text the agent wrote in that turn.

Built in: 30 sends per session per hour, 8 messages per workflow (a
message counts once however many agents it reaches; results count against
nothing). A route's default is `results = false`. Set `results = true` on the
originating route to queue replies and answers back into its agent. `local`
belongs only in route principals; a profile has none: whoever the device list
lets launch may use any profile.

`--memory ID` and `--vault ID[:ENTRY]@VERSION` publish or verify the exact
context before delivery. A bare vault ID/version is accepted only when it
identifies one entry; include `:ENTRY` when ambiguous (`atem message reply`
always needs it). These commands reach agents in the same runtime, and agents
on other Atem hosts of the account, once both hosts are paired
([agent hosting](../designs/agent-hosting.md) section 2).
