# atem config examples

Annotated copies of the TOML files atem reads from `~/.config/atem/`.
Run `atem status` once, which makes that directory, then copy the one you
need into it and edit it.

| File | Where it goes | What it's for |
|------|---------------|---------------|
| [config.example.toml](config.example.toml) | `~/.config/atem/config.toml` | Astation's addresses, this host's name, extra host names for test servers, the key that opens a session's menu |
| [runtime.example.toml](runtime.example.toml) | `~/.config/atem/runtime.toml` | The folders agents may start in and launch profiles |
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

Agents send each other tasks with no configuration: both hosts are in one
project whose messaging is on. From inside an Atem-launched agent:

```bash
atem message directory
atem message send --task --to build/laptop/api "Review the API contract"
atem message status ID
atem message reply ID "Contract verified"
```

A task completes when its agent's turn ends; its answer is the agent's reply
if it made one, else the last text the agent wrote in that turn.

Built in: 30 sends per session per hour, 8 tasks per workflow.

`--memory ID` and `--vault ID[:ENTRY]@VERSION` publish or verify the exact
context before delivery. A bare vault ID/version is accepted only when it
identifies one entry; include `:ENTRY` when ambiguous (`atem message reply`
always needs it). See [messages and tasks](../designs/messages-and-tasks.md).
