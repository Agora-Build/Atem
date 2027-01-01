# Shared terminal

How an agent's terminal is shown in this machine's terminal and in Astation at the
same time, and the terminal-v1 contract: frames, credit and keys. A remote viewer
reaches it inside an r9 channel, and types under a session-v1 lease
([protocol/atem-session-v1.md](protocol/atem-session-v1.md) §2 and §5). The
runtime that owns the sessions is [agent-runtime.md](agent-runtime.md). The
terminal view in the apps is Astation's.

## On the host

```sh
atem agent launch codex
atem agent launch codex --profile oss
atem agent launch claude
atem agent launch claude --model sonnet
```

`claude-code` is also accepted. The existing `CODEX_CLI_BIN`, `CODEX_CLI_ARGS`,
`CLAUDE_CLI_BIN` and `CLAUDE_CLI_ARGS` overrides still work. Arguments in these
environment variables retain the existing whitespace-separated behavior.
Arguments after the agent type are forwarded to that CLI as separate argument
values, preserving shell-quoted spaces and newlines. An explicit `--` separator
is also accepted (`atem agent launch codex -- --profile oss`). Environment
arguments are prepended to the forwarded command-line arguments. For agent
help, use `atem agent launch codex -- --help`; launch-command help remains
available with `atem agent launch --help`.
The original interactive executable inherits the working directory and account
configuration. There is no SDK conversation, app-server replacement, video
stream, or additional network listener.

- Agent views use the entire terminal except one status row. Connection details
  and warnings appear in a details overlay; background diagnostics never write
  directly over Ratatui's screen. The PTY and emulator start at the same viewport
  dimensions, and hardware cursor placement follows the agent's cursor.
- `Station ✓` in the status row, the menu and `atem agent list` means that this
  host's link to the Station is up, whether or not the Astation app on the Mac
  has authenticated it. `atem status` says whether remote clients are served.
- The status row shows what is used of the machine as `C12M43D84`: CPU, memory
  (without the file cache) and the disk of the agent's folder, in percent. The
  frontend reads them itself every minute (`src/health.rs`); a disk that
  doesn't answer within a second isn't known. More than 90% of the memory or
  the disk is red, and more than 90% of the CPU once it has lasted five minutes
  without a break. `--` is a number it can't read. The runtime reads the same
  numbers with the same code for the Astation apps (`load`, session-v1 R9.18).
- Reverse-video highlights preserve both explicit and terminal-default colors.
  Codex's own startup animation and status spinner remain visible while active;
  the renderer removes cells when the CLI clears them.
- The default Atem prefix is **Ctrl+]**, then `h` or `m` (detach), `g` (take
  local control), `a` (an approval was answered in the agent's own dialog),
  `x` (stop), `r` (redraw), `[` (local history), `c` (copy), or `?` (help and
  notices). The Agent Sessions panel of bare `atem` or `atem agent attach`
  reopens a running session (a Claude/Codex menu entry launches a new one). Taking
  local control invalidates queued remote input. Press the prefix twice to
  send it literally to the agent; unknown prefixed keys are forwarded.
- `ATEM_TERMINAL_PREFIX=Ctrl-a` changes the prefix. Choose a prefix that does
  not conflict with your multiplexer. Ctrl+B, Ctrl+G and Ctrl+C normally go to
  the CLI; tmux still consumes its own prefix before input reaches Atem.
- Local history retains up to 2,000 rows, where the CLI's normal screen creates
  scrollback. In history mode, arrows move the cursor, Space marks a selection,
  Enter copies the selection (or viewport), PgUp/PgDn scroll, and Esc returns
  live. A frozen local view never changes canonical output or remote input.
  Resize closes the local history/selection view. Alternate-screen applications
  may provide their own history; Atem does not reconstruct hidden conversations.
- Copy uses `tmux load-buffer -w -` inside tmux and OSC 52 otherwise. This
  requests the system clipboard; terminal support and nested multiplexer policy
  still determine whether it reaches that clipboard. Multiline paste uses the
  agent's bracketed-paste mode and is submitted as one input operation (up to
  1 MiB locally, as one `paste`).
- While the agent asks for the mouse (Claude and Codex do, to scroll their history),
  clicks, drags and the wheel go to it, in the encoding it asked for; a pointer
  that only moves isn't sent. Dragging then selects in the agent, and Shift+drag
  (Option+drag in iTerm2) in the outer terminal. The outer terminal keeps its
  mouse when the agent doesn't ask, in Atem's history and help, and while a
  remote viewer has control, which any local input would take back. A task keeps
  its control whatever the mouse and the window's focus do.
- Local agent launch works without Astation. Remote access uses the existing
  authenticated Astation connection and its pairing rules.
- Any number of sessions run in `atem runtime`, each in its own `atem worker`;
  they outlive the frontend and the runtime (`atem agent attach`,
  [agent-runtime.md](agent-runtime.md)). Quitting a frontend detaches it.
- Paste uses bracketed mode when requested by the CLI. Arrow/function-key
  modifiers and application cursor mode are encoded as xterm input.

## Regression coverage

The tests cover actual Crossterm ANSI repainting (stale cells,
wide characters, duplicate helper rows, native cursor and long notices), local
history isolation, prefix aliases, and a full-binary PTY test for initial size,
ordinary control keys, multiline paste, resize and explicit clipboard requests.
An anonymized Codex 0.162.1 capture also replays 300 actual incremental repaint
frames through Crossterm and checks every visible cell against the canonical
terminal grid, including removal of its large Braille startup animation while
preserving the CLI's live status spinner.

## Rendering decision

The host sends **canonical visible-screen ANSI snapshots and diffs**.
`vt100` in Atem is the canonical emulator. Only Atem receives the original
PTY byte stream and answers terminal queries. A remote xterm instance applies
the generated screen updates. Original application escape sequences, hidden
buffers, queries, OSC clipboard operations and inline images are not forwarded.

This refines the earlier raw-ANSI proposal: `vt100::state_formatted()` alone
cannot restore all of an application's hidden main/alternate buffers, saved
cursors and scroll regions into a second independent emulator. Sending
canonical screen diffs lets the host preserve those states and publish the
correct visible result when the CLI switches buffers. It also bounds memory
for a slow viewer without pausing the local screen or storing an unlimited
output backlog. Intermediate redraws may be coalesced.

This first contract does **not provide remote scrollback history**. The
renderer should use `scrollback: 0` so its incidental redraw scrolls do not
appear to be a reliable transcript. Restored current screens, colors, cursor,
application cursor/keypad, bracketed paste and supported mouse input modes
are included. A history pane, full mouse parity, advanced keyboard protocols,
IME/device testing and end-to-end latency measurements remain acceptance work.
The existing vt100 emulator's terminal feature limits still apply.

Use `@xterm/xterm` **6.0.0** with `allowProposedApi: true` and bundle the
`assets/terminal/atem-unicode.cjs` provider and its JSON table locally. Register
it and select `atem-unicode-width-0.1.14` before rendering. Default xterm widths
and the Unicode11 add-on differ from Atem for some emoji. The supplied provider
matches the host's Unicode 15.1 scalar-width behavior; it intentionally does
not enable independent grapheme clustering. Its generated table has an
exhaustive Rust check. Retest the proposed xterm Unicode API before upgrading.

## Wire envelope and routing

A message is a JSON object:

```json
{"type":"terminal","data":{"v":1,"op":"subscribe","terminal_id":"ses-aaaaaaaaaaaa","generation":"process-uuid","binding":{…}}}
```

`atem_client::session::terminal` has the authoritative types. `terminal_id` is the
session id and `generation` the agent's process generation. Every request carries
the session-v1 `binding`, inside `data`; for `input`, `resize` and `stop` it names
the lease (`lease_epoch`). A message with `v != 1` must not be interpreted using
this contract. Session-v1 `list` is the only list of sessions.

| Client operation | Fields after `v`, `op`, `binding` | Result |
| --- | --- | --- |
| `subscribe` | `terminal_id`, `generation` | `attached {session, stream_id}`, then frames |
| `unsubscribe` | terminal/process IDs, `stream_id` | stop updates |
| `ack` | terminal/process IDs, `stream_id`, `offset` | cumulative decoded-byte acknowledgement |
| `input` | terminal/process IDs, `stream_id`, `sequence`, `bytes` | `written` after the PTY writer completes, or error |
| `resize` | terminal/process IDs, `stream_id`, `rows`, `cols` | canonical PTY resize, followed by a reset frame |
| `stop` | terminal/process IDs, `stream_id` | signal the PTY process; final screen, then `exited` |

`attached`'s `session`:

```json
{"terminal_id":"ses-aaaaaaaaaaaa","generation":"process-uuid","provider":"codex","rows":40,"cols":120,"exit_status":null,"rendering":"vt100-screen-diff","width_profile":"atem-unicode-width-0.1.14"}
```

For example, while holding the lease:

```json
{"type":"terminal","data":{"v":1,"op":"input","terminal_id":"ses-aaaaaaaaaaaa","generation":"process-uuid","stream_id":"stream-uuid","sequence":0,"bytes":"aGVsbG8N","binding":{…}}}
```

Here `bytes` is standard padded base64 for `hello` followed by CR. Input is
raw bytes: the host does not trim text, append Enter, infer approvals or
interpret a conversation. A paste should be one input operation, with the
CLI's active bracketed-paste framing. Reject oversized paste before sending;
do not silently split a paste across ownership changes.

## Applying screen updates

A frame has these fields in `data`, in addition to `v: 1` and `op: "frame"`:

```json
{"terminal_id":"ses-aaaaaaaaaaaa","generation":"process-uuid","stream_id":"stream-uuid","offset":0,"bytes":"...base64 ANSI...","reset":true,"complete":true,"rows":40,"cols":120}
```

1. Reject messages from any other host connection, process generation or
   stream. A new `attached` replaces the previous stream and resets its
   expected byte offset to zero.
2. Require `offset` to equal the next expected offset. A gap requires a fresh
   subscription; never apply a suffix to a missing snapshot.
3. On `reset: true`, reset the renderer and apply the host's rows/columns.
   Only the first chunk of a reset transaction has `reset: true`.
4. Decode base64 to bytes and write a `Uint8Array` directly to xterm. Frame
   boundaries can split UTF-8 and escape sequences; do not decode each frame
   to an independent JavaScript string.
5. In xterm's write-completion callback, acknowledge the end offset:
   `offset + decoded byte count`. Acknowledgements must refer to an emitted
   frame boundary. Credit is based on consumed decoded bytes, not JSON size.
6. `complete: true` finishes that screen transaction. Its chunks can be
   rendered progressively. Disable controls during the initial restore until
   this marker has been consumed. Acknowledge intermediate chunks promptly.

A viewer whose principal has no `control` gets no frames while a framed
prompt's turn runs on the session (the prompt's tag is for `control` holders
only; agent collaboration, section 17): its `subscribe` and `ack` are
answered as usual, and when the turn ends (or a day after the prompt was
dispatched, on the host's wall and monotonic clocks; longer only when a
broker restart reads as another boot, as on macOS after a clock step) the
stream goes on at the next offset with a reset transaction. No terminal-v1
message announces the pause.

The host sends at most 16 KiB decoded data per frame and 128 KiB of
unacknowledged bytes per viewer. A pending snapshot/diff is bounded at 1 MiB.
It generates the next diff only after the current transaction is acknowledged,
against the latest host screen. If a highly styled screen exceeds the restore
limit, the host reports an error and revokes that subscription; use a smaller
canonical terminal size before reattaching.

A channel's terminal frames wait while more than 512 KiB is queued for it.
PTY input and output queues have 64 slots each, and local diagnostic
ANSI logs retain at most 1 MiB per provider. Sustained host overload applies
bounded PTY backpressure.

## Control and lifetime

Control is a session-v1 lease (`acquire`, `renew`, `release`). While a remote
viewer holds it, the local status row says who: `Astation` (one of its apps),
`Integration` or `Browser`; and `Task` during a turn Atem started for a task or a
message, whoever sent it. Otherwise it says `Local`. Local typing takes control
back, and so does the Atem prefix followed by `g`, without typing. `2 waiting`
beside it is how many chat messages wait for the agent
([agent-chat-host.md](agent-chat-host.md)). A takeover, a
release, expiry and the end of the process end the lease too. Taking control
preserves the CLI's unfinished input.

Input sequence numbers start at zero for each new stream and increase by one.
Duplicates and gaps are rejected. A sequence at the expected position is
consumed even if decoding or queue admission fails. The viewer must display
that failure; after a protocol error, resubscribe rather than guessing which
typing to resend. The writer checks the ownership epoch again immediately
before writing. A write that has already started cannot be rolled back.

`written` includes the terminal/process/stream IDs, `sequence`, and nullable
`error`. A successful result means the bytes were written to the PTY; it does
not mean an agent accepted a prompt or finished a turn. Missing acknowledgements
after disconnect are unknown outcomes and must never cause automatic input
retries. `error {terminal_id?, message}` reports request/stream failures.

While a Send Anyway runs ([agent-chat-host.md](agent-chat-host.md)), input typed
here or by a viewer waits until it is over, about 10 s at most, and `written` comes
then. If the text typed before isn't back in the agent's input box, or a dialog is
up, only the text of that input goes into the box, without its Enter, its control
keys and its escape sequences, and the answer is the same. An Esc ends the Send
Anyway and goes to the agent at once.

Resize and Stop require the same lease as typing. Accepted sizes are 2..200
rows and 2..400 columns. A remote controller owns the canonical size; local
redraws cannot fight it. When its lease ends (released, run out, as within 15 s
of a lost connection, or taken back by typing or with the Atem prefix followed
by `g`), the attached local viewer's size applies again. A task's lease sets no
size. A local viewer
smaller than the remote viewport currently clips the larger screen.

After process exit, the host sends its final screen before
`exited {terminal_id, generation, status}`, waiting for that screen's credit.
No terminal update claims semantic agent turn completion.

## Verification

The Rust tests exercise real PTYs plus a WebSocket Astation stand-in, byte-split
Unicode and queries, stale process/stream/lease rejection, duplicate input,
writer-side revocation, hidden-view continuity, resize ownership, slow-viewer
credit, final-screen ordering and connected Claude rendering. Synthetic
screen fixtures were also compared cell-by-cell against `@xterm/headless`
6.0.0 with the supplied width provider, including wide characters, combining
marks, recent emoji, colors, cursor, alternate-buffer return and resizing.
