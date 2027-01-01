# Agent chat (chat-v1): Atem host side

How the Atem host serves chat-v1: the Claude and Codex adapters, an agent's
status, and approvals. Remote clients reach it over atem-session r9: chat-v1 runs
inside an end-to-end `atem-ch1` channel. The wire contract is
[protocol/atem-session-v1.md](protocol/atem-session-v1.md); its appendix "r8"
defines the history pages, coverage, receipt results, chat Send that takes the
lease, and approval answers without a lease. A guide for clients is
[agent-chat-api.md](agent-chat-api.md).

## Goal

A chat view of a coding agent that runs in Atem's shared terminal
(`atem agent launch`). Prompts show as outgoing user messages, the agent's
replies as incoming messages, with an honest activity indicator. Web first;
a mobile app later uses the same events, so the host side is client-neutral.

The host side is **adapter-based**: everything agent-specific (how Atem hooks
in, which events mean what, how the session log is parsed) lives in one
adapter per agent; the chat state, message model, wire protocol, security and
reconnect handling are shared. Two adapters: **Claude Code**, and **Codex**
(its rollout JSONL plus Atem's Codex hooks, which need per-installation trust;
`src/chat/codex/adapter.rs`, spec `designs/fixtures/codex-hooks/README.md`); other agents (Gemini CLI, OpenCode, Copilot CLI,
Aider, …) get an adapter only once their logs and events are checked. An agent
without an adapter keeps the shared terminal, reports status `unknown` and has
no `chat-v1` capability.

## Rules

- **One source of content:** the agent's own session log (Claude's
  transcript). Agent events (Claude's hooks) only mark the lifecycle. Atem never scrapes the terminal screen and never infers that a
  turn is done or waiting from silence. **Hooks never decide** — with one
  exception: the `PermissionRequest` hook hands Claude a decision that a
  person made on a card in Astation for that exact prompt. It never allows
  anything by itself.
- **The original session stays.** Atem keeps using the interactive Claude CLI
  it launched; chat never starts another Claude process or session.
- **Approvals bound to the exact prompt** (since 2026-10-16, contract
  [§6a](protocol/atem-session-v1.md)). A permission request appears as an
  approval card in the conversations of attachments with `control` (never a
  view-only one); answering it — allow once, always allow with one of the
  rules Claude itself suggested, deny with an optional message, or answer
  Claude's question — is an `approval` submission bound to that one prompt and
  process, without the lease. The person's own words, in a deny or an answer
  (owner decision 2026-11-08, #129), are accepted only from a principal that
  also holds `prompt`, since the model reads them (contract §G). The terminal can always
  answer instead (first answer wins), and anything else — a failure, a
  timeout, nobody answering — is "no decision": Claude asks in its own
  dialog. `[claude] approvals_hook = false` in Atem's config.toml (default
  on, never asked) turns the hook off for later launches; the chat hooks
  stay. How long a request waits, what ends it and what a restart of the
  runtime does to it: contract §6a.
- **Atem session rules for Codex** (since 2026-10-17, contract §6a r7.2).
  Codex's hook can't take a persistent rule, so a Codex card offers one
  Atem rule instead, for a shell command only: "Always allow `<command>` in
  <cwd> for this session" (`scope: "session"`; no rule for file changes or
  for a command whose input carries anything besides `command` and
  `description`; `cwd` is the hook's session cwd). Answering `allow_always` with it allows this request
  and makes the worker keep the rule for the rest of this agent process (at
  most 32; a respawn starts with none). Each rule keeps the account, device
  and trust generation it was granted under; after a broker restart the
  adopted worker's rules allow nothing until the new host accepted them,
  which it does only under the same account, device and trust generation
  (the worker drops the others). A later
  request of the session's own pinned Codex with byte-equal tool, full
  command and cwd is allowed by the worker
  without a card: an `auto_allowed` card naming `rule_id` appears in the
  conversation, runtime.log gets one line without the command, nothing is
  pushed and no lease is taken. A nested `codex`, another cwd or any other
  command still asks. The active rules are listed in `opened.approvalRules`
  and re-sent with `rules` when they change; a `submit` with
  `approval_rule_revoke: {rule_id}` instead of `text` revokes one (r7.3:
  any attachment with `control`, lease or not — `lease_epoch` optional and
  ignored, `acquire` refused, the lease never taken or moved; view-only is
  `forbidden`, an inactive rule `stale_target`; an allow it wrote that Codex
  hasn't taken yet is withdrawn; runtime.log gets one line naming the rule
  and session). A
  rule the session can't keep when Codex takes the answer (32 already) is
  not kept: the card ends `allowed` with a `note`. A new account, device or
  trust generation while the host runs drops every rule. An `apply_patch`
  run as a shell heredoc is a command like any other: its rule is
  byte-exact, patch text included. Claude's rules are unchanged.
- **Never merge with a local draft.** A chat prompt is refused when anyone
  typed into the terminal since the agent took a prompt sent there, or since
  its last turn (or Claude's last command, such as `/model`) ended, or typed
  before that and didn't send it.
- **Never resend.** A prompt whose delivery is unknown is reported, not retried.
- **Honest status.** States come from real events; when Atem can't tell, it
  says `unknown`.

## Adapters

An adapter turns one agent's native signals into neutral inputs for the shared
chat state. It is the only agent-specific code.

```rust
trait AgentAdapter {
    /// Extra launch arguments and environment, given the agent's own args
    /// (Claude: --settings, --session-id). Errors leave chat unsupported.
    fn prepare_launch(&mut self, args: &[String], dir: &Path) -> Result<LaunchPlan>;
    /// Poll the agent's lifecycle source (Claude: hook event files).
    fn poll_events(&mut self) -> Vec<AgentEvent>;
    /// Poll the agent's session log from the saved position (Claude: transcript JSONL).
    fn poll_log(&mut self) -> Vec<LogItem>;
    /// What this agent supports right now (chat-v1 only once healthy).
    fn capabilities(&self) -> Capabilities;
}

enum AgentEvent {            // neutral lifecycle
    SessionStarted { session_id, log_path, source, same_log },  // source: startup|resume|clear|compact|"";
                                                                // same_log: the adapter keeps reading that log
    PromptSubmitted { text },
    ToolStarted, ToolFinished,
    WaitingForPermission { detail },
    TurnEnded,
}
enum LogItem {               // neutral content, already filtered
    UserMessage { id, turn_id, text, created_at },
    AssistantPart { message_id, part, turn_id, created_at, end_of_turn: Option<Outcome> },
    CommandEnded,            // a command of the agent's own that starts no turn ended
    UnknownCommand { name }, // the agent doesn't know it; for the worker only
    Queued { waits },        // one more waits in Claude's queue, or one left it; worker only
    Command { request_id, text, at },  // one sent from the chat ran; made by the worker
    Backfill(LogItem),       // already in a log switched to (resume): history only
    Problem { detail },      // unreadable line, format change
}
```

The shared session (below) owns status, the draft check, prompt submission
and acceptance (`PromptSubmitted` plus the matching `UserMessage`), request-id
records, history and the wire. Adding an agent means writing an adapter and
its tests; the wire and the clients don't change.

### Units

| Unit | Responsibility |
|---|---|
| `src/chat/adapter.rs` | `AgentAdapter`, `AgentEvent`, `LogItem`, `Capabilities`: the neutral interface |
| `src/chat/claude/hooks.rs` | Claude: builds the per-session directory and `settings.json`; reads, orders and deletes the event files; maps hook events to `AgentEvent` |
| `src/chat/claude/transcript.rs` | Claude: follows the transcript and turns entries into `LogItem`s (below) |
| `src/chat/session.rs` | Shared per-agent chat state: status, recent messages, the draft tracker, prompt submission and acceptance, request-id records; agent-neutral |
| `src/chat/wire.rs` | `agentChat` v1 messages to and from Astation: encoding, decoding, validation |
| `src/chat/files.rs` | A prompt's files: the lines the agent gets, and reading them back from its record ("Files") |
| `src/runtime/chat_files.rs` | The files on the disk: uploads, checks, limits, clean-up ("Files") |
| `src/chat/history.rs` | r8 history (shared by the runtime and the fixtures' fake runtime): conversations as ordered streams (`Conversations`), bounded pages with `history_end`, lookups, `next` tokens, coverage, and a turn's reply ids for `receipt.result` |
| `src/runtime/` (session-v1 descriptor; `agent_registry.rs` was removed) | Status from `session.rs` as the session's `activity`; chat-v1 advertised only when the agent's adapter reports it (v1: Claude with active hooks) |

All of it lives in the Atem process that owns the terminal; there is no new
daemon. Chat state belongs to the agent session, not to a browser connection:
Claude keeps running and Atem keeps reading the transcript whether or not any
chat page is open.

## Claude Code adapter (v1)

### Launch

`atem agent launch claude [args…]`:

1. Creates a private per-session directory, `$XDG_RUNTIME_DIR/atem/chat-<id>/`
   (or `~/.config/atem/run/chat-<id>/` without `XDG_RUNTIME_DIR`), mode 0700,
   holding:
   - `settings.json` (0600): hooks for `SessionStart`, `UserPromptSubmit`,
     `PreToolUse`, `PostToolUse`, `Notification`, `Stop`, `StopFailure`, each
     running the event-file command below, and the approval hook (`PermissionRequest`,
     plus a `PostToolUse` note) unless `[claude] approvals_hook = false`; and a
     permission rule that lets Claude read the session's own files without
     asking ("Files");
   - `events/` (0700): one file per hook event;
   - `pid` (0600): the Atem process id. The first chat an Atem process prepares
     removes `chat-*` directories under the same root whose `pid` names a
     process that no longer exists, or that have no `pid` file and are older
     than an hour (left by a crash or SIGKILL). Nothing else is touched and no
     symlink is followed.
2. Starts Claude in the shared terminal with `--settings <settings.json>` and,
   unless the user passed `--continue`/`--resume`, `--session-id <new uuid>`.
   With `--continue`/`--resume` the session id is taken from `SessionStart`.
3. Waits for `SessionStart` (fired by Claude at every start and resume, before
   any prompt; it carries `session_id` and `transcript_path`). None within 15 s
   → chat is withdrawn for this agent, with the reason shown in Atem's notices
   ("Claude hooks are not active: disabled, `--bare`, or an unsupported
   version"); the terminal keeps working. A late `SessionStart` (e.g. after
   Claude's workspace-trust question in a new directory) still enables chat.
4. The directory is removed when the agent process ends or Atem exits.

Nothing in the user's `~/.claude` settings changes. Hooks the user already has
keep running; Claude merges `--settings` with them.

### Hook events: one file each

Claude runs a hook as a shell command and passes the event JSON on stdin. Each
hook runs Atem's one hook script in its synchronous event mode:

```sh
ATEM_APPROVAL_DIR='<chat dir>' exec /bin/sh '<chat dir>/approval-hook.sh' event <Event> sync
```

It writes `events/ev-<seq>-<Event>.json` (the hook's `$$ $PPID` line, then
the JSON) under the session's counter lock, in sequence order, never
dropping one; a start marker (`start-<Event>.<pid>`) stays until the event
is published, so a hook that died is a lost event Atem detects. (It was a
one-line `mktemp`/`mv` writer read by file time until 2026-10-29.)

- One file per event, written then renamed, because hooks can run at the same
  time (parallel tool calls) and an event can be large (a `Write` event holds
  the whole file being written); a shared append-only file could interleave.
- Atem reads `events/*.json` ordered by modification time (nanosecond
  resolution on Linux and APFS), then name; handles each event and deletes
  the file. Files without `.json` are still being written and are skipped;
  leftovers older than a minute are removed.
- The command prints nothing and always exits 0, even when writing fails (for
  Claude, exit code 2 blocks the action and other failures are shown to the
  user), so it can never allow, deny or block
  anything, and it doesn't depend on Atem running or on the Atem binary's
  path: if Atem is gone, the file is simply never read and the directory is
  cleaned up with the session.
- No token, socket or helper process is needed: the private directory (0700)
  already limits who can write events to the user's own account.

### Reading the transcript

- Read from a saved byte offset, only up to the last complete line (a partial
  last line waits). If the file doesn't exist yet, wait for it. When
  `SessionStart` names a new transcript (`/clear`, resume), switch to it:
  - a `SessionStart` whose `transcript_path` file name isn't exactly
    `<session_id>.jsonl` (its own `session_id`) is ignored, with a notice;
  - the same path (compaction, or a resume of the session being read) keeps
    the reader;
  - before switching, the old transcript is read to its end (the switch waits
    one poll so those lines are handled normally first);
  - a resumed session's transcript (source not `startup`/`clear`) usually
    already holds that session's earlier turns: that content is **backfill**,
    added to history only (no `message` or `complete`, no status
    change), and open conversations get `error` "the conversation was
    switched; reopen the chat" and `close`, so clients reload history. Later
    lines are live.
- Order is file order. Each transcript entry is processed once, keyed by its
  entry `uuid` (bounded record of seen uuids per session).
- Entry kinds:
  - `user` entries with text → a `user` message (`role: "user"`), `turnId` =
    the entry's `promptId`; tool results (`tool_result`) are not shown.
    The entry of a skill or a command that starts a turn
    (`<command-message>…<command-name>/NAME</command-name>`) is the message
    `/NAME arguments`. A `!` command and its output are one message ("Shell
    commands" below).
  - `assistant` entries → parts of an `assistant` message. Claude writes one
    reply as several lines sharing `message.id` (one per content block); the
    chat `messageId` is that `message.id`, and each line is one **part** whose
    id is the entry `uuid`. Content blocks map to parts:
    - `text` → `{kind: "text", markdown}`;
    - `tool_use` → `{kind: "tool", name, summary}`: `summary` is a file path
      for file tools, the first line of the command for `Bash`, what is asked for
      an MCP tool ([agent-chat-api.md](agent-chat-api.md) §2.3), or empty. It is
      redacted, then cut at 120 characters;
    - `thinking` → not sent.
  - A `user` entry whose text (a string, or a text block) starts with
    `[Request interrupted by user` ends the current turn as `interrupted` and
    is not shown: Esc during a reply (`[Request interrupted by user]`, with
    `interruptedMessageId`) and deny/Esc at a permission prompt
    (`[Request interrupted by user for tool use]`).
  - `isSidechain` (subagent) and `isMeta` entries, attachments, snapshots and
    other bookkeeping types → skipped.
  - A line that doesn't parse, or an unknown type → skipped, with one notice.
  - Required fields missing in a way that suggests a format change → chat is
    withdrawn for this agent with the reason.

### Status (shared state machine, fed by the adapter)

The session derives status from neutral inputs; the Claude adapter supplies
them as follows:

| Claude source | Status |
|---|---|
| `UserPromptSubmit`, `PreToolUse` | `working`; at the hook of a prompt sent at the terminal, the draft mark is reset, but for text typed since the last Enter |
| `Notification` asking for permission | `waiting` (approve on the card or in the terminal) |
| `Stop`, or `StopFailure` in its place when an API error ended the turn | `ready` (and `complete`, below), unless read late (below) |
| transcript: a command's own output (`<local-command-stdout>` or `-stderr>`: `/model` and others that start no turn, written once their dialog closed) | unchanged; the draft mark is reset, but for text typed since the last Enter |
| `SessionStart` `startup`/`clear`, or a different transcript | `ready`; the draft mark is reset, but for text typed and not sent |
| `SessionStart` `compact`/`resume` on the transcript being read (or any `SessionStart` on it while a turn is in progress) | unchanged: the turn, a prompt waiting for acceptance and the draft mark stay |
| transcript: assistant entry with `stop_reason: "end_turn"`, or the interrupt marker after Esc | `ready` (and `complete`, outcome `interrupted` for an interrupt), even if `Stop` was missed; not while the next prompt's hook waits for its entry (below) |
| agent process exits | `unknown`; the generation is retired |
| no `SessionStart`, or chat withdrawn | `unknown`, capability removed |

Every status carries `since` (time of the event that set it). Every 15 s Atem
re-sends the current state with its original `since`; it never invents a new
state. A long `working` stays `working` and `since` shows how long.
The session-v1 descriptor's `activity` (and `STATUS` in `atem agent list`)
uses the same state (`ready`, `working`, `waiting`, `unknown`). The list says
`unsent input` for a ready agent whose terminal holds a draft: messages wait
until it is sent or cleared.

The descriptor's `last_message` (feature `session.last_message`, session-v1
§4) comes from the same retained history, per viewer: the newest message
with text, or of files alone (then their names), the attachment's history shows
(a message of tool use only and an approval card, pending or final, never count;
agreed with Astation, #120 7689564172), a prompt's own framing lines and the notes
that Claude Code adds in tags of its own left out (the history keeps those: the
apps show them as a short line), an echoed tag masked without `control` and its credentials redacted, as one line
of at most 160 Unicode
scalar values cut back to a whole character, bidirectional controls left
out (`chat/preview.rs`). Markdown is read from the first 4,096 scalars only
(after the whole text is redacted and masked), in linear time, so a hostile
message never stalls the runtime's pass. Only an attachment whose scope
covers the session is sent an update. The
history's version (`ChatSession::history_version`) changes with every
message added, grown by a whole part, changed or evicted, and only then is
it computed again, so it never moves per token or on a status change; a
message without text leaves the value as it was, so no update goes out.

`complete` means **Claude's execution turn has ended** (by `Stop`,
`end_turn` or an interrupt). It does not promise that no more transcript
content will arrive: a late entry for the same `turnId` may still come as
`message` after `complete`, and clients must accept it. On `Stop`,
Atem reads the transcript to its end and sends what it found before
`complete`.

A `Stop` can be read late. The transcript's `end_turn` makes the session ready
before that turn's `Stop` hook is read, so the next prompt may go in first.
A `Stop` recorded before the current, still open turn began is an earlier
turn's: it ends nothing of the current turn, neither `complete` nor `ready`. The
`Stop` (by its event file's time) is weighed against two starts: the event file
of the prompt hook the turn's entry answered (below), and the entry's own time.
It is an earlier turn's when surely before either. A turn's own `Stop` comes
after its prompt's hook ran and after its prompt was submitted, so it is before
neither, however early the agent stamps the entry. Either start can be the
later one. An entry stamped at its prompt's submission reads before its hook.
The hook an entry answered may be an older equal prompt's whose own entry never
came (Esc during the hook check, then the same text again), since entries
answer the oldest waiting hook of their prompt. On a filesystem that keeps
whole seconds (a time counts to the end of its second), a `Stop` in the same
second as a start is stale only while the previous turn's own `Stop` is still
owed (its transcript end was read, its hook not); otherwise it is the current
turn's own, which is never dropped. When neither start is known (no hook, its
entry no longer retained or with no time), a `Stop` applies as before. The owed
mark and the hook's time go with the worker's chat snapshot (and a catch-up
after dropped items), so a broker that adopts the worker after a restart
decides as the worker does. This rule, like #126's hold, relies on a prompt's
hook running when the prompt goes in, after the previous turn's `Stop`, or on
its entry being stamped after that `Stop`. A hook run while the prompt is only
queued during the previous turn, with its entry stamped then too, would defeat
both.

Claude runs the `UserPromptSubmit` hook before it writes the prompt's
transcript entry, so a pass can read the next prompt's hook and not yet its
entry: no turn start is known, but the prompt went in. Atem keeps such hooks in
a queue, oldest first, until their entries are read. Claude writes entries in
prompt order, so an entry answers the oldest waiting hook it pairs with: the
hook naming its turn (only Codex's hooks name one), else the hook with the same
prompt (compared as acceptance compares it, whitespace-blind). Every older
waiting hook goes with it: their entries came, or never will. The times never
decide a pairing: Claude may stamp an entry when its prompt was submitted,
before the hook ran (the chat tests' fake agent does). So:

- A queued prompt equal to the running turn's (`continue` twice) waits as a new
  prompt's hook, since turn 1's entry already answered turn 1's hook.
- An older entry with the same prompt, read late in the hook's pass, answers
  the older hook, not the newer one.
- A turn ends `ready` at its transcript end, without waiting for its `Stop`,
  however its entries are stamped, and even when it ends within its hook's
  second on a filesystem keeping whole seconds.

An entry that pairs with no waiting hook ends every wait if it was recorded
surely after the newest hook: its prompt was submitted after that hook ran, so
every waiting hook's entry came or never will (its own text was recorded
otherwise than the hook gave it). An entry stamped early can only miss this,
leaving the hooks waiting. Else it is kept as possibly ahead of its own hook,
which, read before the turn ends, then waits for nothing.

While a hook waits, no turn end recorded before the newest one (or in its
second, on a filesystem keeping whole seconds) makes the session `ready`. A
`Stop` that finds no open turn is the previous turn's, read late: it ends
nothing. One that ends the open turn, or a transcript end, is that turn's own:
it still sends `complete` (its receipt completes as before), but the session
stays `working` for the new turn. A turn end recorded surely after the newest
hook applies as before.

Where times are compared, and why an entry stamped at its prompt's submission,
before its hook, can't fool them:

- **A turn end against the newest waiting hook.** The end is a `Stop` (an event
  file's time) or a transcript end (when the reply ended, after its hook). A
  stamp only the user entry carries never takes part. An agent that stamps the
  transcript end early too (the chat tests' fake stamps a whole turn at the
  prompt's submission) only makes it held more, toward `working`, and only
  while its own hook still waits. The turn's `Stop` then releases it; an
  interrupted turn has no `Stop`, so it is released by the next entry.
- **A `Stop` against the open turn's starts: the hook its entry answered (an
  event file), and the entry's time.** It is stale only if surely before
  either. A turn's own `Stop` comes after its prompt's hook ran and after its
  prompt was submitted, so an entry stamped at submission still reads before
  its own turn's `Stop`, and no genuine end is dropped. The entry's term guards
  against a paired hook that is an older equal prompt's.
- **An unpaired entry surely after the newest waiting hook.** Stamping it early
  only fails toward waiting.
- **A chat prompt's hook and entry against its paste** (acceptance). A prompt
  is submitted, and stamped, after it was pasted.

The waiting hooks, an entry ahead and the count of dropped hooks go with the
worker's chat snapshot and a catch-up, like the owed mark, so an adopting
broker decides as the worker does. Each prompt is carried as a digest, not as
text: the SHA-256 of its text with whitespace runs squashed, which is what the
matching compares. For a very long prompt (over 128 KiB, or one whose escaping
takes its item over the worker's 192 KiB bound) the broker sees a cut copy,
whose digest may not match its hook's. That hook then waits, failing toward
`working`, until a later entry recorded surely after it, or the next prompt's
entry, ends the wait.

At most 8 hooks wait (a carried queue is bound the same way when a broker
restores or catches up). Past that the oldest goes, counted; the newest, which
decides what a turn end may do, always stays. While a dropped hook's entry may
still come, an entry pairing the newest hook may be that one, so the newest
keeps its wait (failing toward `working`, for that turn). This happens at most
as many times as hooks were dropped (at most 8), and a turn's own end, surely
after its own hook, is `ready` all the same (within the hook's second, on a
filesystem keeping whole seconds, it waits for the next prompt's entry). In practice the queue holds one or two
hooks (prompts queued in the terminal); a run of commands whose entries the
reader skips (below) is what fills it.

An entry lost on its way to the broker (its backlog's bound) leaves its hook
waiting there. That holds only ends not surely after the hook, and lasts until
the catch-up that the gap triggers (the worker's queue replaces the broker's),
or until the next prompt's entry ends every older wait. The worker reads every
entry.

Codex has no hook turn end (its `Stop` only wakes the rollout reader), so the
`Stop` rules are Claude's. The waiting hook holds a Codex rollout's turn end the
same way, its entry told by the turn its hook names (Codex writes the new turn's
`task_started` before the prompt's hook, so that pass ends `working` either
way; it no longer shows `ready` within it).

Known limits, each failing closed (`working`, so no prompt goes in):

- A prompt whose entry never comes: a hook of the user's blocked it (a
  `UserPromptSubmit` hook's exit 2, or a hook's `onFailure: "block"`), or Esc
  was pressed while hooks still checked it. Its turn never runs, so the
  `working` its hook set lasts until a later turn ends (typed in the
  terminal), a `/clear` or the agent's exit. This was already so before #126,
  except that the previous turn's `Stop` or transcript end, read in that
  hook's own pass, made the session `ready` by accident; neither does now.
- A prompt whose entry Atem reads with another text (its words differ from the
  hook's) pairs only by time, and an early stamp keeps it from pairing at all.
  Its hook then waits until the next prompt's entry, holding only the ends not
  surely after it: its own turn's end within the hook's second (a filesystem
  keeping whole seconds), or, if the entry was stamped early, an end the agent
  stamped with the prompt's own time.

### Sending a prompt from chat

A prompt without `deliver` is refused with an `error` (nothing is typed) unless
all hold; a chat message waits for 4 and 5 ("Messages that wait"):

1. `generation` and `agentId` match the running agent process;
2. `requestId` is new **for this agent session** (not only this conversation);
   a repeated `requestId` is never executed again: Atem answers with what it
   already knows (`accepted`, `complete`, or the earlier error);
3. text is at most 32 768 UTF-8 bytes, isn't blank unless files come with it,
   and contains only printable characters,
   `\n` and `\t` (anything else, including ESC, is refused, not stripped: an
   embedded paste-end marker could otherwise inject keystrokes), and its first
   character that isn't blank is not `!`, which runs a shell command without a
   permission prompt (`#` is allowed): such a one goes the way of "A `!` command
   from the chat". One with `/` is a command ("Commands of the agent's own"); in a
   message of another agent, a task or host work both are refused ("commands and
   shell mode are not available from chat");
4. status is `ready` and no other prompt is waiting for acceptance;
5. **the terminal's input holds no draft**: nobody typed since the agent took a
   prompt sent at the terminal (its hook), or since the last turn or command of
   Claude's own (`/model`) ended, and what was typed before was sent (local or
   Astation terminal input both count). So a message goes during a turn that
   was started at the terminal. Atem reads the keys, not the input itself: the
   worker (`src/runtime/typed.rs`) follows the text typed until an Enter sends
   it. Keys that go to a dialog or a question during a turn are none of it,
   once an Enter or a lone digit answered it. An earlier prompt recalled with Up
   isn't noticed; a text set aside with Ctrl+S is ("Send Anyway"). Letters typed
   into a command's dialog and not followed by an Enter count. Text that Backspace
   or Ctrl+U surely deleted whole is no draft any more, and a Ctrl+C right after
   typing, between turns, ends any. And whatever the keys say, an input box that
   is seen empty holds none: unchanged for 0.1 s, and drawn at least once since the
   last key, which is 1 s ago or more. A key that types no text may draw nothing,
   and counts for 5 s then; after text it has to be drawn, since an agent that hangs
   still shows the box from before. Esc, the keys that scroll or only change what is shown, and
   the mouse never count. But at an Esc or a Ctrl+C before the answer's first
   word Claude puts the prompt back into its input and records nothing: that is
   a draft, until it is sent or a Ctrl+C clears it. The app's own
   interrupt doesn't count as one, since a phone couldn't clear it. Before the
   session starts, an Enter or a digit answers what the agent asks first, such
   as whether to trust the folder: up to it nothing counts, unless text was
   typed;
6. no Astation viewer holds terminal control.

Then Atem writes the text as one bracketed paste followed by Enter, and
records the request. It is `accepted` when **both** the `UserPromptSubmit`
hook and the matching `user` entry in the transcript have arrived with the
same text (compared without leading and trailing whitespace). Claude Code
records a paste of several lines between tags of its own (2.1.358:
`<pasted_content id="9957">` and `</pasted_content id="9957">`), and puts a
backslash after the `<` of such a tag in the paste itself: Atem takes both
off as it reads the hook and the transcript (`without_paste_tags`), so
acceptance and the chat both see the text as sent. It also reads a backslash
right before the Enter as a new line and sends nothing, so for Claude the worker
puts a blank after a text that ends in one, which the chat doesn't show
(`user_message`). No acceptance within 10 s
→ `error {requestId, "delivery unknown; check the terminal"}`; it is never
resent.

Prompts typed in the terminal arrive the same way and appear as user
messages with `origin: "local"`.

### Files

A device uploads files and then sends the prompt that names them (wire and
bounds: [session-v1 §6](protocol/atem-session-v1.md#files)). The host's side:

- **Store** (`src/runtime/chat_files.rs`): a file stands at
  `<profile>/runtime/files/<session>/<file_id>/<name>`, outside the workspace;
  directories 0700, files 0600. Its record stands beside its directory
  (`<file_id>.json`: what `file_open` named, who uploads it, whether it is
  ready, when an accepted prompt last named it). There is no database: `received`
  is the file's length, so an upload goes on after a restart. Once the last byte
  is there, a thread syncs the file and compares its digest; the answer waits for
  it. Other bytes than the ones named are dropped. Records aren't synced: one
  lost with the power costs the file, as a directory without a record goes at
  the next start.
- **A ready file is the agent's too**: it may edit it in place, or put more
  beside it. The host only looks whether it is there; one that isn't can't be
  named, and `file_open` refuses its id (`request_id_reused`) until it is back:
  the host puts nothing in the place of a message's file.
- **Limits**: 5 GB of files per host, counted as announced (a small file as
  96 KiB, so their number is bounded), and an upload never leaves less than 5 GB
  free on the disk. Once a minute the files whose time is over go, with what
  stands beside them: 7 days after the prompt that last named them was given to
  the agent, never while it waits; 24 h after the first `file_open` when none
  did.
- **The agent** gets the sender's text, an empty line and one line per file:

  ```text
  Files from the sender, saved on this machine:
  /home/me/.config/atem/runtime/files/ses-…/<file_id>/report.pdf (123456 bytes, application/pdf)
  ```

  Size and type stand after the path for the agent, and because Claude Code
  reads a pasted line that ends as an image's path does as an attached image,
  which would change the prompt's text. The 32,768 bytes are the sender's text's
  alone.
- **Another device reads one** (`file_get`): `ChatFiles` finds it by its id, in
  the messages of the session asked about or else of any, as a continued
  conversation shows its older session's files. A thread compares the file with
  its digest; the result stands while the disk says the same of the file (device,
  inode, size, both times), which is looked at before and after each read of a
  piece; on a disk that keeps its times in whole seconds, only the device's own
  comparison finds a second write in the same one. The bytes go through the
  runtime's pass, a piece a request. At most 2 pieces a device wait for a check,
  and nothing else is kept for the reader. A third one, a file written to during
  its check, and a channel that has more than 512 KB waiting (terminal frames
  wait then, too) are `busy`. A message's `digest` is read from the file's record
  as the message is sent.
- **Reading them without an approval**: Claude's settings for the session allow
  `Read` in the session's own folder of files, from the launch on (a session
  started by an older Atem asks, and so does one whose profile's path holds a
  pattern's sign such as `*` or `(`). The paths the agent gets hold no links, as
  the rule doesn't. Codex reads outside its workspace without asking in its usual
  sandbox.
- **The chat's history** is the agent's own record of the prompt, so Atem takes
  these lines off as it reads it (`src/chat/files.rs`), live, after a reload and
  after a restart alike: the first line, whole, with the lines after it that have
  the form of a file of such a folder, wherever they stand (Claude folds messages
  it took while it worked into one record). The message gets `files`; the
  path is never sent. The terminal shows the prompt as the agent got it.

### A message written during a turn (a chat message, and input typed meanwhile)

A chat message (`deliver: "queue"`) that nothing makes wait goes to a ready
agent as any prompt. While the agent works (or a prompt waits for acceptance)
its text is written at once as one bracketed paste plus Enter
(`ChatSession::submit_message`, `Submitted::Busy`), and its receipt completes
once written (`delivered while busy`).

What the real CLIs do with input written during a turn (captured
2026-12-14, `tests/mid_turn_capture.rs`), and how the adapters classify it
so it neither starts nor ends a turn by mistake:

- **Claude Code 2.1.302 queues it.** Its `UserPromptSubmit` hook fires at
  once (+0.2 s), its `prompt_id` the running turn's, and the transcript
  records `queue-operation enqueue`.
  - *During a tool*, Claude takes it at the next tool boundary, inside the
    running turn: an `attachment` record of type `queued_command`
    (`commandMode: "prompt"`, its `prompt`, stamped at the enqueue) and a
    `queue-operation remove` (`absorbed_mid_turn`); no user entry. The
    transcript reader turns `queued_command` into a user message of the
    reader's current turn. One turn, one `Stop`; the reply answers both.
  - *During text*, it waits for the turn's end, then is a user entry of its
    own (`promptSource: "queued"`, a new `promptId`, no hook of its own):
    a new turn.
- **Codex CLI 0.173 steers it.** Its `UserPromptSubmit` hook names the
  running turn, and the rollout records a user message
  (`item_completed UserMessage`) in that turn. One `task_complete`, one
  `Stop`.

`ChatSession` rules:

- A user entry naming the current open turn is a message **in that turn**
  (Codex's steer, Claude's `queued_command`): it starts no turn, the turn's
  own prompt stays the one its end completes, and the waiting hook it
  answers goes (`mid_turn_entry`). A prompt this runtime pasted (or an
  expired link's) whose entry lands there completes with that turn: the
  turn's request when it has none, else a rider `complete` ends with the
  same outcome. An entry naming the turn that just ended (a log lagging
  the hooks) is placed in that turn. An entry that starts a turn on a
  prompt the agent took (it pairs a waiting hook, a pasted prompt or a
  message: Claude runs input it queued during its text with no hook of
  its own) sets `working`; one pairing none (a transcript turn no hook
  announced) changes no status.
- A turn can be over with no end recorded: Esc before Claude's first word
  drops the prompt (it is back in the input box) and writes nothing. So a
  turn that begins while the last one is open ends that one as interrupted
  (`begin_turn`), also when a reload shows the worker in another turn
  (`catch_up`), and so does another conversation (`/clear`, a start on
  another log).
- A message written during a turn is a **delivered mark** (`DeliveredMark`: its
  request, its text's digest, when it was written), never a waiting prompt hook:
  its hook and its entry pair with it by text and time (an entry recorded
  before the write isn't its, and one whose time is unknown pairs with
  none), wherever the entry lands, before a pending prompt's check unless
  the text is that prompt's (so a message's late hook never closes a
  prompt's own pairing). An entry whose text is several marks' texts
  joined by newlines (Claude's queue joining them: Atem's reading of the
  binary, not captured) pairs all of them, one message each. The worker's
  paste carries the request id, so an adopted worker's marks name it. Its message
  is the user's, `origin: "remote"` with the submit's `requestId`: in the
  running turn (Codex; Claude during a tool), or a turn of its own
  (Claude during text), which is then the message's turn (its replies
  carry its `requestId`) and sets the status `working`.
- A turn that ends while a message the agent took (its hook read) has no
  entry yet keeps the session `working` (`delivery_hold`: Claude makes the
  queued input the next turn's prompt at once), at most 10 s
  (`delivery_tick`); a message whose hook never came is forgotten 10 s
  after its write. The worker keeps the same marks (the broker's
  `paste_mid_turn`, `delivered_write`), so its activity agrees.
- Input typed in the terminal during a turn shows as `origin: "local"` by
  the same placement (in the turn, or a turn of its own); Claude's early
  hook for it pairs with its `queued_command` or its later entry and never
  waits on.

### Messages that wait

The wire is [session-v1 §J](protocol/atem-session-v1.md): a chat message goes to
the agent at once, or waits on the host until it can go.

**Whether it can** is decided in one place, `wait_reason`
(`src/runtime/waiting_bridge.rs`), from what the agent does: `task`, `menu`,
`approval`, `question`, `agent`, `typing`, the first that holds. The bridge tells
the session host at every change (`SessionHost::set_wait_reason`). What is never
kept is refused `busy` for some of them, each with its text
(`WaitReason::refusal`): a command during a `task`, an `approval`, a `question`
and a `menu`; a prompt without `deliver` and a `model` switch only while a menu
is open or a question shows with the agent ready (`WaitReason::ReadyQuestion`); an
answer to a question Codex doesn't wait for as a command, but not during a `task`,
and while `typing` too (`WaitReason::refuses_an_answer`).
Host work and other agents' messages wait for them too, and while any chat
message waits. Only a rollback task goes before the messages.

- `task` holds while the task prompt's terminal pause does (durable across a
  restart, `Pause::delivers` for the turns that are no task's): the turn's last
  answer is the task's result. It holds too, after all the others, while a
  rollback task is next on the session (`Waiting::rollbacks`): also one that waits
  for the host, not one whose sender is on hold, and none while another device has
  control (`rollback_next`).
- `question` is what an Enter would answer: Claude's
  `AskUserQuestion`/`ExitPlanMode` from its PreToolUse to its end, while its card
  waits, or its selector on the screen (`chat::claude::question_on_screen`);
  Codex's `request_user_input`, from its hook to its end ("Codex's questions
  and plans" below) and by its view on the screen; Codex 0.173's permissions and
  network-access requests and its prompt to send input to a terminal
  (`chat::codex::question_on_screen`), which show only during a turn and count only
  then; and what shows while Codex reads `ready`, and always counts
  (`chat::codex::ready_question_on_screen`): its "Implement this plan?" and
  rate-limit prompts, each pattern needing all of its strings ("Yes, implement this
  plan" and "stay in Plan mode"; "Approaching rate limits", "Switch to another model
  now" and "Keep current model"), and a question it doesn't wait for, opened in the
  terminal. The strings of the rate limits, permissions, network access and input to
  a terminal are from Codex's binary, not a captured screen, and its hooks and
  rollout don't record these prompts.
- `agent` also while a command, a `model` switch or a menu's Escape is on its way
  to the terminal.

**The worker has the last word** (`prompts_held`): it holds prompts at the PTY
write boundary while an approval, a question or a menu is there
(`PtyInput::hold_prompts`; a question of a running turn only what is written
into a turn, `PtyInput::hold_mid_turn`). One it holds is not written: its receipt
is `rejected`, and the sender has the text.

**The messages** are the accepted requests of the session host's journal
(`queue` in their record), in order (`SessionHost::kept`); nothing else stores
them, so they outlive the runtime. The next one goes when the write of the one
before is reported (`SessionHost::written`). Before each, its sender's right and
the agent's process are checked again: an own device by the device list, also
when it isn't connected. Its files are named again then, and stay until 7 days
after.

**The open chats** hear of them from the bridge: `status.waiting` when the number
or the reason changes; one `waiting` per message, after `opened` only as far as
the channel has room, the rest as it drains; `waiting_gone`; the answers of
`cancel`. Atem's own window shows `2 waiting` in its status row.

Known limits, pending a capture: Esc in Claude's terminal with a message queued,
and a long multi-line one coming back as a paste placeholder.

### Send Anyway

A text that somebody typed in the terminal and didn't send makes messages wait
(`typing`). `send_anyway` sets it aside, lets the messages that wait go, and puts
it back (session-v1 §J). The worker does it (`src/runtime/worker_aside.rs`),
since it alone sees the input box; the text never leaves it.

- **Offered** (`prompts_held`'s `aside`, `status.waiting.anyway`) while the box
  is on the screen with text in it, and Claude Code holds no draft that was set
  aside before: another replaces it, and it would be lost. The worker reads the
  box cell by cell (`worker_aside::look`): the hint an empty box shows is no text,
  and text behind the cursor may be one, so it isn't offered then. A worker of an
  older build never offers it.
- **A draft set aside** in Claude Code, by Send Anyway or by the person's own
  Ctrl+S: the row above the box says `draft stashed`, at the right. The worker
  remembers such a draft, from the Ctrl+S on, until it sees that row without the
  words, and offers nothing while it does. The row can't be seen under a list (of
  commands, of files), which stands on the box: it is taken for one when it is
  indented by 1 to 7 columns, but for a `⎿` (a tip, `Interrupted`); with a
  command (`/`) or a word with `@` in the box only a blank row tells, as the
  second row of an entry stands further to the right. Nor in a terminal narrower
  than 52 columns, where the longest notice doesn't fit, or when the row ends in
  `…`: Send Anyway isn't offered there.
- **While a draft is set aside** and the box is empty, a message goes as always,
  and so do a command and a task. Claude Code brings the draft back by itself after
  the next Enter, whoever sends it, but for a `!` or `/` line. So that Enter counts
  as text typed, at the runtime with the write (`BesideADraft`), and nothing else is
  written until the agent has drawn since and the box is seen: with the draft, which
  is typed text again (`typing`), or empty for 3 s, since Claude Code takes up to 2 s
  to bring it back. A command is never kept, so it is refused meanwhile.
- **The keys** (measured with Claude Code 2.1.358 and codex-cli 0.180.0): Ctrl+S
  in Claude Code; Ctrl+C in Codex, which would quit or stop the turn on an empty
  box. Each is pressed only for the text the box shows in the same step, and
  0.3 s after the last key typed at the terminal.
- **The messages** go one by one, as every message does: the worker says when the
  box is empty (`aside` `next`), the bridge gives the next one or says that none
  goes (`no_message`), and only that is written. A message that comes too late,
  as after a Stop, is refused: the text may be back in the box. A box that isn't
  empty after 2 s gets none. Claude Code puts the text
  back by itself after a message, so it is set aside again before the next.
- **Back**: Claude Code has done it, or for a `!` or `/` line does it at one
  Ctrl+S on the empty box. In Codex the text is in the history: Up, once for each
  message sent and once more, until the box shows what it showed before. What Up
  brought instead is emptied again. The text is a draft then as before; when it
  isn't back and the box is empty, nothing is.
- **Keys typed meanwhile** wait in the worker. They go in as they were typed once
  the text is back in the box. If it isn't, or a dialog, a question or a menu is up
  then, only their text does, a paste as one, when the box is there again: an
  Enter among them would send it alone or answer the dialog, and a Ctrl+C would
  reach an empty box. What is typed after that goes to the agent as always.
- **The time**: after 4 s no other message goes, and bringing the text back takes
  5 s at most. A dialog, a question or a menu ends it at once; so does a Stop from
  an app (an Esc), which waits for nothing: the text may stay set aside then.
- Known limits: a text taller than the
  box, with the cursor inside it, may show other lines when it is back: the answer
  is `set_aside` then though it is there (in Codex it is emptied again and stays in
  the history), and of the keys typed meanwhile only the text goes in.

### Commands of the agent's own

A device's prompt that starts with `/` ([agent-chat-api.md](agent-chat-api.md)
§3.7). It is typed at once or refused, never kept: refused where a message
would wait, and while any does, pasted under the same holds and fences. `/model NAME` goes as the `model` switch.

**What became of it** the worker finds out (`src/runtime/worker_command.rs`); it
answers the write only then, after at most 2 s. The command ran as soon as the
hooks or the log show its turn, another conversation or its output, or a menu
opened. A message that comes before that waits in the worker, and is refused when
somebody typed at the terminal meanwhile, which it would be joined to. The
command is unknown when Claude's log says so (`Unknown command: /NAME`), or
when the input box still holds it after the 2 s, as Codex leaves it; then Ctrl+E
and Ctrl+U empty the box (Codex puts the cursor at its start). While the box
holds it, nothing is decided before the 2 s are over. Otherwise it ran, or waits
in Claude's queue. A command that ran is a user message made by the
worker (`LogItem::Command`), before what the agent does for it; the turn it
starts pairs with it by its text, as a message's does, and gets no second
message. Prompts, messages and `model` switches that arrive meanwhile wait in
the worker, in their order.

**A menu** is open while the agent's input box isn't on the screen after a
command from the chat, and no approval or question holds prompts. No list of
menus' words: only the box is recognized (`input_box` in `src/chat/claude` and
`src/chat/codex`; captured 2026-12-30 with Claude Code 2.1.357 and codex-cli
0.180.0). Claude's stands at the left edge, with only indented lines below it: a
box that a tool's output or the view of the conversation shows is none. Codex
marks a menu's choice as it marks its box: there a menu's footer
below it tells the two apart, and an unknown footer is taken for the box's. The
worker then holds every prompt and `model` switch at the terminal
(`PtyInput::hold_prompts`) and says so with `prompts_held`'s `menu` flag, which
the broker shows as `status.menu` and refuses with. It ends when the box is
back, whoever closed the menu, and can't last for good:

- an agent whose box was never seen (a new version that draws it another way)
  has no menu;
- a command that started a turn opened none, and once the box stood for 2 s with
  nothing in Claude's queue (its `queue-operation` records), a box that goes is
  no menu either, until the next command: what a person opens then at the
  terminal is their own, and an `interrupt` stops the turn;
- the box gone for less than 150 ms may be half a frame;
- a close that fails ends the menu and forgets the box until it is seen again.

Keys typed at the terminal while a menu is open go into it: once the box is back
they are no draft.

**Closing it** (`close_menu`): one Escape; the next one a second later, and only
when the agent drew something since and the box isn't back, since two on an empty
box open Claude's rewind menu and one stops a turn. At most eight, and 9 s; an
agent that draws nothing for 3 s after an Escape isn't sent another.

A worker of an older build doesn't follow commands (`hello`'s `commands`): the
broker refuses them, nothing typed. Known limits: a command that Codex turns
into a prompt of its own (`/init`) shows that prompt as well; one executing
across a broker restart is `outcome_unknown`.

### A `!` command from the chat

What a client sees is in [agent-chat-api.md](agent-chat-api.md) §3.8, the
message, the statement and the refusals in
[session-v1](protocol/atem-session-v1.md) R9.19.

**One way in** (`src/session_protocol/chat_command.rs`). The r9 host takes a
prompt that is a `!` command, or that carries a statement, out of a session's
other messages and judges it at the committed device list. The runtime
(`HostBridge::chat_command`, `src/runtime/command_pass.rs`) adds the switch, the
used ids, which it keeps with those of the CMD tab, the age, and whether the
agent takes one now. `SessionHost::receive_command` lets in this one message;
the lease and the journal follow as for any prompt. A submit that comes to the
session host in another way is refused, and so is the text of a task, of another
agent's message and of a message that would wait (`clean_prompt`); those that the
runtime writes itself start with Atem's own line in any case. One that was
accepted and not typed when Atem stopped is `rejected` at the restart, never
typed.

**The rule**: what was signed as a command never reaches an agent as a message, a
message never reaches one as a command, and what is told as sent did run.

**Typing** (`src/runtime/worker_shell.rs`, `Typing`). The worker looks once more:
the agent is ready, nobody typed, no draft is set aside (Ctrl+S; the runtime looks
at that too), and the input box is on the screen and empty.
Then the `!` goes alone, as a key. Both agents fold a long paste (Codex one of more
than 1,000 characters) into a placeholder, and a `!` in it turns no shell mode on:
Codex would take the whole for a message. Once the box shows shell mode with
nothing in it, and no dialog, question or menu is there, the rest goes as a paste
with its Enter, in one write, under the fences of the first (`input_epoch`,
`not_after`). It is as it was signed; only for Claude a rest that starts with `!`
gets a blank before it, which is nothing to a shell, since Claude may take a pasted
`!` for its sign too. Any key at the terminal from the `!` on ends it, but the mouse
and the window's focus, and so does a runtime that goes. Then, and when shell mode
isn't there within 3 s, the rest is never typed. Messages wait from the `!` on.

Claude reads a `\` before the Enter as a line that goes on, so for Claude a command
that ends in one is `rejected` before anything is typed. Codex takes it. And Claude
makes four blanks of a tab in what is pasted, also at its terminal: there the shell
gets those. Codex keeps a tab.

**What became of it.** The agent's record comes first: Codex's `task_started`
whose `turn_trigger` isn't `user` and Claude's entry say that it ran, a message of
the person with the command's text that it didn't. Without one the input box tells,
once the agent has drawn since: it ran when the box is empty and Claude says that it
works, or empty after the 2 s of a `/` command. It ran also when Claude says that it
works and a text stands there without shell mode: somebody typed that right behind
the command. Anything else in the box then didn't run, whatever it looks like. When
the agent ends before it is known, nothing says that it ran: `outcome_unknown`. For
one that ran the message is made (`LogItem::Command`), the state is `working`, and
the agent's record joins this message, by the text.

**One that wasn't taken** leaves nothing in the box while the app believes that it
runs. The worker takes out whatever stands there in shell mode, folded, changed or
with one more line: Ctrl+U and Backspace in turn, since each of them does nothing
where the other is needed, until shell mode is off, for 3 s at most; the time in
which a dialog covers the box doesn't count. Into a box that shows nothing goes one
Backspace: the agent may not have read the `!` yet. Only then the receipt is
`rejected`. It does so only if nothing else was in the box and nobody pressed a key
since; otherwise the text stays, and the terminal has unsent input.

**Its end.** Codex records the begin and the end of each command. Claude records
one only when it is over, and one that was stopped not at all, so for Claude the
worker follows the screen (`worker_shell.rs`, `Run`): the line under the input box
says `esc to interrupt` while the command runs, and how long it has run
is drawn anew every second. What ends the state `working`:

| What happened | Claude Code | Codex |
|---|---|---|
| The command ended | the end of Claude's answer, as for any turn. When it doesn't answer (its setting `respondToBashCommands`): the record is there, the line is gone and nothing was drawn for 2 s | `task_complete` |
| Stop from an app | the line is gone, and 0.3 s after the Escape the text is back in the box, or 1 s after it no text is: `interrupted` | `turn_aborted`: `interrupted` |
| Escape at the terminal | the same | the same |
| It ended another way and nothing was recorded (Ctrl+C at the terminal) | the line is gone and nothing was drawn for 5 s: `interrupted` | no record that it began, and nothing was drawn for 5 s: `interrupted` |
| The agent ended | the end of the session | the same |
| The runtime restarted | nothing: the worker goes on, and the next runtime takes the message, its request and the state from it | the same |

While the line is there the state stays `working`, however long it takes. An
Escape after which the line is still there 2 s later ended nothing. A record that
comes after such an end is a message of its own, without a `requestId`.

**The text that came back.** After an Escape Claude puts the command back into its
box, in shell mode, where the next message would join it and run. After an app's
Stop the worker takes it out before it says that the turn is over, as one that
wasn't taken, if nobody typed since the Stop. What was typed or sent since the
command may be back in the box with it: then it takes out only what is exactly
this command. In every other case the text stays, and the terminal has unsent
input. From an Escape until the box is known, messages wait in the worker, also
when the Stop came before the worker saw the command run. A command that somebody
typed at the terminal the worker doesn't follow, so after every Escape or Ctrl+C
there messages and commands for Claude wait until the box is in shell mode, or for
1 s.

**What is sent while it runs.** Both agents would only keep a message in their own
queue, and a Stop puts that back into the box, where nobody can clear it from a
phone. (Codex takes a message into a turn of its model, not into a command.) So
until the output is recorded, a message waits on the host (`wait_reason`, reason
`agent`) and a `/` command is refused. After a Stop the message goes by itself. The
host knows this of a command from the chat; one typed at the terminal it doesn't
see before it is over, and messages go to the agent then.

**A box in shell mode takes no message**, whoever left it so, also a command that
somebody typed and stopped at the terminal: a message, a `/` command, a task or a
`model` switch is refused with `the terminal has unsent input; …`, nothing typed.
The worker tells the chat (`LogItem::LeftInInput`), so what waits on the host goes
on by itself once the box is empty.

The logs carry the ids and the outcome of a command, never its text or output.

### Shell commands

A `!` command that the agent ran in its own shell is a person's message with
`command: true` and the text `!…`. What it printed joins that message as the
part `output`, so the message goes out again whole. Both come from the agent's
own record, also for older messages, so a page and a restarted runtime have the
same. Neither agent records one before it is over.

- **Claude Code** records a `user` entry `<bash-input>…</bash-input>` and then one
  `<bash-stdout>…</bash-stdout><bash-stderr>…</bash-stderr>` (captured with
  2.1.358; its program also knows `<bash-stderr>…</bash-stderr>` alone, and a
  `<bash-exit-code>` at the end). It answers in the command's turn. The entry
  must be such a tag from start to end, and an output must be the next entry
  with text after a command: any other text with such tags is a message like all
  others. So is an entry with an `origin` or a `promptSource`, which a message
  has, typed or sent, and a command never: somebody wrote
  `<bash-input>ls</bash-input>`. The command stands there as it was typed. In
  the output Claude writes `<`, `>` and `&` as entities, always and once, and
  the reader undoes that. Of a long output it keeps the start in
  `<persisted-output>…</persisted-output>`, with a line that says how much there
  was and in which file it is: the tag goes, its text stays. Of a command that
  failed both streams are in `<bash-stderr>`, in their order.
- **Codex** records a `CommandExecution` item with `source: "user_shell"`: the
  command, both streams as one output and the exit code. It is a turn of its own
  without an answer, or a part of the turn that runs. One that was stopped has
  the output `command aborted by user` and the code -1, which isn't passed on.
  The message `<user_shell_command>` that it writes for the model is a
  `response_item`, which the reader never shows.

The output's text (`src/chat/shell.rs`) is what the CMD tab would show
([agent-hosting.md](agent-hosting.md) section 15): plain, without credentials'
values. It is at most 16 KiB; of a longer one the middle is cut and a line there
says how many bytes are missing. A command's preview in `last_message` is its
text as sent, never the output.

## Message model (client-neutral)

```
message {
  messageId,          // Claude message.id (assistant) or entry uuid (user);
                      // a command's from the chat is Atem's
  role: "user" | "assistant",
  origin?: "local" | "remote",   // user messages only
  turnId,             // the prompt this message belongs to (Claude promptId)
  command?: true,     // a `/` command sent from the chat, whose turnId is its
                      // own, or a `!` command, from the chat or typed
  files?: [ { file_id, name, size, media_type, digest?, removed?: true } ],
                      // on user messages sent with files ("Files"); one of
                      // files alone has no parts
  requestId?,         // on user messages with origin "remote", and on the
                      // assistant messages and `complete` of that turn
  createdAt,          // RFC 3339 / unix ms, from the transcript
  parts: [ { id, kind: "text", markdown } | { id, kind: "tool", name, summary }
         | { id: "output", kind: "output", text, exit_code? }   // of a `!` command
         | { id: "approval", kind: "approval", approval_id, tool, summary,
             always_rules: [{rule_id, label, scope}],
             questions? | plan?,  // Claude's (contract §6a)
             state: pending|allowed|always_allowed|denied|answered|answered_terminal
                    |expired|closed|auto_allowed,
             answers?,       // answered: what was chosen or written
             rule_id?,       // auto_allowed: the Atem session rule that allowed it
             reason?,        // final cards (r8 approval.card_reason): the
                             // approval_closed reason (answered_remote, …)
             note? } ],      // e.g. an allow_always whose rule wasn't kept
  history?: true,     // from a history page, or recovered after a gap
  page_id?,           // the history request's page id (absent on the open's page)
  after_message_id?   // recovered after a backlog gap: the retained message
                      // it follows, null when none precedes it (always present)
}
```

- A message that grows (a later part, e.g. a tool call after the text of
  the same assistant message) is sent again whole, with the same
  `messageId` and every part so far, at the conversation's next sequence;
  it replaces the earlier version (r8 §B; before r8 Atem sent the new part
  alone as `delta`, which r8 no longer sends). It is not a token stream:
  each part arrives whole (`unavailable` lists `streaming`). Trade-off: a
  message that grows part by part costs its whole size each time, but a
  message is capped (131 072 bytes of content, 2048 parts) and a version is
  sent only when a transcript entry adds parts, so the cost is bounded,
  and one rule (the highest sequence wins) covers live updates, pages and
  recovered messages alike.
- Markdown is CommonMark without raw HTML, so native apps can render it
  without a web view.
- IDs never change, so clients can cache messages and merge updates.
- Pages send each message whole with all its parts so far. Keep per
  `messageId` the version with the highest sequence; a page never replaces
  a newer version.
- An approval card is an assistant message `approval-<approval_id>`; when its
  state changes the whole message is sent again with the same `messageId`
  (replace it). Final cards carry `reason`, the `approval_closed` reason
  (`answered_remote` with the decision's state, `answered_terminal`,
  `interrupted`/`released`/`process_ended` as `closed`, `timed_out` as
  `expired`); the first reason is kept. A chat `submit` with `approval` (the
  §6a payload) instead of `text` answers it: it needs `control`, never the
  lease (r8 §G: `lease_epoch` optional and ignored, `acquire` refused, the
  first admitted answer wins).
- An `auto_allowed` card (Codex, r7.2) is final when it arrives: the worker
  allowed the request by the session rule `rule_id` without asking; it
  offers nothing to answer (`always_rules: []`).
- `waiting` and `complete` are the events a mobile app can turn into push
  notifications (delivery is Astation's/the app's concern).

## Wire (agentChat v1)

Carried as `{"type":"agentChat","data":{"v":1,"op":…,"conversationId":…,"agentId":…}}`
on the existing authenticated Astation connection.

| op | Direction | Fields |
|---|---|---|
| `open` | Astation → Atem | `conversationId`, `agentId`, `binding` (`before`/`generation` are removed in r8: `unsupported_version`, nothing reset, nothing opened) |
| `opened` | Atem → Astation | `generation`, `sequence: 0`, `status {state, since, menu?}`, `unavailable` (array of strings, below), `approvalRules` (the session's active Atem session rules `[{rule_id, label, scope}]`; `[]` without `control`), then the newest page as `message{history:true}` events and a sequenced `history_end` (`selector: "newest"`) |
| `history` | Astation → Atem | `generation`, `page_id` (1–64 bytes `[A-Za-z0-9._:-]`), `binding`, and exactly one of `before` (messageId), `turn_id`, `request_id` (lowercase v4 UUID) or `next` (token from the last `history_end`) |
| `history_end` | Atem → Astation | `page_id` (absent on the open's page), `page {selector, count, content_bytes, wire_bytes, end, next?, coverage, oldest_retained, truncated, holes, holes_more?}` |
| `coverage` | Atem → Astation | `oldest_retained`, `truncated`, `holes` (≤ 16, then `holes_more`): after a backlog reload left a hole |
| `submit` | Astation → Atem | `generation`, `requestId` (UUID), `binding`, and one of `text` (optionally `files`, the ids of its files, "Files"; optionally `acquire: true`, with `takeover: true` and `expected_controller`, r8 §F), `approval` (§6a answer; `control` only, no lease, r8 §G) or `approval_rule_revoke` (`{rule_id}`, r7.2; `control` only, no lease: r7.3) |
| `rules` | Atem → Astation | `approvalRules` (the whole list, when it changed; conversations with `control` only) |
| `accepted` | Atem → Astation | `requestId`; `lease {lease_epoch, ms_left}` when the admitted submit carried `acquire` (a grant, a takeover, or the sender's own lease unchanged; r8 §F) |
| `message` | Atem → Astation | see the message model (a later version replaces the earlier one) |
| `status` | Atem → Astation | `state: ready|working|waiting|unknown`, `since`, optional `detail`, `menu: true` while a command's menu is open |
| `complete` | Atem → Astation | `turnId` (none for a command), optional `requestId`, `outcome: "done"|"interrupted"` (below) |
| `error` | Atem → Astation | `text` (safe, no secrets), optional `requestId`, and `code` on every `error` the session host makes: `rejected` or `outcome_unknown` (a submit's receipt), a session-v1 code from admission (`stale_target`, `stale_lease`, `lease_held` with `controller {controller_session, lease_epoch}`, `forbidden`, …), `invalid_request` (a `history` or Send field rule), `unsupported_version` (a malformed or removed chat message) or `busy` (`open` without chat-v1, too many `history` requests); a history request's error carries its `page_id` when that was valid; the chat's own errors (the agent exited or was restarted, the conversation was switched, chat withdrawn) carry no `code`; an `error` sent before a conversation is open (unknown agent, chat unavailable, bad request) carries no `generation`/`sequence` |
| `close` | either | `conversationId`; from Atem `reason`: `switched`, `withdrawn`, `restarted` or `evicted` (r8 §C); from Astation `binding` is optional (without it, only the sender attachment's own conversation closes) |

- **History (r8 §B, §C).** A conversation is one ordered stream: every
  Atem event in it, pages included, takes the next `sequence`, and a page
  is built in one step from the retained history (no live event of that
  conversation comes between its envelopes; every later event has a higher
  sequence). Keep per `messageId` the version with the highest sequence.
  `history` pages carry `message{history:true, page_id}` then
  `history_end`. Bounds per page: 50 messages, 256 KiB of content (as
  `ChatMessage::bytes` counts it: ids, text, 64 bytes per part, 1 KiB per
  card) and 1 MiB serialized, `history_end` included (`wire_bytes`); a
  page stops before the message that would pass a bound and holds at least
  one when one remains. `newest`/`before` go backwards (each page oldest
  first); `turn_id`/`request_id` go forwards from the turn's oldest retained
  message to its newest at the first page's snapshot (later messages of the
  turn arrive live). `next` is an HMAC-SHA256 token under a key made for
  each runtime run, bound to the attachment, conversation, session,
  `process_gen`, selector, continuation point and the history's reload
  count; out of context, altered, evicted, after a reload or a restart it
  is `stale_target` (start a new selection). A `before` no longer retained
  is `stale_target`; a lookup with nothing retained is an empty page
  (`count: 0, end: true, coverage: "unavailable"`). Field errors are
  `invalid_request` (sequenced in an open conversation, with the valid
  `page_id`); a conversation that isn't open on this attachment, or another
  `generation`, is `stale_target`; more than 8 valid requests a second per
  conversation is `busy` (invalid ones aren't counted). Nothing resets.
- **Coverage.** `coverage` is `complete`, `partial` or `unavailable`; a
  turn is `partial` when its oldest messages were evicted or a hole touches
  it. `truncated` turns true once anything was evicted (retention, or an
  adoption cut) and `oldest_retained` names the oldest retained message.
  Holes are gaps a backlog reload couldn't restore, named by their
  neighbours (`before_message_id: null` at the live edge until the next
  message); a `history_end` lists those whose `before_message_id` is in its
  page plus a live-edge hole on the newest page (≤ 16, then `holes_more`).
  A view-only attachment sees no card ids here: holes are named by visible
  neighbours, one with no visible message before it is left out and
  reported as truncation (`truncated: true`, so the selection is
  `partial`), `oldest_retained` is the oldest visible message, and a
  `before` naming a card is `stale_target`. Truncation, holes and
  `coverage` events never ask for a reopen; only a sequence gap, another
  `generation`, a fenced attachment or `close` with a `reason` do.
- `open` on a running session whose chat-v1 is off (Claude before its
  SessionStart or after chat was withdrawn, Codex without Atem's hooks) is
  answered `error{code:"busy"}` with the text "chat is not available for
  this agent" (`: <reason>` when the adapter gave one) and opens nothing.
  Codex with Atem's hooks offers chat-v1 from launch: `open` before its
  first hook succeeds with status `unknown` and the detail "type a first
  prompt in the terminal: …", and a `submit` is refused with that text
  until the first hook arrives. An exited agent's history stays readable.
- `complete.outcome` is the adapter's turn end: `interrupted` when the turn
  ended interrupted (Esc, a deny at a permission prompt, Codex's
  `turn_aborted`), else `done`. A remote prompt's `complete` follows its
  completed receipt, whose `detail` is the outcome (`"done"` or
  `"interrupted"`, journaled as that word only), so a duplicate `submit`
  after a broker restart gets the real outcome too.
- `opened.unavailable` names what this agent's chat can't provide, so a
  client says so instead of waiting for it: `streaming` (no partial text:
  messages arrive whole), `reasoning`, `error_details` (no model/API error
  behind a failed turn). Claude: `streaming` (transcript blocks arrive
  whole) and `reasoning` (thinking blocks aren't shown); Codex: all three
  (its "always allow" is an Atem session rule, so it is not listed). It comes from the adapter's
  `Capabilities.unavailable`, carried by the worker's `chat` and
  `chat_snapshot` messages (field `unavailable`).
- Every Atem event in a conversation carries `generation` and the next
  `sequence` (1, 2, …; at most 2^53−1). A gap or a different generation means
  the client reopens.
- Unknown fields are ignored; new fields stay optional; `v` changes only for
  incompatible changes. Size limits: prompt 32 768 bytes, message 131 072
  bytes (larger messages are truncated with a note).
- A conversation belongs to the connection that opened it; it closes when that
  connection drops or re-authenticates. Opening again restores status and
  history.
- Each conversation gets the status again 15 s after it last got it (on
  `opened` or a heartbeat). At most 8 conversations are open per agent:
  opening a ninth sends the least recently opened one `close{reason:
  "evicted"}`.
- Atem keeps the newest 500 messages, at most 8 MiB, per agent process.

## Security

- `agentChat` is handled only on an authenticated Astation connection, never
  while re-authentication is pending, and every request is bound to the
  connection, agent and process generation.
- Hook events: the per-session directory is 0700 (event files are written
  inside it), so only the user's own account can add events. The trust
  boundary is that account: a process running as the user could forge an event
  file; that can mislabel status but cannot approve a tool, type input or read
  anything, and acceptance additionally needs the transcript's own user entry.
  Approval decisions go the other way (Atem writes them for the hook in the
  session's `approvals/` directory, 0700) and only for a prompt the hook
  reported. A same-user process that can see `ATEM_APPROVAL_DIR` can forge
  a request file: the result is a fake card, never an agent action
  (same-user attackers are out of scope).
  Event files can hold tool input (file contents); they stay in the private
  directory and are deleted as soon as they are read.
- Outgoing text and tool summaries pass Atem's credential detector
  (`src/memory/secrets.rs`); matches become `[redacted]`. Thinking, tool output
  and file contents are never sent.
- A file a device sends is data: its name never leaves its own folder (the
  shared rules, opened without following links), it is never executable, and
  Atem never opens it. What the agent does with it is the agent's, as with any
  prompt of that sender's.
- Transport: chat-v1 is served only inside end-to-end `atem-ch1` channels
  ([protocol/atem-session-v1.md](protocol/atem-session-v1.md), "Channels
  only"), so the relay can't read it.

## Failure handling

| Case | Behaviour |
|---|---|
| Atem not running when a hook fires | the event file is written and never read; Claude is unaffected; the directory goes with the session |
| Claude exits or crashes | `unknown`, `error` to open conversations, generation retired, prompts refused |
| Agent restarted | open conversations get `error` "the agent was restarted; reopen the chat" and `close{reason:"restarted"}`; the new process has a new generation |
| Another session resumed in the same process | its earlier turns become history (no events); open conversations get `error` "the conversation was switched; reopen the chat" and `close{reason:"switched"}`; same generation |
| Bad or unknown transcript line | skipped, one notice; reading continues |
| Transcript format changed (required fields missing) | chat withdrawn for this agent, with the reason (open conversations get `error` and `close{reason:"withdrawn"}`); terminal unaffected |
| No acceptance within 10 s of a paste | `error` "delivery unknown"; never resent |
| Astation disconnects / re-authenticates | conversations close; Claude keeps running; a new `open` restores status and history |
| The worker dropped chat items before they reached the broker (its backlog overflowed in one read, `chat.gap > 0`) | r8 §C: the broker asks the worker for its whole retained history (`request_chat_history` → `chat_history_part`s + `chat_history`), replaces its own with it (keeping its newer approval card states, and the worker's truncation and cut turn) and catches up with the worker's chat state carried in `chat_history` (status, current and last completed turn with its outcome, input mark: a turn end it missed completes then, and so does its prompt's receipt). Every recovered (new or changed) message goes to open conversations as a sequenced `message{history:true, after_message_id}` (cards only to conversations with `control`); no `error`, no `close`, no reopen. Without a worker to ask, when the worker goes away before answering, or when the reload is over its bound (1000 messages), the gap stays as a hole (no `count`) and open conversations get a sequenced `coverage` event |
| Broker restart or adoption | the worker's `chat_snapshot` carries its whole retained history (500 messages / 8 MiB), older messages first in `chat_history_part` lines of at most 1 MiB each, approval cards included (the broker copies every card to the worker, `chat_card`). The snapshot names the approvals that still wait (`waiting`), and the worker reports them again: they go on with their cards. A card still `pending` whose approval isn't among them becomes `closed` with the note "Atem's runtime restarted; look in the terminal". Prompt acceptance in flight is not carried |
| Atem exits | the terminal and Claude end with it (as today); a new Atem has a new generation |

## Testing

- Unit: transcript reader on anonymised real samples (block merging, part
  ids, dedupe, partial lines, session switch, interrupt, unknown types);
  status table; `submit` checks (generation, duplicate request, size, control
  characters, draft, terminal control); redaction; wire encode/decode and
  sequence/generation rules.
- Integration (`tests/`, like `terminal_ui_binary`): a fake `claude` script
  that runs the hook commands from `settings.json` and writes a transcript, run by the real binary
  in a pseudo-terminal against a fake Astation WebSocket: open with history;
  submit → accepted → message → complete; refusal after local typing;
  duplicate request; process exit → unknown; reconnect keeps state.
- r8 history: `src/chat/history_tests.rs` (paging, bounds with escaping,
  lookups, token binding, coverage, holes, view-only), broker tests (gap
  reload, holes, cut turns), `host_bridge_tests` over the real runtime with
  the fake Claude, the shared fixtures in both runners (the real runtime
  writes the fixtures' chat content through the fake Claude's transcript),
  and the real-agent Codex test (open page, `before`, lookup by
  `request_id`, `receipt.result`).
- Before building on them, confirm on the installed Claude Code 2.1.x:
  `--settings` hooks fire in interactive mode and receive the event JSON on
  stdin, `SessionStart` arrives before
  the first prompt with `session_id`/`transcript_path`, `--session-id` names
  the transcript, and the interrupt marker's exact form.
- Manual acceptance with real Claude Code and Astation's page.

Verified on Claude Code 2.1.299 (fixtures in tests/fixtures/chat/claude/).

## Changes to the proposed contract (for the Astation agent)

Additive to `mem_b3ccce1f`:

- `message` gains `role`, `origin` (user messages), `turnId`, `createdAt`,
  `parts` (typed: `text` with CommonMark-no-HTML, `tool` with name/summary)
  instead of a single Markdown `text`, and `history`.
- `delta` appended one typed part with an id (removed in r8: a growing message is sent whole again).
- `complete` gains `turnId` and `outcome`; it means the execution turn ended,
  not that no more content can arrive.
- `status` gains `since` and is re-sent every 15 s with the original `since`.
- `open` gained optional `before` for history pages (2026-10-17); r8 removed
  it in favour of `history` and `history_end`.
- `requestId` deduplication is per agent session (stronger than per
  conversation).
- `submit` can be refused because of a local draft, terminal control, status
  not `ready`, or control characters; the `error` text says which.

## Out of scope (v1)

**Not implemented:** adapters other than Claude Code and Codex; streaming
token-by-token (the transcript holds whole content blocks); push delivery of
chat messages (approvals ask the relay to push, §6a); reading a prompt's files
back from the host. End-to-end
encryption of chat came with r9's `atem-ch1` channels (v0.8.0).

## Codex

The Codex adapter (`src/chat/codex/adapter.rs`) runs in the worker when
`[codex] hooks = true` (one consent for approvals and chat). Atem's entries
in `$CODEX_HOME/hooks.json` run `approval-hook.sh event <Event>`, which
writes each event to the session's `events/` as `ev-<seq>-<Event>.json`:
first a line with the hook's `$$ $PPID`, then its stdin. The rollout JSONL
named by `transcript_path` carries every message and turn boundary. With
the setting on, each Codex worker runs the idempotent hooks.json merge
itself (backup, read-back, restore) in the launch's `CODEX_HOME` before
spawning, so a session launched from the bare `atem` menu gets every hook
too; it never asks and never writes when the setting is unset or false,
and a failure is a session notice (Codex starts anyway).

- **Ownership.** Only hooks the session's agent started count
  (`approvals::HookAgent` over `started_by`, shared with approvals): with
  the hook's parent the agent (or one shell under it) a hook may pin or
  re-pin (`/new`); through a non-shell child (npm's wrapper: node runs the
  real binary) only the pinned session's, or the first — which makes that
  child the agent, so the real binary's `/new` re-pins and a `codex` it
  starts without a shell still can't; deeper (a `codex` a tool ran) never.
  A wrapped hook read after its parent exited counts as foreign (harmless:
  the rollout's end record is authoritative).
- **Session switches.** A SessionStart of another session re-pins (the
  old rollout is read to its end first). The agent's own UserPromptSubmit
  of another session read before that SessionStart (async hooks publish in
  either order after `/new`) re-pins the same way, and the SessionStart
  read later is then no restart. A resumed rollout is read to its end at
  the switch, however many 8 MiB reads that takes, so all of it is history
  (except a turn still running at its end).
- **Status.** `unknown` until the first hook (SessionStart is lazy: it
  fires at the first prompt), with the detail "type a first prompt in the
  terminal: …"; chat opens, but `submit` is refused with that text (a
  remote prompt needs `ready`: text typed into Codex's startup dialogs could
  answer them). Then `working` from UserPromptSubmit or the rollout's
  `task_started`, `waiting` while the worker has approvals of this session
  open for a remote answer (its set is the only source: Codex has no event
  of its own; after a re-pin with some open it is waiting again) or has
  released one to Codex's own dialog ("no decision": input to Codex — which
  is consumed, never written, so it can't answer the dialog the user hadn't
  seen; a remote prompt or interrupt that released one is `rejected` — no
  broker, a prompt or interrupted
  turn end closing it, its hook ending without one) — each such approval
  until the dialog is dismissed or gone (Interrupt or UserPromptSubmit
  hook, the rollout's next user message or `turn_aborted`, all after it
  went there; its turn over and the dialog off the screen, below), or the
  person at the terminal says it was answered (the prefix, then `a`:
  "approval answered"); never a Stop, a `task_complete` alone, a reply or a
  tool result — `ready` at `task_complete` /
  `turn_aborted` otherwise (not while the next prompt's hook waits for its
  entry: "A `Stop` can be read late" above).
  Codex's waits outlast the turn: Codex (0.163, its exec cell) may end the
  turn while the approval still waits, and draw its dialog after it, so a
  plain turn end neither closes an open approval nor makes the session
  `ready` (`WaitingForPermission.outlasts_turn`: the turn completes, the
  status stays `waiting`, and the wait's end makes it `ready`); an
  interrupted turn end does both.
  **A dialog goes with its turn.** Codex cancels what a turn still asked
  when the turn completes and takes the dialog down (its source at
  rust-v0.180.0; live on 0.180.0, 2026-12-30: 51 ms after
  `task_complete`, a dialog nobody answered, its command not run). So a
  dialog's wait ends once the turn that asked (the request's `turn_id`)
  completed and no dialog has been on the screen for 1 s after that. The
  worker must have seen a dialog on the screen between the hook giving way
  and the turn's end: Codex draws one whose hook gave way later after the
  turn's end (live on 0.163.0, 2026-10-29). Which of several that wait at
  once is on the screen isn't known, so each of those must also have been
  handed over 2 s before the turn's end: by then Codex has asked it, unless
  another PermissionRequest hook of the user's still runs for it (then the
  dialog's words on the screen hold prompts once it is drawn). One that was
  on the screen alone and left it, answered most likely, is not beside a
  later one. A dialog never seen, one of another turn and a subagent's (the request names
  it, `agent_id`) keep waiting.
  While an approval sits in Codex's own
  dialog the worker consumes a chat prompt's paste ("Codex's approval
  dialog is open in the terminal; answer it there; not written", the
  prompt `rejected`): its Enter would pick the dialog's default, an allow
  no one gave. The worker latches a "no decision" at once (not at its next
  approvals pass), and while Codex waits (an approval open or a dialog) it
  holds chat prompts at the PTY write boundary too, so a prompt queued
  before is never written (`FencedOutcome::Held`, reported like a consumed
  paste). Terminal input is still written (whoever types sees the
  dialog). As a backstop for what hooks can't report (a hook the agent
  never started), chat prompts are also held while the agent's own
  approval dialog is on the canonical screen, for both agents. Claude's input box
  is never there together with a dialog or a question: with the box on the screen,
  the words of one are the conversation's.
  **Invariant, both agents: a permission's tool result never ends its wait.**
  Neither agent's PermissionRequest names its call (no `tool_use_id`, and
  no call identity in the hook's environment; verified on codex-cli
  0.163.0 and Claude Code 2.1.302), so no result can be proven to be the
  exact call's: Codex lets a failed, timed out or killed hook through (only
  exit 2 blocks), and a PreToolUse hook it never started leaves nothing to
  count, so even a sole candidate is an inference (Astation's review,
  #81). A wait ends only on evidence that the dialog is gone: a dismissal
  after it or its turn's end with no dialog on the screen (Codex, above), the
  input box back on the screen or the asking agent finishing its turn (Claude,
  below), the request's hook ending
  (Claude: timeout, kill, process exit), a remote
  answer, or the local key `a`. Claude's question or plan is the exception: its
  result names what was asked (the questions' texts; a plan's agent), and
  nothing else gives that result, so it ends the oldest request it fits.
  Event collection is still lossless and sequenced (the script advances the
  counter before publishing under it, either step failing the hook; a start marker until published; a gap or an
  unreadable event is reported as lost, with a notice and a worker log line),
  so status and chat never act on a partial history.
  Claude (checked on Claude Code 2.1.302, the dialogs also on 2.1.358): the main
  agent's dialog shows while our hook waits, typed text plus Enter answers it
  ("1. Yes"), a background agent can ask after its parent turn's Stop and its
  dialog shows only once its hook has ended without an answer, PreToolUse exit 1
  is let through, and parallel calls ask one after another (never two dialogs of
  one agent at once). So for Claude: chat
  prompts are held at paste and at the PTY writer while any of its
  approvals is open or Claude's dialog is on the screen (a prompt the
  broker admits while the status still says `ready`, before Claude's
  Notification, is `rejected` with nothing written; the status itself is
  unchanged, as the shared fixtures expect). Claude's hooks run the one
  hook script (`event <Event> sync`), every event published in sequence; a
  lost event makes the status working until the turn ends. A plain no
  or Esc in Claude's own dialog ends the hook, and so the request. One answered
  there with a yes or a no with words, or one Claude gave up on by itself, stays
  open (its card pending, prompts held) until Claude's input box is back on the
  screen. The worker looks at every pass (`Approvals::on_screen`): a dialog marks
  the requests that it may belong to as shown, and the box alone, without a
  dialog, for 2 s (`BOX_BACK`) closes them. The title of a subagent's dialog says
  so ("Bash command · from the general-purpose agent"): it marks the request of a
  subagent (`agent_id`) when only one waits, and any other dialog marks the main
  agent's. A menu or the transcript view shows neither, so it closes nothing; a
  dialog whose words Atem doesn't know marks nothing. A request that no dialog
  marked for 10 minutes ends `timed_out` while the box is there alone
  (`NEVER_SHOWN`): with that a background agent's dialog comes.

  A dialog may be up still, or come only now, when a card ended `timed_out`,
  `released` or `not_delivered`, or by the box, and when a subagent's ended in any
  way but an answer from an app. It would take the next Enter. So the request
  holds prompts on (`Approvals::stands`) until a question's result, the turn's end
  or the person at the terminal says that the dialog is gone, or the box does,
  alone for 2 s after the hook's end. A hook that hangs counts as ended after 10 s
  (`HOOK_ENDS`). Known limit: a line drawn at the left edge below the box (vim
  mode, a mod's own rows; not captured) hides the box, and then only the end of the
  main agent's turn or the prefix and `a` ends the hold.
  A request ends, too, when the main agent that made it finishes its turn, which it
  can't while a call of its own waits. That is a
  `Stop` of the request's `session_id`, without `agent_id`, later than the
  request, whose `background_tasks` has only `shell`, `monitor` and
  `subagent`: other background work may still ask in the main agent's name
  (Code Mode's code makes its calls). Nothing else about a turn ends a wait: not a
  `StopFailure` (no such list), an interrupt or a new prompt. A subagent's
  request names it (`agent_id`), and no turn's end closes it.
  The person at the terminal ends any of them with the prefix, then `a`; a
  background agent's dialog comes then. All of
  these but the 10 minutes close the request `answered_terminal`. However it closes, an allow
  written for it and not yet taken is withdrawn first; one the hook took after
  the turn's end is reported `unknown`. So the key is found when it matters, a result with a
  waiting request's tool and input (Claude), or a PostToolUse after a dialog
  went to the terminal (Codex), sends the attached frontend a notice once per
  request or dialog: "A tool ran while an approval waits. If you answered it
  here, <prefix> then a lets messages in at once" (the worker writes
  `{prefix}`, the frontend puts its own). The result still ends nothing.
  Claude's file dialogs ("Do you want to create …?", "Do you want to make
  this edit to …?") were checked live for the screen backstop, which ignores case: the
  line below them is "Esc to cancel · Tab to amend" in 2.1.302 and "tab to
  amend · esc to cancel" in 2.1.358. With 2.1.358 (live, 2026-12-30) a "Yes"
  in the dialog closed the request about a second later, at the turn's end,
  and a background subagent's request named it.
  A refusal in Codex's dialog (Esc) aborts the turn, which ends the wait
  (live on 0.180.0). Found live on 2026-10-29: a remote prompt pasted into
  the dialog approved a command. Upstream asks: a call id in
  PermissionRequest (Codex and Claude) would let a result end a wait.
- **Prompts.** Pasted bracketed plus Enter through the worker; accepted when
  UserPromptSubmit and the rollout's UserMessage both name it, with the same
  `turn_id`; completed at that turn's end (interrupted at `turn_aborted`).
  `interrupt` writes Esc only while a turn is known to run (`working` or
  `waiting`) and completes at the next turn end; in `ready` or `unknown`
  it completes at once with nothing written (Esc on Codex's startup trust
  dialog quits Codex). A session without turn state, for any agent (Codex
  with its hooks off, Claude before its SessionStart or after its chat was
  withdrawn), gets `interrupt` `rejected` ("no turn state; use the
  terminal") and never an Esc.
- **Approvals and chat evidence.** What ends a wait (for Codex a new prompt or
  an interrupted turn end, for Claude its main agent finishing the turn, see
  Status) is stamped with its hook file's or log entry's time and answers only
  a permission prompt opened before it: one read in the same pass as a newer
  request leaves it open.
- **Pairing a remote prompt.** Only a hook (its event file's time) and a log
  entry (its timestamp) from after the paste can be the remote prompt's, and
  only the first of each whose turn isn't known to be another: a local
  prompt with the same text typed just before is a local turn. A
  whole-second time counts up to the end of its second. This applies to
  Claude as well.

### Codex's questions and plans

The wire is [session-v1 §6a](protocol/atem-session-v1.md), "Codex's question", "A
question Codex doesn't wait for" and "Codex's plan". No hook of Codex's answers them,
so the session's worker types the answer.

- **Codex may ask.** With the hooks on, a launch adds
  `-c features.default_mode_request_user_input=true`, since Codex refuses its own
  `request_user_input` outside Plan mode without it, and
  `-c suppress_unstable_features_warning=true`, since Codex warns of such a feature
  at every start (it then warns of none in that session). They come before the
  person's own arguments, which win. They win over the same settings in the
  person's `config.toml`, which isn't touched.
- **What is asked and answered** comes from the hooks: `PreToolUse` has the call and
  its questions, `PostToolUse` what Codex got. The card opens with the question on
  the screen and ends with what Codex got, whoever answered; or with the turn, the
  process, or the input box back on the screen for 2 s. The hooks are read again
  before each key, so the answer to a question Codex doesn't wait for never goes
  into one that has just come. Codex asks one at a time: a new call takes the place
  of one that never came on the screen, and a new plan that of the one before.
- **The screen** (`chat::codex::questions::look`) shows which question of the call
  stands there, which option is marked and what the notes hold. It is compared
  without spaces and line breaks, so it reads the same in a narrow terminal, and of
  emoji beside each other by the first one: Codex draws a joined emoji as one
  character, the terminal's model as several. A view that isn't clearly the question
  counts as somebody answering, also one that may be either of two, because a
  question's own text looks like the heading of another.
- **Typing** (`worker_codex_asks`) is one key at a time, each only when the screen
  shows what the key before had to do, at most 2 s later: the digit of an option;
  for own words Up (to "None of the above"), the paste, then Enter, with the words
  read back from the notes first. Any key of the person's stops it, not the mouse
  or the window's focus. A paste over 1000 characters shows as "[Pasted Content …
  chars]", which counts too. The notes show their last six rows: the end of the
  words counts when it is long enough, or begins with a line of theirs.
- **A key that did nothing** may be taken later. No other answer is typed behind it:
  the question takes none until something else stands there, and that is the question
  as Codex first shows it, or the person's own doing. Only an Escape (Don't Answer)
  goes in before that, once Codex took the key and no notes stand there: it ends the
  turn whatever is left. When Codex really ignored the key, the question is answered
  in the terminal, or ended with Stop. Words that don't read back are taken
  out again if the person pressed no key: with Tab, only while the view says that it
  clears the notes, then Down to the first option. Not with Escape, which ends the
  turn when the notes are gone.
- **It waits.** Outside Plan mode Codex gives its question up after 2 minutes: the
  heading counts the last minute down ("auto-resolves in 57s"), and `PostToolUse`
  then has no answers (`{"answers":{}}`), which closes the card as `timed_out`. Any
  key stops the countdown, and F12 does nothing else, among the options or in the
  notes. So the worker presses it once when the card opens and the person's last key
  is 500 ms old (a long paste comes in several writes), also when the runtime is
  away. Not in Plan mode, which has no countdown (`collaboration_mode_kind` of the
  rollout's `task_started`), nor for a question that no card can show. When the host
  can't offer the card and gives it back, the key was pressed already: that question
  too waits at the terminal without an end. Somebody can bind F12 in Codex's own
  keymap; then the key does that, once for each question.
- **Prompts** wait from the hook on, at most 5 s for a question that never comes
  (a call Codex refuses has no `PostToolUse`), and while its view is on the screen.
- **The plan** is the rollout's item `Plan`; its menu
  (`chat::codex::plan::menu`) comes about 50 ms after the turn's end. The card opens
  once it has stood there for 200 ms, so the apps have the `complete` by then. A yes
  is `1`, a no Escape. What was answered shows the next prompt ("Implement the
  plan." is a yes, a new conversation too), or the input box alone for 2 s (a no).
  The words of a no are pasted when the box is back and empty; with a text of the
  person's in it, the answer is refused before (`busy`). Codex shows no menu when a
  message of its own queue goes next: then no card comes, and prompts wait 5 s.
- **A question Codex doesn't wait for** (`chat::codex::async_questions`,
  `worker_codex_async`) is in the rollout too: an `AgentMessage` with `delivery:
  "async"` and its `questions`. Its cards open at once, and hold nothing. An answer
  is the message Codex's own terminal and desktop program send,

  ```
  <send_user_message_question_reply>
  [{"answer": "Coffee", "question": "Which drink …?", "questionItemId": "[\"request_user_input_async\",\"<item>\",0]"}]
  </send_user_message_question_reply>
  ```

  pasted when the input box stands there empty, no `!` command is being typed into
  it, and no key was pressed in the terminal for 500 ms, at most 2 s later. Its texts are JSON with `<` escaped, so
  none of them ends the tag, and in the question's also `$` and `@`, as Codex
  does. The adapter gives such a message to the chat as question and answer,
  whoever sent it; in the prompt hook or the rollout it says too that a question
  was answered in the terminal.
- **That question open in the terminal** (Shift+Left there) has the place of the
  input box and takes a paste as its answer. The line that names its keys ("skip",
  "main prompt", "prev question") tells it, or the heading "Queued follow-up inputs"
  without an input box below. Then every prompt is held, and an answer.

The words and keys of the view and the menu, and the message with an answer, are from
captures of Codex 0.180.0. Only from its source: the paging of a long question, Tab
and Down after words that don't read back, how it draws a joined emoji, and the look
of a question that is open in the terminal.
