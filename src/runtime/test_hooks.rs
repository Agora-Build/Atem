//! Clock and PTY-fault hooks for the shared atem-session fixtures run
//! against the real runtime (`tests/runtime_fixtures_binary.rs`). They exist
//! only in debug builds and only act when the environment names them;
//! release builds compile every hook to a no-op.
//!
//! - `ATEM_TEST_CLOCK_FILE=<file>`: the session host's monotonic clock reads
//!   the decimal milliseconds in `<file>` instead of the time since the
//!   broker started (a missing or unreadable file reads as 0). The fixture
//!   harness only ever raises it, so the clock stays monotonic and moves
//!   only when a fixture advances it.
//! - `ATEM_TEST_PTY_FAULTS=<dir>`, read by workers at the PTY write boundary:
//!   - `<dir>/hold` exists: fenced writes wait, before their input-epoch
//!     check, until it is removed;
//!   - `<dir>/hold_approvals` exists: the worker's approvals pass (reading
//!     requests, hooks that ended) is skipped until it is removed;
//!   - `<dir>/fail_next_enqueue`: the next paste (a dispatched prompt) is
//!     refused before anything is queued;
//!   - `<dir>/fail_next_partial`: the next paste writes the first half of
//!     its bytes, then fails.
//!
//!   A fault marker is removed when it is used, and its name is appended to
//!   `<dir>/used`.
//! - `ATEM_TEST_MEMBERSHIP_FAULTS=<dir>`, read by the runtime's device-list
//!   store (`session_protocol::membership`, §R9.3):
//!   - `<dir>/fail_next` (`<file>:<step>`, e.g. `state:temp_fsync`,
//!     `carriage:temp_write`, `intent:rename`, `freeze:directory_fsync`):
//!     the next write of that file fails at that step;
//!   - `<dir>/crash_after_commit`: the runtime kills itself right after the next
//!     `membership.json` write is durable, before its fences;
//!   - `<dir>/carry.json` (`{"entries": [...]}`): the runtime applies it as
//!     a carriage of its own relay fetch (§R9.3: no more trust than any
//!     carrier) at its next pass; the outcome is appended to
//!     `<dir>/carried`.
//!
//!   A marker is removed when it is used, and its name appended to
//!   `<dir>/used`.
//! - `ATEM_TEST_HOST_CLOCK=<file>` (`<wall_ms> <mono_ms> <boot_id>[ <boot_ms>
//!   <synced 1|0|-> <machine-hex> <timens_boot_ms>]`): the device list's
//!   host clock (§R9.5) instead of the system's wall clock, `CLOCK_MONOTONIC`
//!   and boot id, so a test can simulate a reboot; and the delegated clock's
//!   readings (host-work-v1 §11.6, `host_clock::HostClock`). The optional
//!   fields are the delegated clock's own, each defaulting when it and the
//!   ones after it are left out: its boot-time counter (`mono_ms`), the OS's
//!   sync report (`1` synchronized, the default; `0` not; `-` no report),
//!   the machine identity (32 lowercase hex digits; `TEST_MACHINE`) and the
//!   boot-time namespace offset in ms (0). Or `offsets <wall_ms> <mono_ms>
//!   <boot_id>[ <boot_ms> …]`: the system's wall clock and `CLOCK_MONOTONIC`
//!   plus those offsets (the wall's may be negative), and the boot-time
//!   counter `CLOCK_MONOTONIC` plus `<boot_ms>` (default `<mono_ms>`; it may
//!   be negative), at every read, so a test moves the clocks with one write
//!   and they go on between writes; the other optional fields as given.
//! - `ATEM_TEST_BUILD=<id>`: this process reports `<id>` as its build
//!   (`cred_agent::build_id`), so a binary test can run a runtime that looks
//!   like another atem build.
//! - `ATEM_TEST_CONTEXT_DIR=<dir>`: context snapshots for isolated binary
//!   tests, named by sha256(reference).json; while sha256(reference).hold
//!   exists a publication is parked, and it writes sha256(reference).held
//!   first. Never active in release builds.
//! - `ATEM_TEST_MANAGED_SETTINGS=<dir>`, read once by the runtime: an
//!   `oauth` launch's settings check reads Claude Code's managed settings
//!   under `<dir>` in place of `/` (`<dir>/etc/claude-code/…` and
//!   `<dir>/Library/Application Support/ClaudeCode/…`,
//!   `agent_auth::managed_settings`), so no binary test reads the host's own
//!   (designs/agent-auth.md §2).
//! - `ATEM_TEST_CRED_STATION=<file>`, read by `atem cred get|list`: the
//!   Station's credentials API answered from `<file>` (`creds::station::
//!   FileStation`, its requests appended to `<file>.fetches`), since that
//!   API has no agreed HTTP wire yet (`creds::station::API_PENDING`); the
//!   binary tests run the vectors' reads through it.
//!
//! For unlock custody's plumbing (#234, the custody plan's row 7;
//! `tests/custody_plumbing_binary.rs`), until its rotation driver (row 9)
//! hands the puts their copies:
//! - `ATEM_TEST_CUSTODY_PUTS=<dir>`, read once by the runtime: while custody
//!   runs (`HostBridge::custody_runs`), each pass takes `<dir>/put-<n>.json`
//!   in name order, each removed as it is taken, and hands its bytes, a
//!   custody copy, to the Station link's custody puts
//!   (`custody::puts::CustodyPuts::put`). One line per answer the puts'
//!   client matched goes to `<dir>/done`: `{host_id, device_id,
//!   request_id, outcome, stored?}` (`stored` the slot's object's exact
//!   text); one per file that isn't a copy, `{file, error}`. A writer
//!   writes each file to a temporary name and renames it into place (any
//!   name other than `put-<n>.json` is never read). A row 7 stand-in only:
//!   the rotation driver (row 9) drops it, or keeps it only on a test path
//!   that also writes the cred agent's write log, since beside the driver a
//!   hook copy the Station stores would read as a copy the host never wrote
//!   (`custody::read_answer`'s alarm, and `atem pair verify --again`).
//!
//! For chat force send's capture with the real agents
//! (`tests/force_send_capture.rs`):
//! - `ATEM_TEST_CHAT_PASTE=<dir>`, read once by the runtime: each pass the
//!   broker takes `<dir>/paste-<n>.json` (`{session_id, text}`) in name
//!   order, each removed as it is taken, and pastes `text` into that
//!   session as it pastes a chat prompt (`BrokerSession::paste`: the
//!   worker's `PtyInput::paste_fenced`, a bracketed paste and Enter in one
//!   write under the session's input epoch, held like any chat prompt
//!   while an approval waits), after the prompt's own text rules
//!   (`chat::session::clean_prompt`) but without the chat's other checks
//!   (`ChatSession::submit`: the agent may be busy, and no request is
//!   recorded), so a test sees what a prompt written during a turn does.
//!   One line per file goes to `<dir>/done`: `{file, session_id, seq,
//!   bytes, at_ms}` (`bytes` as written, `pty_session::paste_bytes`) or
//!   `{file, error, at_ms}`; then, once the worker answered the write,
//!   `{file, seq, ok, dropped, no_effect, consumed, error, at_ms}`. A
//!   writer writes each file to a temporary name and renames it into place
//!   (any name other than `paste-<n>.json` is never read).
//! - `ATEM_TEST_HOOK_EVENTS=<dir>`, read once by workers: each hook event
//!   file the chat adapters read (`chat::hook_events::EventReader`) is kept
//!   before the reader deletes it, as one line appended to `<dir>/<the
//!   session's chat directory name>.jsonl`: `{read_ms, seq, event,
//!   file_ms, pid, parent, payload}`, with `raw` (the file's text) instead
//!   of the last three for a file not in the hook's format, and `raw: null`
//!   and no `file_ms` for one too big to read.
//!
//! For the r9 fixtures against the real runtime (`tests/r9_runner/`):
//! - `ATEM_TEST_PTY_FAULTS=<dir>`, read by the broker too: while
//!   `<dir>/hold_dispatch` exists, accepted work stays queued (the
//!   fixtures' `hold_dispatch`); while `<dir>/hold_launches` exists, no
//!   reserved launch is handed to the launcher (it stays pending).
//! - `ATEM_TEST_NO_INIT_LIMIT=1`: `init`s aren't limited to one a second
//!   per link (the fixtures connect clients back to back on a host clock
//!   that only they move; the envelope fixtures, which check the limit,
//!   leave it on).
//! - `ATEM_TEST_PROJECT_HASHES=<file>` (`{"<project key>": {"<kid>":
//!   "h1.<kid>.<hash>"}}`): the service `projects` scopes' keyed hashes
//!   come from this table instead of the cred agent (the fixtures name
//!   project hashes, never a `K`); everything else of the scope check is
//!   the runtime's own.
//! - `ATEM_TEST_SESSION_ID=<ses-…>` in a `launch` request's environment:
//!   the session gets that id (the fixtures' signed browser grants name
//!   their session).
//! - `ATEM_TEST_STATE_DUMP=<file>`: after each pass the broker writes the
//!   state the fixtures assert (device list, leases, receipts, control
//!   generations, channels, and the pass number) to `<file>` (JSON,
//!   replaced atomically).
//!
//! Delegated host work (step 4, Decision 10; nothing is advertised or on
//! without it):
//! - `ATEM_TEST_HOST_FEATURES=host.delegated[,host.alerts][,host.senders][,-host.native_mail]`,
//!   read once when the runtime starts (`host_features`): the features a
//!   test or dev host runs. `host.delegated` brings `host.native_mail`, as
//!   every opt-in does (designs/offline-tasks.md §3.1), and
//!   `-host.native_mail` turns it off, for tests of the behaviour before
//!   it, whichever opt-in turned `host.delegated` on (`host.native_mail`
//!   itself may be named, saying the same again). `host.alerts`,
//!   `host.senders` or either form of `host.native_mail` without
//!   `host.delegated` is ignored, and an unknown name refuses the value,
//!   both with a runtime.log line; a refused value turns nothing on.
//!   `RuntimeClient` never passes it to a runtime it starts
//!   (`runtime_env_from` drops every `ATEM_TEST_*`), so only a runtime
//!   started with it in its own environment has it; a release build never
//!   reads it.
//! - `ATEM_TEST_HOST_WORK_DRIVE=<dir>` (the delegated fixtures, with
//!   `host.delegated` on): the test plays host-work's side of delegated
//!   tasks (session-v1 R9.14). Once host-work's internal attachment exists,
//!   each pass takes the command files in `<dir>` in name order (removing
//!   each; a name it doesn't know, such as a `*.tmp` being written, is left
//!   alone) and appends one JSON line per command to `<dir>/done`, naming
//!   its `file`:
//!   - `submit-<n>.json` `{session_id, request_id, task_id, sender, text}`:
//!     host-work submits the attempt's prompt on its internal attachment
//!     (acquiring the lease, with the attempt's provenance), as its
//!     dispatcher will: `{code, detail?}` when refused, else the receipt
//!     after the step, `{state, detail?}`;
//!   - `verdict.json` `{"verdict": "go"|"withdraw"}`: what host-work's start
//!     check answers from then on (`go` at each runtime start; the hook
//!     installs the check);
//!   - `withdraw-<n>.json` (as `submit`'s): host-work withdraws the attempt
//!     (its immutable values from those fields): `{withdrawal}`
//!     (`rejected`, `listed`, `reused`, `list_full`, `started`, `halted`);
//!   - `interrupt-<n>.json` `{session_id, request_id, revoke_only?}`: the
//!     interrupt with host authority, through the bridge (so with the
//!     chat's half of the turn check), or its revoke-only call:
//!     `{interrupt}` (`written`, `revoked`, `not_current_turn`,
//!     `not_executing`, `halted`); each write's outcome follows on its own
//!     line, `{report: request_id, outcome}` (`ok`, `consumed`, `dropped`,
//!     `no_effect`, `error_after_queue`).
//!
//!   A command that doesn't parse: `{file, error}`. A writer writes each
//!   command to a temporary name and renames it into place (a file written
//!   in place can be read torn: it is taken and answered `{file, error}`),
//!   and waits for each command's `done` line before writing the next:
//!   commands taken in one pass go in byte order of their names across
//!   kinds (`interrupt-` < `submit-` < `verdict.json` < `withdraw-`), not
//!   in the order written, and `verdict.json` reuses its name.
//!   `RuntimeClient` never passes it on (as every `ATEM_TEST_*`); release
//!   builds compile it out.
//! - `<ATEM_TEST_PTY_FAULTS dir>/crash_after_attempt_commit`: the runtime
//!   kills itself (`SIGKILL`) right after the next delegated attempt's row
//!   committed, before its submit (VII.A test 7).
//! - VII.A test 7's other crash points (Task 37), each a marker in the same
//!   directory, used once: the runtime kills itself (`SIGKILL`) at the
//!   point, after a `runtime.log` line naming it (`crash_point`):
//!   - `crash_after_executing`: right after a `host-work` attempt's
//!     `executing` record is durable, before its prompt is dispatched;
//!   - `crash_during_record_application`: in a control page's transaction,
//!     right after its first record applied with its effects, before the
//!     commit;
//!   - `crash_after_page_commit`: right after a control page that applied a
//!     record committed, before its followups (withdrawals, fences,
//!     intents) and its acknowledgments;
//!   - `crash_after_ack_handoff`: right after acknowledgments carrying a
//!     result were handed to the link, before their sent marks are written;
//!   - with `host.native_mail`, `crash_after_native_mailbox_commit`: right
//!     after a native mailbox page's decisions and owed dones committed,
//!     before its dones; and `crash_after_native_admission_commit`: right
//!     after a native inbox row's admission and its removal committed,
//!     before what follows the commit (a stop's Esc or withdrawal, the
//!     task's bookkeeping).
//!
//!   While `<dir>/hold_crash` exists a crash point that fired waits before
//!   the kill (the link's writer goes on), so a test can see what went out.
//! - `<ATEM_TEST_PTY_FAULTS dir>/hold_reopen`: while it exists, a
//!   device-list reopen (`reopen_list_if_changed`, the list changed on
//!   disk) waits after reading the pin and before opening the list, having
//!   written `<dir>/reopen_held`: a test finishes a pin's writes in between.
//! - `<ATEM_TEST_PTY_FAULTS dir>/hold_host_work`: while it exists,
//!   host-work's scheduling pass (`schedule_work`) doesn't run: requests
//!   are still answered and the start's recovery still runs, but no task is
//!   dispatched, settled or withdrawn by host-work, so what the session
//!   host does meanwhile (the start check at `executing`, VII.A test 17) is
//!   seen before host-work processes it. The start view's standings, gates
//!   and scopes stay as last read (the scheduling pass refreshes them; the
//!   device list and `runtime.toml` still reach it when they change), while
//!   `D` and the journal's halt are still read every 100 ms.
//!
//! Like the other hooks, these are read from the process environment once:
//! a unit-test process started with one set sees it in every `HostBridge`
//! it opens (`ATEM_TEST_HOST_FEATURES` turns host-work on in them; the
//! drive hook would take and answer files in that directory), so run the
//! bin's tests without them (PR 5 review M11).

/// The delegated features this runtime runs (session-v1 R9.14,
/// host-work-v1 §11.6), decided once at its start
/// (`host_work::startup_features`): the private config's opt-ins, the debug
/// hook, and what the host-work store keeps. `alerts`, `senders` and
/// `native_mail` require `delegated`, and `delegated` requires `controls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostFeatures {
    /// `host.delegated`, only on a host that opted in (`[delegated]`,
    /// `[host_senders]` or the debug hook): the feature in the welcome and
    /// its ops, new tasks of native members and covered services
    /// delegated, the host-work principal's attempts, and the control
    /// tables made.
    pub delegated: bool,
    /// `host.alerts`: owner alerts (`alert_list`).
    pub alerts: bool,
    /// `host.senders`: host senders (delegated host-work design Part II):
    /// the host's mailbox, sends to other hosts and their admission, and
    /// the host encryption key ([`HostFeatures::host_key`]).
    pub senders: bool,
    /// `host.native_mail` (designs/offline-tasks.md §3.1): with
    /// `delegated` in the on mode, whichever opt-in turned it on
    /// (`[delegated]`, `[host_senders]` or the debug hook); listed in the
    /// welcome beside `host.delegated` (with hosting on), announced in
    /// `host_features` ([`HostFeatures::announced`]), and it brings the
    /// host encryption key ([`HostFeatures::host_key`]). Never in
    /// controls-only mode or off. The debug hook's `-host.native_mail`
    /// turns it off, for tests of the behaviour before it.
    pub native_mail: bool,
    /// The control feeds' enforcement for services (host-work-v1 §11.1,
    /// §11.4): the host's Station link (its `heads`, `control_sync`,
    /// `control_ack`, `membership_fetch`, the local link's proxied route
    /// proof), the stored control state loaded, and services refused
    /// while it is unchecked or once revoked or held; delegated tasks
    /// already admitted are finished there (their deadlines, intents and
    /// receipts). With `delegated`, and without it on a host whose store
    /// keeps something of an earlier opt-in (`host_work::Kept::any`: a
    /// service revoked or held, a control state not settled, or only
    /// delegated tasks still open, with or without control tables) or
    /// can't be read at the start.
    pub controls: bool,
    /// Unlock custody's plumbing (e2e-encryption.md "Unlock custody
    /// (#234)"; the custody build plan's row 7), on a host with a pinned
    /// device list (`HostBridge::custody_runs`): the local link's proxied
    /// route proof (`app::local_route_proof_for`), the delegated clock
    /// `D`, and the Station link's device-list part and custody puts
    /// without the control feeds. Debug builds only, the hook's
    /// `host.unlock` (plan ruling O27), until the cutover (row 13) turns it
    /// on in release builds. It turns on neither the control feeds'
    /// enforcement nor any delegated feature, and none of them turns it on.
    pub custody: bool,
}

/// The debug hook's name that turns `host.native_mail` off
/// ([`HostFeatures::parse`]).
const NO_NATIVE_MAIL: &str = "-host.native_mail";

/// The debug hook's name that turns unlock custody's plumbing on
/// ([`HostFeatures::custody`]; plan ruling O27: the feature `host.unlock`
/// a custody host lists once custody ships).
const CUSTODY_HOOK: &str = "host.unlock";

impl HostFeatures {
    /// A hook value: comma-separated feature names (spaces around them
    /// ignored; empty: none). `host.delegated` brings `host.native_mail`
    /// (designs/offline-tasks.md §3.1), which naming it says again and
    /// `-host.native_mail` turns off (both at once refuse the value).
    /// `host.alerts`, `host.senders` or either form of `host.native_mail`
    /// without `host.delegated` is ignored; `host.unlock` turns unlock
    /// custody's plumbing on, alone ([`HostFeatures::custody`]); an unknown
    /// name refuses the whole value.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn parse(value: &str) -> Result<Self, String> {
        Self::read(value).map(|(features, _)| features)
    }

    /// [`HostFeatures::parse`], and the names that were named and ignored
    /// for want of `host.delegated`, in the order above.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    fn read(value: &str) -> Result<(Self, Vec<&'static str>), String> {
        use atem_client::session::host_work::{
            ALERTS_FEATURE, DELEGATED_FEATURE, NATIVE_MAIL_FEATURE, SENDERS_FEATURE,
        };
        let value = value.trim();
        let (mut delegated, mut alerts, mut senders) = (false, false, false);
        let (mut native_mail, mut no_native_mail) = (false, false);
        let mut custody = false;
        if !value.is_empty() {
            for name in value.split(',').map(str::trim) {
                match name {
                    n if n == DELEGATED_FEATURE => delegated = true,
                    n if n == ALERTS_FEATURE => alerts = true,
                    n if n == SENDERS_FEATURE => senders = true,
                    n if n == NATIVE_MAIL_FEATURE => native_mail = true,
                    NO_NATIVE_MAIL => no_native_mail = true,
                    CUSTODY_HOOK => custody = true,
                    n => return Err(format!("unknown feature {n:?}")),
                }
            }
        }
        if native_mail && no_native_mail {
            return Err(format!(
                "both {NATIVE_MAIL_FEATURE} and {NO_NATIVE_MAIL} named"
            ));
        }
        let ignored = [
            (alerts, ALERTS_FEATURE),
            (senders, SENDERS_FEATURE),
            (native_mail, NATIVE_MAIL_FEATURE),
            (no_native_mail, NO_NATIVE_MAIL),
        ]
        .into_iter()
        .filter(|(named, _)| *named && !delegated)
        .map(|(_, name)| name)
        .collect();
        Ok((
            Self {
                delegated,
                alerts: alerts && delegated,
                senders: senders && delegated,
                native_mail: delegated && !no_native_mail,
                controls: delegated,
                custody,
            },
            ignored,
        ))
    }

    /// The host encryption key's machinery runs (designs/offline-tasks.md
    /// §3.1): `host.senders` or `host.native_mail`, each with `delegated`.
    /// The key made at a start that finds none for its generation, the
    /// commit watch's stamp, the key file following the committed list
    /// (`host_key_pass`), `host_enc_key_get` and `host_enc_key_new` for
    /// managers, and `atem status`'s `Host key:`.
    pub fn host_key(&self) -> bool {
        self.delegated && (self.senders || self.native_mail)
    }

    /// A mailbox of the host's own is read on its Station link: host
    /// senders' (`host.senders`, host-work-v1 §11.5) or its native mailbox
    /// (`host.native_mail`, designs/offline-tasks.md §3.2), each with
    /// `delegated`. The Station's mailbox messages then reach the Station
    /// link and keep their own 512 KiB bound (rule 9).
    pub fn mailboxes(&self) -> bool {
        self.delegated && (self.senders || self.native_mail)
    }

    /// The names `host_features` announces after each verified route proof
    /// (session-v1 R9.7b "Host features"; designs/offline-tasks.md §2.4):
    /// `host.senders` and `host.native_mail` as each runs, in one message;
    /// none: no announcement.
    pub fn announced(&self) -> Vec<&'static str> {
        use atem_client::host_features::{HOST_NATIVE_MAIL, HOST_SENDERS};
        [
            (self.delegated && self.senders, HOST_SENDERS),
            (self.delegated && self.native_mail, HOST_NATIVE_MAIL),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }
}

/// One attempt as host-work names it to the drive hook
/// (`ATEM_TEST_HOST_WORK_DRIVE`): its session, its request id and the
/// task it attempts, the task's sender and the prompt's text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub struct DriveAttempt {
    pub session_id: String,
    pub request_id: String,
    pub task_id: String,
    pub sender: String,
    pub text: String,
}

/// What a drive command asks of host-work's side.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub enum DriveAction {
    Submit(DriveAttempt),
    /// The start check's answer: go (`true`) or withdraw.
    Verdict(bool),
    Withdraw(DriveAttempt),
    Interrupt {
        session_id: String,
        request_id: String,
        revoke_only: bool,
    },
    /// The file didn't parse (why).
    Unreadable(String),
}

/// A drive command file and what it asks (`host_work_drive`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub struct DriveCommand {
    pub file: String,
    pub action: DriveAction,
}

/// The kind of drive command a file named `name` holds, from its name
/// alone; `None` for a name that isn't a command's (`submit-*.json`,
/// `verdict.json`, `withdraw-*.json`, `interrupt-*.json`): such a file is
/// never read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn drive_kind(name: &str) -> Option<&'static str> {
    if name == "verdict.json" {
        return Some("verdict");
    }
    ["submit", "withdraw", "interrupt"].into_iter().find(|k| {
        name.strip_prefix(k)
            .and_then(|r| r.strip_prefix('-'))
            .and_then(|r| r.strip_suffix(".json"))
            .is_some_and(|n| !n.is_empty() && !n.contains('.'))
    })
}

/// The drive command a file named `name` holding `text` is; `None` for a
/// name that isn't a command's (`drive_kind`).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn parse_drive(name: &str, text: &str) -> Option<DriveCommand> {
    let kind = drive_kind(name)?;
    let action = drive_action(kind, text).unwrap_or_else(DriveAction::Unreadable);
    Some(DriveCommand {
        file: name.to_string(),
        action,
    })
}

fn drive_action(kind: &str, text: &str) -> Result<DriveAction, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let field = |name: &str| {
        v.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("{name} missing"))
    };
    let attempt = || -> Result<DriveAttempt, String> {
        Ok(DriveAttempt {
            session_id: field("session_id")?,
            request_id: field("request_id")?,
            task_id: field("task_id")?,
            sender: field("sender")?,
            text: field("text")?,
        })
    };
    Ok(match kind {
        "submit" => DriveAction::Submit(attempt()?),
        "withdraw" => DriveAction::Withdraw(attempt()?),
        "verdict" => match field("verdict")?.as_str() {
            "go" => DriveAction::Verdict(true),
            "withdraw" => DriveAction::Verdict(false),
            other => return Err(format!("unknown verdict {other:?}")),
        },
        _ => DriveAction::Interrupt {
            session_id: field("session_id")?,
            request_id: field("request_id")?,
            revoke_only: v
                .get("revoke_only")
                .map(|r| r.as_bool().ok_or("revoke_only must be a bool"))
                .transpose()?
                .unwrap_or(false),
        },
    })
}

/// A hook's line and its `\n` (the `carried`, `used` and `done` files) in
/// one write: `writeln!` on a `File` writes the text and the `\n` in two,
/// so a test reading the file between them read a line without its end.
#[cfg(any(debug_assertions, test))]
fn write_line(to: &mut impl std::io::Write, line: &str) -> std::io::Result<()> {
    to.write_all(format!("{line}\n").as_bytes())
}

/// Appends `line` to `path` (created when missing) in one write
/// ([`write_line`]); a hook's errors are ignored.
#[cfg(any(debug_assertions, test))]
fn append_line(path: &std::path::Path, line: &str) {
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = write_line(&mut file, line);
    }
}

/// One file of the chat-paste hook (`ATEM_TEST_CHAT_PASTE`): its name, and
/// the session and text it names, or why it didn't read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub struct ChatPaste {
    pub file: String,
    pub what: Result<(String, String), String>,
}

/// Whether a file named `name` is a chat-paste hook's (`paste-<n>.json`);
/// no other file there is read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn chat_paste_name(name: &str) -> bool {
    name.strip_prefix("paste-")
        .and_then(|r| r.strip_suffix(".json"))
        .is_some_and(|n| !n.is_empty() && !n.contains('.'))
}

/// The chat paste a file named `name` holding `text` asks for; `None` for
/// a name that isn't a chat-paste hook's ([`chat_paste_name`]).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn parse_chat_paste(name: &str, text: &str) -> Option<ChatPaste> {
    if !chat_paste_name(name) {
        return None;
    }
    let what = serde_json::from_str::<serde_json::Value>(text)
        .map_err(|e| e.to_string())
        .and_then(|v| {
            let field = |name: &str| {
                v.get(name)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| format!("{name} missing"))
            };
            Ok((field("session_id")?, field("text")?))
        });
    Some(ChatPaste {
        file: name.to_string(),
        what,
    })
}

/// The chat-paste files in `dir`, in name order, each removed as it is
/// taken (one that can't be removed is left for the next pass).
#[cfg(any(debug_assertions, test))]
fn take_chat_pastes_in(dir: &std::path::Path) -> Vec<ChatPaste> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| chat_paste_name(n))
        .collect();
    names.sort();
    let mut pastes = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some(paste) = parse_chat_paste(&name, &text) else {
            continue;
        };
        if std::fs::remove_file(&path).is_ok() {
            pastes.push(paste);
        }
    }
    pastes
}

/// Whether a file named `name` is the custody puts hook's (`put-<n>.json`);
/// no other file there is read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn custody_put_name(name: &str) -> bool {
    name.strip_prefix("put-")
        .and_then(|r| r.strip_suffix(".json"))
        .is_some_and(|n| !n.is_empty() && !n.contains('.'))
}

/// The custody puts hook's files in `dir` (`ATEM_TEST_CUSTODY_PUTS`), in
/// name order, each with its bytes, removed as it is taken (one that can't
/// be read or removed is left for the next pass).
#[cfg(any(debug_assertions, test))]
fn take_custody_puts_in(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| custody_put_name(n))
        .collect();
    names.sort();
    let mut puts = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if std::fs::remove_file(&path).is_ok() {
            puts.push((name, bytes));
        }
    }
    puts
}

/// The line `ATEM_TEST_HOOK_EVENTS` keeps for one hook event file read at
/// `read_ms` (unix ms): its sequence and event name, and the file's text
/// and time (`None`: too big to read).
#[cfg(any(debug_assertions, test))]
fn hook_event_line(
    read_ms: u64,
    seq: u64,
    event: &str,
    file: Option<(&str, i64)>,
) -> serde_json::Value {
    let mut line = serde_json::json!({"read_ms": read_ms, "seq": seq, "event": event});
    let Some((text, at_ms)) = file else {
        line["raw"] = serde_json::Value::Null;
        return line;
    };
    line["file_ms"] = at_ms.into();
    let parsed = text.split_once('\n').and_then(|(head, body)| {
        let (pid, parent) = head.split_once(' ')?;
        Some((
            pid.parse::<u32>().ok()?,
            parent.parse::<u32>().ok()?,
            serde_json::from_str::<serde_json::Value>(body).ok()?,
        ))
    });
    match parsed {
        Some((pid, parent, payload)) => {
            line["pid"] = pid.into();
            line["parent"] = parent.into();
            line["payload"] = payload;
        }
        None => line["raw"] = text.into(),
    }
    line
}

/// Appends `line` to `<keep>/<the reader directory's name>.jsonl`.
#[cfg(any(debug_assertions, test))]
fn keep_hook_event_in(
    keep: &std::path::Path,
    reader_dir: &std::path::Path,
    line: &serde_json::Value,
) {
    let name = reader_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("events");
    append_line(&keep.join(format!("{name}.jsonl")), &line.to_string());
}

#[cfg(debug_assertions)]
mod imp {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    fn env_path(name: &str, cell: &'static OnceLock<Option<PathBuf>>) -> Option<&'static PathBuf> {
        cell.get_or_init(|| std::env::var_os(name).map(PathBuf::from))
            .as_ref()
    }

    use super::append_line;

    fn clock_file() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_CLOCK_FILE", &CELL)
    }

    pub fn build() -> Option<String> {
        std::env::var("ATEM_TEST_BUILD").ok()
    }

    pub fn cred_station() -> Option<PathBuf> {
        std::env::var_os("ATEM_TEST_CRED_STATION").map(PathBuf::from)
    }

    fn faults_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_PTY_FAULTS", &CELL)
    }

    pub fn clock_ms() -> Option<u64> {
        let file = clock_file()?;
        Some(
            std::fs::read_to_string(file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(0),
        )
    }

    pub fn approvals_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_approvals").exists())
    }

    pub fn hold_writes() {
        let Some(dir) = faults_dir() else { return };
        let hold = dir.join("hold");
        while hold.exists() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn membership_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_MEMBERSHIP_FAULTS", &CELL)
    }

    fn used(dir: &std::path::Path, name: &str) {
        append_line(&dir.join("used"), name);
    }

    /// Takes `<dir>/<name>`'s content (the marker is removed).
    pub fn take_membership(name: &str) -> Option<String> {
        let dir = membership_dir()?;
        let path = dir.join(name);
        let text = std::fs::read_to_string(&path).ok()?;
        std::fs::remove_file(&path).ok()?;
        used(dir, name);
        Some(text)
    }

    pub fn membership_log(line: &str) {
        let Some(dir) = membership_dir() else { return };
        append_line(&dir.join("carried"), line);
    }

    /// `None` when the hook isn't set; `Some(None)` while its file has no
    /// reading (missing, or not in the hook's format).
    pub fn host_clock_full() -> Option<Option<super::HookClock>> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        let file = env_path("ATEM_TEST_HOST_CLOCK", &CELL)?;
        let Ok(text) = std::fs::read_to_string(file) else {
            return Some(None);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid timespec for the call to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        let real_mono = ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000;
        Some(super::parse_host_clock(&text, now, real_mono))
    }

    pub fn host_clock() -> Option<(u64, u64, String)> {
        host_clock_full()?.map(|h| (h.wall_ms, h.mono_ms, h.boot_id))
    }

    pub fn hold_dispatch() -> Option<bool> {
        faults_dir().map(|dir| dir.join("hold_dispatch").exists())
    }

    pub fn launches_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_launches").exists())
    }

    pub fn host_work_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_host_work").exists())
    }

    pub fn admission_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_admission").exists())
    }

    pub fn results_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_results").exists())
    }

    pub fn crash_held() -> bool {
        faults_dir().is_some_and(|dir| dir.join("hold_crash").exists())
    }

    pub fn reopen_hold() {
        let Some(dir) = faults_dir() else {
            return;
        };
        let hold = dir.join("hold_reopen");
        if !hold.exists() {
            return;
        }
        let _ = std::fs::write(dir.join("reopen_held"), b"");
        while hold.exists() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    pub fn no_init_limit() -> bool {
        static CELL: OnceLock<bool> = OnceLock::new();
        *CELL.get_or_init(|| std::env::var_os("ATEM_TEST_NO_INIT_LIMIT").is_some())
    }

    pub fn managed_settings_root() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_MANAGED_SETTINGS", &CELL)
    }

    pub fn project_hashes() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_PROJECT_HASHES", &CELL)
    }

    pub fn state_dump() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_STATE_DUMP", &CELL)
    }

    pub fn host_features() -> super::HostFeatures {
        static CELL: OnceLock<super::HostFeatures> = OnceLock::new();
        *CELL.get_or_init(|| {
            let Some(value) = std::env::var_os("ATEM_TEST_HOST_FEATURES") else {
                return Default::default();
            };
            let read = value
                .to_str()
                .ok_or_else(|| "not UTF-8".to_string())
                .and_then(super::HostFeatures::read);
            match read {
                Ok((features, ignored)) => {
                    for name in ignored {
                        eprintln!(
                            "atem runtime: ATEM_TEST_HOST_FEATURES: {name} needs host.delegated; ignored"
                        );
                    }
                    if features.delegated {
                        eprintln!(
                            "atem runtime: ATEM_TEST_HOST_FEATURES (debug build): host.delegated on{}{}{}",
                            if features.alerts { ", host.alerts on" } else { "" },
                            if features.senders { ", host.senders on" } else { "" },
                            if features.native_mail { "" } else { ", host.native_mail off" }
                        );
                    }
                    if features.custody {
                        eprintln!(
                            "atem runtime: ATEM_TEST_HOST_FEATURES (debug build): host.unlock on (unlock custody's plumbing, with a pinned device list)"
                        );
                    }
                    features
                }
                Err(error) => {
                    eprintln!(
                        "atem runtime: ATEM_TEST_HOST_FEATURES refused ({error}); nothing turned on"
                    );
                    Default::default()
                }
            }
        })
    }

    fn drive_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_HOST_WORK_DRIVE", &CELL)
    }

    pub fn host_work_drive_on() -> bool {
        drive_dir().is_some()
    }

    /// The command files in the drive directory, in name order, each
    /// removed as it is taken.
    pub fn host_work_drive() -> Vec<super::DriveCommand> {
        let Some(dir) = drive_dir() else {
            return Vec::new();
        };
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            // Commands only, by name: `done` and a `*.tmp` being written
            // are never read.
            .filter(|n| super::drive_kind(n).is_some())
            .collect();
        // Byte order, across kinds.
        names.sort();
        let mut commands = Vec::new();
        for name in names {
            let path = dir.join(&name);
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(command) = super::parse_drive(&name, &text) else {
                continue;
            };
            if std::fs::remove_file(&path).is_ok() {
                commands.push(command);
            }
        }
        commands
    }

    pub fn host_work_driven(line: &serde_json::Value) {
        let Some(dir) = drive_dir() else { return };
        append_line(&dir.join("done"), &line.to_string());
    }

    pub fn take_fault(name: &str) -> bool {
        let Some(dir) = faults_dir() else {
            return false;
        };
        if std::fs::remove_file(dir.join(name)).is_err() {
            return false;
        }
        append_line(&dir.join("used"), name);
        true
    }

    fn chat_paste_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_CHAT_PASTE", &CELL)
    }

    pub fn chat_paste_on() -> bool {
        chat_paste_dir().is_some()
    }

    pub fn chat_pastes() -> Vec<super::ChatPaste> {
        chat_paste_dir()
            .map(|dir| super::take_chat_pastes_in(dir))
            .unwrap_or_default()
    }

    pub fn chat_pasted(line: &serde_json::Value) {
        let Some(dir) = chat_paste_dir() else { return };
        append_line(&dir.join("done"), &line.to_string());
    }

    fn custody_puts_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_CUSTODY_PUTS", &CELL)
    }

    pub fn custody_puts() -> Vec<(String, Vec<u8>)> {
        custody_puts_dir()
            .map(|dir| super::take_custody_puts_in(dir))
            .unwrap_or_default()
    }

    pub fn custody_put_done(line: &serde_json::Value) {
        let Some(dir) = custody_puts_dir() else {
            return;
        };
        append_line(&dir.join("done"), &line.to_string());
    }

    fn hook_events_dir() -> Option<&'static PathBuf> {
        static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
        env_path("ATEM_TEST_HOOK_EVENTS", &CELL)
    }

    pub fn keep_hook_event(
        reader_dir: &std::path::Path,
        seq: u64,
        event: &str,
        file: Option<(&str, i64)>,
    ) -> bool {
        let Some(keep) = hook_events_dir() else {
            return false;
        };
        let read_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let line = super::hook_event_line(read_ms, seq, event, file);
        super::keep_hook_event_in(keep, reader_dir, &line);
        true
    }
}

/// Where Claude Code's managed settings are read instead of `/`
/// (`ATEM_TEST_MANAGED_SETTINGS`, read once). Release builds: never.
#[cfg_attr(test, allow(dead_code))]
pub fn managed_settings_root() -> Option<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    return imp::managed_settings_root().cloned();
    #[cfg(not(debug_assertions))]
    None
}

/// The delegated host-work features (`ATEM_TEST_HOST_FEATURES`, read once:
/// Decision 10 of step 4). Release builds: always off.
pub fn host_features() -> HostFeatures {
    #[cfg(debug_assertions)]
    return imp::host_features();
    #[cfg(not(debug_assertions))]
    HostFeatures::default()
}

/// The drive hook is set (`ATEM_TEST_HOST_WORK_DRIVE`). Release builds:
/// never.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn host_work_drive_on() -> bool {
    #[cfg(debug_assertions)]
    return imp::host_work_drive_on();
    #[cfg(not(debug_assertions))]
    false
}

/// The drive hook's command files, taken in name order (each removed).
/// Release builds: none, and nothing is read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn host_work_drive() -> Vec<DriveCommand> {
    #[cfg(debug_assertions)]
    return imp::host_work_drive();
    #[cfg(not(debug_assertions))]
    Vec::new()
}

/// Appends a drive result line to `<dir>/done`.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn host_work_driven(_line: &serde_json::Value) {
    #[cfg(debug_assertions)]
    imp::host_work_driven(_line);
}

/// The chat-paste hook is set (`ATEM_TEST_CHAT_PASTE`). Release builds:
/// never.
#[cfg_attr(not(test), allow(dead_code))]
pub fn chat_paste_on() -> bool {
    #[cfg(debug_assertions)]
    return imp::chat_paste_on();
    #[cfg(not(debug_assertions))]
    false
}

/// The chat-paste hook's files, taken in name order (each removed).
/// Release builds: none, and nothing is read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn chat_pastes() -> Vec<ChatPaste> {
    #[cfg(debug_assertions)]
    return imp::chat_pastes();
    #[cfg(not(debug_assertions))]
    Vec::new()
}

/// Appends a chat-paste result line to `<dir>/done`.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn chat_pasted(_line: &serde_json::Value) {
    #[cfg(debug_assertions)]
    imp::chat_pasted(_line);
}

/// The custody puts hook's files (`ATEM_TEST_CUSTODY_PUTS`), taken in name
/// order (each removed), each with its bytes. Release builds: none, and
/// nothing is read.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn custody_puts() -> Vec<(String, Vec<u8>)> {
    #[cfg(debug_assertions)]
    return imp::custody_puts();
    #[cfg(not(debug_assertions))]
    Vec::new()
}

/// Appends a custody puts hook's line to `<dir>/done`.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn custody_put_done(_line: &serde_json::Value) {
    #[cfg(debug_assertions)]
    imp::custody_put_done(_line);
}

/// Keeps a copy of the hook event file `seq` (`event`) of the chat
/// directory `reader_dir`, read just now, before the reader deletes it
/// (`ATEM_TEST_HOOK_EVENTS`): `file` is its text and time, `None` when too
/// big to read. Whether it was kept; release builds: never.
pub fn keep_hook_event(
    _reader_dir: &std::path::Path,
    _seq: u64,
    _event: &str,
    _file: Option<(&str, i64)>,
) -> bool {
    #[cfg(debug_assertions)]
    return imp::keep_hook_event(_reader_dir, _seq, _event, _file);
    #[cfg(not(debug_assertions))]
    false
}

/// The fixture clock in milliseconds, when one is configured.
pub fn clock_ms() -> Option<u64> {
    #[cfg(debug_assertions)]
    return imp::clock_ms();
    #[cfg(not(debug_assertions))]
    None
}

/// The file the Station's credentials API is answered from
/// (`ATEM_TEST_CRED_STATION`), in debug builds only.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn cred_station() -> Option<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    return imp::cred_station();
    #[cfg(not(debug_assertions))]
    None
}

/// The build this process reports instead of its own, when one is set.
pub fn build() -> Option<String> {
    #[cfg(debug_assertions)]
    return imp::build();
    #[cfg(not(debug_assertions))]
    None
}

/// The worker's approvals pass is held.
pub fn approvals_held() -> bool {
    #[cfg(debug_assertions)]
    return imp::approvals_held();
    #[cfg(not(debug_assertions))]
    false
}

/// Waits while fenced PTY writes are held.
pub fn hold_writes() {
    #[cfg(debug_assertions)]
    imp::hold_writes();
}

/// The next paste is refused before it is queued.
pub fn fail_next_enqueue() -> bool {
    #[cfg(debug_assertions)]
    return imp::take_fault("fail_next_enqueue");
    #[cfg(not(debug_assertions))]
    false
}

/// The next paste is written only in part, then fails.
pub fn fail_next_partial() -> bool {
    #[cfg(debug_assertions)]
    return imp::take_fault("fail_next_partial");
    #[cfg(not(debug_assertions))]
    false
}

/// The runtime kills itself right after the next delegated attempt's
/// commit, before its submit (`<ATEM_TEST_PTY_FAULTS dir>/
/// crash_after_attempt_commit`, once).
#[cfg_attr(test, allow(dead_code))]
pub fn crash_after_attempt_commit() -> bool {
    #[cfg(debug_assertions)]
    return imp::take_fault("crash_after_attempt_commit");
    #[cfg(not(debug_assertions))]
    false
}

/// A crash point of VII.A test 7 (`<ATEM_TEST_PTY_FAULTS dir>/<name>`,
/// once; the module docs): the runtime kills itself (`SIGKILL`) here, after
/// a `runtime.log` line saying `what`, waiting first while
/// `<dir>/hold_crash` exists. Release builds: never.
#[cfg_attr(test, allow(dead_code))]
pub fn crash_point(_name: &str, _what: &str) {
    #[cfg(debug_assertions)]
    if imp::take_fault(_name) {
        eprintln!("atem runtime: test hook: killed {_what}");
        while imp::crash_held() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // SAFETY: signals this process; nothing after it runs.
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }
}

/// The next device-list write fault (`<file>:<step>`), once.
pub fn membership_fault() -> Option<String> {
    #[cfg(debug_assertions)]
    return imp::take_membership("fail_next");
    #[cfg(not(debug_assertions))]
    None
}

/// The next host-policy write fault (§R9.8a; `file:step`, the files
/// `host_policy`/`host_policy_pending`): its own hook, so a device-list
/// write never takes it.
pub fn policy_fault() -> Option<String> {
    #[cfg(debug_assertions)]
    return imp::take_membership("fail_next_policy");
    #[cfg(not(debug_assertions))]
    None
}

/// The runtime kills itself right after the next durable `membership.json`.
#[cfg_attr(test, allow(dead_code))]
pub fn crash_after_membership_commit() -> bool {
    #[cfg(debug_assertions)]
    return imp::take_membership("crash_after_commit").is_some();
    #[cfg(not(debug_assertions))]
    false
}

/// A carriage to apply as the runtime's own relay fetch (`carry.json`).
pub fn membership_carry() -> Option<String> {
    #[cfg(debug_assertions)]
    return imp::take_membership("carry.json");
    #[cfg(not(debug_assertions))]
    None
}

/// Records a test carriage's outcome (`<dir>/carried`).
pub fn membership_carried(_line: &str) {
    #[cfg(debug_assertions)]
    imp::membership_log(_line);
}

/// The test host clock: wall ms, monotonic ms and boot id.
pub fn host_clock() -> Option<(u64, u64, String)> {
    #[cfg(debug_assertions)]
    return imp::host_clock();
    #[cfg(not(debug_assertions))]
    None
}

/// The delegated clock's test reading (`ATEM_TEST_HOST_CLOCK`): `None` when
/// the hook isn't set (always, in release builds), `Some(None)` while its
/// file has no reading.
pub fn host_clock_reading() -> Option<Option<crate::runtime::host_clock::os::OsReading>> {
    #[cfg(debug_assertions)]
    return imp::host_clock_full().map(|h| h.map(HookClock::reading));
    #[cfg(not(debug_assertions))]
    None
}

/// The machine identity of the hook's readings when its file names none:
/// one fixed machine, not `os::unknown_machine` (whose boot changes carry
/// no boot time).
#[cfg(any(debug_assertions, test))]
pub(crate) const TEST_MACHINE: [u8; 16] = *b"atem-test-host-1";

/// One reading of `ATEM_TEST_HOST_CLOCK`'s file.
#[cfg(any(debug_assertions, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HookClock {
    pub wall_ms: u64,
    pub mono_ms: u64,
    pub boot_id: String,
    /// The delegated clock's boot-time counter, in ms.
    pub boot_ms: u64,
    pub synced: crate::runtime::host_clock::os::Synced,
    pub machine: [u8; 16],
    pub timens_boot_ms: i64,
}

#[cfg(any(debug_assertions, test))]
impl HookClock {
    /// As the delegated clock reads it.
    pub fn reading(self) -> crate::runtime::host_clock::os::OsReading {
        crate::runtime::host_clock::os::OsReading {
            wall_ms: self.wall_ms,
            boot_ns: self.boot_ms.saturating_mul(1_000_000),
            boot_id: self.boot_id,
            machine: self.machine,
            timens_boot_ns: self.timens_boot_ms.saturating_mul(1_000_000),
            synced: self.synced,
        }
    }
}

/// `ATEM_TEST_HOST_CLOCK`'s file (see the module doc), read at the system's
/// `real_wall_ms` and `real_mono_ms` (`CLOCK_MONOTONIC`). Fields left out at
/// the end default; anything else that doesn't read is no reading.
#[cfg(any(debug_assertions, test))]
pub(crate) fn parse_host_clock(
    text: &str,
    real_wall_ms: u64,
    real_mono_ms: u64,
) -> Option<HookClock> {
    use crate::runtime::host_clock::os::Synced;
    let mut parts = text.split_whitespace();
    let first = parts.next()?;
    let offsets = first == "offsets";
    let (wall_ms, mono_ms) = if offsets {
        let wall: i64 = parts.next()?.parse().ok()?;
        let mono: u64 = parts.next()?.parse().ok()?;
        (
            u64::try_from(i64::try_from(real_wall_ms).ok()?.checked_add(wall)?).ok()?,
            real_mono_ms.checked_add(mono)?,
        )
    } else {
        (first.parse().ok()?, parts.next()?.parse().ok()?)
    };
    let boot_id = parts.next()?.to_string();
    let boot_ms = match parts.next() {
        None => mono_ms,
        Some(field) if offsets => {
            let offset: i64 = field.parse().ok()?;
            u64::try_from((i128::from(real_mono_ms) + i128::from(offset)).max(0)).ok()?
        }
        Some(field) => field.parse().ok()?,
    };
    let synced = match parts.next() {
        None | Some("1") => Synced::Yes,
        Some("0") => Synced::No,
        Some("-") => Synced::Unknown,
        Some(_) => return None,
    };
    let machine = match parts.next() {
        None => TEST_MACHINE,
        Some(hex) => atem_client::encoding::hex_decode_array(hex).ok()?,
    };
    let timens_boot_ms = match parts.next() {
        None => 0,
        Some(field) => field.parse().ok()?,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(HookClock {
        wall_ms,
        mono_ms,
        boot_id,
        boot_ms,
        synced,
        machine,
        timens_boot_ms,
    })
}

/// The device-list hooks are set (`ATEM_TEST_MEMBERSHIP_FAULTS`).
pub fn membership_hooks() -> bool {
    #[cfg(debug_assertions)]
    return std::env::var_os("ATEM_TEST_MEMBERSHIP_FAULTS").is_some();
    #[cfg(not(debug_assertions))]
    false
}

/// Whether accepted work stays queued (`<pty faults>/hold_dispatch`);
/// `None` when the PTY fault hooks aren't set (the host's own hold stays).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn hold_dispatch() -> Option<bool> {
    #[cfg(debug_assertions)]
    return imp::hold_dispatch();
    #[cfg(not(debug_assertions))]
    None
}

/// Reserved launches stay pending (`<pty faults>/hold_launches`).
#[cfg(debug_assertions)]
pub fn launches_held() -> bool {
    imp::launches_held()
}

/// A device-list reopen that found the list changed on disk waits between
/// reading its pin and opening the list while `<pty faults>/hold_reopen`
/// exists, having written `<pty faults>/reopen_held` (a test finishes a
/// pin's writes in that window). Release builds: never.
pub fn reopen_hold() {
    #[cfg(debug_assertions)]
    imp::reopen_hold();
}

/// Host-work's scheduling pass waits (`<pty faults>/hold_host_work`):
/// requests are still answered and the start's recovery still runs, but no
/// task is dispatched, settled or withdrawn by it. Release builds: never.
pub fn host_work_held() -> bool {
    #[cfg(debug_assertions)]
    return imp::host_work_held();
    #[cfg(not(debug_assertions))]
    false
}

/// Host senders' and natives' admission waits (`<pty faults>/
/// hold_admission`): no inbox row of either mailbox is decided, no refusal
/// reported and no status sealed while it exists, so a test sees the
/// mailboxes' own rows. Release builds: never.
pub fn admission_held() -> bool {
    #[cfg(debug_assertions)]
    return imp::admission_held();
    #[cfg(not(debug_assertions))]
    false
}

/// The sending host's results back wait (`<pty faults>/hold_results`): no
/// result the mailbox kept is judged while it exists, so a test sees the
/// mailbox's own rows. Release builds: never.
pub fn results_held() -> bool {
    #[cfg(debug_assertions)]
    return imp::results_held();
    #[cfg(not(debug_assertions))]
    false
}

/// `init`s aren't rate-limited per link (`ATEM_TEST_NO_INIT_LIMIT`).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn no_init_limit() -> bool {
    #[cfg(debug_assertions)]
    return imp::no_init_limit();
    #[cfg(not(debug_assertions))]
    false
}

/// The project-hash table replacing the cred agent's keyed hashes
/// (`ATEM_TEST_PROJECT_HASHES`).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn project_hashes() -> Option<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    return imp::project_hashes().cloned();
    #[cfg(not(debug_assertions))]
    None
}

/// Where the broker writes the state the fixtures assert
/// (`ATEM_TEST_STATE_DUMP`).
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub fn state_dump() -> Option<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    return imp::state_dump().cloned();
    #[cfg(not(debug_assertions))]
    None
}

pub fn context_dir() -> Option<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    return std::env::var_os("ATEM_TEST_CONTEXT_DIR").map(std::path::PathBuf::from);
    #[cfg(not(debug_assertions))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hook's line goes out in one write, its `\n` included, so a test
    /// reading the file while the runtime appends to it (the carriage
    /// hook's `carried`, the faults' `used`, the drive hook's `done`) never
    /// reads a line without its end: the writer is asked once, for the
    /// whole line.
    #[test]
    fn a_hook_line_is_one_write() {
        struct Writes(Vec<Vec<u8>>);
        impl std::io::Write for Writes {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.push(bytes.to_vec());
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writes = Writes(Vec::new());
        write_line(&mut writes, "Frozen at seq 4").unwrap();
        assert_eq!(writes.0, [b"Frozen at seq 4\n".to_vec()]);
    }

    /// The hook's features: `host.native_mail` runs with `host.delegated`
    /// (designs/offline-tasks.md §3.1).
    fn on(delegated: bool, alerts: bool, senders: bool) -> HostFeatures {
        HostFeatures {
            delegated,
            alerts,
            senders,
            native_mail: delegated,
            controls: delegated,
            custody: false,
        }
    }

    /// [`on`] without `host.native_mail` (the hook's `-host.native_mail`).
    fn without_native_mail(delegated: bool, alerts: bool, senders: bool) -> HostFeatures {
        HostFeatures {
            native_mail: false,
            ..on(delegated, alerts, senders)
        }
    }

    /// designs/offline-tasks.md §3.1: `host.native_mail` runs whenever
    /// `host.delegated` does, so the hook's `host.delegated` brings it and
    /// its existing names keep their meaning. Naming `host.native_mail`
    /// says the same again; `-host.native_mail` turns it off, for tests of
    /// the behaviour before it (a debug-only form: a release build never
    /// reads the hook, so it runs whenever `host.delegated` does). Either
    /// without `host.delegated` is ignored, as `host.alerts` and
    /// `host.senders` are, and both at once refuse the value.
    #[test]
    fn host_features_parse_turns_native_mail_on_with_delegated_and_off_on_request() {
        assert!(HostFeatures::parse("host.delegated").unwrap().native_mail);
        assert!(!HostFeatures::parse("").unwrap().native_mail);
        assert_eq!(
            HostFeatures::parse("host.delegated,host.native_mail"),
            Ok(on(true, false, false))
        );
        assert_eq!(
            HostFeatures::parse("host.delegated,-host.native_mail"),
            Ok(without_native_mail(true, false, false))
        );
        assert_eq!(
            HostFeatures::parse(" -host.native_mail , host.senders,host.delegated,host.alerts"),
            Ok(without_native_mail(true, true, true))
        );
        assert_eq!(
            HostFeatures::read("-host.native_mail"),
            Ok((on(false, false, false), vec!["-host.native_mail"]))
        );
        assert_eq!(
            HostFeatures::read("host.native_mail,host.senders"),
            Ok((
                on(false, false, false),
                vec!["host.senders", "host.native_mail"]
            ))
        );
        for refused in [
            "host.delegated,host.native_mail,-host.native_mail",
            "host.delegated,-host.senders",
            "host.delegated,-host.delegated",
            "host.delegated,host.native-mail",
            "host.delegated,- host.native_mail",
            "host.delegated,!host.native_mail",
        ] {
            let error = HostFeatures::parse(refused).expect_err(refused);
            assert!(!error.is_empty(), "{refused}");
        }
    }

    /// Unlock custody's plumbing (#234, plan row 7; the hook's name is
    /// `host.unlock`, plan ruling O27): it turns `custody` on alone, with
    /// or without `host.delegated`, never ignored for want of it, and
    /// nothing else with it: no control feeds, no delegated feature, no
    /// host key, mailbox or announcement.
    #[test]
    fn host_unlock_turns_custodys_plumbing_on_alone() {
        let custody = HostFeatures::parse("host.unlock").unwrap();
        assert_eq!(
            custody,
            HostFeatures {
                custody: true,
                ..HostFeatures::default()
            }
        );
        assert!(!custody.controls && !custody.delegated);
        assert!(!custody.host_key() && !custody.mailboxes());
        assert!(custody.announced().is_empty());
        assert_eq!(
            HostFeatures::read(" host.unlock "),
            Ok((custody, Vec::new()))
        );
        assert_eq!(
            HostFeatures::parse("host.delegated,host.unlock,host.senders"),
            Ok(HostFeatures {
                custody: true,
                ..on(true, false, true)
            })
        );
        // Every other name keeps its meaning: none turns custody on.
        for value in [
            "",
            "host.delegated",
            "host.delegated,host.alerts,host.senders",
        ] {
            assert!(!HostFeatures::parse(value).unwrap().custody, "{value}");
        }
        for refused in [
            "host.custody",
            "HOST.UNLOCK",
            "-host.unlock",
            "host.unlock,",
        ] {
            assert!(HostFeatures::parse(refused).is_err(), "{refused}");
        }
    }

    /// The host encryption key's machinery (designs/offline-tasks.md §3.1)
    /// runs with `host.senders` or `host.native_mail`, and `host_features`
    /// announces each that runs, in one message.
    #[test]
    fn the_host_key_and_the_announcement_follow_senders_and_native_mail() {
        let parse = |value: &str| HostFeatures::parse(value).unwrap();
        for (value, key, announced) in [
            ("", false, &[][..]),
            ("host.delegated", true, &["host.native_mail"][..]),
            (
                "host.delegated,host.senders",
                true,
                &["host.senders", "host.native_mail"][..],
            ),
            (
                "host.delegated,host.senders,-host.native_mail",
                true,
                &["host.senders"][..],
            ),
            ("host.delegated,-host.native_mail", false, &[][..]),
        ] {
            assert_eq!(parse(value).host_key(), key, "{value}");
            // A mailbox of the host's own runs exactly when a name is
            // announced (offline-tasks.md §3.2).
            assert_eq!(parse(value).mailboxes(), key, "{value}");
            assert_eq!(parse(value).announced(), announced, "{value}");
            // What the route announces: the shared builder takes it whole.
            assert!(
                atem_client::host_features::HostFeatures::new(&parse(value).announced()).is_ok(),
                "{value}"
            );
        }
        // Controls only: neither.
        let controls = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        assert!(!controls.host_key());
        assert!(!controls.mailboxes());
        assert!(controls.announced().is_empty());
        // Native mail without `delegated` (a hand-made value): no mailbox.
        let lone = HostFeatures {
            native_mail: true,
            senders: true,
            ..HostFeatures::default()
        };
        assert!(!lone.mailboxes());
    }

    /// Decision 10: `host.delegated[,host.alerts][,host.senders]`;
    /// `host.alerts` or `host.senders` without `host.delegated` is ignored
    /// (with a warning, `read` says which); any unknown name refuses the
    /// whole value, so nothing is turned on.
    #[test]
    fn host_features_parse_ignores_lone_extras_and_refuses_unknown_names() {
        assert_eq!(HostFeatures::parse(""), Ok(on(false, false, false)));
        assert_eq!(
            HostFeatures::parse("host.delegated"),
            Ok(on(true, false, false))
        );
        assert_eq!(
            HostFeatures::parse("host.delegated,host.alerts"),
            Ok(on(true, true, false))
        );
        assert_eq!(
            HostFeatures::parse(" host.alerts , host.delegated "),
            Ok(on(true, true, false))
        );
        assert_eq!(
            HostFeatures::parse("host.delegated,host.senders"),
            Ok(on(true, false, true))
        );
        assert_eq!(
            HostFeatures::parse("host.senders, host.delegated ,host.alerts"),
            Ok(on(true, true, true))
        );
        // Without `host.delegated`: ignored, and said so.
        assert_eq!(
            HostFeatures::parse("host.alerts"),
            Ok(on(false, false, false))
        );
        assert_eq!(
            HostFeatures::parse("host.senders"),
            Ok(on(false, false, false))
        );
        assert_eq!(
            HostFeatures::parse("host.alerts,host.senders"),
            Ok(on(false, false, false))
        );
        assert_eq!(
            HostFeatures::read("host.senders"),
            Ok((on(false, false, false), vec!["host.senders"]))
        );
        assert_eq!(
            HostFeatures::read("host.senders,host.alerts"),
            Ok((on(false, false, false), vec!["host.alerts", "host.senders"]))
        );
        assert_eq!(
            HostFeatures::read("host.delegated,host.senders"),
            Ok((on(true, false, true), vec![]))
        );
        for refused in [
            "host.sender",
            "host.delegated,host.sender",
            "host.senders,host.delegated,host.alert",
            "host.delegate",
            "HOST.DELEGATED",
            "HOST.SENDERS",
            "host.delegated,",
            "host.delegated;host.senders",
            "host.reply",
            "host.work",
        ] {
            let error = HostFeatures::parse(refused).expect_err(refused);
            assert!(!error.is_empty(), "{refused}");
        }
        assert!(
            HostFeatures::parse("host.delegated,host.sender")
                .unwrap_err()
                .contains("host.sender")
        );
    }

    /// The drive hook's file names and contents (`ATEM_TEST_HOST_WORK_DRIVE`):
    /// commands by name, anything else left alone, a command that doesn't
    /// parse reported as unreadable.
    #[test]
    fn drive_commands_parse_by_name() {
        let attempt = r#"{"session_id": "ses-aaaaaaaaaaaa", "request_id": "r1",
            "task_id": "t1", "sender": "member:dev-phone", "text": "run the tests"}"#;
        let want = DriveAttempt {
            session_id: "ses-aaaaaaaaaaaa".into(),
            request_id: "r1".into(),
            task_id: "t1".into(),
            sender: "member:dev-phone".into(),
            text: "run the tests".into(),
        };
        let action = |name: &str, text: &str| parse_drive(name, text).map(|c| c.action);
        assert_eq!(
            parse_drive("submit-1.json", attempt),
            Some(DriveCommand {
                file: "submit-1.json".into(),
                action: DriveAction::Submit(want.clone()),
            })
        );
        assert_eq!(
            action("withdraw-12.json", attempt),
            Some(DriveAction::Withdraw(want))
        );
        assert_eq!(
            action("verdict.json", r#"{"verdict": "withdraw"}"#),
            Some(DriveAction::Verdict(false))
        );
        assert_eq!(
            action("verdict.json", r#"{"verdict": "go"}"#),
            Some(DriveAction::Verdict(true))
        );
        assert_eq!(
            action(
                "interrupt-3.json",
                r#"{"session_id": "s", "request_id": "r", "revoke_only": true}"#
            ),
            Some(DriveAction::Interrupt {
                session_id: "s".into(),
                request_id: "r".into(),
                revoke_only: true,
            })
        );
        assert_eq!(
            action(
                "interrupt-4.json",
                r#"{"session_id": "s", "request_id": "r"}"#
            ),
            Some(DriveAction::Interrupt {
                session_id: "s".into(),
                request_id: "r".into(),
                revoke_only: false,
            })
        );
        // Not commands: left alone (a file being written, the results).
        for name in [
            "submit-1.json.tmp",
            "submit-.json",
            "submit-1.txt",
            "done",
            "verdict.json.tmp",
            "submits-1.json",
        ] {
            assert_eq!(parse_drive(name, attempt), None, "{name}");
        }
        // Commands that don't parse.
        for (name, text) in [
            ("submit-1.json", "{"),
            ("submit-1.json", r#"{"session_id": "s"}"#),
            ("verdict.json", r#"{"verdict": "maybe"}"#),
            (
                "interrupt-1.json",
                r#"{"session_id": "s", "request_id": "r", "revoke_only": 1}"#,
            ),
        ] {
            assert!(
                matches!(action(name, text), Some(DriveAction::Unreadable(_))),
                "{name} {text}"
            );
        }
    }

    /// The chat-paste hook's files (`ATEM_TEST_CHAT_PASTE`): taken by name
    /// in name order and removed, anything else left alone, a file that
    /// doesn't read reported as such.
    #[test]
    fn chat_pastes_are_taken_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "paste-2.json",
            r#"{"session_id": "ses-aaaaaaaaaaaa", "text": "Also answer with SECOND."}"#,
        );
        write("paste-1.json", r#"{"session_id": "ses-aaaaaaaaaaaa"}"#);
        write("paste-3.json.tmp", r#"{"session_id": "s", "text": "t"}"#);
        write("done", "{}\n");
        let pastes = take_chat_pastes_in(dir.path());
        assert_eq!(
            pastes,
            [
                ChatPaste {
                    file: "paste-1.json".into(),
                    what: Err("text missing".into()),
                },
                ChatPaste {
                    file: "paste-2.json".into(),
                    what: Ok(("ses-aaaaaaaaaaaa".into(), "Also answer with SECOND.".into())),
                },
            ]
        );
        assert!(!dir.path().join("paste-1.json").exists());
        assert!(!dir.path().join("paste-2.json").exists());
        assert!(dir.path().join("paste-3.json.tmp").exists());
        assert!(take_chat_pastes_in(dir.path()).is_empty());
        for name in [
            "paste-.json",
            "paste-1.txt",
            "pastes-1.json",
            "paste-1.json.tmp",
        ] {
            assert!(!chat_paste_name(name), "{name}");
            assert_eq!(parse_chat_paste(name, "{}"), None, "{name}");
        }
        assert!(matches!(
            parse_chat_paste("paste-9.json", "{"),
            Some(ChatPaste { what: Err(_), .. })
        ));
    }

    /// The custody puts hook's files (`ATEM_TEST_CUSTODY_PUTS`, #234 row
    /// 7): taken by name in name order with their exact bytes and removed,
    /// anything else left alone; without its variable nothing is taken.
    #[test]
    fn custody_puts_are_taken_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("put-2.json", "{ \"b\": 2 }");
        write("put-1.json", "not json");
        write("put-3.json.tmp", "{}");
        write("done", "{}\n");
        assert_eq!(
            take_custody_puts_in(dir.path()),
            [
                ("put-1.json".to_string(), b"not json".to_vec()),
                ("put-2.json".to_string(), b"{ \"b\": 2 }".to_vec()),
            ]
        );
        assert!(!dir.path().join("put-2.json").exists());
        assert!(dir.path().join("put-3.json.tmp").exists());
        assert!(take_custody_puts_in(dir.path()).is_empty());
        for name in ["put-.json", "put-1.txt", "puts-1.json", "put-1.json.tmp"] {
            assert!(!custody_put_name(name), "{name}");
        }
        #[cfg(debug_assertions)]
        {
            assert!(
                std::env::var_os("ATEM_TEST_CUSTODY_PUTS").is_none(),
                "run the unit tests without ATEM_TEST_CUSTODY_PUTS"
            );
            assert!(custody_puts().is_empty());
        }
    }

    /// Without its variable the chat-paste hook is off: no file is taken,
    /// nothing is written.
    #[cfg(debug_assertions)]
    #[test]
    fn chat_paste_hook_is_off_without_its_variable() {
        assert!(
            std::env::var_os("ATEM_TEST_CHAT_PASTE").is_none(),
            "run the unit tests without ATEM_TEST_CHAT_PASTE"
        );
        assert!(!chat_paste_on());
        assert!(chat_pastes().is_empty());
        chat_pasted(&serde_json::json!({"file": "paste-1.json"}));
    }

    /// `ATEM_TEST_HOOK_EVENTS`'s line for an event file: the hook's pid and
    /// parent and its payload; the raw text for one not in the hook's
    /// format; `raw: null` for one too big to read. Lines go to the chat
    /// directory's own file.
    #[test]
    fn hook_event_lines_keep_the_payload() {
        let line = hook_event_line(
            1_793_000_000_500,
            7,
            "UserPromptSubmit",
            Some(("41 40\n{\"prompt\": \"hi\"}", 1_793_000_000_123)),
        );
        assert_eq!(
            line,
            serde_json::json!({"read_ms": 1_793_000_000_500u64, "seq": 7, "event": "UserPromptSubmit",
                "file_ms": 1_793_000_000_123i64, "pid": 41, "parent": 40,
                "payload": {"prompt": "hi"}})
        );
        let odd = hook_event_line(1, 8, "Stop", Some(("not a hook's", 2)));
        assert_eq!(
            odd,
            serde_json::json!({"read_ms": 1, "seq": 8, "event": "Stop", "file_ms": 2,
                "raw": "not a hook's"})
        );
        let big = hook_event_line(1, 9, "Stop", None);
        assert_eq!(
            big,
            serde_json::json!({"read_ms": 1, "seq": 9, "event": "Stop", "raw": null})
        );
        let keep = tempfile::tempdir().unwrap();
        let chat = std::path::Path::new("/run/atem/chat-1234");
        keep_hook_event_in(keep.path(), chat, &line);
        keep_hook_event_in(keep.path(), chat, &big);
        let kept = std::fs::read_to_string(keep.path().join("chat-1234.jsonl")).unwrap();
        assert_eq!(kept, format!("{line}\n{big}\n"));
    }

    /// Without its variable no hook event is kept.
    #[cfg(debug_assertions)]
    #[test]
    fn hook_events_are_not_kept_without_their_variable() {
        assert!(
            std::env::var_os("ATEM_TEST_HOOK_EVENTS").is_none(),
            "run the unit tests without ATEM_TEST_HOOK_EVENTS"
        );
        let chat = tempfile::tempdir().unwrap();
        assert!(!keep_hook_event(
            chat.path(),
            1,
            "Stop",
            Some(("1 2\n{}", 3))
        ));
        assert_eq!(std::fs::read_dir(chat.path()).unwrap().count(), 0);
    }

    /// Release builds compile the chat force send capture's hooks out.
    #[cfg(not(debug_assertions))]
    #[test]
    fn chat_paste_and_hook_events_are_off_in_release() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("paste-1.json");
        std::fs::write(&file, r#"{"session_id": "s", "text": "t"}"#).unwrap();
        // SAFETY: no other test writes these variables, and release builds
        // never read them at all.
        unsafe {
            std::env::set_var("ATEM_TEST_CHAT_PASTE", dir.path());
            std::env::set_var("ATEM_TEST_HOOK_EVENTS", dir.path());
        }
        assert!(!chat_paste_on());
        assert!(chat_pastes().is_empty());
        chat_pasted(&serde_json::json!({"file": "paste-1.json"}));
        assert!(file.exists());
        assert!(!dir.path().join("done").exists());
        assert!(!keep_hook_event(
            dir.path(),
            1,
            "Stop",
            Some(("1 2\n{}", 3))
        ));
    }

    /// Release builds compile the drive hook out: nothing is read or
    /// removed.
    #[cfg(not(debug_assertions))]
    #[test]
    fn host_work_drive_is_off_in_release() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("verdict.json");
        std::fs::write(&file, r#"{"verdict": "go"}"#).unwrap();
        // SAFETY: no other test reads or writes this variable, and release
        // builds never read it at all.
        unsafe { std::env::set_var("ATEM_TEST_HOST_WORK_DRIVE", dir.path()) };
        assert!(!host_work_drive_on());
        assert!(host_work_drive().is_empty());
        host_work_driven(&serde_json::json!({"file": "verdict.json"}));
        assert!(file.exists());
        assert!(!dir.path().join("done").exists());
    }

    /// Release builds compile the hook out: the variable turns nothing on.
    #[cfg(not(debug_assertions))]
    #[test]
    fn host_features_are_off_in_release() {
        // SAFETY: the tests that write this variable (this one and
        // `delegated::tests::release_builds_never_turn_on_host_features`)
        // write this one value, and release builds never read it at all.
        unsafe {
            std::env::set_var(
                "ATEM_TEST_HOST_FEATURES",
                "host.delegated,host.alerts,host.senders,host.unlock",
            )
        };
        assert_eq!(host_features(), HostFeatures::default());
        assert!(!host_features().delegated && !host_features().alerts && !host_features().senders);
        // Unlock custody's plumbing too, until the cutover (#234, row 13).
        assert!(!host_features().custody);
    }
}
