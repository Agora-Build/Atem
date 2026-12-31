//! The owner's commands (`host.commands`, session-v1 R9.19) in the bridge, and
//! the last word on the `!` commands of the chat ([`HostBridge::chat_command`],
//! `session_protocol::chat_command`): both have one switch, and one memory of
//! the ids that were used on a connection.
//!
//! Each pass answers the devices' requests, whose rights and signatures the
//! r9 host judged as they came ([`CommandCall`]), then tells the devices that
//! may see it whether commands are on, and those that have a session open
//! what changed of its runs. No request takes or needs the control lease.
use super::*;
use crate::chat::codex::adapter::FIRST_PROMPT;
use crate::chat::session::NOT_READY;
use crate::paths::PairingPaths;
use crate::runtime::command_runs::{Busy, CommandRuns, NewRun};
use crate::runtime::command_switch as switch;
use crate::runtime::worker_protocol::Held;
use crate::session_protocol::chat_command::{Door, Refused, refused};
use crate::session_protocol::host::{
    DETAIL_AGENT_BUSY, DETAIL_APPROVAL_WAITING, DETAIL_MENU_OPEN, DETAIL_QUESTION_ON_SCREEN,
    DETAIL_TASK_RUNNING, DETAIL_UNSENT_INPUT, code_name,
};
use crate::session_protocol::membership::HostPin;
use crate::session_protocol::r9::{ChatCommandCall, CommandCall};
use crate::session_protocol::wire::ErrorCode;
use atem_client::account_key::SignedStatement;
use atem_client::commands::{Command, CommandKind};
use atem_client::encoding::Hash32;
use atem_client::session::commands::{
    self as wire, CommandChanged, CommandText, Commands, CommandsRequest, RunState,
};
use atem_client::session::r9::SessionError;
use std::collections::hash_map::Entry;

/// The switch's file is read this often for what changed it without the
/// runtime, and at each request.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// More output of a run is told at most this often.
const MORE_EVERY: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(super) struct OwnerCommands {
    pub(super) runs: CommandRuns,
    /// The switch as it was last read, and when.
    on: bool,
    looked: Option<Instant>,
    /// Turned off, which couldn't be stored: off as long as this runtime runs.
    kept_off: bool,
    pub(super) connections: HashMap<String, Connection>,
}

/// What is kept of an attachment as long as it is there.
#[derive(Default)]
pub(super) struct Connection {
    /// The switch as it was last told.
    told: Option<bool>,
    open: Option<Open>,
    /// The statements that came here, by their ids. Each counts once, also one
    /// that was refused, or whose run isn't kept any more.
    taken: HashMap<String, Taken>,
}

struct Taken {
    statement: Hash32,
    /// It started its run.
    ran: bool,
}

/// What a statement is to the connection it came on.
enum Seen {
    New,
    /// It came before.
    Again {
        ran: bool,
    },
    /// Another one had its id.
    IdUsed,
}

impl Connection {
    /// Takes a statement the core verified, by its id: from now on it came
    /// before.
    fn take(&mut self, id: &str, statement: Hash32) -> Seen {
        match self.taken.entry(id.to_owned()) {
            Entry::Occupied(taken) if taken.get().statement == statement => Seen::Again {
                ran: taken.get().ran,
            },
            Entry::Occupied(_) => Seen::IdUsed,
            Entry::Vacant(place) => {
                place.insert(Taken {
                    statement,
                    ran: false,
                });
                Seen::New
            }
        }
    }
}

/// Whether a statement still counts as it comes: not on an earlier connection
/// of its device (`ended`), and not when it was held back on its way.
/// `elapsed_ms`: how long after its channel's welcome it came.
fn in_time(command: &Command, ended: bool, elapsed_ms: u64) -> Result<(), Refused> {
    if ended {
        return Err(NO_SUCH_RUN);
    }
    command.check_age(elapsed_ms).map_err(refused)
}

/// The session it gets the runs of.
struct Open {
    session: String,
    /// Each run as it was last told: its state and the size of its output.
    told: HashMap<String, (RunState, u64)>,
    /// When it may be told of more output.
    due: Instant,
}

impl Open {
    fn tell(&mut self, run: &wire::Run) {
        self.told.insert(run.run_id.clone(), (run.state, run.size));
        self.due = Instant::now() + MORE_EVERY;
    }
}

impl OwnerCommands {
    pub(super) fn marked_in(marks: Option<std::path::PathBuf>) -> Self {
        Self {
            runs: CommandRuns::marked_in(marks),
            ..Self::default()
        }
    }

    fn connection(&mut self, attachment: &str) -> &mut Connection {
        self.connections.entry(attachment.into()).or_default()
    }

    fn open_of(&mut self, attachment: &str) -> Option<&mut Open> {
        self.connections.get_mut(attachment)?.open.as_mut()
    }
}

const OFF: Refused = (ErrorCode::Forbidden, Some("commands are off on this host"));
const RUNS_ALREADY: Refused = (ErrorCode::Busy, Some("a command runs already"));
const NOT_STORED: Refused = (ErrorCode::Busy, Some("the switch can't be stored"));
const NO_SUCH_RUN: Refused = (ErrorCode::StaleTarget, None);
const ID_REUSED: Refused = (ErrorCode::RequestIdReused, None);

/// A message no reader would take; never sent, as an app would close its
/// channel on it.
fn unreadable(field: &'static str) -> Refused {
    eprintln!("atem runtime: a command's message isn't sent: {field}");
    (ErrorCode::Busy, None)
}

impl HostBridge {
    pub(super) fn command_pass(&mut self, cx: &mut Cx) {
        let host = &self.host;
        self.commands.runs.follow(|session| {
            let session = host.descriptor_of(session)?;
            Some(session.state == SessionState::Running)
        });
        let r9 = &self.r9;
        // What a connection that is gone started goes on.
        let connections = &mut self.commands.connections;
        connections.retain(|attachment, _| r9.owns(attachment));
        let looked = self.commands.looked;
        if looked.is_none_or(|at| at.elapsed() >= LOOK_EVERY) {
            self.commands_on();
        }
        self.command_calls(cx);
        self.tell_switch();
        self.tell_runs();
    }

    /// Carries out what the devices asked of the commands, and answers it.
    fn command_calls(&mut self, cx: &mut Cx) {
        for call in self.r9.take_command_calls() {
            let answer = self.command_call(&call, cx);
            let bytes = match answer {
                Ok(answer) => answer.to_string().into_bytes(),
                Err((code, detail)) => SessionError {
                    re: Some(call.request.id().to_owned()),
                    detail: detail.map(str::to_owned),
                    ..SessionError::new(&code_name(code))
                }
                .to_bytes(),
            };
            self.send_commands(&call.attachment, &bytes);
        }
    }

    /// One envelope of the router's. A `!` command in it goes to the session
    /// host with its door, before the next envelope is read, and after what was
    /// asked before it: the switch may be off now.
    pub(super) fn channel_envelope(&mut self, text: &str, cx: &mut Cx) {
        let effects = self.r9_call(|r9, parts| r9.on_envelope(text, parts));
        self.r9_exec(effects, cx);
        for call in self.r9.take_chat_commands() {
            self.command_calls(cx);
            self.chat_command(call, cx);
        }
    }

    pub(super) fn chat_command(&mut self, call: ChatCommandCall, cx: &mut Cx) {
        let refused = self.refused_command(&call).err();
        let door = Door {
            refused,
            busy: self.busy_for_shell(&call.command.session_id, cx),
        };
        let now = self.clock.now();
        let effects = (self.host).receive_command(&call.attachment, call.message, door, now);
        self.r9_exec(effects, cx);
    }

    /// The first refusal of a `!` command that comes before the lease. The id
    /// is used up here, whatever the answer will be: a verified statement's, and
    /// of what needs none (a service's, a browser grant's) the request's own.
    fn refused_command(&mut self, call: &ChatCommandCall) -> Result<(), Refused> {
        let on = self.commands_on();
        let id = &call.command.request_id;
        let connection = self.commands.connection(&call.attachment);
        let seen = match &call.judged.statement {
            Some((command, statement)) => connection.take(&command.run_id, *statement),
            None if on && call.judged.refused.is_none() => {
                connection.take(id, Hash32::of(id.as_bytes()))
            }
            None => Seen::New,
        };
        if !on {
            return Err(OFF);
        }
        if let Some(refused) = call.judged.refused {
            return Err(refused);
        }
        if let Some((command, _)) = &call.judged.statement {
            in_time(command, call.ended, call.elapsed_ms)?;
        }
        if !matches!(seen, Seen::New) || self.commands.runs.is_taken(id) {
            return Err(ID_REUSED);
        }
        Ok(())
    }

    /// Why the agent of `sid` takes no `!` command now, in the order of session-v1
    /// R9.19. A command given then would wait in Claude Code, and end what Codex
    /// does.
    fn busy_for_shell(&self, sid: &str, cx: &mut Cx) -> Option<&'static str> {
        let task = self.task_runs(sid) || self.rollback_next(sid);
        let keys = self.keys_go(sid);
        // Also a question's or a plan's card.
        let card = !self.host.pending_approvals(sid).is_empty();
        let session = session_of(cx, sid).filter(|s| s.chat_v1)?;
        let (state, held) = (session.chat.status().state, session.held);
        // One that waits for an answer doesn't work.
        let works = match state {
            ChatState::Working => held.is_none() && !card,
            ChatState::Ready => !session.chat.takes_prompt(),
            _ => false,
        };
        let approval = card || state == ChatState::Waiting || held == Some(Held::Approval);
        let first = [
            (works || keys, DETAIL_AGENT_BUSY),
            (task, DETAIL_TASK_RUNNING),
            (approval, DETAIL_APPROVAL_WAITING),
            (held == Some(Held::Question), DETAIL_QUESTION_ON_SCREEN),
            (session.menu(), DETAIL_MENU_OPEN),
            (
                // One set aside too, before it counts as text in the box
                // (`paste_with`).
                session.chat.has_unsent_input(session.draft_count()) || session.draft_aside,
                DETAIL_UNSENT_INPUT,
            ),
            (!session.shell, REOPEN_FOR_SHELL),
            (
                session.chat.status().detail.as_deref() == Some(FIRST_PROMPT),
                FIRST_PROMPT,
            ),
            (state == ChatState::Unknown, NOT_READY),
        ];
        let first = first.into_iter().find(|(applies, _)| *applies);
        first.map(|(_, detail)| detail)
    }

    /// The runtime starts: what one that was killed left of its commands ends.
    pub async fn end_left_commands(&self) {
        self.commands.runs.end_left().await;
    }

    /// The runtime ends: so do the commands, but the one in the session `but`,
    /// which asked for a restart.
    pub async fn end_commands(&mut self, but: Option<u32>) {
        self.commands.runs.end(but).await;
    }

    /// Whether commands are on, as the profile has it now. Turned off, what
    /// runs stops.
    pub fn commands_on(&mut self) -> bool {
        let on = self
            .switch_place()
            .is_some_and(|(paths, account, pin)| switch::is_on(paths, account, pin))
            && !self.commands.kept_off;
        if !on {
            self.commands.runs.stop_all();
        }
        self.commands.looked = Some(Instant::now());
        self.commands.on = on;
        on
    }

    /// The switch's place, and the pairing it counts in; none without a
    /// device list.
    fn switch_place(&self) -> Option<(&PairingPaths, &str, &HostPin)> {
        let paths = self.pairing.as_ref()?;
        let list = self.membership.as_ref().filter(|m| !m.unpaired())?;
        Some((paths, list.membership().account_id(), list.pin_of()))
    }

    pub(super) fn command_call(
        &mut self,
        call: &CommandCall,
        cx: &mut Cx,
    ) -> Result<Value, Refused> {
        let (attachment, re) = (&call.attachment, call.request.id());
        match &call.request {
            CommandsRequest::Set { on, .. } => {
                let on = self.set_switch(call, on.as_ref())?;
                return Ok(Commands::new(Some(re), on).to_json());
            }
            CommandsRequest::Run { signed, .. } => {
                let (session, now) = self.command_run(call, signed, cx)?;
                return self.run_answer(attachment, re, &session, now);
            }
            _ => {}
        }
        if !self.commands_on() {
            return Err(OFF);
        }
        match &call.request {
            CommandsRequest::Open { session_id, .. } => {
                let mut runs = Vec::new();
                self.commands.connection(attachment).open = None;
                if let Some(session) = session_id {
                    self.running_session(session, None)?;
                    runs = self.commands.runs.list(session);
                    let mut open = Open {
                        session: session.clone(),
                        told: HashMap::new(),
                        due: Instant::now(),
                    };
                    runs.iter().for_each(|run| open.tell(run));
                    self.commands.connection(attachment).open = Some(open);
                }
                let answer = wire::CommandRuns::new(re, session_id.as_deref(), runs);
                Ok(answer.map_err(unreadable)?.to_json())
            }
            CommandsRequest::Stop {
                session_id, run_id, ..
            } => {
                self.running_session(session_id, None)?;
                let now = self.commands.runs.stop(session_id, run_id);
                self.run_answer(attachment, re, session_id, now.ok_or(NO_SUCH_RUN)?)
            }
            CommandsRequest::Read {
                session_id,
                run_id,
                from,
                ..
            } => {
                self.running_session(session_id, None)?;
                let runs = &self.commands.runs;
                let run = runs.get(session_id, run_id).ok_or(NO_SUCH_RUN)?;
                if *from > run.size {
                    return Err((ErrorCode::InvalidRequest, Some("from")));
                }
                let read = runs.read(session_id, run_id, *from).ok_or(NO_SUCH_RUN)?;
                let answer = CommandText::new(re, run_id, read.from, read.text);
                Ok(answer.map_err(unreadable)?.to_json())
            }
            CommandsRequest::Set { .. } | CommandsRequest::Run { .. } => {
                unreachable!("answered above")
            }
        }
    }

    /// Turns commands on with the statement `on`, off without one. Whether they
    /// are on now.
    fn set_switch(
        &mut self,
        call: &CommandCall,
        on: Option<&SignedStatement>,
    ) -> Result<bool, Refused> {
        if let (Some(command), Some(signed)) = (&call.command, on) {
            let connection = self.commands.connection(&call.attachment);
            let seen = connection.take(&command.run_id, Hash32::of(&signed.statement));
            in_time(command, call.ended, call.elapsed_ms)?;
            if !matches!(seen, Seen::New) {
                return Err(ID_REUSED);
            }
        }
        let (paths, account, pin) = self.switch_place().ok_or(NOT_STORED)?;
        let stored = match on {
            Some(_) => switch::turn_on(paths, account, pin),
            None => switch::turn_off(paths),
        };
        if let Err(error) = stored {
            eprintln!("atem runtime: commands from Astation: {error:#}");
            // Off it is all the same, until this runtime ends.
            if on.is_none() {
                self.commands.kept_off = true;
                self.commands_on();
            }
            return Err(NOT_STORED);
        }
        self.commands.kept_off = false;
        let now = self.commands_on();
        self.commands.connection(&call.attachment).told = Some(now);
        let (now_on, device) = (if now { "on" } else { "off" }, &call.device_id);
        eprintln!("atem runtime: commands from Astation: {now_on}, by {device}");
        Ok(now)
    }

    /// Starts what a statement says, if it may the first time it comes; the
    /// same one again gets the run it started. The run with its session. All
    /// of it is one step: no other request comes between.
    fn command_run(
        &mut self,
        call: &CommandCall,
        signed: &SignedStatement,
        cx: &mut Cx,
    ) -> Result<(String, wire::Run), Refused> {
        let command = call.command.as_ref().ok_or(NO_SUCH_RUN)?;
        let CommandKind::Run(run) = &command.kind else {
            return Err(NO_SUCH_RUN);
        };
        let (session, run_id) = (&run.session_id, &command.run_id);
        let connection = self.commands.connection(&call.attachment);
        let seen = connection.take(run_id, Hash32::of(&signed.statement));
        if let Seen::Again { ran } = seen {
            let known = self.commands.runs.get(session, run_id).filter(|_| ran);
            return Ok((session.clone(), known.ok_or(NO_SUCH_RUN)?));
        }
        in_time(command, call.ended, call.elapsed_ms)?;
        if !self.commands_on() {
            return Err(OFF);
        }
        self.running_session(session, Some(&run.process_gen))?;
        if matches!(seen, Seen::IdUsed) || self.commands.runs.is_taken(run_id) {
            return Err(ID_REUSED);
        }
        let folder = session_of(cx, session).ok_or((ErrorCode::UnknownSession, None))?;
        let new = NewRun {
            run_id: run_id.clone(),
            device_id: call.device_id.clone(),
            text: run.text.clone(),
            folder: folder.cwd.clone(),
        };
        let now = self.commands.runs.start(session, new);
        let now = now.map_err(|Busy| RUNS_ALREADY)?;
        let connection = self.commands.connection(&call.attachment);
        if let Some(taken) = connection.taken.get_mut(run_id) {
            taken.ran = true;
        }
        Ok((session.clone(), now))
    }

    /// As a prompt's session is judged: there, still the process `gen`, and
    /// running.
    fn running_session(&self, session: &str, process_gen: Option<&str>) -> Result<(), Refused> {
        let session = self.host.descriptor_of(session);
        let session = session.ok_or((ErrorCode::UnknownSession, None))?;
        if process_gen.is_some_and(|of| of != session.process_gen) {
            return Err((ErrorCode::StaleTarget, None));
        }
        if session.state != SessionState::Running {
            return Err((ErrorCode::SessionClosed, None));
        }
        Ok(())
    }

    /// `run` as the answer to `attachment`, which needs no event of the same
    /// then.
    fn run_answer(
        &mut self,
        attachment: &str,
        re: &str,
        session: &str,
        run: wire::Run,
    ) -> Result<Value, Refused> {
        let open = self.commands.open_of(attachment);
        if let Some(open) = open.filter(|open| open.session == session) {
            open.tell(&run);
        }
        let answer = CommandChanged::new(Some(re), session, run);
        Ok(answer.map_err(unreadable)?.to_json())
    }

    /// `commands`, to each device that listed the sessions and may see it,
    /// then at each change.
    fn tell_switch(&mut self) {
        let on = self.commands.on;
        for attachment in self.host.registry_subscribers() {
            let connection = self.commands.connections.get(&attachment);
            let told = connection.and_then(|connection| connection.told);
            if told != Some(on) && self.sees_commands(&attachment) {
                let event = Commands::new(None, on).to_json().to_string();
                self.send_commands(&attachment, event.as_bytes());
                self.commands.connection(&attachment).told = Some(on);
            }
        }
    }

    /// `command`, to each device that has the run's session open: a start and
    /// an end at once, more output when it is due. One that falls behind gets
    /// what is newest once it caught up.
    fn tell_runs(&mut self) {
        let attachments: Vec<String> = self.commands.connections.keys().cloned().collect();
        for attachment in attachments {
            let Some(open) = &self.commands.connections[&attachment].open else {
                continue;
            };
            let more = Instant::now() >= open.due;
            let changed = self.commands.runs.changed(&open.session, &open.told, more);
            if changed.is_empty()
                || self.r9.backlog(&attachment) > R9_FRAME_BACKLOG
                || !self.sees_commands(&attachment)
            {
                continue;
            }
            for run in changed {
                let Some(open) = self.commands.open_of(&attachment) else {
                    break;
                };
                open.tell(&run);
                if let Ok(event) = CommandChanged::new(None, &open.session, run).map_err(unreadable)
                {
                    self.send_commands(&attachment, event.to_json().to_string().as_bytes());
                }
            }
        }
    }

    fn sees_commands(&mut self, attachment: &str) -> bool {
        self.r9_call(|r9, parts| r9.sees_commands(attachment, parts))
    }

    fn send_commands(&mut self, attachment: &str, bytes: &[u8]) {
        self.r9.send_commands(attachment, bytes, host_now().mono_ms);
    }
}
