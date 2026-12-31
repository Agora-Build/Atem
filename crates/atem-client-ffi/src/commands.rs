//! The owner's commands on a host (session-v1 R9.19) over
//! `atem_client::commands` and `atem_client::session::commands`: the signed
//! statement, and the messages of `host.commands` as an app reads them.
//!
//! - **To turn commands on, and to run one**, the app asks its open
//!   connection for the request (`ClientConnection::commands_on_request`,
//!   `command_run_request`: a [`CommandRequest`]). It shows the person
//!   `statement()`, with the whole text of a run on a page of its own,
//!   signs `sign_request()` (purpose `Command`, a fresh confirmation every
//!   time) with the device's key, and sends what `finish(signature)`
//!   returns (`send_commands_set`, `send_command_run`); `sign_command` signs
//!   and finishes in one call. A statement fits only the connection it was
//!   built on, and the host takes it for five minutes.
//! - **A `!` command of the chat**, which the agent runs and reads, is the same
//!   with `ClientConnection::chat_command_request` and `submit_chat_command`,
//!   whose answers are a prompt's receipts. [`is_chat_command`] says which text
//!   is one.
//! - `ClientConnection::send_command_open`, `send_command_stop` and
//!   `send_command_read` need no statement, nor does turning commands off.
//! - [`command_text_problem`] says while the person types why a text can't
//!   run.
//! - **What the host sends** arrives as `session` `Family` events with the
//!   `op` `commands`, `command`, `command_runs` or `command_text`, read by
//!   [`command_message_read`]. An answer to nothing asked fails `on_frame`
//!   `malformed` and closes the channel; a refusal arrives as
//!   `ClientEvent::Error` with `re`.
//!
//! Vectors: `designs/protocol/fixtures/session/commands-v1.json`.
use std::sync::Arc;

use atem_client::KeyId;
use atem_client::commands as core;
use atem_client::session::commands as messages;

use crate::credentials::CredSigned;
use crate::error::{AtemError, Result};
use crate::items::session_data;
use crate::log::MembershipLog;
use crate::types::SignRequest;

// ------------------------------------------------------------ the text

unit_enum! {
    /// What keeps a text from being run.
    pub enum CommandTextProblem {
        Empty,
        /// Over 16 KiB of UTF-8.
        TooLong,
        /// A control character other than line feed and tab.
        ControlCharacter,
        /// One that a person doesn't see, where no text needs it: a format
        /// character (a direction mark, U+200B, …), a line separator, a stray
        /// variation selector, a combining mark on a space or a sign. The text
        /// wouldn't read as it runs.
        HiddenCharacter,
        /// A space other than the ordinary one (U+00A0, U+3000, …), which the
        /// shell doesn't take for a space. The app can offer to replace them.
        OtherSpace,
        /// A space or a tab after the backslash at a line's end: the line reads
        /// as joined to the next, which would run by itself.
        BlankAfterBackslash,
    }
}

/// Why `text` can't be run, the first that applies in the order of
/// [`CommandTextProblem`]; none: it can.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn command_text_problem(text: String) -> Option<CommandTextProblem> {
    let problem = core::check_text(&text).err()?;
    Some(match problem {
        core::TextProblem::Empty => CommandTextProblem::Empty,
        core::TextProblem::TooLong => CommandTextProblem::TooLong,
        core::TextProblem::ControlCharacter => CommandTextProblem::ControlCharacter,
        core::TextProblem::HiddenCharacter => CommandTextProblem::HiddenCharacter,
        core::TextProblem::OtherSpace => CommandTextProblem::OtherSpace,
        core::TextProblem::BlankAfterBackslash => CommandTextProblem::BlankAfterBackslash,
    })
}

/// Whether the host takes a prompt of this text for a `!` command of the chat
/// (session-v1 R9.19): its first character that shows something is `!`. Show
/// the look of a command by this rule; a device sends such a text with
/// `ClientConnection::chat_command_request` and `submit_chat_command`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn is_chat_command(text: String) -> bool {
    core::is_chat_command(&text)
}

// ------------------------------------------------------- the statement

io_record! {
    /// The fields of `atem-command-v1`.
    pub struct CommandStatement {
        pub account: String,
        /// The device that signs it, this connection's.
        pub signer: String,
        /// The host it is for.
        pub host_id: String,
        /// The channel it goes over, new with every connection.
        pub channel_id: String,
        /// How long after the connection's welcome it was built, in ms.
        pub age_ms: u64,
        /// A new UUID v4. The run's id, by which `CommandRun` names it.
        pub run_id: String,
        /// What runs; none: the statement turns commands on.
        pub run: Option<CommandRunStatement>,
    }
}

io_record! {
    /// What a statement runs, and where.
    pub struct CommandRunStatement {
        pub session_id: String,
        pub process_gen: String,
        /// Exactly what runs. In the chat the whole prompt, with its `!`.
        pub text: String,
        /// True: a `!` command of the chat, which the agent runs and reads.
        /// False: the host runs it, and the agent sees nothing of it.
        pub in_chat: bool,
    }
}

fn statement_info(command: &core::Command) -> CommandStatement {
    let run = |run: &core::CommandRun, in_chat| CommandRunStatement {
        session_id: run.session_id.clone(),
        process_gen: run.process_gen.clone(),
        text: run.text.clone(),
        in_chat,
    };
    CommandStatement {
        account: command.account.clone(),
        signer: command.signer.clone(),
        host_id: command.host_id.clone(),
        channel_id: command.channel_id.clone(),
        age_ms: command.age_ms,
        run_id: command.run_id.clone(),
        run: match &command.kind {
            core::CommandKind::On => None,
            core::CommandKind::Run(asked) => Some(run(asked, false)),
            core::CommandKind::Chat(asked) => Some(run(asked, true)),
        },
    }
}

fn command_of(statement: CommandStatement) -> core::Command {
    core::Command {
        account: statement.account,
        signer: statement.signer,
        host_id: statement.host_id,
        channel_id: statement.channel_id,
        age_ms: statement.age_ms,
        run_id: statement.run_id,
        kind: match statement.run {
            None => core::CommandKind::On,
            Some(asked) => {
                let run = core::CommandRun {
                    session_id: asked.session_id,
                    process_gen: asked.process_gen,
                    text: asked.text,
                };
                match asked.in_chat {
                    true => core::CommandKind::Chat(run),
                    false => core::CommandKind::Run(run),
                }
            }
        },
    }
}

/// A command statement read strictly, for a key provider that shows the text
/// from a sign request's `input`. `Invalid{malformed}` otherwise, its
/// `detail` the one reason. Nothing is verified.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn command_statement_read(statement: Vec<u8>) -> Result<CommandStatement> {
    let command = core::Command::parse(&statement).map_err(AtemError::malformed)?;
    Ok(statement_info(&command))
}

/// A command statement waiting for its signature (an immutable handle): what
/// `statement()` shows is what is signed, and what runs. An app gets one from
/// its connection (`ClientConnection::commands_on_request`,
/// `command_run_request`), which fills in everything but the text.
///
/// Refused (`Request`, its `detail` the host's words) before the person is
/// asked, as the host would refuse it: a statement outside the reader's rules
/// (the reason, as `text has a control character`), another account than the
/// log's or a frozen log (`the signature doesn't fit`), a signer without
/// `control` at the log's head (`needs control`), or without `manage` for the
/// switch (`needs manage`), and one whose key isn't P-256 (`the signer's
/// auth_key isn't P-256`).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CommandRequest {
    request: core::CommandRequest,
    key_id: String,
}

impl CommandRequest {
    pub(crate) fn of(request: core::CommandRequest, key_id: String) -> Self {
        CommandRequest { request, key_id }
    }

    pub(crate) fn build(
        log: &MembershipLog,
        statement: CommandStatement,
        key_id: String,
    ) -> Result<Self> {
        core::command_request(&log.lock(), command_of(statement))
            .map(|request| Self::of(request, key_id))
            .map_err(|refusal| AtemError::request(refusal.detail()))
    }

    /// The request signed through a key provider of the core's (a software
    /// store: tests and tools, never a device's key).
    #[cfg(feature = "wasm")]
    pub(crate) fn sign_through(
        &self,
        provider: &dyn atem_client::provider::KeyProvider,
    ) -> Result<CredSigned> {
        self.finish(provider.sign(
            &KeyId::new(self.key_id.clone()),
            self.request.signing_input(),
        )?)
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CommandRequest {
    /// The request for a statement given whole, to be signed by `key_id`: for
    /// tests. An app asks its connection.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        log: Arc<MembershipLog>,
        statement: CommandStatement,
        key_id: String,
    ) -> Result<Arc<Self>> {
        Self::build(&log, statement, key_id).map(Arc::new)
    }

    /// What the device's key signs: purpose `Command`, always a fresh
    /// confirmation; the label `atem-command-v1`, `input` the statement
    /// itself, no `body_json` (show `statement()`).
    pub fn sign_request(&self) -> SignRequest {
        crate::provider::sign_request(
            &KeyId::new(self.key_id.clone()),
            self.request.signing_input(),
        )
    }

    /// The held statement's fields: what the person reads and confirms.
    pub fn statement(&self) -> CommandStatement {
        statement_info(self.request.statement())
    }

    /// The held statement's exact bytes.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.request.bytes().to_vec()
    }

    /// The statement with its signature, ready to send: `signature` (64
    /// bytes, `r‖s`, either S) normalized to low S, once it verifies
    /// under the signer's key in the log over the held statement
    /// (`Invalid{bad_signature}` otherwise).
    pub fn finish(&self, signature: Vec<u8>) -> Result<CredSigned> {
        let signed = self
            .request
            .finish(&signature)
            .map_err(|refusal| invalid("bad_signature", refusal.detail()))?;
        Ok(CredSigned {
            statement: signed.statement,
            signature: signed.signature,
        })
    }
}

fn invalid(code: &str, detail: impl Into<String>) -> AtemError {
    AtemError::Invalid {
        code: code.into(),
        detail: detail.into(),
    }
}

/// `request` signed at once through the app's provider, which is asked
/// `sign_request()` (purpose `Command`, a fresh confirmation), then finished:
/// what `send_commands_set` and `send_command_run` take. Show the person the
/// text first. `Invalid{cancelled}` when the person declined,
/// `Invalid{signing_failed}` when the provider failed otherwise,
/// `Invalid{bad_signature}` when the key isn't the signer's in the log.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_command(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    request: Arc<CommandRequest>,
) -> Result<CredSigned> {
    let signature = provider.sign(request.sign_request()).map_err(|e| match e {
        crate::provider::ProviderError::Cancelled { reason } => invalid("cancelled", reason),
        other => invalid("signing_failed", other.to_string()),
    })?;
    request.finish(signature)
}

// -------------------------------------------------------- the messages

unit_enum! {
    /// How a run stands.
    pub enum CommandRunState {
        Running,
        /// It ended by itself, with `exit_code`.
        Exited,
        /// Somebody stopped it.
        Stopped,
        /// It was stopped after 30 minutes.
        TimedOut,
        /// It couldn't be started.
        Failed,
    }
}

record! {
    /// A run as it is now.
    pub struct CommandRun {
        pub run_id: String,
        /// The device it came from.
        pub device_id: String,
        /// The command.
        pub text: String,
        /// The host's clock, in ms: only for the time of day.
        pub started_at: u64,
        /// None: it runs.
        pub ended_at: Option<u64>,
        /// How long it has run, or took, in ms: count on from here.
        pub elapsed_ms: u64,
        pub state: CommandRunState,
        /// 0 to 255; there exactly with `Exited`.
        pub exit_code: Option<u8>,
        /// How many bytes of output there were so far.
        pub size: u64,
    }
}

data_enum! {
    /// What a host sends about commands (`command_message_read`). `re` is the
    /// `id` of the request a message answers; none: an event.
    pub enum CommandMessage {
        /// Whether commands are on at the host: once after its first
        /// `sessions`, at each change, and the answer to `send_commands_set`.
        /// A host that sends none has no commands: show no tab and no switch.
        Commands { re: Option<String>, on: bool },
        /// A run as it is now: the answer to `send_command_run` and
        /// `send_command_stop`, and an event when a run of the open session
        /// starts, has new output and ends.
        Command { re: Option<String>, session_id: String, run: CommandRun },
        /// A session's runs, the oldest first: the answer to
        /// `send_command_open`. `session_id` none: the events ended.
        CommandRuns { re: String, session_id: Option<String>, runs: Vec<CommandRun> },
        /// A part of a run's output: the answer to `send_command_read`.
        /// `from` and `next`, which is where `text` ends and what to ask with
        /// next, count bytes of UTF-8 in the whole output. A `from` higher
        /// than asked for: the bytes between were left out.
        CommandText { re: String, run_id: String, from: u64, text: String, next: u64 },
    }
}

fn run_info(run: messages::Run) -> CommandRun {
    use messages::RunState;
    CommandRun {
        run_id: run.run_id,
        device_id: run.device_id,
        text: run.text,
        started_at: run.started_at,
        ended_at: run.ended_at,
        elapsed_ms: run.elapsed_ms,
        state: match run.state {
            RunState::Running => CommandRunState::Running,
            RunState::Exited(_) => CommandRunState::Exited,
            RunState::Stopped => CommandRunState::Stopped,
            RunState::TimedOut => CommandRunState::TimedOut,
            RunState::Failed => CommandRunState::Failed,
        },
        exit_code: run.state.exit_code(),
        size: run.size,
    }
}

/// Reads a `commands`, a `command`, a `command_runs` or a `command_text` from
/// the message a `ClientEvent::Family` carries.
///
/// A malformed one is `Invalid{malformed}`, its `detail` the field that
/// breaks its rule (`op` for a message that is none of the four); JSON that
/// isn't strict is `Invalid{not_strict_json}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn command_message_read(message_json: String) -> Result<CommandMessage> {
    let data = session_data(&message_json)?;
    let read = || {
        Ok(match data["op"].as_str() {
            Some("commands") => {
                let commands = messages::Commands::from_data(&data)?;
                CommandMessage::Commands {
                    re: commands.re,
                    on: commands.on,
                }
            }
            Some("command") => {
                let changed = messages::CommandChanged::from_data(&data)?;
                CommandMessage::Command {
                    re: changed.re,
                    session_id: changed.session_id,
                    run: run_info(changed.run),
                }
            }
            Some("command_runs") => {
                let runs = messages::CommandRuns::from_data(&data)?;
                CommandMessage::CommandRuns {
                    re: runs.re,
                    session_id: runs.session_id,
                    runs: runs.runs.into_iter().map(run_info).collect(),
                }
            }
            Some("command_text") => {
                let text = messages::CommandText::from_data(&data)?;
                CommandMessage::CommandText {
                    re: text.re,
                    run_id: text.run_id,
                    from: text.from,
                    text: text.text,
                    next: text.next,
                }
            }
            _ => return Err("op"),
        })
    };
    read().map_err(AtemError::malformed)
}
