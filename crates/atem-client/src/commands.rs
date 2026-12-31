//! Commands of the owner (session-v1 R9.19): a shell command the host runs
//! in a session's folder, signed by the device it comes from with a fresh
//! confirmation each time, and the switch that allows them on a host. This
//! module is the statement and its signature; the messages are
//! [`crate::session::commands`].
//!
//! ```text
//! atem-command-v1 = enc(label, account, signer, host_id, channel_id, kind,
//!                       session_id, process_gen, run_id, text)
//! ```
//!
//! `kind` is `on` (turn the switch on; the last four fields are empty) or
//! `run`. `signer` is the device of the channel it goes over and
//! `channel_id` that channel's, which is new with every connection: a
//! statement fits no other one. The statement is its own signing input,
//! signed by the signer's `auth_key`: 64 bytes, low S.
//!
//! **The app** builds it on the open connection
//! ([`crate::connect::Attached::command_run_request`]), shows the person the
//! text of the held statement ([`CommandRequest::statement`]), signs and
//! sends it. **The host** checks it with [`verify_command`] against its
//! committed device list.
//!
//! Vectors: `designs/protocol/fixtures/session/commands-v1.json`
//! (`scripts/gen-command-vectors.py`).
use crate::account_key::SignedStatement;
use crate::channel::Principal;
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::dec;
use crate::keys::{PublicKey, normalize_signature};
use crate::membership::entry::id_ok;
use crate::membership::{MemberStatus, Membership, Role};
use crate::session::r9::{SessionError, code};
use crate::session::wire::{is_session_id, is_uuid_v4};

/// A command's text is at most this many bytes of UTF-8.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// A statement is at most this many bytes: the longest text, and room for
/// the ids.
pub const MAX_STATEMENT_BYTES: usize = 32 * 1024;

/// `atem-command-v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub account: String,
    /// The device that signs it, the channel's (its device-list
    /// `device_id`).
    pub signer: String,
    /// The host it is for (its device-list `host_id`).
    pub host_id: String,
    /// The channel it goes over: 32 lowercase hex characters.
    pub channel_id: String,
    pub kind: CommandKind,
}

/// The statement's `kind`, and the fields only a run has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandKind {
    /// `on`: the switch.
    On,
    Run(CommandRun),
}

/// What a `run` statement asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    pub session_id: String,
    pub process_gen: String,
    /// A new UUID v4 of the app's.
    pub run_id: String,
    /// Exactly what runs.
    pub text: String,
}

impl CommandKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            CommandKind::On => "on",
            CommandKind::Run(_) => "run",
        }
    }
}

/// What keeps a text from being run: the first that applies, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextProblem {
    Empty,
    /// Over 16 KiB.
    TooLong,
    /// A control character other than line feed and tab.
    ControlCharacter,
    /// A character that changes the reading direction.
    DirectionCharacter,
}

impl TextProblem {
    /// The reader's reason.
    pub const fn reason(self) -> &'static str {
        match self {
            TextProblem::Empty => "text is empty",
            TextProblem::TooLong => "text is over 16 KiB",
            TextProblem::ControlCharacter => "text has a control character",
            TextProblem::DirectionCharacter => {
                "text has a character that changes the reading direction"
            }
        }
    }
}

/// The rule of a command's text, so that what the person reads is what runs:
/// 1 byte to 16 KiB, no control character but line feed and tab, none that
/// changes the reading direction.
pub fn check_text(text: &str) -> Result<(), TextProblem> {
    let direction = |c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if text.is_empty() {
        Err(TextProblem::Empty)
    } else if text.len() > MAX_TEXT_BYTES {
        Err(TextProblem::TooLong)
    } else if has_control(text) {
        Err(TextProblem::ControlCharacter)
    } else if text.chars().any(direction) {
        Err(TextProblem::DirectionCharacter)
    } else {
        Ok(())
    }
}

/// A control character other than line feed and tab.
pub(crate) fn has_control(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
}

fn is_channel_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A field that is UTF-8 and follows `rule`.
fn field(
    bytes: &[u8],
    rule: impl FnOnce(&str) -> bool,
    why: &'static str,
) -> Result<String, &'static str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| rule(text))
        .map(str::to_owned)
        .ok_or(why)
}

impl Command {
    /// What its signer signs: the statement itself, under its label.
    pub fn signing_input(&self) -> SigningInput {
        let run: [&str; 4] = match &self.kind {
            CommandKind::On => ["", "", "", ""],
            CommandKind::Run(run) => [&run.session_id, &run.process_gen, &run.run_id, &run.text],
        };
        let mut fields = vec![
            self.account.as_bytes(),
            self.signer.as_bytes(),
            self.host_id.as_bytes(),
            self.channel_id.as_bytes(),
            self.kind.as_str().as_bytes(),
        ];
        fields.extend(run.map(str::as_bytes));
        SigningInput::fields(SignLabel::Command, &fields)
    }

    /// The exact bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.signing_input().as_bytes().to_vec()
    }

    /// The strict reader. `Err` is the one reason it is refused with, the
    /// first in this order: its size, `enc`, the label, the number of
    /// fields, then each field in the statement's order.
    pub fn parse(statement: &[u8]) -> Result<Command, &'static str> {
        if statement.len() > MAX_STATEMENT_BYTES {
            return Err("a command statement is at most 32 KiB");
        }
        let fields = dec(statement).map_err(|_| "truncated")?;
        if fields.first().copied() != Some(SignLabel::Command.as_str().as_bytes()) {
            return Err("unexpected label");
        }
        let [
            _,
            account,
            signer,
            host_id,
            channel_id,
            kind,
            session_id,
            process_gen,
            run_id,
            text,
        ] = fields[..]
        else {
            return Err("a command statement has 10 fields");
        };
        Ok(Command {
            account: field(account, |t| !t.is_empty(), "account is empty or not UTF-8")?,
            signer: field(signer, id_ok, "signer is outside the id rule")?,
            host_id: field(host_id, id_ok, "host_id is outside the id rule")?,
            channel_id: field(
                channel_id,
                is_channel_id,
                "channel_id isn't 32 lowercase hex characters",
            )?,
            kind: match kind {
                b"on" => {
                    for (field, why) in [
                        (session_id, "session_id isn't empty with on"),
                        (process_gen, "process_gen isn't empty with on"),
                        (run_id, "run_id isn't empty with on"),
                        (text, "text isn't empty with on"),
                    ] {
                        if !field.is_empty() {
                            return Err(why);
                        }
                    }
                    CommandKind::On
                }
                b"run" => CommandKind::Run(CommandRun {
                    session_id: field(session_id, is_session_id, "session_id isn't a session id")?,
                    process_gen: field(
                        process_gen,
                        is_uuid_v4,
                        "process_gen isn't a lowercase UUID v4",
                    )?,
                    run_id: field(run_id, is_uuid_v4, "run_id isn't a lowercase UUID v4")?,
                    text: {
                        let text = field(text, |_| true, "text isn't UTF-8")?;
                        check_text(&text).map_err(TextProblem::reason)?;
                        text
                    },
                }),
                _ => return Err("kind isn't on or run"),
            },
        })
    }
}

// ------------------------------------------------------------- refusals

/// Why a host refuses a statement, or a device's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It breaks a rule of the reader: the reason.
    Invalid(&'static str),
    /// The device doesn't hold `control` at the list's head.
    NeedsControl,
    /// The device doesn't hold `manage` at the list's head.
    NeedsManage,
    /// The signature, the signer, the account, the host or the channel isn't
    /// right, or the list is frozen.
    SignatureDoesntFit,
}

impl Refusal {
    /// The session error's `code`.
    pub const fn code(self) -> &'static str {
        match self {
            Refusal::Invalid(_) => code::INVALID_REQUEST,
            _ => code::FORBIDDEN,
        }
    }

    /// The session error's `detail`.
    pub const fn detail(self) -> &'static str {
        match self {
            Refusal::Invalid(why) => why,
            Refusal::NeedsControl => "needs control",
            Refusal::NeedsManage => "needs manage",
            Refusal::SignatureDoesntFit => "the signature doesn't fit",
        }
    }

    /// The session `error` answering the request `re`.
    pub fn to_error(self, re: Option<&str>) -> SessionError {
        SessionError {
            re: re.map(str::to_owned),
            detail: Some(self.detail().to_owned()),
            ..SessionError::new(self.code())
        }
    }
}

// --------------------------------------------------------------- rights

/// The `auth_key` of `device_id`, a current native member holding `control`
/// at `list`'s head, and `manage` too where `manage` asks for it.
fn device_key(list: &Membership, device_id: &str, manage: bool) -> Result<PublicKey, Refusal> {
    let member = list
        .member(device_id)
        .filter(|state| state.status == MemberStatus::Active)
        .map(|state| &state.member)
        .filter(|member| member.has_role(Role::Control))
        .ok_or(Refusal::NeedsControl)?;
    if manage && !member.has_role(Role::Manage) {
        return Err(Refusal::NeedsManage);
    }
    Ok(member.auth_key.clone())
}

/// Whether `principal`, a channel's, may use commands at `list`'s head (the
/// host's committed head, asked at every request): a native member holding
/// `control`, and `manage` too where `manage` asks for it (`commands_set`,
/// also to turn them off). Nobody on a frozen list.
pub fn check_rights(list: &Membership, principal: &Principal, manage: bool) -> Result<(), Refusal> {
    match principal {
        Principal::Native { device_id } if list.frozen().is_none() => {
            device_key(list, device_id, manage).map(|_| ())
        }
        _ => Err(Refusal::NeedsControl),
    }
}

// ------------------------------------------------------------- the host

/// The host's check of a signed statement that came over the channel
/// `channel_id` of `principal`, against its committed `list`; `host_id` is
/// the host's own. The first that fails decides:
///
/// 1. the reader's rules ([`Command::parse`]): `invalid_request`, its reason;
/// 2. the list isn't frozen and the signer is this channel's device
///    (`the signature doesn't fit`), with `control` at the list's head
///    (`needs control`), for `on` with `manage` too (`needs manage`);
/// 3. the signature, by the signer's `auth_key` over the exact bytes;
/// 4. the account, the host and the channel. For 3 and 4: `the signature
///    doesn't fit`.
pub fn verify_command(
    list: &Membership,
    principal: &Principal,
    host_id: &str,
    channel_id: &str,
    signed: &SignedStatement,
) -> Result<Command, Refusal> {
    let command = Command::parse(&signed.statement).map_err(Refusal::Invalid)?;
    let own = matches!(principal, Principal::Native { device_id } if *device_id == command.signer);
    if list.frozen().is_some() || !own {
        return Err(Refusal::SignatureDoesntFit);
    }
    let key = device_key(list, &command.signer, command.kind == CommandKind::On)?;
    let input = command.signing_input();
    debug_assert_eq!(input.as_bytes(), signed.statement);
    key.verify(&input, &signed.signature)
        .map_err(|_| Refusal::SignatureDoesntFit)?;
    if command.account != list.account_id()
        || command.host_id != host_id
        || command.channel_id != channel_id
    {
        return Err(Refusal::SignatureDoesntFit);
    }
    Ok(command)
}

// -------------------------------------------------------------- the app

/// A statement waiting for its signature, held as its exact bytes: nothing
/// changes it any more, so what the app shows from [`Self::statement`] is
/// what is signed and what runs.
#[derive(Debug, Clone)]
pub struct CommandRequest {
    command: Command,
    input: SigningInput,
    key: PublicKey,
}

/// The request for `command`, checked as the host will: the reader's rules,
/// the account (`list`'s) and the signer's rights at `list`'s head. An app
/// builds one on its connection, which fills in everything but the text
/// ([`crate::connect::Attached::command_run_request`]).
pub fn command_request(list: &Membership, command: Command) -> Result<CommandRequest, Refusal> {
    let input = command.signing_input();
    let command = Command::parse(input.as_bytes()).map_err(Refusal::Invalid)?;
    if list.frozen().is_some() || command.account != list.account_id() {
        return Err(Refusal::SignatureDoesntFit);
    }
    let key = device_key(list, &command.signer, command.kind == CommandKind::On)?;
    Ok(CommandRequest {
        command,
        input,
        key,
    })
}

impl CommandRequest {
    /// The held statement: what the person reads and confirms.
    pub fn statement(&self) -> &Command {
        &self.command
    }

    /// Its exact bytes.
    pub fn bytes(&self) -> &[u8] {
        self.input.as_bytes()
    }

    /// What the device's `auth_key` signs, after a fresh confirmation each
    /// time.
    pub fn signing_input(&self) -> &SigningInput {
        &self.input
    }

    /// The statement with its signature, as it is sent: `signature` (64
    /// bytes, either S) normalized to low S, once it verifies under the
    /// signer's `auth_key`.
    pub fn finish(&self, signature: &[u8]) -> Result<SignedStatement, Refusal> {
        let bad = |_| Refusal::SignatureDoesntFit;
        let signature = normalize_signature(self.key.alg(), signature.to_vec()).map_err(bad)?;
        self.key.verify(&self.input, &signature).map_err(bad)?;
        Ok(SignedStatement {
            statement: self.input.as_bytes().to_vec(),
            signature,
        })
    }
}
