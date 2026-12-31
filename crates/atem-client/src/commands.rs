//! Commands of the owner (session-v1 R9.19): a shell command the host runs
//! in a session's folder, signed by the device it comes from with a fresh
//! confirmation each time, and the switch that allows them on a host. This
//! module is the statement and its signature; the messages are
//! [`crate::session::commands`].
//!
//! ```text
//! atem-command-v1 = enc(label, account, signer, host_id, channel_id,
//!                       u64(age_ms), kind, session_id, process_gen, run_id,
//!                       text)
//! ```
//!
//! `kind` is `on` (turn the switch on; `session_id`, `process_gen` and `text`
//! are empty), `run`, or `chat`: a message of the chat that starts with `!`,
//! which the agent runs itself. `text` is then the whole prompt and `run_id`
//! the submit's `request_id` ([`verify_chat_command`]). `signer` is the device
//! of the channel it goes over and `channel_id` that channel's, which is new
//! with every connection: a statement fits no other one. `age_ms` is how long
//! after the channel's welcome it was built, so a host refuses one that was
//! held back ([`Command::check_age`]). The statement is its own signing input,
//! signed by the signer's P-256 `auth_key`: 64 bytes, low S.
//!
//! **The app** builds it on the open connection
//! ([`crate::connect::Attached::command_run_request`]), shows the person the
//! text of the held statement ([`CommandRequest::statement`]), signs and
//! sends it. **The host** checks it with [`verify_command`] against its
//! committed device list, then its age.
//!
//! Vectors: `designs/protocol/fixtures/session/commands-v1.json`
//! (`scripts/gen-command-vectors.py`).
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use crate::account_key::SignedStatement;
use crate::canonical::MAX_SAFE_INTEGER;
use crate::channel::Principal;
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::dec;
use crate::identity::{
    is_attached, is_blank_like, is_variation_selector, is_visible, joiner_in_place, tag_sequences,
};
use crate::keys::{Alg, PublicKey, normalize_signature};
use crate::membership::entry::id_ok;
use crate::membership::{MemberStatus, Membership, Role};
use crate::session::r9::{SessionError, code};
use crate::session::wire::{is_session_id, is_uuid_v4};

/// A command's text is at most this many bytes of UTF-8.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// A statement is at most this many bytes: the longest text, and room for
/// the ids.
pub const MAX_STATEMENT_BYTES: usize = 32 * 1024;

/// A host takes a statement for at most this long after it was built.
pub const MAX_DELAY_MS: u64 = 5 * 60 * 1000;

/// An app's count of a statement's age is at most this far ahead of the host's.
pub const MAX_AHEAD_MS: u64 = 30 * 1000;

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
    /// How long after the channel's welcome it was built, in ms, by the app's
    /// clock: at most 2^53-1.
    pub age_ms: u64,
    /// A new UUID v4 of the app's, also with `on`: a host takes each once in
    /// a connection.
    pub run_id: String,
    pub kind: CommandKind,
}

/// The statement's `kind`, and the fields only a run has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandKind {
    /// `on`: the switch.
    On,
    /// `run`: the host runs it.
    Run(CommandRun),
    /// `chat`: the agent runs it, a prompt with its `!`.
    Chat(CommandRun),
}

/// What a `run` or a `chat` statement asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    pub session_id: String,
    pub process_gen: String,
    /// Exactly what runs.
    pub text: String,
}

impl CommandKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            CommandKind::On => "on",
            CommandKind::Run(_) => "run",
            CommandKind::Chat(_) => "chat",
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
    /// A character that a person doesn't see, where no text needs it.
    HiddenCharacter,
    /// A space other than the ordinary one (U+0020), which the shell doesn't
    /// take for a space.
    OtherSpace,
    /// A space or a tab between a line's last backslash and its end: the line
    /// reads as joined to the next, and isn't.
    BlankAfterBackslash,
}

impl TextProblem {
    /// The reader's reason.
    pub const fn reason(self) -> &'static str {
        match self {
            TextProblem::Empty => "text is empty",
            TextProblem::TooLong => "text is over 16 KiB",
            TextProblem::ControlCharacter => "text has a control character",
            TextProblem::HiddenCharacter => "text has a hidden character",
            TextProblem::OtherSpace => "text has a space other than the ordinary one",
            TextProblem::BlankAfterBackslash => "text has a space after the \\ at a line's end",
        }
    }
}

/// The rule of a command's text, so that what the person reads is what runs:
/// 1 byte to 16 KiB, no control character but line feed and tab, no hidden
/// character, no space but the ordinary one, no blank after the backslash that
/// would join a line to the next.
///
/// Hidden is what shows as nothing ([`is_blank_like`]): format characters, the
/// direction marks among them, line and paragraph separators, variation
/// selectors, other default-ignorable characters and U+2800. Allowed is what
/// real text needs, by the rules of a display name ([`crate::identity`]): U+200C
/// and U+200D between two visible characters, a variation selector right after
/// a visible one, the tags of a flag. The characters on both sides of a U+200C
/// or a U+200D aren't ASCII, nor is the one before a variation selector: what
/// the shell gives a meaning is ASCII, and none of them hides beside it.
///
/// Hidden are also characters whose glyph is empty, and a combining mark with
/// nothing to stand on.
pub fn check_text(text: &str) -> Result<(), TextProblem> {
    let space = |c: char| c.general_category() == GeneralCategory::SpaceSeparator;
    if text.is_empty() {
        Err(TextProblem::Empty)
    } else if text.len() > MAX_TEXT_BYTES {
        Err(TextProblem::TooLong)
    } else if has_control(text) {
        Err(TextProblem::ControlCharacter)
    } else if has_hidden(text) {
        Err(TextProblem::HiddenCharacter)
    } else if text.chars().any(|c| c != ' ' && space(c)) {
        Err(TextProblem::OtherSpace)
    } else if has_blank_after_backslash(text) {
        Err(TextProblem::BlankAfterBackslash)
    } else {
        Ok(())
    }
}

/// A character that shows as nothing, a space aside, where no text needs it.
/// `text` has no control character but line feed and tab.
fn has_hidden(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let tags = tag_sequences(&chars);
    let needed = |i: usize| match chars[i] {
        '\u{200c}' | '\u{200d}' => {
            let before = chars[..i].iter().rev().find(|c| !is_attached(**c));
            joiner_in_place(&chars, &tags, i)
                && !before.is_some_and(char::is_ascii)
                && !chars[i + 1].is_ascii()
        }
        c if is_variation_selector(c) => {
            i > 0 && is_visible(chars[i - 1]) && !chars[i - 1].is_ascii()
        }
        _ => tags[i],
    };
    chars.iter().enumerate().any(|(i, c)| {
        let hidden = is_blank_like(*c)
            && !matches!(c, '\n' | '\t')
            && c.general_category() != GeneralCategory::SpaceSeparator
            && !needed(i);
        hidden || has_empty_glyph(*c)
    }) || has_stray_mark(&chars)
}

/// A character that fonts draw as nothing though Unicode has it as a visible
/// one: a musical null notehead, the blanks of Egyptian hieroglyphs, the Khitan
/// filler, U+FFFC, and the noncharacters.
fn has_empty_glyph(c: char) -> bool {
    matches!(
        c,
        '\u{fdd0}'..='\u{fdef}'
            | '\u{fffc}'
            | '\u{13441}'..='\u{13442}'
            | '\u{16fe4}'
            | '\u{1d159}'
    ) || c as u32 & 0xfffe == 0xfffe
}

/// A combining mark with nothing to stand on: at the start of the text, or on
/// an ASCII character that is no letter or digit. There it would split what the
/// shell reads as one (`&&`, a `#` after a space), and a person may not see it.
/// A pause mark of the Quran (U+06D6 to U+06DC) may stand between two spaces,
/// where its text has it. The marks that only join two letters (U+1039, U+17D2,
/// U+2D7F, U+1107F) show as nothing elsewhere: they stand on no ASCII character.
fn has_stray_mark(chars: &[char]) -> bool {
    let is_mark = |c: char| {
        matches!(
            c.general_category(),
            GeneralCategory::NonspacingMark
                | GeneralCategory::SpacingMark
                | GeneralCategory::EnclosingMark
        )
    };
    // The last character that is no mark.
    let mut base = None;
    for (i, c) in chars.iter().enumerate() {
        if !is_mark(*c) {
            base = Some(*c);
            continue;
        }
        let joins = matches!(c, '\u{1039}' | '\u{17d2}' | '\u{2d7f}' | '\u{1107f}');
        let pause = matches!(c, '\u{6d6}'..='\u{6dc}')
            && chars[..i].ends_with(&[' '])
            && chars.get(i + 1) == Some(&' ');
        let stands = base.is_some_and(|b| !b.is_ascii() || b.is_ascii_alphanumeric() && !joins);
        if !stands && !pause {
            return true;
        }
    }
    false
}

/// A line that ends with an odd number of backslashes and then blanks, and has
/// a line after it: it reads as joined to that one, but the last backslash
/// escapes the blank, and the next line runs by itself.
fn has_blank_after_backslash(text: &str) -> bool {
    let (lines, _last) = text.rsplit_once('\n').unwrap_or_default();
    lines.split('\n').any(|line| {
        let end = line.trim_end_matches([' ', '\t']);
        let backslashes = end.len() - end.trim_end_matches('\\').len();
        end.len() < line.len() && backslashes % 2 == 1
    })
}

/// A control character other than line feed and tab.
pub(crate) fn has_control(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
}

// ------------------------------------------------------ `!` in the chat

/// A `!` command of a service or a browser grant that lacks one of
/// [`crate::principal::COMMAND_OPS`] (`forbidden`).
pub const CHAT_NEEDS_ALL_FIVE: &str = "a ! command needs all five permissions";
/// One of the owner's devices sent it without its statement
/// (`invalid_request`, as the ones below).
pub const CHAT_NEEDS_CONFIRMATION: &str = "a ! command needs its confirmation";
/// Something stands before the `!`, if only a blank.
pub const CHAT_STARTS_WITH: &str = "a ! command starts with the !";
/// Nothing but blanks after the `!`.
pub const CHAT_EMPTY: &str = "a ! command is empty";
/// It has a line feed.
pub const CHAT_ONE_LINE: &str = "a command is one line";
/// `files` beside it.
pub const CHAT_NO_FILES: &str = "a ! command takes no files";
/// `deliver` beside it.
pub const CHAT_NEVER_WAITS: &str = "a ! command never waits";

/// Whether a prompt's text is a `!` command: the first character that a person
/// sees of it (not [`is_blank_like`]) is `!`. It may still break
/// [`check_chat_text`]: an agent takes ` !ls` for an ordinary message and may
/// run it by itself, so such a text is refused and never passed on.
pub fn is_chat_command(text: &str) -> bool {
    text.trim_start_matches(is_blank_like).starts_with('!')
}

/// The rule of a `!` command's text, the whole prompt: a command's
/// ([`check_text`]), then it starts with `!`, has something after it that isn't
/// blank, and is one line. `Err` is the first one broken, fit for the error's
/// `detail`.
pub fn check_chat_text(text: &str) -> Result<(), &'static str> {
    check_text(text).map_err(TextProblem::reason)?;
    let command = text.strip_prefix('!').ok_or(CHAT_STARTS_WITH)?;
    if command.trim().is_empty() {
        Err(CHAT_EMPTY)
    } else if command.contains('\n') {
        Err(CHAT_ONE_LINE)
    } else {
        Ok(())
    }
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
        let (session_id, process_gen, text) = match &self.kind {
            CommandKind::On => ("", "", ""),
            CommandKind::Run(run) | CommandKind::Chat(run) => {
                (&*run.session_id, &*run.process_gen, &*run.text)
            }
        };
        SigningInput::fields(
            SignLabel::Command,
            &[
                self.account.as_bytes(),
                self.signer.as_bytes(),
                self.host_id.as_bytes(),
                self.channel_id.as_bytes(),
                &self.age_ms.to_be_bytes(),
                self.kind.as_str().as_bytes(),
                session_id.as_bytes(),
                process_gen.as_bytes(),
                self.run_id.as_bytes(),
                text.as_bytes(),
            ],
        )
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
            age_ms,
            kind,
            session_id,
            process_gen,
            run_id,
            text,
        ] = fields[..]
        else {
            return Err("a command statement has 11 fields");
        };
        let account = field(account, |t| !t.is_empty(), "account is empty or not UTF-8")?;
        let signer = field(signer, id_ok, "signer is outside the id rule")?;
        let host_id = field(host_id, id_ok, "host_id is outside the id rule")?;
        let channel_id = field(
            channel_id,
            is_channel_id,
            "channel_id isn't 32 lowercase hex characters",
        )?;
        let age_ms = u64::from_be_bytes(age_ms.try_into().map_err(|_| "age_ms isn't 8 bytes")?);
        if age_ms > MAX_SAFE_INTEGER {
            return Err("age_ms is above 2^53-1");
        }
        let asked = match kind {
            b"on" if !session_id.is_empty() => return Err("session_id isn't empty with on"),
            b"on" if !process_gen.is_empty() => return Err("process_gen isn't empty with on"),
            b"on" => None,
            b"run" | b"chat" => Some((
                field(session_id, is_session_id, "session_id isn't a session id")?,
                field(
                    process_gen,
                    is_uuid_v4,
                    "process_gen isn't a lowercase UUID v4",
                )?,
            )),
            _ => return Err("kind isn't on, run or chat"),
        };
        let run_id = field(run_id, is_uuid_v4, "run_id isn't a lowercase UUID v4")?;
        let kind = match asked {
            None if text.is_empty() => CommandKind::On,
            None => return Err("text isn't empty with on"),
            Some((session_id, process_gen)) => {
                let text = field(text, |_| true, "text isn't UTF-8")?;
                let chat = kind == b"chat";
                match chat {
                    true => check_chat_text(&text)?,
                    false => check_text(&text).map_err(TextProblem::reason)?,
                }
                let run = CommandRun {
                    session_id,
                    process_gen,
                    text,
                };
                match chat {
                    true => CommandKind::Chat(run),
                    false => CommandKind::Run(run),
                }
            }
        };
        Ok(Command {
            account,
            signer,
            host_id,
            channel_id,
            age_ms,
            run_id,
            kind,
        })
    }

    /// The host's check of a statement's age, after [`verify_command`]:
    /// `elapsed_ms` is how long ago the host sent this channel's welcome. The
    /// app and the host count from the same welcome, each by a clock that goes
    /// on while the machine sleeps and doesn't jump when the time is set, so
    /// neither has to know the time of day. Refused when more than
    /// [`MAX_DELAY_MS`] lie between, since it was held back on its way or
    /// confirmed too late, and when it is more than [`MAX_AHEAD_MS`] ahead of
    /// the host's count, which would let it be held back for longer.
    pub fn check_age(&self, elapsed_ms: u64) -> Result<(), Refusal> {
        if elapsed_ms > self.age_ms.saturating_add(MAX_DELAY_MS) {
            Err(Refusal::TooLongAgo)
        } else if self.age_ms > elapsed_ms.saturating_add(MAX_AHEAD_MS) {
            Err(Refusal::TimeDoesntFit)
        } else {
            Ok(())
        }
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
    /// The builder's: the device's `auth_key` can't sign one. (At a host such
    /// a signature doesn't fit.)
    NotP256,
    /// The signature, the signer, the account, the host or the channel isn't
    /// right, or the list is frozen.
    SignatureDoesntFit,
    /// It reached the host too long after it was built
    /// ([`Command::check_age`]).
    TooLongAgo,
    /// Its age is ahead of the host's count (the same check).
    TimeDoesntFit,
}

impl Refusal {
    /// The session error's `code`.
    pub const fn code(self) -> &'static str {
        match self {
            Refusal::Invalid(_) => code::INVALID_REQUEST,
            Refusal::TooLongAgo | Refusal::TimeDoesntFit => code::STALE_TARGET,
            _ => code::FORBIDDEN,
        }
    }

    /// The session error's `detail`.
    pub const fn detail(self) -> &'static str {
        match self {
            Refusal::Invalid(why) => why,
            Refusal::NeedsControl => "needs control",
            Refusal::NeedsManage => "needs manage",
            Refusal::NotP256 => "the signer's auth_key isn't P-256",
            Refusal::SignatureDoesntFit => "the signature doesn't fit",
            Refusal::TooLongAgo => "confirmed too long ago",
            Refusal::TimeDoesntFit => "its time doesn't fit",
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
/// 3. the signature, by the signer's P-256 `auth_key` over the exact bytes;
/// 4. the account, the host and the channel. For 3 and 4: `the signature
///    doesn't fit`.
///
/// Its age is [`Command::check_age`]'s, which a host asks only for a statement
/// it hasn't taken yet.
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
    if key.alg() != Alg::P256 {
        return Err(Refusal::SignatureDoesntFit);
    }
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

/// The prompt submit a `!` command came with, as the host read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatSubmit<'a> {
    pub request_id: &'a str,
    pub session_id: &'a str,
    pub process_gen: &'a str,
    /// The prompt.
    pub text: &'a str,
}

/// [`verify_command`] for the statement of a `!` command, then that it is of
/// kind `chat` and says what `submit` does: its text, its `request_id` as the
/// `run_id`, its session and process (else `the signature doesn't fit`). Its age
/// is [`Command::check_age`]'s here too.
pub fn verify_chat_command(
    list: &Membership,
    principal: &Principal,
    host_id: &str,
    channel_id: &str,
    signed: &SignedStatement,
    submit: &ChatSubmit<'_>,
) -> Result<Command, Refusal> {
    let command = verify_command(list, principal, host_id, channel_id, signed)?;
    if !command.says(submit) {
        return Err(Refusal::SignatureDoesntFit);
    }
    Ok(command)
}

impl Command {
    /// Whether it is of kind `chat` and says what `submit` does.
    pub(crate) fn says(&self, submit: &ChatSubmit<'_>) -> bool {
        let CommandKind::Chat(chat) = &self.kind else {
            return false;
        };
        let said = ChatSubmit {
            request_id: &self.run_id,
            session_id: &chat.session_id,
            process_gen: &chat.process_gen,
            text: &chat.text,
        };
        said == *submit
    }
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
/// the account (`list`'s), the signer's rights at `list`'s head and its key,
/// which is P-256. An app
/// builds one on its connection, which fills in everything but the text
/// ([`crate::connect::Attached::command_run_request`]).
pub fn command_request(list: &Membership, command: Command) -> Result<CommandRequest, Refusal> {
    let input = command.signing_input();
    let command = Command::parse(input.as_bytes()).map_err(Refusal::Invalid)?;
    if list.frozen().is_some() || command.account != list.account_id() {
        return Err(Refusal::SignatureDoesntFit);
    }
    let key = device_key(list, &command.signer, command.kind == CommandKind::On)?;
    if key.alg() != Alg::P256 {
        return Err(Refusal::NotP256);
    }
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
