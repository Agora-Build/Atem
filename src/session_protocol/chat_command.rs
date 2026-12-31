//! A `!` command of the chat (session-v1 R9.19 "`!` in the chat") on its way
//! to the agent. It has one way in:
//!
//! 1. The r9 host takes such a submit out of the session's other messages
//!    ([`ChatCommand::of`]) and judges it at the committed device list
//!    ([`ChatCommand::judge`]).
//! 2. The runtime adds what only it knows ([`Door`]): the switch, the ids that
//!    were used on the connection, the statement's age, and whether the agent
//!    takes one now (`runtime::command_pass`).
//! 3. [`SessionHost::receive_command`] opens the door for this one message,
//!    and the lease and the journal follow as for any prompt.
//!
//! Without its door a submit with a `!` is refused, and what isn't a submit of
//! an app's (a task, another agent's message) by `chat::session::clean_prompt`.
//!
//! [`SessionHost::receive_command`]: super::host::SessionHost::receive_command
use super::wire::{self, Envelope, ErrorCode, Op, ReceiptKind};
use atem_client::account_key::SignedStatement;
use atem_client::commands::{self, CHAT_NEEDS_ALL_FIVE, ChatSubmit, Command, Refusal};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;
use atem_client::principal::Authority;
use atem_client::session::commands::read_chat_command;
use atem_client::session::r9::code;
use serde_json::{Value, json};

/// Why it is refused: the error's code and detail.
pub type Refused = (ErrorCode, Option<&'static str>);

/// What the runtime says of the one message it lets in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Door {
    /// The first refusal of those that come before the lease.
    pub refused: Option<Refused>,
    /// Why the agent takes no `!` command now (`busy`).
    pub busy: Option<&'static str>,
}

/// Whether a prompt with this payload is a `!` command: by its text, or since
/// it carries a statement.
pub fn is_one(payload: &Value) -> bool {
    let text = payload["text"].as_str().unwrap_or_default();
    commands::is_chat_command(text) || payload.get(wire::COMMAND_FIELD).is_some()
}

/// A prompt submit that is one, in either form.
pub struct ChatCommand {
    pub request_id: String,
    pub session_id: String,
    process_gen: String,
    payload: Value,
    deliver: bool,
}

/// What the r9 host found of one.
pub struct Judged {
    /// Its rules and its statement's, but for the age.
    pub refused: Option<Refused>,
    /// The statement, verified for this channel, whatever became of the
    /// submit. A service or a browser grant sends none.
    pub statement: Option<(Command, Hash32)>,
}

impl ChatCommand {
    pub fn of(message: &Envelope) -> Option<Self> {
        let (binding, request_id, payload, deliver) = match message {
            Envelope::Session(m) => match &m.op {
                Op::Submit {
                    binding,
                    request_id,
                    kind: ReceiptKind::Prompt,
                    payload,
                    deliver,
                    ..
                } => (
                    binding,
                    request_id.clone(),
                    payload.clone(),
                    deliver.is_some(),
                ),
                _ => return None,
            },
            Envelope::Family(f) => {
                let data = f.data.as_ref().filter(|d| d["op"] == "submit")?;
                if f.family != "agentChat" {
                    return None;
                }
                // chat-v1 has no `command`, and an answer to an approval no
                // text.
                let mut payload = json!({ "text": data["text"].as_str()? });
                if let Some(files) = data.get(wire::FILES_FIELD) {
                    payload[wire::FILES_FIELD] = files.clone();
                }
                let request_id = data["requestId"].as_str()?.to_owned();
                (
                    f.binding.as_ref()?,
                    request_id,
                    payload,
                    data.get("deliver").is_some(),
                )
            }
        };
        is_one(&payload).then(|| Self {
            request_id,
            session_id: binding.target.session_id.clone(),
            process_gen: binding.target.process_gen.clone(),
            payload,
            deliver,
        })
    }

    /// Judges it as `authority`'s on the channel `channel_id` of the host
    /// `host_id`; `list`: the committed device list, none while there is none
    /// to go by.
    pub fn judge(
        &self,
        authority: &Authority,
        list: Option<&Membership>,
        host_id: &str,
        channel_id: &str,
    ) -> Judged {
        let principal = &authority.principal;
        let list = || list.ok_or(Refusal::NeedsControl);
        let statement = self.statement().and_then(|signed| {
            let list = list().ok()?;
            let command =
                commands::verify_command(list, principal, host_id, channel_id, &signed).ok()?;
            Some((command, Hash32::of(&signed.statement)))
        });
        let submit = ChatSubmit {
            request_id: &self.request_id,
            session_id: &self.session_id,
            process_gen: &self.process_gen,
            text: self.payload["text"].as_str().unwrap_or_default(),
        };
        let checked = match &authority.scope {
            Some(scope) if !scope.may_command() => {
                Err((ErrorCode::Forbidden, Some(CHAT_NEEDS_ALL_FIVE)))
            }
            scope => read_chat_command(&self.payload, self.deliver, scope.is_none())
                .map_err(|why| (ErrorCode::InvalidRequest, Some(why)))
                .and_then(|signed| match signed {
                    None => Ok(()),
                    Some(signed) => list()
                        .and_then(|list| {
                            commands::verify_chat_command(
                                list, principal, host_id, channel_id, &signed, &submit,
                            )
                        })
                        .map(|_| ())
                        .map_err(refused),
                }),
        };
        Judged {
            refused: checked.err(),
            statement,
        }
    }

    /// The statement by itself, read whatever its submit is otherwise: one that
    /// is refused for its files is used up too.
    fn statement(&self) -> Option<SignedStatement> {
        let command = self.payload.get(wire::COMMAND_FIELD)?;
        let alone = json!({ "text": "!x", wire::COMMAND_FIELD: command });
        read_chat_command(&alone, false, true).ok()?
    }
}

/// The core's refusal of a statement, as the session's error.
pub fn refused(why: Refusal) -> Refused {
    let code = match why.code() {
        code::INVALID_REQUEST => ErrorCode::InvalidRequest,
        code::STALE_TARGET => ErrorCode::StaleTarget,
        _ => ErrorCode::Forbidden,
    };
    (code, Some(why.detail()))
}
