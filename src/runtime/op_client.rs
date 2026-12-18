//! The CLI side of an Astation operation (`atem pair`, `atem pair verify`,
//! `atem cred unlock|projects`, the paired-token refresh): asks `atem
//! runtime` (started on demand) to run it on its link, shows what it prints,
//! answers its questions from the terminal (`/dev/tty`, never stdin) and
//! ends with its result. It never opens a connection to Astation itself.

use super::client::RuntimeClient;
use super::protocol::{
    AnswerValue, AskKind, ClientMsg, OpKind, OpOptions, PrintLevel, RuntimeMsg, RuntimeStatus,
};
use crate::pair_verify::CodeAnswer;
use anyhow::{Result, anyhow, bail};
use std::time::Duration;

/// What the CLI says when the runtime can't run the operation.
pub const NO_RUNTIME: &str =
    "Pairing and unlock run in the atem runtime, which couldn't be reached";

/// How the CLI shows an operation and answers its questions.
pub(crate) trait CliUi {
    fn print(&mut self, level: PrintLevel, text: &str);
    fn ask(&mut self, kind: AskKind, text: &str) -> impl std::future::Future<Output = AnswerValue>;
}

/// The terminal: output on stdout/stderr, answers from `/dev/tty`.
pub(crate) struct Terminal;

impl CliUi for Terminal {
    fn print(&mut self, level: PrintLevel, text: &str) {
        match level {
            PrintLevel::Info => println!("{text}"),
            PrintLevel::Warn | PrintLevel::Error => eprintln!("{text}"),
        }
    }

    async fn ask(&mut self, kind: AskKind, text: &str) -> AnswerValue {
        let text = crate::memory::unlock::shown(text);
        let answer = tokio::task::spawn_blocking(move || match kind {
            AskKind::YesNo => {
                match crate::pair_verify::prompt_yes_no(&format!("{text} Type y or n: ")) {
                    CodeAnswer::Match => AnswerValue::Yes,
                    CodeAnswer::Refused => AnswerValue::No,
                    CodeAnswer::NoTerminal(detail) => AnswerValue::NoTerminal(detail),
                    CodeAnswer::Unanswered(detail) => AnswerValue::Unanswered(detail),
                    CodeAnswer::Interrupted => AnswerValue::Unanswered("interrupted".into()),
                }
            }
            AskKind::Text => text_answer(crate::pair_verify::prompt_text(&format!("{text} "))),
        })
        .await;
        answer.unwrap_or_else(|error| AnswerValue::Unanswered(error.to_string()))
    }
}

/// The terminal with everything the operation prints on stderr, for a
/// command whose stdout carries its own output (`atem cred get`'s value).
pub(crate) struct StderrTerminal;

impl CliUi for StderrTerminal {
    fn print(&mut self, _: PrintLevel, text: &str) {
        eprintln!("{text}");
    }

    async fn ask(&mut self, kind: AskKind, text: &str) -> AnswerValue {
        Terminal.ask(kind, text).await
    }
}

/// A text answer read from the terminal (`prompt_text`): the line, or why
/// there is none in the reader's own words.
fn text_answer(read: Result<String, CodeAnswer>) -> AnswerValue {
    match read {
        Ok(line) => AnswerValue::Text(line),
        Err(CodeAnswer::NoTerminal(detail)) => AnswerValue::NoTerminal(detail),
        Err(CodeAnswer::Unanswered(detail)) => AnswerValue::Unanswered(detail),
        // `prompt_text` gives none of these; no answer either way.
        Err(CodeAnswer::Interrupted | CodeAnswer::Match | CodeAnswer::Refused) => {
            AnswerValue::Unanswered("interrupted".into())
        }
    }
}

/// Runs `kind` in this user's runtime (started if needed), on the terminal.
pub async fn run(kind: OpKind, options: OpOptions) -> Result<()> {
    let client = RuntimeClient::connect_or_start()
        .await
        .map_err(|error| anyhow!("{NO_RUNTIME}: {error:#}"))?;
    run_with(client, kind, options, &mut Terminal).await
}

/// [`run`], printing only on stderr (`StderrTerminal`).
pub async fn run_on_stderr(kind: OpKind, options: OpOptions) -> Result<()> {
    let client = RuntimeClient::connect_or_start()
        .await
        .map_err(|error| anyhow!("{NO_RUNTIME}: {error:#}"))?;
    run_with(client, kind, options, &mut StderrTerminal).await
}

/// Collects what an operation prints (nothing goes to the screen, which a
/// TUI may own); questions are left unanswered.
#[derive(Default)]
pub(crate) struct Quiet {
    pub lines: Vec<String>,
}

impl CliUi for Quiet {
    fn print(&mut self, _: PrintLevel, text: &str) {
        self.lines.push(text.to_string());
    }

    async fn ask(&mut self, _: AskKind, _: &str) -> AnswerValue {
        AnswerValue::NoTerminal("this operation runs without a terminal".into())
    }
}

/// Runs `kind` without printing; what it printed, or its error with them.
pub async fn run_quiet(kind: OpKind, options: OpOptions) -> Result<Vec<String>> {
    let client = RuntimeClient::connect_or_start()
        .await
        .map_err(|error| anyhow!("{NO_RUNTIME}: {error:#}"))?;
    let mut quiet = Quiet::default();
    match run_with(client, kind, options, &mut quiet).await {
        Ok(()) => Ok(quiet.lines),
        Err(error) if quiet.lines.is_empty() => Err(error),
        Err(error) => Err(anyhow!("{error:#} ({})", quiet.lines.join("; "))),
    }
}

/// Runs `kind` through `client`, shown on `ui`; the operation's result.
pub(crate) async fn run_with(
    mut client: RuntimeClient,
    kind: OpKind,
    options: OpOptions,
    ui: &mut impl CliUi,
) -> Result<()> {
    let request_id = uuid::Uuid::new_v4().to_string();
    client
        .send(&ClientMsg::AstationOp {
            request_id: request_id.clone(),
            kind,
            options,
        })
        .await?;
    loop {
        match client.recv().await? {
            None => bail!(
                "the atem runtime closed the connection during the {}; nothing more is known",
                kind.as_str()
            ),
            Some(RuntimeMsg::Print {
                request_id: re,
                level,
                text,
            }) if re == request_id => ui.print(level, &text),
            Some(RuntimeMsg::Ask {
                request_id: re,
                question_id,
                kind,
                text,
            }) if re == request_id => {
                let value = ui.ask(kind, &text).await;
                client
                    .send(&ClientMsg::Answer {
                        request_id: request_id.clone(),
                        question_id,
                        value,
                    })
                    .await?;
            }
            Some(RuntimeMsg::Done {
                request_id: re,
                ok,
                error,
                custody_gen,
            }) if re == request_id => {
                return match (ok, error) {
                    (true, _) => {
                        if let Some(host_trust_gen) = custody_gen {
                            // A debug build's test hook may shorten it.
                            let wait = super::test_hooks::custody_wait().unwrap_or(CUSTODY_WAIT);
                            await_custody(&mut client, host_trust_gen, ui, wait).await;
                        }
                        Ok(())
                    }
                    (false, Some(error)) => Err(anyhow!(error)),
                    (false, None) => Err(anyhow!("the {} failed", kind.as_str())),
                };
            }
            Some(RuntimeMsg::Error { text, op }) if op.as_deref() == Some("astation_op") => {
                bail!(text)
            }
            Some(_) => {}
        }
    }
}

/// How long `atem pair` waits for the runtime's first custody rotation
/// after a verification under unlock custody's gate (the custody plan's row
/// 12, ruling O7).
pub const CUSTODY_WAIT: Duration = Duration::from_secs(60);
/// How often it asks the runtime meanwhile.
const CUSTODY_POLL: Duration = Duration::from_millis(500);

/// After a verification under unlock custody's gate (`Done::custody_gen`,
/// the custody plan's row 12, ruling O7): the operation ended (its link
/// never proves a route), so the runtime's first custody rotation runs
/// now. Waits up to `wait` for the runtime to report it complete in
/// `host_trust_gen` (`CustodyProgress::complete_in`), then says so, or
/// that custody is pending, what it waits for (the runtime's `Custody:`
/// line) and that `atem status` shows when it completes. Never a failure:
/// the pairing succeeded either way.
pub(crate) async fn await_custody(
    client: &mut RuntimeClient,
    host_trust_gen: u64,
    ui: &mut impl CliUi,
    wait: Duration,
) {
    ui.print(
        PrintLevel::Info,
        &format!(
            "Waiting up to {} s for the first custody rotation...",
            wait.as_secs()
        ),
    );
    let deadline = tokio::time::Instant::now() + wait;
    let mut last = None;
    loop {
        match runtime_status(client, deadline).await {
            Some(status) => {
                if custody_complete(&status, host_trust_gen) {
                    for line in custody_lines(Some(&status), true) {
                        ui.print(PrintLevel::Info, &line);
                    }
                    return;
                }
                last = Some(status);
            }
            // No answer by the deadline, or the runtime went away: the
            // connection can't be asked again.
            None => break,
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::time::sleep(left.min(CUSTODY_POLL)).await;
    }
    for line in custody_lines(last.as_ref(), false) {
        ui.print(PrintLevel::Info, &line);
    }
}

/// The runtime's status over the operation's connection, by `deadline`;
/// none when it closed the connection, didn't answer in time or answered
/// something that doesn't read.
async fn runtime_status(
    client: &mut RuntimeClient,
    deadline: tokio::time::Instant,
) -> Option<RuntimeStatus> {
    client.send(&ClientMsg::Status).await.ok()?;
    let answer = async {
        loop {
            match client.recv().await {
                Ok(Some(RuntimeMsg::Status { status })) => return Some(status),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return None,
            }
        }
    };
    tokio::time::timeout_at(deadline, answer)
        .await
        .ok()
        .flatten()
}

/// The runtime reports this pairing's first custody rotation complete.
fn custody_complete(status: &RuntimeStatus, host_trust_gen: u64) -> bool {
    status
        .custody_progress
        .as_ref()
        .is_some_and(|progress| progress.complete_in(host_trust_gen))
}

/// What the wait ends with: the rotation `complete`, or custody pending,
/// each with the runtime's `Custody:` line when it reported one.
fn custody_lines(status: Option<&RuntimeStatus>, complete: bool) -> Vec<String> {
    let line = status.and_then(|s| s.custody.as_deref());
    let mut lines = Vec::new();
    if complete {
        lines.push(
            "Custody complete: the first custody rotation sealed this device's storage key to its custodians."
                .to_string(),
        );
        lines.extend(line.map(|line| format!("Custody: {line}")));
    } else {
        lines.push(
            "Custody pending: the first custody rotation hasn't completed yet, so a copy of this disk still opens without a custodian."
                .to_string(),
        );
        lines.extend(line.map(|line| format!("Custody: {line}")));
        lines.push(
            "The pairing is done; the runtime goes on with the rotation, and `atem status` shows when it completes."
                .to_string(),
        );
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `atem pair`'s wait for the first custody rotation (the custody
    /// plan's row 12): done only when the runtime reports custody no longer
    /// pending with its last complete rotation in this pairing's
    /// generation (an earlier generation's, or none, is still pending);
    /// what it ends with either way.
    #[test]
    fn the_custody_wait_ends_on_this_generations_first_rotation() {
        use crate::runtime::protocol::CustodyProgress;
        let with = |pending: bool, complete_gen: Option<u64>| RuntimeStatus {
            custody: Some("the line".into()),
            custody_progress: Some(CustodyProgress {
                pending,
                complete_gen,
            }),
            ..RuntimeStatus::default()
        };
        assert!(custody_complete(&with(false, Some(2)), 2));
        assert!(!custody_complete(&with(true, Some(2)), 2), "pending");
        assert!(
            !custody_complete(&with(false, Some(1)), 2),
            "an earlier generation's"
        );
        assert!(!custody_complete(&with(true, None), 2));
        assert!(!custody_complete(&RuntimeStatus::default(), 2), "unknown");

        let done = custody_lines(Some(&with(false, Some(2))), true);
        assert!(done[0].starts_with("Custody complete"), "{done:?}");
        assert_eq!(done[1], "Custody: the line");
        let pending = custody_lines(Some(&with(true, None)), false);
        assert!(pending[0].starts_with("Custody pending"), "{pending:?}");
        assert_eq!(pending[1], "Custody: the line");
        assert!(pending[2].contains("`atem status` shows when it completes"));
        // No status: the pending lines alone.
        assert_eq!(custody_lines(None, false).len(), 2);
    }

    /// A text answer read from the terminal: its line, or why there is none
    /// in the reader's own words (Ctrl-D at `Continue? [y/N]` says the
    /// terminal closed, never a debug form).
    #[test]
    fn a_text_answer_says_why_there_is_none_plainly() {
        assert_eq!(text_answer(Ok("y".into())), AnswerValue::Text("y".into()));
        assert_eq!(
            text_answer(Err(CodeAnswer::NoTerminal("no tty".into()))),
            AnswerValue::NoTerminal("no tty".into())
        );
        assert_eq!(
            text_answer(Err(CodeAnswer::Unanswered(
                "the terminal closed before you answered".into()
            ))),
            AnswerValue::Unanswered("the terminal closed before you answered".into())
        );
        assert_eq!(
            text_answer(Err(CodeAnswer::Interrupted)),
            AnswerValue::Unanswered("interrupted".into())
        );
    }
}
