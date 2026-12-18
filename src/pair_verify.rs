//! `atem pair` and `atem pair verify` device verification: the safety-code confirmation (read from
//! the terminal, never from stdin) and what happens when verification fails
//! (the pending pin is dropped and Astation is told, unless it cancelled).

use anyhow::{Result, anyhow, bail};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;
use crate::websocket_client::{AstationClient, AstationMessage};

/// How long Astation has to answer `verifyCommit` (older Astations never do).
pub(crate) const FIRST_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the user has to approve on the Mac with Touch ID.
pub(crate) const TOUCH_ID_TIMEOUT: Duration = Duration::from_secs(300);

/// The question the runtime asks (the CLI adds "Type y or n: ").
pub(crate) const CODES_QUESTION: &str = "Does the code on your Mac match?";
#[cfg(test)]
const PROMPT: &str = "Does the code on your Mac match? Type y or n: ";
/// Longer answers are cut (they are never y/n anyway).
const MAX_LINE: usize = 256;

/// The user's answer to "does the code match?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CodeAnswer {
    Match,
    Refused,
    /// No answer: the terminal closed or couldn't be read.
    Unanswered(String),
    /// There is no terminal to ask on.
    NoTerminal(String),
    /// The CLI went away (interrupted) before it answered.
    Interrupted,
}

/// The terminal the confirmation is read from and the prompt written to.
pub(crate) trait Terminal: Read + Write {
    /// Discards anything typed before the prompt.
    fn discard_pending(&mut self);
}

#[cfg(unix)]
impl Terminal for std::fs::File {
    fn discard_pending(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: tcflush on a descriptor this File owns.
        unsafe {
            libc::tcflush(self.as_raw_fd(), libc::TCIFLUSH);
        }
    }
}

/// Asks until the answer is y/yes (match) or n/no (refused). Keys typed
/// before the prompt are discarded first, and the input is read a byte at a
/// time, so nothing beyond the answer line is consumed.
#[cfg(test)]
pub(crate) fn ask_codes_match<T: Terminal>(terminal: &mut T) -> CodeAnswer {
    ask_yes_no(terminal, PROMPT)
}

/// Asks `prompt` until the answer is y/yes or n/no (`ask_codes_match`).
pub(crate) fn ask_yes_no<T: Terminal>(terminal: &mut T, prompt: &str) -> CodeAnswer {
    terminal.discard_pending();
    loop {
        if let Err(error) = terminal
            .write_all(prompt.as_bytes())
            .and_then(|_| terminal.flush())
        {
            return CodeAnswer::Unanswered(format!("couldn't write to the terminal ({error})"));
        }
        match read_line(terminal) {
            Ok(None) => {
                return CodeAnswer::Unanswered(
                    "the terminal closed before you answered".to_string(),
                );
            }
            Err(error) => {
                return CodeAnswer::Unanswered(format!(
                    "couldn't read your answer from the terminal ({error})"
                ));
            }
            Ok(Some(line)) => match line.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => return CodeAnswer::Match,
                "n" | "no" => return CodeAnswer::Refused,
                // Empty or a typo asks again: only a deliberate y trusts.
                _ => continue,
            },
        }
    }
}

/// One line, read a byte at a time (no read-ahead). `None` at end of input.
fn read_line<R: Read>(input: &mut R) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) if line.is_empty() => return Ok(None),
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if line.len() < MAX_LINE {
                    line.push(byte[0]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

/// Opens the terminal with `open` and asks `prompt` on it.
pub(crate) fn confirm_with<T: Terminal>(
    open: impl FnOnce() -> io::Result<T>,
    prompt: &str,
) -> CodeAnswer {
    match open() {
        Ok(mut terminal) => ask_yes_no(&mut terminal, prompt),
        Err(error) => CodeAnswer::NoTerminal(format!("couldn't open /dev/tty: {error}")),
    }
}

/// Asks `prompt` on the controlling terminal (`/dev/tty`), never stdin: an
/// answer piped in (`yes | atem pair`) or typed ahead is not a person
/// comparing the codes.
#[cfg(unix)]
pub(crate) fn prompt_yes_no(prompt: &str) -> CodeAnswer {
    confirm_with(
        || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
        },
        prompt,
    )
}

/// Reads one line of text from the controlling terminal (`/dev/tty`).
#[cfg(unix)]
pub(crate) fn prompt_text(prompt: &str) -> Result<String, CodeAnswer> {
    let mut terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|error| CodeAnswer::NoTerminal(format!("couldn't open /dev/tty: {error}")))?;
    terminal.discard_pending();
    terminal
        .write_all(prompt.as_bytes())
        .and_then(|_| terminal.flush())
        .map_err(|error| {
            CodeAnswer::Unanswered(format!("couldn't write to the terminal ({error})"))
        })?;
    match read_line(&mut terminal) {
        Ok(Some(line)) => Ok(line.trim().to_string()),
        Ok(None) => Err(CodeAnswer::Unanswered(
            "the terminal closed before you answered".to_string(),
        )),
        Err(error) => Err(CodeAnswer::Unanswered(format!(
            "couldn't read your answer from the terminal ({error})"
        ))),
    }
}

/// atem ships for Linux and macOS only; elsewhere the answer comes from stdin.
#[cfg(not(unix))]
pub(crate) fn prompt_text(prompt: &str) -> Result<String, CodeAnswer> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|error| CodeAnswer::Unanswered(error.to_string()))?;
    Ok(line.trim().to_string())
}

/// atem ships for Linux and macOS only; elsewhere the answer comes from stdin.
#[cfg(not(unix))]
pub(crate) fn prompt_yes_no(prompt: &str) -> CodeAnswer {
    struct Console;
    impl Read for Console {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            io::stdin().read(buf)
        }
    }
    impl Write for Console {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            io::stdout().write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            io::stdout().flush()
        }
    }
    impl Terminal for Console {
        fn discard_pending(&mut self) {}
    }
    confirm_with(|| Ok(Console), prompt)
}

/// A device verification that failed after Astation was shown the code.
#[derive(Debug)]
pub(crate) struct VerifyFailure {
    /// Sent to Astation as `verifyAbort`; `None` when Astation cancelled.
    abort_reason: Option<String>,
    error: anyhow::Error,
}

impl VerifyFailure {
    /// atem stops the verification: Astation is told why.
    pub(crate) fn local(reason: impl Into<String>, error: anyhow::Error) -> Self {
        Self {
            abort_reason: Some(reason.into()),
            error,
        }
    }

    /// Astation stopped it: nothing is sent back.
    pub(crate) fn by_astation(error: anyhow::Error) -> Self {
        Self {
            abort_reason: None,
            error,
        }
    }

    #[cfg(test)]
    pub(crate) fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn error(&self) -> &anyhow::Error {
        &self.error
    }
}

/// The failure for an answer other than a match.
pub(crate) fn code_failure(answer: CodeAnswer) -> Option<VerifyFailure> {
    match answer {
        CodeAnswer::Match => None,
        CodeAnswer::Refused => Some(VerifyFailure::local(
            "codes didn't match on atem",
            anyhow!(
                "Device verification cancelled: the codes didn't match, so nothing was trusted."
            ),
        )),
        CodeAnswer::Unanswered(detail) => Some(VerifyFailure::local(
            "no answer on atem",
            anyhow!(
                "Device verification cancelled: {detail}, so nothing was trusted (only y confirms the code)."
            ),
        )),
        CodeAnswer::Interrupted => Some(VerifyFailure::local(
            "atem was interrupted",
            anyhow!("Device verification cancelled: atem was interrupted, so nothing was trusted."),
        )),
        CodeAnswer::NoTerminal(detail) => Some(VerifyFailure::local(
            "no terminal to compare the code",
            anyhow!(
                "Device verification needs a terminal to compare the safety code ({detail}); run `atem pair verify` in an interactive terminal."
            ),
        )),
    }
}

/// Waits for the next device-verification message, holding unrelated
/// encryption traffic for after the verification.
pub(crate) async fn next_verify_message(client: &mut AstationClient) -> Result<AstationMessage> {
    loop {
        match client.recv_message_async().await {
            Some(
                message @ (AstationMessage::VerifyKeys { .. }
                | AstationMessage::DeviceVerified { .. }
                | AstationMessage::VerifyAbort { .. }),
            ) => return Ok(message),
            // Applied after the verification, against the pins it sets.
            Some(message) => client.hold_encryption(message),
            None => anyhow::bail!("Astation connection closed during device verification"),
        }
    }
}

/// `verifyReveal.host_enc_key` (host-work-v1 §11.5): the host's new
/// encryption key for the verification's trust generation, in the shape of
/// session-v1 R9.14's `host_enc_key` answer without its `id` and `re`: the
/// `host_enc_key` entry's own forms, which Astation copies into the entry it
/// appends after the `add_host`. `host_id` and `host_trust_gen` are the
/// `verifyCommit`'s `device_id` and `host_trust_gen`; `enc_sig` (base64url,
/// 64 bytes) is pure Ed25519 by the new `host_channel_key` over
/// `enc(["atem-host-enc-key-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), enc_pub])`, the account and genesis `verifyKeys`'s.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealHostEncKey {
    pub host_id: String,
    pub host_trust_gen: u64,
    pub enc_key: RevealEncKey,
    pub enc_sig: String,
}

impl RevealHostEncKey {
    /// The reveal's object for the key a ceremony made (and recorded).
    pub(crate) fn of(key: &crate::session_protocol::r9::host_enc::CeremonyKey) -> Self {
        RevealHostEncKey {
            host_id: key.host_id().to_string(),
            host_trust_gen: key.host_trust_gen(),
            enc_key: RevealEncKey {
                alg: "x25519".into(),
                public: atem_client::encoding::b64u(key.enc_pub()),
            },
            enc_sig: atem_client::encoding::b64u(key.enc_sig()),
        }
    }
}

/// `{"alg":"x25519","pub":"<b64u, 32 bytes>"}` (R9.1's key object).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealEncKey {
    pub alg: String,
    #[serde(rename = "pub")]
    pub public: String,
}

/// `verifyKeys.account_id` (host-work-v1 §11.5), read strictly: the account
/// whose device list `genesis_hash` names, which the host's `enc_sig`
/// binds before the reveal. Required (no compatibility, as for
/// `genesis_hash`): missing (or `null`) or anything but an opaque id (R9.1:
/// 1–128 bytes of `[A-Za-z0-9._:-]`) fails the ceremony, with a short
/// `verifyAbort` reason.
pub(crate) fn verify_keys_account(
    value: Option<&serde_json::Value>,
) -> Result<String, VerifyFailure> {
    match value {
        None | Some(serde_json::Value::Null) => Err(VerifyFailure::local(
            "Atem needs the account in verifyKeys (account_id)",
            anyhow!(
                "This Astation doesn't name the account in its keys yet (verifyKeys.account_id). Update Astation, then run `atem pair verify`."
            ),
        )),
        Some(serde_json::Value::String(account))
            if crate::session_protocol::wire::is_opaque_id(account) =>
        {
            Ok(account.clone())
        }
        Some(_) => Err(VerifyFailure::local(
            "atem refused verifyKeys: account_id isn't an account id",
            anyhow!(
                "Astation's keys name a malformed account (verifyKeys.account_id), so nothing was trusted."
            ),
        )),
    }
}

/// `verifyAbort` reason when this host couldn't record its new encryption
/// key's id before the reveal (host-work-v1 §11.5): nothing is revealed.
pub(crate) const ENC_KEY_NOT_RECORDED: &str =
    "atem couldn't record its host encryption key; nothing was revealed";

/// `verifyAbort` reason when the pairing the ceremony runs under changed
/// (`atem unpair`, a new `atem pair`) before its key was made: nothing is
/// recorded or revealed.
pub(crate) const PAIRING_CHANGED: &str = "the pairing changed on atem; nothing was revealed";

/// The failure for a ceremony key whose id couldn't be recorded (`why`).
pub(crate) fn not_recorded(why: String) -> VerifyFailure {
    VerifyFailure::local(
        ENC_KEY_NOT_RECORDED,
        anyhow!(
            "Couldn't record this host's new encryption key before revealing it ({why}), so nothing was revealed or trusted."
        ),
    )
}

/// In the ceremony, after `verifyKeys` (host-work-v1 §11.5): the host's new
/// encryption key, its id durably recorded
/// (`r9::host_enc::make_for_ceremony_locked`), under the pairing lock and
/// only while the pairing the ceremony runs under (`capture`) is current.
/// Blocking. `Err`: the ceremony aborts before the reveal.
pub(crate) fn make_ceremony_key(
    capture: &crate::pairing::Captured,
    vouch: &crate::session_protocol::r9::host_enc::Vouch<'_>,
) -> Result<crate::session_protocol::r9::host_enc::CeremonyKey, VerifyFailure> {
    let made = capture.apply(|| {
        Ok(
            crate::session_protocol::r9::host_enc::make_for_ceremony_locked(
                &capture.sources().paths.pairing,
                vouch,
            ),
        )
    });
    match made {
        Ok(Ok(key)) => Ok(key),
        Ok(Err(why)) => Err(not_recorded(why)),
        // The pairing changed (`Captured::check`): nothing was attempted.
        Err(error) if error.to_string() == crate::pairing::CHANGED => {
            Err(VerifyFailure::local(PAIRING_CHANGED, error))
        }
        // The pairing lock or record couldn't be read: nothing recorded.
        Err(error) => Err(not_recorded(format!("{error:#}"))),
    }
}

/// Astation's signed answer after Touch ID.
pub(crate) struct DeviceVerifiedReply {
    pub device_verified: SignedWire,
    pub account_state: SignedWire,
    pub grants: Vec<GrantWire>,
    /// r9: the device list, genesis to this host's `add_host`.
    pub membership: Option<serde_json::Value>,
}

/// What the ceremony pins for this host (r9 §R9.2 "Pairing").
pub(crate) struct HostPinning<'a> {
    /// Astation's keys from `verifyKeys` (its signing key and the genesis).
    pub astation: &'a crate::memory::verification::AstationKeys,
    /// This host's id (`atem_device_id`, the `device_id` of `verifyCommit`).
    pub host_id: &'a str,
    /// The `host_channel_key` seed this ceremony revealed.
    pub host_seed: &'a [u8; 32],
    /// `verifyKeys.account_id`: the account the ceremony's keys named
    /// (host-work-v1 §11.5). A certificate naming another is refused.
    pub account_id: &'a str,
    /// The host encryption key this ceremony made, recorded and revealed
    /// (host-work-v1 §11.5): kept as `pairing/host_enc_key` with the pin.
    pub enc_key: &'a crate::session_protocol::r9::host_enc::CeremonyKey,
}

/// Applies Astation's `deviceVerified` only while the pairing the
/// verification started under is current, under the pairing lock: a
/// certificate that arrives after `atem unpair` (or a new `atem pair`) is
/// dropped and nothing is pinned. A certificate naming another account
/// than `verifyKeys` did is refused (host-work-v1 §11.5). Then the device
/// list it carries is verified (r9 §R9.2: the whole chain, this host's
/// `add_host` signed by the verified Astation, a genesis never frozen here;
/// ending at that `add_host` or at the revealed key's `host_enc_key` right
/// after it) and pinned with the host channel key and the ceremony's
/// encryption key; then `complete_verification`; if that fails, the pin is
/// taken back. `agent` must not be a `BoundAgent` (the lock is already held).
pub(crate) fn apply_device_verified(
    capture: &crate::pairing::Captured,
    paths: &crate::paths::CredPaths,
    agent: &dyn crate::memory::cred_agent::CredAgentApi,
    astation_id: &str,
    keys: crate::memory::verification::VerificationKeys,
    reply: &DeviceVerifiedReply,
    host: &HostPinning<'_>,
) -> Result<crate::memory::verification::VerificationOutcome> {
    use crate::session_protocol::membership::{host_now, pairing as pin};
    let binding = capture.bound_to(astation_id)?;
    let host_trust_gen = binding.host_trust_gen;
    let pairing = &capture.sources().paths.pairing;
    capture.apply(|| {
        // The account the signed certificate names (checked again, with
        // everything else, by `complete_verification`).
        let fields = crate::memory::statements::verify_astation(
            &host.astation.sign_pub,
            &reply.device_verified,
        )?;
        let account = crate::memory::statements::DeviceVerified::parse(&fields)?.account;
        // host-work-v1 §11.5: the account `verifyKeys` named, whose device
        // list the host's encryption key was vouched for.
        if account != host.account_id {
            bail!(
                "Astation's certificate names another account ({account}) than its keys did ({})",
                host.account_id
            );
        }
        let host_pub = ed25519_dalek::SigningKey::from_bytes(host.host_seed)
            .verifying_key()
            .to_bytes();
        let inputs = pin::PairingInputs {
            account_id: &account,
            genesis_hash: host.astation.genesis_hash,
            astation_sign_pub: &host.astation.sign_pub,
            host_id: host.host_id,
            host_trust_gen,
            host_pub,
            enc_pub: *host.enc_key.enc_pub(),
            enc_sig: *host.enc_key.enc_sig(),
        };
        let log = pin::verify_pairing_log(reply.membership.as_ref(), &inputs, pairing, &host_now())
            .map_err(|e| anyhow!("{e}"))?;
        // Unlock custody's fresh keys (plan row 12, the review's I1): the
        // old keys' pins and the agent's hold on them go durably before
        // the new generation's list is pinned, so no crash can pair the two.
        if matches!(
            keys,
            crate::memory::verification::VerificationKeys::Custody(_)
        ) {
            crate::memory::verification::forget_old_keys_before_pin(paths, agent)?;
        }
        pin::pin_at_pairing_locked(
            pairing,
            &log,
            host.host_id,
            host_trust_gen,
            host.host_seed,
            host.enc_key,
        )
        .map_err(|e| anyhow!("couldn't pin the device list: {e}"))?;
        crate::memory::verification::crash_point(paths, "after_pin");
        crate::memory::verification::complete_verification(
            paths,
            agent,
            astation_id,
            keys,
            &reply.device_verified,
            &reply.account_state,
            &reply.grants,
        )
        .inspect_err(|_| pin::unpin_locked(pairing))
    })
}

/// Waits up to `wait` for Astation's `deviceVerified`.
pub(crate) async fn await_device_verified(
    client: &mut AstationClient,
    wait: Duration,
) -> Result<DeviceVerifiedReply, VerifyFailure> {
    match tokio::time::timeout(wait, next_verify_message(client)).await {
        Err(_) => Err(VerifyFailure::local(
            "timed out waiting for Astation",
            anyhow!("Timed out waiting for Astation to confirm this device."),
        )),
        Ok(Err(error)) => Err(VerifyFailure::local("atem lost the connection", error)),
        Ok(Ok(AstationMessage::DeviceVerified {
            device_verified,
            account_state,
            grants,
            membership,
        })) => Ok(DeviceVerifiedReply {
            device_verified,
            account_state,
            grants,
            membership,
        }),
        Ok(Ok(AstationMessage::VerifyAbort { reason })) => Err(VerifyFailure::by_astation(
            anyhow!("Astation declined device verification: {reason}"),
        )),
        Ok(Ok(_)) => Err(VerifyFailure::local(
            "unexpected message on atem",
            anyhow!("unexpected message during device verification"),
        )),
    }
}

/// At most this many characters of an abort reason are sent.
const MAX_ABORT_REASON: usize = 200;

/// Drops the pending pin and, unless Astation cancelled, tells Astation
/// (`verifyAbort`, delivery confirmed, at most ~5 s, failure ignored).
/// Returns the error to report.
pub(crate) async fn abandon_verification(
    client: &AstationClient,
    trust_path: &Path,
    astation_id: &str,
    failure: VerifyFailure,
) -> anyhow::Error {
    // The pin goes first, so it goes even if the send fails.
    let _ = crate::memory::trust::TrustStore::update(trust_path, |trust| {
        trust.remove_pending(astation_id);
        Ok(())
    });
    if let Some(mut reason) = failure.abort_reason {
        // Short enough for Astation's dialog: an error chain can be long.
        if let Some((cut, _)) = reason.char_indices().nth(MAX_ABORT_REASON) {
            reason.truncate(cut);
            reason.push('…');
        }
        // Bounded: send_message_flushed waits at most 5 s.
        let _ = client
            .send_message_flushed(AstationMessage::VerifyAbort { reason })
            .await;
    }
    failure.error
}

/// Asks Astation for `K` after a successful verification. A failure is a
/// warning (returned), never a verification failure: `atem cred unlock`
/// asks again.
pub(crate) async fn request_key_after_verification(
    client: &AstationClient,
    public_key: String,
) -> Option<String> {
    match client
        .send_message_flushed(AstationMessage::KeyRequest { public_key })
        .await
    {
        Ok(()) => None,
        Err(error) => Some(format!(
            "Couldn't request the encryption key: {error:#}; run `atem cred unlock` to ask again"
        )),
    }
}

/// What `atem pair` and `atem pair verify` end with when the verification
/// failed. True for both: `atem pair` saved the pairing before it verified,
/// and `atem pair verify` only runs on a pairing that exists. The reason is
/// the warning line printed just before it.
pub(crate) const PAIRED_NOT_VERIFIED: &str = "Paired, but this device isn't verified yet. Fix the problem above, then run 'atem pair verify'.";

/// What `atem pair verify` ends with when a verification that was to pin a
/// device list for a device verified before lists were pinned failed: its
/// earlier verification is kept, still with no list.
pub(crate) const VERIFIED_NO_LIST: &str = "This device stays verified, but no device list is pinned yet. Fix the problem above, then run 'atem pair verify'.";

/// What `atem pair verify` ends with when a rerun failed after a pin that
/// couldn't be taken back (in full or in part): a list its verification
/// never confirmed, which `atem pair verify` won't run over again. Leftovers
/// without the list fail the host closed; a whole list left still opens.
pub(crate) const PIN_LEFT: &str = "The device list couldn't be taken back after this failure, so this host keeps a list its verification never confirmed (remote access may be refused): pair it again with `atem unpair`, then `atem pair`.";

/// `atem pair verify` on a device verified before device lists were pinned
/// (a rerun), before anything moves: why it verifies again, what starting
/// does on this host, and after. Starting moves the pairing to the next
/// host trust generation, durably, whatever follows; the session host takes
/// it at the pin (`reopen_list_if_changed`) or, after a cancelled or failed
/// rerun, when the link is next considered (a reconnect or
/// re-authentication, `sync_identity`) or the runtime starts:
/// `SessionHost::change_trust_gen`.
pub(crate) const RERUN_NOTE: [&str; 3] = [
    "This device was verified before device lists were pinned; verifying again pins one.",
    "Starting moves this host to its next trust generation, even if you cancel later: Astation's current remote sessions on this host end when the list is pinned or, if it doesn't finish (you cancel, or it fails), at the next connection to Astation or restart of Atem's runtime. Its leases are revoked, the work it queued that hasn't started is rejected, and Codex \"always allow\" rules are dropped.",
    "Once the list is pinned, Astation reaches this host only through its r9 apps.",
];
/// The rerun's confirmation, before anything moves: only `y` goes on.
pub(crate) const RERUN_QUESTION: &str = "Continue? [y/N]";
/// A rerun not confirmed.
pub(crate) const RERUN_CANCELLED: &str = "Cancelled; nothing changed.";

/// `atem pair` after the pairing was saved, and `atem pair verify`: a failed
/// verification shows its reason (one warning line), then ends the command
/// with `failed` (`PAIRED_NOT_VERIFIED`, or `VERIFIED_NO_LIST` for a device
/// verifying again to pin a device list), so the exit status is nonzero and
/// the last line says what is and isn't done. The pairing stays saved
/// either way.
pub(crate) fn verification_result(
    verification: Result<()>,
    failed: &'static str,
    mut warn: impl FnMut(&str),
) -> Result<()> {
    match verification {
        Ok(()) => Ok(()),
        Err(error) => {
            warn(&format!("\u{26a0}\u{fe0f}  {error}"));
            Err(anyhow!(failed))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    /// `verifyKeys.account_id` (host-work-v1 §11.5) is required and an
    /// opaque id (R9.1: 1–128 bytes of `[A-Za-z0-9._:-]`); anything else
    /// fails the ceremony with a short `verifyAbort` reason.
    #[test]
    fn the_verify_keys_account_is_required_and_read_strictly() {
        use serde_json::json;
        for good in ["acct-test-1", "a", "A.b_c:d-9", &"a".repeat(128)] {
            assert_eq!(
                verify_keys_account(Some(&json!(good))).unwrap(),
                good,
                "{good}"
            );
        }
        let missing = verify_keys_account(None).unwrap_err();
        assert_eq!(
            missing.abort_reason(),
            Some("Atem needs the account in verifyKeys (account_id)")
        );
        assert!(
            missing.error().to_string().contains("Update Astation"),
            "{}",
            missing.error()
        );
        for bad in [
            json!(""),
            json!("acct op"),
            json!("acct/op"),
            json!("é"),
            json!("a".repeat(129)),
            json!(7),
            json!(["acct"]),
            json!({"id": "acct"}),
            json!(true),
        ] {
            let refused = verify_keys_account(Some(&bad)).unwrap_err();
            assert_eq!(
                refused.abort_reason(),
                Some("atem refused verifyKeys: account_id isn't an account id"),
                "{bad}"
            );
        }
    }

    /// host-work-v1 §11.5: the ceremony's key is made only while the
    /// pairing the ceremony runs under is current. One changed meanwhile
    /// (`atem unpair`, a new `atem pair`) aborts with its own reason and
    /// records nothing; a record that can't be written aborts with
    /// "couldn't record"; else the key is made and its id recorded.
    #[test]
    fn the_ceremony_key_needs_the_pairing_it_started_under() {
        let vouch = |seed: &'static [u8; 32]| crate::session_protocol::r9::host_enc::Vouch {
            account_id: "acct",
            genesis_hash: &atem_client::encoding::Hash32([8; 32]),
            host_id: "host-1",
            host_trust_gen: 2,
            host_seed: seed,
        };
        // The pairing changed: its own reason, nothing recorded.
        let dir = tempfile::tempdir().unwrap();
        let capture = crate::pairing::tests::bound_profile(dir.path(), "astation-1");
        let src = capture.sources().clone();
        crate::pairing::unpair(&src).unwrap();
        let failure = make_ceremony_key(&capture, &vouch(&[9; 32])).unwrap_err();
        assert_eq!(failure.abort_reason(), Some(PAIRING_CHANGED));
        assert_eq!(failure.error().to_string(), crate::pairing::CHANGED);
        assert!(
            !src.paths.pairing.host_enc_generated.exists(),
            "nothing recorded"
        );
        // The record can't be written: "couldn't record".
        let dir = tempfile::tempdir().unwrap();
        let capture = crate::pairing::tests::bound_profile(dir.path(), "astation-1");
        let pairing = capture.sources().paths.pairing.clone();
        std::fs::create_dir_all(pairing.host_enc_generated.join("in-the-way")).unwrap();
        let failure = make_ceremony_key(&capture, &vouch(&[9; 32])).unwrap_err();
        assert_eq!(failure.abort_reason(), Some(ENC_KEY_NOT_RECORDED));
        std::fs::remove_dir_all(&pairing.host_enc_generated).unwrap();
        // Current: made, its id recorded.
        let key = make_ceremony_key(&capture, &vouch(&[9; 32])).unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pairing.host_enc_generated).unwrap()).unwrap();
        assert_eq!(record["kids"], serde_json::json!([key.enc_kid()]));
    }

    /// A terminal with keys typed before the prompt (`pending`) and keys
    /// typed after it (`fresh`).
    struct FakeTerminal {
        pending: io::Cursor<Vec<u8>>,
        fresh: io::Cursor<Vec<u8>>,
        fail_reads: bool,
        output: Vec<u8>,
    }

    impl FakeTerminal {
        fn new(pending: &str, fresh: &str) -> Self {
            Self {
                pending: io::Cursor::new(pending.as_bytes().to_vec()),
                fresh: io::Cursor::new(fresh.as_bytes().to_vec()),
                fail_reads: false,
                output: Vec::new(),
            }
        }

        fn prompts(&self) -> usize {
            String::from_utf8_lossy(&self.output)
                .matches(PROMPT)
                .count()
        }
    }

    impl Read for FakeTerminal {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_reads {
                return Err(io::Error::other("input/output error"));
            }
            match self.pending.read(buf)? {
                0 => self.fresh.read(buf),
                n => Ok(n),
            }
        }
    }

    impl Write for FakeTerminal {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Terminal for FakeTerminal {
        fn discard_pending(&mut self) {
            self.pending = io::Cursor::new(Vec::new());
        }
    }

    #[test]
    fn a_y_typed_before_the_prompt_is_discarded_and_a_fresh_y_accepted() {
        let mut terminal = FakeTerminal::new("y\n", "y\n");
        assert_eq!(ask_codes_match(&mut terminal), CodeAnswer::Match);
        let mut terminal = FakeTerminal::new("y\nyes\n", "n\n");
        assert_eq!(ask_codes_match(&mut terminal), CodeAnswer::Refused);
    }

    #[test]
    fn a_fresh_n_refuses() {
        let mut terminal = FakeTerminal::new("", "no\n");
        assert_eq!(ask_codes_match(&mut terminal), CodeAnswer::Refused);
        let failure = code_failure(CodeAnswer::Refused).unwrap();
        assert_eq!(failure.abort_reason(), Some("codes didn't match on atem"));
        assert!(failure.error().to_string().contains("nothing was trusted"));
    }

    #[test]
    fn end_of_input_is_a_refusal_with_a_message() {
        let mut terminal = FakeTerminal::new("y\n", "");
        let answer = ask_codes_match(&mut terminal);
        let CodeAnswer::Unanswered(detail) = &answer else {
            panic!("expected no answer, got {answer:?}");
        };
        assert!(detail.contains("closed"), "{detail}");
        let failure = code_failure(answer).unwrap();
        assert_eq!(failure.abort_reason(), Some("no answer on atem"));
        assert!(failure.error().to_string().contains("nothing was trusted"));
    }

    #[test]
    fn a_read_error_is_a_refusal() {
        let mut terminal = FakeTerminal::new("", "y\n");
        terminal.fail_reads = true;
        let answer = ask_codes_match(&mut terminal);
        let CodeAnswer::Unanswered(detail) = &answer else {
            panic!("expected no answer, got {answer:?}");
        };
        assert!(detail.contains("input/output error"), "{detail}");
        assert!(code_failure(answer).is_some());
    }

    #[test]
    fn no_terminal_is_an_actionable_error() {
        let answer = confirm_with(
            || -> io::Result<FakeTerminal> {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "No such device or address",
                ))
            },
            PROMPT,
        );
        assert!(matches!(answer, CodeAnswer::NoTerminal(_)), "{answer:?}");
        let failure = code_failure(answer).unwrap();
        assert_eq!(
            failure.abort_reason(),
            Some("no terminal to compare the code")
        );
        let message = failure.error().to_string();
        assert!(message.contains("needs a terminal"), "{message}");
        assert!(message.contains("run `atem pair verify` in an interactive terminal"));
    }

    #[test]
    fn anything_else_asks_again() {
        let mut terminal = FakeTerminal::new("", "maybe\n\nyes please\nY\n");
        assert_eq!(ask_codes_match(&mut terminal), CodeAnswer::Match);
        assert_eq!(terminal.prompts(), 4);
        assert!(code_failure(CodeAnswer::Match).is_none());
    }

    #[test]
    fn reading_stops_at_the_answer_line() {
        let mut terminal = FakeTerminal::new("", "y\nleft for later\n");
        assert_eq!(ask_codes_match(&mut terminal), CodeAnswer::Match);
        let mut rest = String::new();
        terminal.fresh.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "left for later\n");
    }

    /// A real pseudo-terminal: a `y` typed before the prompt is flushed from
    /// the kernel's input queue; the `n` typed after the prompt answers.
    #[cfg(unix)]
    #[test]
    fn a_real_terminal_discards_keys_typed_before_the_prompt() {
        use portable_pty::{PtySize, native_pty_system};
        use std::os::unix::fs::OpenOptionsExt;

        let pair = native_pty_system()
            .openpty(PtySize::default())
            .expect("openpty");
        let path = pair.master.tty_name().expect("tty name");
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&path)
            .expect("open the pty");
        let mut keys = pair.master.take_writer().unwrap();
        let mut screen = pair.master.try_clone_reader().unwrap();

        keys.write_all(b"y\n").unwrap();
        keys.flush().unwrap();
        std::thread::sleep(Duration::from_millis(200));

        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(ask_codes_match(&mut tty));
        });
        // Type only once the prompt is on screen (after the flush).
        let mut seen = Vec::new();
        let mut chunk = [0u8; 256];
        while !String::from_utf8_lossy(&seen).contains("Type y or n") {
            let n = screen.read(&mut chunk).expect("read the screen");
            assert!(n > 0, "the pty closed before the prompt");
            seen.extend_from_slice(&chunk[..n]);
        }
        keys.write_all(b"n\n").unwrap();
        keys.flush().unwrap();
        let answer = answer
            .recv_timeout(Duration::from_secs(5))
            .expect("no answer within 5 s");
        assert_eq!(answer, CodeAnswer::Refused);
    }

    /// A test Astation: sends `send`, then collects every text frame atem
    /// sends until the connection closes.
    async fn astation(
        send: Vec<AstationMessage>,
    ) -> (String, tokio::task::JoinHandle<Vec<serde_json::Value>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            for message in send {
                socket
                    .send(Message::Text(serde_json::to_string(&message).unwrap()))
                    .await
                    .unwrap();
            }
            let mut frames = Vec::new();
            while let Ok(Some(Ok(frame))) =
                tokio::time::timeout(Duration::from_secs(3), socket.next()).await
            {
                if let Message::Text(text) = frame {
                    frames.push(serde_json::from_str(&text).unwrap());
                }
            }
            frames
        });
        (format!("ws://{address}"), server)
    }

    async fn connected(url: &str) -> AstationClient {
        let mut client = AstationClient::new();
        client.connect_raw(url).await.unwrap();
        client
    }

    fn types(frames: &[serde_json::Value]) -> Vec<String> {
        frames
            .iter()
            .map(|frame| frame["type"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    #[tokio::test]
    async fn a_refused_code_reaches_astation_even_when_the_client_is_dropped_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let (url, server) = astation(Vec::new()).await;
        let client = connected(&url).await;
        let failure = code_failure(CodeAnswer::Refused).unwrap();
        let error = abandon_verification(
            &client,
            &crate::paths::CredPaths::in_dir(dir.path()).trust,
            "a",
            failure,
        )
        .await;
        drop(client);
        assert!(error.to_string().contains("codes didn't match"));
        let frames = server.await.unwrap();
        assert_eq!(types(&frames), ["verifyAbort"]);
        assert_eq!(frames[0]["data"]["reason"], "codes didn't match on atem");
    }

    #[tokio::test]
    async fn a_timeout_waiting_for_touch_id_reaches_astation() {
        let dir = tempfile::tempdir().unwrap();
        let (url, server) = astation(Vec::new()).await;
        let mut client = connected(&url).await;
        let Err(failure) = await_device_verified(&mut client, Duration::from_millis(50)).await
        else {
            panic!("expected a timeout");
        };
        assert_eq!(
            failure.abort_reason(),
            Some("timed out waiting for Astation")
        );
        let error = abandon_verification(
            &client,
            &crate::paths::CredPaths::in_dir(dir.path()).trust,
            "a",
            failure,
        )
        .await;
        drop(client);
        assert!(error.to_string().contains("Timed out"));
        let frames = server.await.unwrap();
        assert_eq!(types(&frames), ["verifyAbort"]);
        assert_eq!(
            frames[0]["data"]["reason"],
            "timed out waiting for Astation"
        );
    }

    #[tokio::test]
    async fn astations_own_abort_is_not_echoed_back() {
        let dir = tempfile::tempdir().unwrap();
        let (url, server) = astation(vec![AstationMessage::VerifyAbort {
            reason: "declined on the Mac".into(),
        }])
        .await;
        let mut client = connected(&url).await;
        let Err(failure) = await_device_verified(&mut client, Duration::from_secs(5)).await else {
            panic!("expected Astation's abort");
        };
        assert_eq!(failure.abort_reason(), None);
        let error = abandon_verification(
            &client,
            &crate::paths::CredPaths::in_dir(dir.path()).trust,
            "a",
            failure,
        )
        .await;
        drop(client);
        assert!(error.to_string().contains("declined on the Mac"));
        assert!(server.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_key_request_is_delivered_after_a_verification() {
        let (url, server) = astation(Vec::new()).await;
        let client = connected(&url).await;
        assert_eq!(
            request_key_after_verification(&client, "cHVi".into()).await,
            None
        );
        drop(client);
        let frames = server.await.unwrap();
        assert_eq!(types(&frames), ["keyRequest"]);
        assert_eq!(frames[0]["data"]["public_key"], "cHVi");
    }

    #[tokio::test]
    async fn a_failed_key_request_is_a_warning_not_a_failure() {
        let client = AstationClient::new();
        let warning = request_key_after_verification(&client, "cHVi".into())
            .await
            .expect("a warning");
        assert!(
            warning.contains("Couldn't request the encryption key"),
            "{warning}"
        );
        assert!(warning.contains("atem cred unlock"), "{warning}");
    }

    /// `atem pair` (the pairing was just saved) and `atem pair verify` (it
    /// already existed) both end here: one warning line with the reason, then
    /// an error that says the pairing stands and the device isn't verified.
    #[test]
    fn pair_fails_after_a_failed_verification() {
        assert!(
            verification_result(Ok(()), PAIRED_NOT_VERIFIED, |_| panic!(
                "nothing to warn about"
            ))
            .is_ok()
        );
        let mut warned = Vec::new();
        let error = verification_result(
            Err(anyhow!("codes didn't match")),
            PAIRED_NOT_VERIFIED,
            |line| warned.push(line.to_string()),
        )
        .unwrap_err();
        assert_eq!(
            warned,
            ["\u{26a0}\u{fe0f}  codes didn't match".to_string()],
            "the reason once, and nothing else"
        );
        assert_eq!(error.to_string(), PAIRED_NOT_VERIFIED);
        assert_eq!(
            error.to_string(),
            "Paired, but this device isn't verified yet. Fix the problem above, then run 'atem pair verify'."
        );
        // The last line must not read as if pairing failed.
        assert!(
            !error.to_string().contains("verification failed"),
            "{error}"
        );
    }

    /// `atem pair verify` verifying again to pin a device list (the device
    /// was verified before lists were pinned): a failure keeps the earlier
    /// verification, and the last line says so.
    #[test]
    fn a_failed_rerun_says_the_device_stays_verified() {
        let mut warned = Vec::new();
        let error = verification_result(
            Err(anyhow!("codes didn't match")),
            VERIFIED_NO_LIST,
            |line| warned.push(line.to_string()),
        )
        .unwrap_err();
        assert_eq!(warned, ["\u{26a0}\u{fe0f}  codes didn't match".to_string()]);
        assert_eq!(
            error.to_string(),
            "This device stays verified, but no device list is pinned yet. Fix the problem above, then run 'atem pair verify'."
        );
    }

    /// Astation's certificate for a verification whose pairing was removed
    /// (or replaced) meanwhile is never applied.
    #[test]
    fn a_delayed_device_verified_for_an_old_binding_is_not_applied() {
        use crate::memory::cred_agent::{CredAgentApi, Reply, Request};
        struct NeverCalled;
        impl CredAgentApi for NeverCalled {
            fn call(&self, _: Request) -> Result<Reply> {
                panic!("the cred agent was asked to apply a stale verification")
            }
        }
        let wire = || SignedWire {
            statement: "c3RhdGVtZW50".into(),
            signature: "c2lnbmF0dXJl".into(),
        };
        for re_pair in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let capture = crate::pairing::tests::bound_profile(dir.path(), "astation-1");
            let src = capture.sources().clone();
            crate::pairing::unpair(&src).unwrap();
            if re_pair {
                let before = crate::pairing::capture(&src).unwrap();
                crate::pairing::bind_new(&src, &before, "astation-1").unwrap();
            }
            // The key this ceremony recorded and revealed (host-work-v1
            // §11.5) before the certificate came.
            let enc_key = crate::session_protocol::r9::host_enc::make_for_ceremony_locked(
                &src.paths.pairing,
                &crate::session_protocol::r9::host_enc::Vouch {
                    account_id: "acct",
                    genesis_hash: &atem_client::encoding::Hash32([8; 32]),
                    host_id: "host-1",
                    host_trust_gen: 2,
                    host_seed: &[9; 32],
                },
            )
            .unwrap();
            let before = crate::status::tests::snapshot(dir.path());
            let reply = DeviceVerifiedReply {
                device_verified: wire(),
                account_state: wire(),
                grants: Vec::new(),
                membership: None,
            };
            let keys = crate::memory::device_keys::DeviceKeys::generate().into();
            let astation = crate::memory::verification::AstationKeys {
                sign_pub: vec![4; 65],
                enc_pub: [5; 32],
                recovery_sign_pub: [6; 32],
                nonce_s: [7; 32],
                genesis_hash: [8; 32],
            };
            let host = HostPinning {
                astation: &astation,
                host_id: "host-1",
                host_seed: &[9; 32],
                account_id: "acct",
                enc_key: &enc_key,
            };
            let error = apply_device_verified(
                &capture,
                &src.paths.cred,
                &NeverCalled,
                "astation-1",
                keys,
                &reply,
                &host,
            )
            .unwrap_err();
            assert_eq!(error.to_string(), crate::pairing::CHANGED);
            assert_eq!(crate::status::tests::snapshot(dir.path()), before);
            assert!(!src.paths.cred.trust.exists());
            assert!(!src.paths.pairing.membership.exists(), "nothing pinned");
            assert!(!src.paths.pairing.host_enc_key.exists(), "no key kept");
        }
    }
}
