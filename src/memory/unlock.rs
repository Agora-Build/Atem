//! The CLI side of `atem cred …` and what unlock custody's unlock shares
//! (e2e-encryption.md "Unlock custody (#234)": the unlock itself is
//! `custody_unlock.rs`'s): the Astation link it runs on, the key files'
//! problems, `atem cred lock`. The link's `K` messages (`encryptionMode`,
//! `keyGrant`, `keyRequest`) are retired with K rotation v2: a manager
//! delivers `K` over the host's channel (`host.keys`). v1's unlock through the home Astation and its storage-key
//! escrow (`storageKey*`) are retired at unlock custody's cutover (owner
//! decision 2026-12-16). The storage key never passes through here in plain
//! form. Every agent call runs on a blocking thread (`cred_agent::blocking`):
//! the client's socket I/O must not stall the runtime.
use anyhow::{Result, anyhow, bail};
use std::time::Duration;

use crate::memory::cred_agent::{CredAgentApi, RESET, blocking, running_agent};
use crate::memory::device_keys::UnlockAuthKey;
use crate::memory::storage_key::SealedDeviceKeys;
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::runtime::protocol::PrintLevel;
use crate::websocket_client::{AstationClient, AstationMessage};

/// Touch ID may take a while: the owner may have to walk to a custodian.
pub const UNLOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// What unlock and rotation need from an Astation connection.
pub(crate) trait AstationLink {
    async fn send(&mut self, message: AstationMessage) -> Result<()>;
    async fn recv(&mut self) -> Option<AstationMessage>;
    /// Shows a line to the user (the runtime sends it to the CLI that asked).
    fn print(&mut self, level: PrintLevel, text: &str) {
        match level {
            PrintLevel::Info => println!("{text}"),
            PrintLevel::Warn | PrintLevel::Error => eprintln!("{text}"),
        }
    }
}

impl AstationLink for AstationClient {
    async fn send(&mut self, message: AstationMessage) -> Result<()> {
        self.send_message(message).await
    }

    async fn recv(&mut self) -> Option<AstationMessage> {
        self.recv_message_async().await
    }
}

/// `/proc/sys/kernel/random/boot_id`; empty where the OS has none (macOS
/// for now: `sysctl kern.bootsessionuuid` could fill it in a later step).
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Astation-supplied text as it may be shown: without control characters
/// (a relay could otherwise rewrite the terminal) or invisible and bidi
/// format characters (which could reorder what the user reads), at most
/// 200 characters.
pub(crate) fn shown(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .take(200)
        .collect()
}

/// What is wrong with this device's key files, when it has a verified home
/// Astation and they can't be unlocked as they are (the fix is the reset).
/// A plain `device_keys` file is fine: the agent seals it when it starts.
pub fn key_file_problem(paths: &CredPaths, trust: &TrustStore) -> Option<String> {
    trust.home()?;
    if paths.device_keys.exists() {
        return None;
    }
    let current = match SealedDeviceKeys::load_from(&paths.device_keys_sealed) {
        Ok(current) => current,
        Err(error) => return Some(format!("device_keys.sealed is unreadable ({error:#})")),
    };
    if current.is_none() {
        // Only when the current file is absent may a spare one stand in.
        let spares = [&paths.device_keys_next, &paths.device_keys_prev]
            .map(|path| SealedDeviceKeys::load_from(path));
        if !spares.iter().any(|spare| matches!(spare, Ok(Some(_)))) {
            return Some(match spares.into_iter().find_map(Result::err) {
                Some(error) => format!("the spare sealed key files are unreadable ({error:#})"),
                None => "no sealed keys on disk".into(),
            });
        }
    }
    match UnlockAuthKey::load_from(&paths.unlock_auth_key) {
        Ok(Some(_)) => None,
        Ok(None) => Some("unlock_auth_key is missing".into()),
        Err(error) => Some(format!("unlock_auth_key is unreadable ({error:#})")),
    }
}

/// `atem cred lock`: what happened, or why the agent couldn't be reached.
/// The agent wipes its keys and exits; the next `atem cred unlock` starts
/// this build's.
pub fn lock_keys_message(agent: Option<&dyn CredAgentApi>) -> Result<String> {
    match agent {
        None => Ok("Locked: no cred agent was running.".into()),
        Some(agent) => {
            let stopped = agent
                .lock_and_stop()
                .map_err(|error| anyhow!("Not locked: {error:#}"))?;
            Ok(if stopped {
                "Locked: the cred agent wiped this device's keys and stopped.".into()
            } else {
                "Locked: the cred agent wiped this device's keys, but it hasn't stopped yet; the next `atem cred unlock` replaces it.".into()
            })
        }
    }
}

/// `atem cred …` (tier 2: needs a pairing with Astation; the status is
/// `atem status`). `projects` and `unlock` run in `atem runtime`, on its
/// Astation link (`runtime/ops.rs`); `lock` stays local.
pub async fn handle_cred(command: crate::cli::CredCommands) -> Result<()> {
    use crate::cli::CredCommands;
    use crate::creds::cmd::Choice;
    use crate::runtime::protocol::{OpKind, OpOptions};
    // `get` and `list` gate themselves: a missing pairing is their exit 5.
    let command = match command {
        CredCommands::Get {
            name,
            project,
            global,
        } => {
            let choice = match (project, global) {
                (Some(project), _) => Choice::Project(project),
                (None, true) => Choice::Global,
                (None, false) => Choice::Current,
            };
            return crate::creds::cmd::get(name, choice).await;
        }
        CredCommands::List { all } => return crate::creds::cmd::list(all).await,
        other => other,
    };
    crate::auth::require_pairing("atem cred")?;
    match command {
        CredCommands::Projects => {
            crate::auth::require_pairing("credential project discovery")?;
            let trust = TrustStore::load_from(&CredPaths::default_paths().trust)?;
            trust.home().ok_or_else(|| anyhow!("Verify this device with Astation first"))?;
            let options = OpOptions {
                cwd: std::env::current_dir().ok(),
                ..OpOptions::default()
            };
            crate::runtime::op_client::run(OpKind::CredProjects, options).await
        }
        CredCommands::Unlock => unlock_command(&crate::profile::Sources::current()?).await,
        CredCommands::Lock => {
            let message = blocking(|| lock_keys_message(running_agent().as_deref())).await?;
            println!("{message}");
            // The keys are wiped: the `credentials` sessions' key proxies
            // drop their credential too (designs/agent-auth.md §2).
            crate::runtime::cred_launch::tell_runtime_locked().await;
            Ok(())
        }
        CredCommands::Get { .. } | CredCommands::List { .. } => unreachable!("handled above"),
    }
}

/// The home Astation `atem cred unlock` unlocks with: never pairs or
/// verifies, so an unverified device stops here, offline. A host paired
/// before unlock custody (the custody plan's row 13) is told to pair again
/// first, whatever its home (review M8: never the reset text).
pub(crate) fn unlock_home(src: &crate::profile::Sources) -> Result<String> {
    if crate::memory::custody::paired_before_custody(&src.paths.cred) {
        bail!(crate::memory::custody::BEFORE_CUSTODY_TEXT);
    }
    let trust = TrustStore::load_from(&src.paths.cred.trust)?;
    match (trust.home(), trust.recorded_home()) {
        (Some(home), _) => Ok(home.to_string()),
        (None, Some(stale)) => bail!(
            "This device's home Astation ({stale}) no longer verifies it, so its keys can't be unlocked. {RESET}"
        ),
        (None, None) => bail!(crate::status::UNVERIFIED_UNLOCK),
    }
}

/// `atem cred unlock`: the offline checks, then the unlock in `atem
/// runtime` on its link.
pub(crate) async fn unlock_command(src: &crate::profile::Sources) -> Result<()> {
    unlock_home(src)?;
    crate::runtime::op_client::run(
        crate::runtime::protocol::OpKind::CredUnlock,
        Default::default(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::cred_agent::{RESET, test_agent};
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::fake_astation::{
        ACCOUNT, ASTATION_ID, DEVICE_ID, FakeKeyServer, sealed_device, set_state, unlock_with,
    };
    use crate::memory::grant::seal_k_grant;
    use std::collections::VecDeque;

    /// A link that answers `keyRequest` with `key_grant` and applies the
    /// encryption messages it reads to `paths` and `agent`.
    struct KeyLink {
        inbox: VecDeque<AstationMessage>,
        key_grant: Option<AstationMessage>,
        key_requests: usize,
        paths: CredPaths,
        agent: Arc<dyn CredAgentApi>,
        printed: Vec<String>,
    }

    impl KeyLink {
        fn new(paths: &CredPaths, agent: &Arc<dyn CredAgentApi>) -> Self {
            Self {
                inbox: VecDeque::new(),
                key_grant: None,
                key_requests: 0,
                paths: paths.clone(),
                agent: agent.clone(),
                printed: Vec::new(),
            }
        }
    }

    impl AstationLink for KeyLink {
        async fn send(&mut self, message: AstationMessage) -> Result<()> {
            if let AstationMessage::KeyRequest { .. } = message {
                self.key_requests += 1;
                if let Some(grant) = self.key_grant.take() {
                    self.inbox.push_back(grant);
                }
            }
            Ok(())
        }

        async fn recv(&mut self) -> Option<AstationMessage> {
            self.inbox.pop_front()
        }

        async fn apply_encryption(&mut self, message: &AstationMessage) -> Result<Option<String>> {
            use crate::memory::verification::{apply_account_state, apply_grant};
            let applied = match message {
                AstationMessage::EncryptionMode { account_state } => {
                    apply_account_state(&self.paths, ASTATION_ID, account_state.as_ref())?
                }
                AstationMessage::KeyGrant { grant } => apply_grant(
                    &self.paths,
                    self.agent.as_ref(),
                    ASTATION_ID,
                    grant.as_ref(),
                )?,
                _ => return Ok(None),
            };
            Ok(Some(format!("{applied:?}")))
        }

        fn print(&mut self, _: PrintLevel, text: &str) {
            self.printed.push(text.into());
        }
    }

    /// A link whose encryption handling answers with `status`.
    struct Answering {
        status: &'static str,
        printed: Vec<String>,
    }

    impl AstationLink for Answering {
        async fn send(&mut self, _: AstationMessage) -> Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<AstationMessage> {
            None
        }
        async fn apply_encryption(&mut self, _: &AstationMessage) -> Result<Option<String>> {
            Ok(Some(self.status.into()))
        }
        fn print(&mut self, _: PrintLevel, text: &str) {
            self.printed.push(text.into());
        }
    }

    /// An encryption message handled with nothing to say (the state it
    /// brought is what the device already does) shows no line, not a blank one.
    #[tokio::test]
    async fn an_encryption_message_with_nothing_to_say_prints_nothing() {
        let message = AstationMessage::EncryptionMode {
            account_state: None,
        };
        let mut quiet = Answering {
            status: "",
            printed: Vec::new(),
        };
        apply_encryption_message(&mut quiet, &message).await;
        assert!(quiet.printed.is_empty(), "{:?}", quiet.printed);
        let mut news = Answering {
            status: "Account encryption state updated",
            printed: Vec::new(),
        };
        apply_encryption_message(&mut news, &message).await;
        assert_eq!(news.printed, ["Account encryption state updated"]);
    }

    const K_KID: &str = "0123abcd";

    /// `keyGrant` of `K` (kid `K_KID`) for this device.
    fn k_grant(server: &FakeKeyServer, keys: &DeviceKeys) -> AstationMessage {
        AstationMessage::KeyGrant {
            grant: Some(seal_k_grant(
                &server.astation,
                ACCOUNT,
                DEVICE_ID,
                keys.device_pub(),
                K_KID,
                [42; 32],
            )),
        }
    }

    fn agent(paths: &CredPaths) -> Arc<dyn CredAgentApi> {
        Arc::new(test_agent(paths))
    }

    #[test]
    fn a_migration_is_pending_only_while_enabling_or_disabling() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, _) = sealed_device(dir.path(), "0a1b2c3d");
        for (mode, pending) in [
            (EncryptionMode::Off, false),
            (EncryptionMode::Enabling, true),
            (EncryptionMode::On, false),
            (EncryptionMode::Disabling, true),
        ] {
            let kid = mode.requires_key().then_some(K_KID);
            set_state(&paths, &server.astation, mode, kid, 10 + mode as u64);
            let trust = TrustStore::load_from(&paths.trust).unwrap();
            assert_eq!(
                migration_pending(&trust, ASTATION_ID).unwrap(),
                pending,
                "{mode:?}"
            );
        }
    }

    /// After an unlock, a `K` the newest signed state needs and the agent
    /// doesn't hold is asked for (`keyRequest`) and installed; none is
    /// asked when no signed state needs one.
    #[tokio::test]
    async fn a_key_still_needed_after_the_unlock_is_requested_and_installed() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        unlock_with(agent.as_ref(), &server, &paths).unwrap();
        set_state(&paths, &server.astation, EncryptionMode::On, Some(K_KID), 2);
        let mut link = KeyLink::new(&paths, &agent);
        link.key_grant = Some(k_grant(&server, &keys));
        request_missing_key(&mut link, &agent, &paths, ASTATION_ID)
            .await
            .unwrap();
        assert_eq!(link.key_requests, 1);
        assert_eq!(agent.held_kid(ASTATION_ID).unwrap().as_deref(), Some(K_KID));
        // Held now: nothing more is asked.
        request_missing_key(&mut link, &agent, &paths, ASTATION_ID)
            .await
            .unwrap();
        assert_eq!(link.key_requests, 1);
    }

    #[tokio::test]
    async fn an_unlock_without_a_state_needing_k_asks_for_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        unlock_with(agent.as_ref(), &server, &paths).unwrap();
        set_state(&paths, &server.astation, EncryptionMode::Off, None, 58);
        let mut link = KeyLink::new(&paths, &agent);
        request_missing_key(&mut link, &agent, &paths, ASTATION_ID)
            .await
            .unwrap();
        assert_eq!(link.key_requests, 0);
        assert!(link.printed.is_empty(), "{:?}", link.printed);
    }

    /// Pairing again is the reset: every pairing draws fresh device keys
    /// and sets the old key files aside (unlock custody), so nothing in
    /// cred/ is moved by hand (that would lose its floors and project
    /// names).
    #[test]
    fn the_reset_is_pairing_again() {
        assert_eq!(
            RESET,
            "To set this device up again: run `atem unpair`, then `atem pair`. The new pairing draws fresh device keys and sets these key files aside as <name>.retired-<stamp> (keep them a while: they hold older memory keys, which older data may need); Astation grants the current memory key again."
        );
    }

    #[test]
    fn key_file_problems_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(key_file_problem(&paths, &trust), None);
        std::fs::remove_file(&paths.unlock_auth_key).unwrap();
        let problem = key_file_problem(&paths, &trust).unwrap();
        assert!(problem.contains("unlock_auth_key"), "{problem}");
        crate::paths::write_test_file(&paths.device_keys_sealed, b"junk");
        let problem = key_file_problem(&paths, &trust).unwrap();
        assert!(problem.contains("device_keys.sealed"), "{problem}");
        std::fs::remove_file(&paths.device_keys_sealed).unwrap();
        let problem = key_file_problem(&paths, &trust).unwrap();
        assert!(problem.contains("no sealed keys"), "{problem}");
        // A device that was never verified has nothing to fix.
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            key_file_problem(&CredPaths::in_dir(empty.path()), &TrustStore::default()),
            None
        );
    }

    #[test]
    fn shown_text_drops_control_bidi_and_format_characters() {
        let text = "a\u{200b}b\u{200f}c\u{202a}d\u{202e}e\u{2066}f\u{2069}g";
        assert_eq!(shown(text), "abcdefg");
        let text = "a\u{061c}b\u{2060}c\u{2064}d\u{2065}e\u{feff}f";
        assert_eq!(shown(text), "abcdef");
        assert_eq!(shown("no\u{1b}[31m\rway"), "no[31mway");
    }

    #[test]
    fn lock_reports_what_it_did() {
        assert_eq!(
            lock_keys_message(None).unwrap(),
            "Locked: no cred agent was running."
        );
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        assert_eq!(
            lock_keys_message(Some(agent.as_ref())).unwrap(),
            "Locked: the cred agent wiped this device's keys and stopped."
        );
    }

    #[test]
    fn boot_id_is_trimmed_or_empty() {
        let id = boot_id();
        assert_eq!(id, id.trim());
    }
}
