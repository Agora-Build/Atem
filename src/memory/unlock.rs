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
use crate::websocket_client::{AstationClient, AstationMessage};

/// Touch ID may take a while: the owner may have to walk to a custodian.
pub const UNLOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// What unlock and rotation need from an Astation connection.
pub(crate) trait AstationLink {
    async fn send(&mut self, message: AstationMessage) -> Result<()>;
    async fn recv(&mut self) -> Option<AstationMessage>;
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
    use crate::memory::fake_astation::sealed_device;
    use std::sync::Arc;

    fn agent(paths: &CredPaths) -> Arc<dyn CredAgentApi> {
        Arc::new(test_agent(paths))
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
