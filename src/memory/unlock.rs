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
use crate::memory::host_lock;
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

/// What `atem cred lock` adds on a host whose first custody rotation didn't
/// complete: no custodian holds the key its keys are sealed under.
const ONLY_A_PAIRING_OPENS_IT: &str = "No custodian holds this host's key yet, so no unlock can open it again. Only a new pairing does: run `atem unpair`, then `atem pair`.";

/// What `atem cred lock` did.
struct LockedByCommand {
    message: String,
    /// Whether the lock outlives a restart.
    kept: Result<()>,
}

/// `atem cred lock`: writes that the host stays locked until a grant for
/// the whole host (`host_lock`), then has the agent wipe its keys. They are
/// wiped even when the first fails, which the command then says.
fn lock_command(paths: &CredPaths, agent: Option<&dyn CredAgentApi>) -> Result<LockedByCommand> {
    let now = crate::session_protocol::membership::host_now().wall_ms;
    // Open keys, or an agent that doesn't say: a new lock, not the one before.
    let open = agent.is_some_and(|agent| agent.status().map_or(true, |status| status.unlocked));
    let keep = |anew: bool| {
        host_lock::update(paths, |kept| {
            let before = kept.command_since.filter(|_| !anew);
            kept.command_since = before.or(Some(now));
        })
    };
    let _ = keep(open);
    let mut message = lock_keys_message(agent)?;
    // Again after the wipe: a grant the agent took just before it ended the
    // lock written above.
    let kept = keep(false);
    if crate::memory::custody_grant::held_by_hand(paths) {
        message.push('\n');
        message.push_str(ONLY_A_PAIRING_OPENS_IT);
    }
    Ok(LockedByCommand {
        message,
        kept: kept.map(drop).map_err(|error| {
            anyhow!(
                "This host is locked, but `atem cred lock` couldn't be kept for after a restart: {error:#}"
            )
        }),
    })
}

/// `atem cred …` (needs a pairing with Astation; the status is
/// `atem status`). `unlock` runs in `atem runtime`, on its Astation link
/// (`runtime/ops.rs`); `lock` stays local.
pub async fn handle_cred(command: crate::cli::CredCommands) -> Result<()> {
    use crate::cli::CredCommands;
    match command {
        // These gate themselves: a missing pairing is their exit 5.
        CredCommands::Get { name, scopes } => crate::creds::cmd::get(name, scopes.into()).await,
        CredCommands::Run {
            names,
            env_file,
            command,
        } => crate::creds::run::run(names, env_file, command).await,
        CredCommands::List { name, scopes } => crate::creds::cmd::list(name, scopes.into()).await,
        CredCommands::Request { name, why } => crate::creds::cmd::request(name, why).await,
        CredCommands::Default { name, clear } => crate::creds::cmd::default(name, clear).await,
        CredCommands::Unlock => {
            crate::auth::require_pairing("atem cred")?;
            unlock_command(&crate::profile::Sources::current()?).await
        }
        CredCommands::Lock => {
            crate::auth::require_pairing("atem cred")?;
            let paths = crate::profile::Sources::current()?.paths.cred;
            let locked = blocking(move || lock_command(&paths, running_agent().as_deref())).await?;
            println!("{}", locked.message);
            // The keys are wiped: the `credentials` sessions' key proxies
            // drop their credential too (designs/agent-auth.md §2).
            crate::runtime::cred_launch::tell_runtime_locked().await;
            locked.kept
        }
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
/// runtime` on its link: the whole host's, or in an agent session that
/// session's alone.
pub(crate) async fn unlock_command(src: &crate::profile::Sources) -> Result<()> {
    unlock_home(src)?;
    crate::runtime::op_client::run(crate::runtime::protocol::OpKind::CredUnlock).await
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

    /// Before the first custody rotation the plain `device_keys` is still
    /// there: the host is locked all the same, and the command says what
    /// that means.
    #[test]
    fn a_lock_no_custodian_can_undo_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let open = Unlocked::new(&paths);
        let locked = lock_command(&paths, Some(&open)).unwrap();
        assert!(!locked.message.contains("atem pair"), "{}", locked.message);

        keys.save_to(&paths.device_keys).unwrap();
        let open = Unlocked::new(&paths);
        let locked = lock_command(&paths, Some(&open)).unwrap();
        locked.kept.unwrap();
        assert!(!open.status().unwrap().unlocked);
        assert_eq!(
            locked.message,
            format!(
                "Locked: the cred agent wiped this device's keys and stopped.\n{ONLY_A_PAIRING_OPENS_IT}"
            )
        );
        assert!(crate::memory::custody_grant::held_by_hand(&paths));
    }

    /// The agent takes a grant for the whole host after the lock was
    /// written and before it wipes: the lock is kept all the same.
    #[test]
    fn a_grant_in_between_does_not_end_a_lock_by_command() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let open = Unlocked::new(&paths);
        open.granted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        lock_command(&paths, Some(&open)).unwrap().kept.unwrap();
        assert!(!open.status().unwrap().unlocked);
        assert!(host_lock::load(&paths).command_since.is_some());
    }

    #[test]
    fn a_lock_by_command_is_kept_and_a_second_one_keeps_its_time() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let before = crate::session_protocol::membership::host_now().wall_ms;
        lock_command(&paths, None).unwrap().kept.unwrap();
        let since = host_lock::load(&paths).command_since.unwrap();
        assert!(since >= before);
        host_lock::update(&paths, |kept| kept.command_since = Some(7)).unwrap();
        let agent = agent(&paths);
        lock_command(&paths, Some(agent.as_ref()))
            .unwrap()
            .kept
            .unwrap();
        assert_eq!(host_lock::load(&paths).command_since, Some(7));

        // One after an unlock is the new lock; it locks too when it can't be
        // kept, and says so.
        let open = Unlocked::new(&paths);
        lock_command(&paths, Some(&open)).unwrap().kept.unwrap();
        assert!(host_lock::load(&paths).command_since.unwrap() >= since);
        std::fs::remove_file(&paths.host_lock).unwrap();
        let cred = paths.host_lock.parent().unwrap();
        let mode = |mode| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(cred, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let open = Unlocked::new(&paths);
        mode(0o500);
        let locked = lock_command(&paths, Some(&open));
        mode(0o700);
        let locked = locked.unwrap();
        assert!(locked.message.starts_with("Locked"), "{}", locked.message);
        let why = format!("{:#}", locked.kept.unwrap_err());
        assert!(why.starts_with("This host is locked, but"), "{why}");
        assert!(!open.status().unwrap().unlocked);
    }

    /// An agent that is open until it is told to lock.
    struct Unlocked {
        paths: CredPaths,
        open: std::sync::atomic::AtomicBool,
        /// It takes a grant for the whole host just before it locks.
        granted: std::sync::atomic::AtomicBool,
    }

    impl Unlocked {
        fn new(paths: &CredPaths) -> Self {
            Unlocked {
                paths: paths.clone(),
                open: true.into(),
                granted: false.into(),
            }
        }
    }

    impl CredAgentApi for Unlocked {
        fn call(
            &self,
            _: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            bail!("only asked its status and to lock")
        }

        fn status(&self) -> Result<crate::memory::cred_agent::AgentStatus> {
            Ok(crate::memory::cred_agent::AgentStatus {
                unlocked: self.open.load(std::sync::atomic::Ordering::SeqCst),
                open: None,
                storage_kid: None,
                custodian_held: false,
                older_build: true,
                build: String::new(),
                creds: false,
                custody: false,
            })
        }

        fn lock_and_stop(&self) -> Result<bool> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.granted.load(SeqCst) {
                host_lock::update(&self.paths, |lock| lock.command_since = None)?;
            }
            self.open.store(false, SeqCst);
            Ok(true)
        }
    }

    #[test]
    fn boot_id_is_trimmed_or_empty() {
        let id = boot_id();
        assert_eq!(id, id.trim());
    }
}
