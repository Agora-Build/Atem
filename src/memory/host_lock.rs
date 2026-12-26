//! `cred/host_lock.json`: what of this host's lock outlives a restart
//! (designs/credentials.md "Lock states", "Unlock"): the newest lock
//! statement this host applied, and a lock by command (`atem cred lock`).
//! Everything else of the host's `cred` state starts afresh, Locked.
//!
//! It is written atomically under `state.lock`, and removed when the host
//! is unpaired or paired again. A file that doesn't read is a lock by
//! command, as old as the file: a grant for the whole host ends it.
use anyhow::{Context, Result};
use atem_client::account_key::SignedStatement;
use atem_client::credentials::HostLock;
use serde::{Deserialize, Serialize};

use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;

/// A lock statement this host applied, as it verified it then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub statement: HostLock,
    pub signed: SignedStatement,
    /// When it was applied, ms on the host's clock.
    pub at: u64,
}

/// Why a host stays locked over a restart, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InForce {
    /// `atem cred lock`.
    Command { since: u64 },
    /// The newest lock statement has `locked` set: its signer.
    Manager { since: u64, by: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeptLock {
    /// The newest statement applied.
    pub applied: Option<Applied>,
    /// Since when `atem cred lock` keeps the host locked, until a grant for
    /// the whole host.
    pub command_since: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applied_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command_since: Option<u64>,
}

impl KeptLock {
    /// The counter of the newest statement applied, 0 with none.
    pub fn counter(&self) -> u64 {
        self.applied.as_ref().map_or(0, |a| a.statement.counter)
    }

    /// The signer of the newest statement, while it has `locked` set: the
    /// host opens its keys for no grant until a newer one clears it.
    pub fn locked_by(&self) -> Option<&str> {
        self.applied
            .as_ref()
            .filter(|applied| applied.statement.locked)
            .map(|applied| applied.statement.signer.as_str())
    }

    /// The lock of the newest statement, while it has `locked` set.
    pub fn by_manager(&self) -> Option<InForce> {
        let applied = self.applied.as_ref()?;
        Some(InForce::Manager {
            since: applied.at,
            by: self.locked_by()?.to_string(),
        })
    }

    /// The lock that outlives a restart. One by command stays by command
    /// when a manager's app signs a statement for it.
    pub fn in_force(&self) -> Option<InForce> {
        self.command_since
            .map(|since| InForce::Command { since })
            .or_else(|| self.by_manager())
    }

    /// Whether a host that starts may ask for its unlock by itself: `atem
    /// cred lock` didn't lock it, and the newest statement has `locked`
    /// clear and `auto` set, or there is none.
    pub fn auto(&self) -> bool {
        let allows = |lock: &HostLock| lock.auto && !lock.locked;
        self.command_since.is_none() && self.applied.as_ref().is_none_or(|a| allows(&a.statement))
    }

    fn parse(raw: &[u8]) -> Result<KeptLock> {
        let file: File = serde_json::from_slice(raw)?;
        let applied = match (&file.lock, file.applied_at) {
            (Some(lock), Some(at)) => {
                let signed = SignedStatement::from_json(lock)?;
                Some(Applied {
                    statement: HostLock::parse(&signed.statement)?,
                    signed,
                    at,
                })
            }
            (None, None) => None,
            _ => anyhow::bail!("a statement without its time, or the time alone"),
        };
        Ok(KeptLock {
            applied,
            command_since: file.command_since,
        })
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(&File {
            lock: self.applied.as_ref().map(|a| a.signed.to_json()),
            applied_at: self.applied.as_ref().map(|a| a.at),
            command_since: self.command_since,
        })?)
    }
}

/// What the file says; nothing without one. One that doesn't read counts as
/// a lock by command, and is said once: the runtime reads it every second.
pub fn load(paths: &CredPaths) -> KeptLock {
    let path = &paths.host_lock;
    let read = match std::fs::read(path) {
        Ok(raw) => KeptLock::parse(&raw),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return KeptLock::default(),
        Err(error) => Err(error.into()),
    };
    read.unwrap_or_else(|error| {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            eprintln!(
                "atem: {} doesn't read ({error:#}); this host stays locked until its owner unlocks it",
                path.display()
            )
        });
        KeptLock {
            applied: None,
            command_since: Some(written_at(path)),
        }
    })
}

/// When `path` was last written, ms on this machine's clock; 0 when it
/// doesn't say.
fn written_at(path: &std::path::Path) -> u64 {
    let written = std::fs::metadata(path).and_then(|meta| meta.modified());
    written
        .ok()
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_millis() as u64)
}

/// Changes what is kept, under `state.lock`, and gives what is kept then.
pub fn update(paths: &CredPaths, change: impl FnOnce(&mut KeptLock)) -> Result<KeptLock> {
    let _lock = TrustStore::lock(&paths.trust)?;
    let before = load(paths);
    let mut kept = before.clone();
    change(&mut kept);
    if kept != before {
        crate::memory::crypto::write_private(&paths.host_lock, &kept.to_bytes()?)?;
    }
    Ok(kept)
}

/// The host is unpaired, or paired again with fresh keys: nothing is kept.
pub fn forget(paths: &CredPaths) -> Result<()> {
    match std::fs::remove_file(&paths.host_lock) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("{} can't be removed", paths.host_lock.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(counter: u64, locked: bool) -> Applied {
        let statement = HostLock {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            host_id: "dev-1".into(),
            counter,
            locked,
            auto: true,
            time: 1,
        };
        Applied {
            signed: SignedStatement {
                statement: statement.encode(),
                signature: vec![7; 64],
            },
            statement,
            at: 40,
        }
    }

    #[test]
    fn a_statement_and_a_lock_by_command_are_kept_until_the_host_is_paired_again() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        assert_eq!(load(&paths), KeptLock::default());
        assert_eq!(load(&paths).in_force(), None);

        update(&paths, |kept| kept.applied = Some(applied(3, true))).unwrap();
        let kept = load(&paths);
        assert_eq!((kept.counter(), kept.locked_by()), (3, Some("mgr-1")));
        let by_manager = InForce::Manager {
            since: 40,
            by: "mgr-1".into(),
        };
        assert_eq!(kept.in_force(), Some(by_manager));

        // The lock by command stays one while a statement repeats it.
        update(&paths, |kept| kept.command_since = Some(20)).unwrap();
        assert_eq!(
            load(&paths).in_force(),
            Some(InForce::Command { since: 20 })
        );

        // A statement that clears the manager's lock keeps the counter.
        update(&paths, |kept| {
            kept.applied = Some(applied(4, false));
            kept.command_since = None;
        })
        .unwrap();
        let kept = load(&paths);
        assert_eq!((kept.counter(), kept.in_force()), (4, None));

        forget(&paths).unwrap();
        forget(&paths).unwrap();
        assert_eq!(load(&paths), KeptLock::default());
    }

    #[test]
    fn a_file_that_does_not_read_keeps_the_host_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        for damaged in [
            "",
            "{",
            r#"{"applied_at":3}"#,
            r#"{"lock":{},"applied_at":3}"#,
        ] {
            crate::paths::write_test_file(&paths.host_lock, damaged);
            let since = written_at(&paths.host_lock);
            assert!(since > 1_700_000_000_000);
            assert_eq!(
                load(&paths).in_force(),
                Some(InForce::Command { since }),
                "{damaged:?}"
            );
        }
        let kept = update(&paths, |kept| kept.command_since = None).unwrap();
        assert_eq!((kept.in_force(), load(&paths)), (None, KeptLock::default()));
    }
}
