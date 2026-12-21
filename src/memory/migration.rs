//! A host's part of a key's migration (K rotation v2, e2e-encryption.md
//! "K rotation v2 (#234)", "The migration report"): under the counting
//! `enabling` state, every protected field on the relay moved under its kid
//! and read back (`verify_field`), then the cred agent's migration report
//! (its proof of `K`, `atem_client::account_key::report`) kept in its key
//! book, which a manager reads in `key_info.migration` before it signs `on`.
//! It replaces `atem-migration-complete-v1` and the link's
//! `encryptionMigrationComplete`.
use anyhow::{Result, anyhow, bail};
use atem_client::account_key::MigrationReport;
use std::sync::Arc;

use crate::memory::cred_agent::{CredAgentApi, KeyHistory};
use crate::memory::crypto::{EncryptionMode, HeldPlain, RelayHead};

/// A successful rewrite is insufficient: check every protected field on the read-back pass.
pub fn verify_field(value: &str, prefix: &str, mode: EncryptionMode, kid: &str) -> Result<()> {
    if value.is_empty() { return Ok(()); }
    match mode {
        EncryptionMode::Enabling if value.starts_with(&format!("{prefix}.{kid}.")) => Ok(()),
        _ => bail!("encryption migration verification found an unmigrated field"),
    }
}

/// One migration at a time per profile: the runtime's pass and a test may
/// both run one. Keyed by the profile's cred directory (`CredPaths::dir`),
/// so profiles that share a process (one temp profile per test) never wait
/// on each other. A runtime serves one profile, so the map holds one entry
/// there and is never pruned.
pub(crate) fn migration_lock(cred: &crate::paths::CredPaths) -> Arc<tokio::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static LOCKS: OnceLock<Mutex<HashMap<std::path::PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.entry(cred.dir.clone()).or_default().clone()
}

/// What a migration pass came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Migrated {
    /// Read back, and the agent's report kept for the managers.
    Reported(MigrationReport),
    /// It held rows the relay served in plain text, and this host has no
    /// evidence the account was encrypted before (`KeyHistory::Unknown`):
    /// they may be honest legacy rows a rotation cut off from the account's
    /// first migration, so no report is kept (nothing asks `on`, nothing
    /// strands them); they wait, never sealed or applied, for the owner's
    /// decision in Astation (#130's quarantine). `head` is where the pass
    /// read the relay to, for the read-only checks that follow.
    Held { held: HeldPlain, head: RelayHead },
}

/// Plain rows held under the account's first key: what counts changed
/// during the pass (a misread floor's, say); tried again.
pub const HELD_UNDER_FIRST_KEY: &str = "the migration held plain rows under the account's first key (what counts changed during the pass); it is tried again";

/// This host's migration under the counting `enabling` state of
/// `astation_id`'s account (`crypto::migrate_account_in`: every row moved
/// under its kid, then read back), one at a time per profile, then the
/// agent's report of it, kept in its key book. `None` when no `enabling`
/// state counts (nothing to migrate). A pass under a kid that moved stops
/// (`crypto::KEY_CHANGED`), and the agent refuses a report for a state that
/// no longer counts (`cred_agent::MIGRATION_STALE`): either is an error.
/// A pass that held plain rows reports only on evidence the account was
/// encrypted before (re-review of PR B, I-1 (a)): then they are the
/// relay's, and holding them must not stall the rotation; without it, it
/// keeps no report ([`Migrated::Held`]).
pub async fn migrate_and_report(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: Arc<dyn CredAgentApi>,
) -> Result<Option<Migrated>> {
    let lock = migration_lock(&src.paths.cred);
    let _one = lock.lock_owned().await;
    let kid = {
        let (astation_id, cred, agent) = (
            astation_id.to_string(),
            src.paths.cred.clone(),
            agent.clone(),
        );
        crate::memory::cred_agent::blocking(move || {
            let context = crate::memory::crypto::EncryptionContext::for_astation_with(
                &astation_id,
                &cred,
                agent,
            )?;
            Ok((context.mode == EncryptionMode::Enabling)
                .then_some(context.kid)
                .flatten())
        })
        .await?
    };
    let Some(kid) = kid else {
        return Ok(None);
    };
    let Some(pass) =
        crate::memory::crypto::migrate_account_in(astation_id, src, agent.clone()).await?
    else {
        return Ok(None);
    };
    if pass.held.total() > 0 {
        match pass.history {
            // The relay's: held, and the rotation goes on.
            KeyHistory::Encrypted => {}
            KeyHistory::Unknown => {
                return Ok(Some(Migrated::Held {
                    held: pass.held,
                    head: pass.head,
                }));
            }
            KeyHistory::FirstKey => bail!(HELD_UNDER_FIRST_KEY),
            KeyHistory::Unread => bail!(crate::memory::crypto::FLOOR_UNREAD),
        }
    }
    let report = crate::memory::cred_agent::blocking(move || agent.migration_report(&kid))
        .await
        .map_err(|error| anyhow!("the migration report wasn't kept: {error:#}"))?;
    Ok(Some(Migrated::Reported(report)))
}

/// Whether `astation_id`'s relay moved past `since`, where a held pass
/// read it to (`crypto::relay_moved`): the read-only check the runtime makes
/// instead of a full pass while nothing else changed (re-review 2 of PR B,
/// I-1 (b)).
pub async fn relay_moved(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: Arc<dyn CredAgentApi>,
    since: &RelayHead,
) -> Result<bool> {
    crate::memory::crypto::relay_moved(astation_id, src, agent, since).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_readback_rejects_plaintext_and_old_keys() {
        for value in ["plain", "e1.89abcdef.ciphertext", "h1.0123abcd.hash"] {
            assert!(verify_field(value, "e1", EncryptionMode::Enabling, "0123abcd").is_err());
        }
        assert!(verify_field("e1.0123abcd.ciphertext", "e1", EncryptionMode::Enabling, "0123abcd").is_ok());
        // Only a migration reads back (K rotation v2 has no `disabling`).
        assert!(
            verify_field(
                "e1.0123abcd.ciphertext",
                "e1",
                EncryptionMode::On,
                "0123abcd"
            )
            .is_err()
        );
    }

    /// The agent keeps a report only for the counting `enabling` state with
    /// its `K` held, equal to the shared core's (`migration_report`); `on`
    /// answers it, and a report for a kid that no longer counts is refused
    /// (a pass under a replaced kid reports nothing).
    #[test]
    fn the_agent_reports_only_under_the_counting_enabling_state() {
        use crate::memory::cred_agent::MIGRATION_STALE;
        use crate::memory::cred_keys::Coded;
        use crate::memory::fake_astation::{ACCOUNT, DEVICE_ID, UnlockedDevice};
        use atem_client::account_key::{KeyNeed, migration_report, state_hash};
        let code = |error: anyhow::Error| error.downcast_ref::<Coded>().map(|c| c.code.clone());
        let directory = tempfile::tempdir().unwrap();
        let mut device = UnlockedDevice::new(directory.path());
        device.set_key(EncryptionMode::Enabling, "0123abcd", [0x99; 32]);
        let report = device.agent.migration_report("0123abcd").unwrap();
        let enabling = crate::memory::fake_astation::signed_state(
            &device.paths,
            &device.server.astation,
            atem_client::account_key::KeyMode::Enabling,
            "0123abcd",
        );
        let expected = migration_report(
            &[0x99; 32],
            ACCOUNT,
            DEVICE_ID,
            "0123abcd",
            &state_hash(&enabling.statement),
        );
        assert_eq!(report.key_proof, expected.key_proof);
        assert_eq!(report.kid, "0123abcd");
        let status = device.agent.key_status().unwrap();
        assert_eq!(status.migration, Some(report.clone()), "served in key_info");
        assert_eq!(status.status.need, Some(KeyNeed::On));
        assert_eq!(
            code(device.agent.migration_report("89abcdef").unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        // `on` answers it: no report served, no need.
        device.state(EncryptionMode::On, Some("0123abcd"));
        let status = device.agent.key_status().unwrap();
        assert_eq!(status.migration, None);
        assert_eq!(status.status.need, None);
        assert_eq!(
            code(device.agent.migration_report("0123abcd").unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        // A replaced kid: the pass under the old one reports nothing.
        device.set_key(EncryptionMode::Enabling, "89abcdef", [0x77; 32]);
        assert_eq!(
            code(device.agent.migration_report("0123abcd").unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        device.agent.lock_keys().unwrap();
        assert!(device.agent.migration_report("89abcdef").is_err());
    }
}
