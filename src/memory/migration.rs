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
use atem_client::encoding::Hash32;
use std::sync::Arc;

use crate::memory::cred_agent::CredAgentApi;
use crate::memory::crypto::EncryptionMode;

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

/// What [`migrate_and_report`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Migrated {
    /// No `enabling` state counts: nothing to migrate.
    Nothing,
    /// Asked to skip a pass that couldn't name more rows than the last one:
    /// this host knows the same repos (`unchanged`). The relay wasn't asked.
    Unchanged,
    /// A pass ran and the agent keeps its report; the digest of the repos
    /// this host knew when it began (`EncryptionContext::known_digest`).
    Reported {
        report: MigrationReport,
        known: Hash32,
    },
}

/// This host's migration under the counting `enabling` state of
/// `astation_id`'s account (`crypto::migrate_account_in`: every row moved
/// under its kid, then read back, but for the rows under a repo this
/// host can't name, left and counted), one at a time per profile, then the
/// agent's report of it (`remaining` the rows left), kept in its key book.
/// With `unchanged` (the last pass left rows and nothing else moved: the
/// digest of the repos this host knew then), the pass runs only if this host
/// knows other repos now ([`Migrated::Unchanged`] otherwise). A pass under a kid that moved stops
/// (`crypto::KEY_CHANGED`), and the agent refuses a report for a state that
/// no longer counts (`cred_agent::MIGRATION_STALE`): either is an error.
pub async fn migrate_and_report(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: Arc<dyn CredAgentApi>,
    unchanged: Option<&Hash32>,
) -> Result<Migrated> {
    let lock = migration_lock(&src.paths.cred);
    let _one = lock.lock_owned().await;
    let kid = {
        let (astation_id, cred, agent) =
            (astation_id.to_string(), src.paths.cred.clone(), agent.clone());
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
        return Ok(Migrated::Nothing);
    };
    let (left, known) = match crate::memory::crypto::migrate_account_in(
        astation_id,
        src,
        agent.clone(),
        unchanged,
    )
    .await?
    {
        None => return Ok(Migrated::Nothing),
        Some(crate::memory::crypto::Pass::Unchanged) => return Ok(Migrated::Unchanged),
        Some(crate::memory::crypto::Pass::Done { left, known }) => (left, known),
    };
    let report = crate::memory::cred_agent::blocking(move || agent.migration_report(&kid, left))
        .await
        .map_err(|error| anyhow!("the migration report wasn't kept: {error:#}"))?;
    Ok(Migrated::Reported { report, known })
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
        let report = device.agent.migration_report("0123abcd", 0).unwrap();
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
            0,
        );
        assert_eq!(report.key_proof, expected.key_proof);
        assert_eq!(report.kid, "0123abcd");
        let status = device.agent.key_status().unwrap();
        assert_eq!(status.migration, Some(report.clone()), "served in key_info");
        assert_eq!(status.status.need, Some(KeyNeed::On));
        assert_eq!(
            code(device.agent.migration_report("89abcdef", 0).unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        // `on` answers it: no report served, no need.
        device.state(EncryptionMode::On, Some("0123abcd"));
        let status = device.agent.key_status().unwrap();
        assert_eq!(status.migration, None);
        assert_eq!(status.status.need, None);
        assert_eq!(
            code(device.agent.migration_report("0123abcd", 0).unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        // A replaced kid: the pass under the old one reports nothing.
        device.set_key(EncryptionMode::Enabling, "89abcdef", [0x77; 32]);
        assert_eq!(
            code(device.agent.migration_report("0123abcd", 0).unwrap_err()).as_deref(),
            Some(MIGRATION_STALE)
        );
        device.agent.lock_keys().unwrap();
        assert!(device.agent.migration_report("89abcdef", 0).is_err());
    }
}
