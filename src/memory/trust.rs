//! What this device trusts about each Astation: the keys it pinned during
//! verification, the epoch floor, and the latest signed account state.
//! Pending entries are never trusted. Stored in `cred/state.json` (0600).
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::memory::device_keys::PublicKeys;
use crate::memory::statements::{AccountState, DeviceVerified, SignedWire, verify_astation};
use crate::memory::verification::AstationKeys;

/// Why a signed account state older than this device's verification is
/// refused. Messages held during `atem pair` are usually older than the
/// state the verification delivered, so pair skips them quietly.
pub const STATE_OLDER_THAN_VERIFICATION: &str =
    "account state is older than this device's verification";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstationTrust {
    pub device_id: String,
    /// Empty while pending; set from the device certificate.
    pub data_account: String,
    pub sign_gen: u64,
    pub astation_sign_pub: String,
    pub astation_enc_pub: String,
    pub recovery_sign_pub: String,
    pub device_pub: String,
    pub device_sign_pub: String,
    pub unlock_auth_pub: String,
    pub safety_code: String,
    /// Base64 `transcript_for(commitment, nonce_a, nonce_s)` of the ceremony
    /// that produced this entry; the certificate must carry the same value.
    #[serde(default)]
    pub transcript: String,
    pub epoch_floor: u64,
    pub account_state: Option<SignedWire>,
    pub account_epoch: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(default = "store_version")]
    version: u8,
    /// The Astation that holds this device's storage key: its first verified
    /// one. Unlock and storage-key rotation go only through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    home_astation: Option<String>,
    /// The last storage key id Astation is known to hold (set at every
    /// confirmed escrow or rotation, and by an unlock that opened the current
    /// file). Lets a restart tell an escrowed sealed file from a freshly
    /// migrated one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    escrowed_storage_kid: Option<String>,
    /// Every storage key id this device signed an abandon for. A replayed
    /// abandon would drop a pending key with that id at Astation, so no new
    /// storage key may ever use one.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    abandoned_kids: BTreeSet<String>,
    /// The home Astation never answered this device's first escrow (most
    /// likely it doesn't support storage keys yet). Cleared by the first
    /// confirmed escrow.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    escrow_unanswered: bool,
    /// The home Astation answered an unlock with "denied and revoked": it
    /// dropped this device's storage key, so these keys can never unlock
    /// again. `atem unpair` then sets them aside; `atem pair` verifies new ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revoked: Option<RevokedBy>,
    /// The accounts the verifications `forget_retired_keys` forgot named
    /// (unlock custody's fresh keys, plan row 12): until the new
    /// verification is saved, a re-pair of one of them keeps its remembered
    /// project names (row 12's re-review, M6), across a crash too.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    retired_accounts: BTreeSet<String>,
    #[serde(default)]
    astations: HashMap<String, AstationTrust>,
    #[serde(default)]
    pending: HashMap<String, AstationTrust>,
    /// Unlock custody's state (the cred agent's, custody.rs: the write log,
    /// the running rotation, the last complete one, an alarm; plan ruling
    /// O1). Kept as read here and parsed strictly by its one reader, so a
    /// damaged object stops custody, not every other use of this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custody: Option<serde_json::Value>,
    /// Every top-level field this build doesn't know, kept as read and
    /// written back, so a later build's fields (a ticket, a list) survive a
    /// rewrite by this one. Builds released before it drop what they don't
    /// know; nothing can change them.
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

/// At most this many draws for a storage kid that avoids every recorded one
/// (`pick_storage_kid_avoiding`): 2^32 kids, so a run of misses this long
/// means the draw itself is broken.
pub const MAX_KID_DRAWS: usize = 64;

/// Whether this device is verified with an Astation (`verification_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    Verified,
    NotVerified,
    Revoked,
}

/// Who revoked this device, and when (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedBy {
    pub astation_id: String,
    pub at: u64,
}

/// Holds `cred/state.lock` (see `TrustStore::lock`) until dropped.
pub struct TrustLock {
    #[cfg(unix)]
    _file: std::fs::File,
}

fn store_version() -> u8 {
    1
}

impl TrustStore {
    pub fn load_from(path: &Path) -> Result<Self> {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        let store: Self = serde_json::from_slice(&raw).context("cred/state.json is unreadable")?;
        if store.version != 1 {
            bail!("unsupported cred/state.json version {}", store.version);
        }
        Ok(store)
    }

    pub fn save_to(&mut self, path: &Path) -> Result<()> {
        self.version = 1;
        crate::memory::crypto::write_private(path, &serde_json::to_vec_pretty(self)?)
    }

    /// The lock file of the store at `path` (`state.json` → `state.lock`).
    pub fn lock_path(path: &Path) -> PathBuf {
        path.with_extension("lock")
    }

    /// Takes the exclusive lock on `state.lock` beside `path`, held
    /// until the guard drops. Every read-modify-write of the store holds it,
    /// so the cred agent and other atem commands don't drop each other's
    /// changes. Never call the cred agent while holding it (the agent takes it
    /// too).
    pub fn lock(path: &Path) -> Result<TrustLock> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let lock_path = Self::lock_path(path);
            if let Some(dir) = lock_path.parent() {
                crate::paths::create_private_dir(dir)?;
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .with_context(|| {
                    format!(
                        "could not open {} (a symlink there is refused)",
                        lock_path.display()
                    )
                })?;
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    return Ok(TrustLock { _file: file });
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(
                        anyhow!(error).context(format!("could not lock {}", lock_path.display()))
                    );
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(TrustLock {})
        }
    }

    /// Loads the store at `path`, applies `change` and saves it, all under
    /// the store's lock. Nothing is saved when `change` fails.
    pub fn update<T>(path: &Path, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let _lock = Self::lock(path)?;
        let mut store = Self::load_from(path)?;
        let out = change(&mut store)?;
        store.save_to(path)?;
        Ok(out)
    }

    pub fn verified(&self, astation_id: &str) -> Option<&AstationTrust> {
        self.astations.get(astation_id)
    }

    /// Every verified Astation's entry, in Astation id order (so ties are
    /// broken the same way on every run).
    pub fn verified_entries(&self) -> impl Iterator<Item = &AstationTrust> {
        let mut entries: Vec<_> = self.astations.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        entries.into_iter().map(|(_, entry)| entry)
    }

    /// The home Astation, once it is verified.
    pub fn home(&self) -> Option<&str> {
        self.home_astation
            .as_deref()
            .filter(|id| self.astations.contains_key(*id))
    }

    /// The home Astation as recorded, verified or not (for messages).
    pub fn recorded_home(&self) -> Option<&str> {
        self.home_astation.as_deref()
    }

    /// Whether a home Astation was ever recorded (it may no longer be verified).
    pub fn home_is_set(&self) -> bool {
        self.home_astation.is_some()
    }

    /// Records the home Astation. Never overwrites: the home is the first
    /// one, for the life of the device's keys.
    pub fn set_home(&mut self, astation_id: &str) {
        if self.home_astation.is_none() {
            self.home_astation = Some(astation_id.into());
        }
    }

    pub fn escrowed_kid(&self) -> Option<&str> {
        self.escrowed_storage_kid.as_deref()
    }

    /// Unlock custody's state as stored (custody.rs reads it).
    pub fn custody(&self) -> Option<&serde_json::Value> {
        self.custody.as_ref()
    }

    /// Replaces unlock custody's state (custody.rs writes it).
    pub fn set_custody(&mut self, custody: serde_json::Value) {
        self.custody = Some(custody);
    }

    pub fn set_escrowed_kid(&mut self, storage_kid: &str) {
        self.escrowed_storage_kid = Some(storage_kid.into());
        self.escrow_unanswered = false;
    }

    /// Whether the home Astation left this device's first escrow unanswered
    /// (and none has been confirmed since).
    pub fn escrow_unanswered(&self) -> bool {
        self.escrow_unanswered && self.escrowed_storage_kid.is_none()
    }

    /// Records that the first escrow got no answer, unless one was confirmed.
    pub fn record_escrow_unanswered(&mut self) {
        if self.escrowed_storage_kid.is_none() {
            self.escrow_unanswered = true;
        }
    }

    /// Records a storage key id this device signed an abandon for.
    pub fn record_abandoned(&mut self, storage_kid: &str) {
        self.abandoned_kids.insert(storage_kid.into());
    }

    pub fn was_abandoned(&self, storage_kid: &str) -> bool {
        self.abandoned_kids.contains(storage_kid)
    }

    /// A new storage key id from `next` that is neither `current`, the last
    /// one Astation is known to hold, nor one this device ever abandoned.
    pub fn pick_storage_kid(&self, current: &str, mut next: impl FnMut() -> String) -> String {
        loop {
            let kid = next();
            if kid != current && self.escrowed_kid() != Some(&kid) && !self.was_abandoned(&kid) {
                return kid;
            }
        }
    }

    /// [`TrustStore::pick_storage_kid`] that also avoids `avoid` (the kids
    /// custody's records name, `custody::recorded_kids`), drawing at most
    /// [`MAX_KID_DRAWS`] times; `None` when no draw was free (the caller
    /// fails rather than loop).
    pub fn pick_storage_kid_avoiding(
        &self,
        current: &str,
        avoid: &BTreeSet<String>,
        mut next: impl FnMut() -> String,
    ) -> Option<String> {
        (0..MAX_KID_DRAWS).map(|_| next()).find(|kid| {
            kid != current
                && self.escrowed_kid() != Some(kid)
                && !self.was_abandoned(kid)
                && !avoid.contains(kid)
        })
    }

    /// Records that `astation_id` revoked this device at `at` (Unix seconds).
    /// The signal is unsigned: see `verification::set_aside_revoked_keys`
    /// for why acting on it is safe.
    pub fn record_revoked(&mut self, astation_id: &str, at: u64) {
        self.revoked = Some(RevokedBy {
            astation_id: astation_id.into(),
            at,
        });
    }

    pub fn revoked(&self) -> Option<&RevokedBy> {
        self.revoked.as_ref()
    }

    /// Forgets the revoking Astation's verification of the old keys: its
    /// verified entry, the home, the escrowed storage kid, the unanswered
    /// escrow note and the revocation itself. Abandoned kids stay (a replayed
    /// abandon must still never hit a new key).
    pub fn forget_revoked_keys(&mut self) -> Option<RevokedBy> {
        let revoked = self.revoked.take()?;
        self.astations.remove(&revoked.astation_id);
        if self.home_astation.as_deref() == Some(revoked.astation_id.as_str()) {
            self.home_astation = None;
        }
        self.escrowed_storage_kid = None;
        self.escrow_unanswered = false;
        Some(revoked)
    }

    /// Unlock custody's fresh device keys (plan row 12, the ruling of
    /// 2026-12-17): the keys every verification pinned are about to be
    /// retired, so every verification, the home, the escrowed storage kid,
    /// the unanswered escrow note and a revocation (all about those keys)
    /// are forgotten. Done durably before the new device list is pinned
    /// (the review's I1), so no crash can leave a pin of the old keys
    /// beside the new generation's list. Pending entries stay (the
    /// ceremony's own is one), and so do abandoned kids (a replayed abandon
    /// must still never hit a new key) and custody's state (its records
    /// are per generation).
    pub fn forget_retired_keys(&mut self) {
        self.retired_accounts.extend(
            self.astations
                .values()
                .map(|entry| entry.data_account.clone())
                .filter(|account| !account.is_empty()),
        );
        self.astations.clear();
        self.home_astation = None;
        self.escrowed_storage_kid = None;
        self.escrow_unanswered = false;
        self.revoked = None;
    }

    /// The accounts `forget_retired_keys` forgot verifications of, since the
    /// last verification saved under custody's gate.
    pub fn retired_accounts(&self) -> &BTreeSet<String> {
        &self.retired_accounts
    }

    /// The new verification is saved: the retired accounts are done with.
    pub fn clear_retired_accounts(&mut self) {
        self.retired_accounts.clear();
    }

    /// The home Astation, or, for a step-1 store whose home was never set,
    /// the first verified Astation by id (used once, to migrate a plain
    /// `device_keys`). A home that is set but no longer verified gives
    /// `None`: fail closed rather than escrow to another Astation.
    pub fn home_or_first_verified(&self) -> Option<String> {
        match &self.home_astation {
            Some(_) => self.home().map(str::to_string),
            None => self.astations.keys().min().cloned(),
        }
    }

    pub fn set_pending(
        &mut self,
        astation_id: &str,
        device_id: &str,
        keys: &impl PublicKeys,
        astation: &AstationKeys,
        code: &str,
        transcript: &[u8; 32],
    ) {
        self.pending.insert(
            astation_id.into(),
            AstationTrust {
                device_id: device_id.into(),
                data_account: String::new(),
                sign_gen: 0,
                astation_sign_pub: STANDARD.encode(&astation.sign_pub),
                astation_enc_pub: STANDARD.encode(astation.enc_pub),
                recovery_sign_pub: STANDARD.encode(astation.recovery_sign_pub),
                device_pub: STANDARD.encode(keys.device_pub()),
                device_sign_pub: STANDARD.encode(keys.device_sign_pub()),
                unlock_auth_pub: STANDARD.encode(keys.unlock_auth_pub()),
                safety_code: code.into(),
                transcript: STANDARD.encode(transcript),
                epoch_floor: 0,
                account_state: None,
                account_epoch: 0,
            },
        );
    }

    pub fn remove_pending(&mut self, astation_id: &str) {
        self.pending.remove(astation_id);
    }

    /// Promotes the pending entry once Astation's signed certificate names
    /// exactly the keys this device revealed, in this ceremony.
    ///
    /// Re-verifying an Astation this device already trusts never moves it
    /// backwards: a certificate older than the applied account state is
    /// rejected, the epoch floor only rises, and the stored signed state is
    /// kept until a newer one arrives.
    pub fn confirm(&mut self, astation_id: &str, signed: &SignedWire) -> Result<DeviceVerified> {
        self.confirm_since(astation_id, signed, u64::MAX)
    }

    /// `confirm`, for a certificate already checked against a store whose
    /// applied account state had epoch `checked_epoch`: a state applied
    /// since then (signed, and accepted under the store's lock) is newer
    /// than this ceremony, not a sign of a replayed certificate, so the
    /// certificate is compared with at most `checked_epoch`.
    pub fn confirm_since(
        &mut self,
        astation_id: &str,
        signed: &SignedWire,
        checked_epoch: u64,
    ) -> Result<DeviceVerified> {
        let entry = self
            .pending
            .get(astation_id)
            .ok_or_else(|| anyhow!("no device verification is in progress for this Astation"))?;
        let sign_pub = STANDARD.decode(&entry.astation_sign_pub)?;
        let certificate = DeviceVerified::parse(&verify_astation(&sign_pub, signed)?)?;
        if certificate.device_id != entry.device_id
            || STANDARD.encode(certificate.device_pub) != entry.device_pub
            || STANDARD.encode(certificate.device_sign_pub) != entry.device_sign_pub
            || STANDARD.encode(certificate.unlock_auth_pub) != entry.unlock_auth_pub
        {
            bail!("Astation's device certificate names different keys than this device revealed");
        }
        if entry.transcript.is_empty()
            || STANDARD.encode(certificate.transcript) != entry.transcript
        {
            bail!("Astation's device certificate is for a different verification attempt");
        }
        // The earlier verification with this Astation, when its epochs are
        // comparable with the new certificate's (same account and signer).
        let previous = self.astations.get(astation_id).filter(|previous| {
            previous.data_account == certificate.account
                && previous.sign_gen == certificate.sign_gen
                && previous.astation_sign_pub == entry.astation_sign_pub
        });
        if let Some(previous) = previous
            && certificate.epoch < previous.account_epoch.min(checked_epoch)
        {
            bail!(
                "Astation's device certificate is older than the state this device already applied"
            );
        }
        let kept = previous.map(|previous| {
            (
                previous
                    .epoch_floor
                    .max(previous.account_epoch)
                    .max(certificate.epoch),
                previous.account_state.clone(),
                previous.account_epoch,
            )
        });
        let mut entry = self.pending.remove(astation_id).expect("checked above");
        entry.data_account = certificate.account.clone();
        entry.sign_gen = certificate.sign_gen;
        entry.epoch_floor = certificate.epoch;
        if let Some((floor, state, epoch)) = kept {
            entry.epoch_floor = floor;
            entry.account_state = state;
            entry.account_epoch = epoch;
        }
        self.astations.insert(astation_id.into(), entry);
        // Verified again by the Astation that revoked it: no longer revoked.
        if self
            .revoked
            .as_ref()
            .is_some_and(|revoked| revoked.astation_id == astation_id)
        {
            self.revoked = None;
        }
        Ok(certificate)
    }

    /// Accepts a newer signed account state. Returns `None` for a repeat of the
    /// current one, and an error for anything unsigned, stale or mismatched.
    pub fn accept_account_state(
        &mut self,
        astation_id: &str,
        signed: &SignedWire,
    ) -> Result<Option<AccountState>> {
        let entry = self
            .astations
            .get_mut(astation_id)
            .ok_or_else(|| anyhow!("this device isn't verified with this Astation"))?;
        let sign_pub = STANDARD.decode(&entry.astation_sign_pub)?;
        let state = AccountState::parse(&verify_astation(&sign_pub, signed)?)?;
        if state.account != entry.data_account {
            bail!("account state is for a different account");
        }
        if state.sign_gen != entry.sign_gen {
            bail!("account state is signed by a different signing-key generation");
        }
        if state.epoch < entry.epoch_floor {
            bail!(STATE_OLDER_THAN_VERIFICATION);
        }
        if entry.account_state.is_some() {
            if state.epoch < entry.account_epoch {
                bail!("account state is older than the one already applied");
            }
            if state.epoch == entry.account_epoch {
                // Same statement bytes, possibly a fresh signature (CryptoKit
                // signatures are randomized): a repeat, so keep the stored one.
                let stored = entry
                    .account_state
                    .as_ref()
                    .map(|stored| stored.statement.as_str());
                if stored == Some(signed.statement.as_str()) {
                    return Ok(None);
                }
                bail!("two different account states share epoch {}", state.epoch);
            }
        }
        entry.account_state = Some(signed.clone());
        entry.account_epoch = state.epoch;
        Ok(Some(state))
    }

    /// Whether this device is verified with `astation_id`. A revocation wins
    /// over any pin (the same decision `verification_line` shows).
    pub fn verification_status(&self, astation_id: &str) -> VerificationStatus {
        if self.revoked.is_some() {
            VerificationStatus::Revoked
        } else if self.verified(astation_id).is_some() {
            VerificationStatus::Verified
        } else {
            VerificationStatus::NotVerified
        }
    }

    pub fn verification_line(&self, astation_id: &str) -> String {
        if let Some(revoked) = &self.revoked {
            return format!(
                "Verified: revoked by Astation {} ({}); run 'atem unpair', then 'atem pair', to set this device up again",
                revoked.astation_id,
                crate::config::format_unix_timestamp_hhmm_pub(revoked.at)
            );
        }
        match self.verified(astation_id) {
            Some(trust) => format!("Verified: yes  (safety code {})", trust.safety_code),
            None => "Verified: no  (run 'atem pair verify' to verify this device)".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::crypto::EncryptionMode;

    /// A field this build doesn't know survives its rewrite of
    /// cred/state.json (a later build's ticket or list), at the top
    /// level, as it was read.
    #[test]
    fn a_rewrite_keeps_the_fields_a_later_build_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        let later =
            serde_json::json!({"generation": 3, "kids": ["0a0b0c0d"], "nested": {"x": null}});
        crate::paths::write_test_file(
            &path,
            serde_json::json!({
                "version": 1,
                "home_astation": "astation-1",
                "later_field": later,
                "later_flag": true,
            })
            .to_string(),
        );
        TrustStore::update(&path, |store| {
            store.record_abandoned("0a0b0c0d");
            Ok(())
        })
        .unwrap();
        let kept: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(kept["later_field"], later);
        assert_eq!(kept["later_flag"], true);
        assert_eq!(kept["home_astation"], "astation-1");
        assert_eq!(kept["abandoned_kids"], serde_json::json!(["0a0b0c0d"]));
        // Known fields are never duplicated into the extras.
        let store = TrustStore::load_from(&path).unwrap();
        assert_eq!(
            store.extra.keys().collect::<Vec<_>>(),
            ["later_field", "later_flag"]
        );
    }

    /// Unlock custody's object is kept exactly as written (custody.rs reads
    /// it strictly), across another writer's update, and is no extra.
    #[test]
    fn the_custody_object_survives_other_updates_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        let custody = serde_json::json!({"v": 1, "log": [], "anything": {"x": [1, 2]}});
        TrustStore::update(&path, |store| {
            assert!(store.custody().is_none());
            store.set_custody(custody.clone());
            Ok(())
        })
        .unwrap();
        TrustStore::update(&path, |store| {
            store.record_abandoned("0a0b0c0d");
            Ok(())
        })
        .unwrap();
        let store = TrustStore::load_from(&path).unwrap();
        assert_eq!(store.custody(), Some(&custody));
        assert!(store.extra.is_empty());
        // None is never written.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"custody\""));
        let empty = crate::paths::CredPaths::in_dir(&dir.path().join("other")).trust;
        TrustStore::default().save_to(&empty).unwrap();
        assert!(!std::fs::read_to_string(&empty).unwrap().contains("custody"));
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_updates_lose_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        let writers: Vec<_> = (0..4)
            .map(|writer| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for n in 0..50 {
                        TrustStore::update(&path, |store| {
                            store.record_abandoned(&format!("{writer:04x}{n:04x}"));
                            Ok(())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let store = TrustStore::load_from(&path).unwrap();
        assert_eq!(store.abandoned_kids.len(), 200);
        assert_eq!(
            std::fs::metadata(path.with_extension("lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::statements::FakeAstation;

    const ASTATION: &str = "astation-1";
    const TRANSCRIPT: [u8; 32] = [8; 32];

    fn pending(fake: &FakeAstation) -> (TrustStore, DeviceKeys) {
        let keys = DeviceKeys::generate();
        let astation = AstationKeys {
            sign_pub: fake.sign_pub(),
            enc_pub: [5; 32],
            recovery_sign_pub: [6; 32],
            nonce_s: [7; 32],
            genesis_hash: [9; 32],
        };
        let mut store = TrustStore::default();
        store.set_pending(
            ASTATION,
            "dev-1",
            &keys,
            &astation,
            "AAAA-BBBB-CCCC",
            &TRANSCRIPT,
        );
        (store, keys)
    }

    fn certificate(keys: &DeviceKeys, epoch: u64) -> DeviceVerified {
        DeviceVerified {
            account: "acct".into(),
            sign_gen: 1,
            device_id: "dev-1".into(),
            device_pub: keys.device_pub(),
            device_sign_pub: keys.device_sign_pub(),
            unlock_auth_pub: keys.unlock_auth_pub(),
            transcript: TRANSCRIPT,
            epoch,
        }
    }

    fn state(mode: EncryptionMode, epoch: u64) -> AccountState {
        AccountState {
            account: "acct".into(),
            sign_gen: 1,
            mode,
            kid: Some("0123abcd".into()),
            epoch,
        }
    }

    fn two_verified() -> TrustStore {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        let entry = store.verified(ASTATION).unwrap().clone();
        store.astations.insert("astation-0".into(), entry);
        store
    }

    #[test]
    fn an_unset_home_falls_back_to_the_smallest_verified_id() {
        let store = two_verified();
        assert_eq!(store.home(), None);
        assert_eq!(
            store.home_or_first_verified().as_deref(),
            Some("astation-0")
        );
    }

    #[test]
    fn a_set_but_unverified_home_gives_none() {
        let mut store = two_verified();
        store.set_home("astation-gone");
        assert_eq!(store.home_or_first_verified(), None);
    }

    #[test]
    fn set_home_never_overwrites() {
        let mut store = two_verified();
        store.set_home(ASTATION);
        store.set_home("astation-0");
        assert_eq!(store.home(), Some(ASTATION));
        assert_eq!(store.home_or_first_verified().as_deref(), Some(ASTATION));
    }

    #[test]
    fn pending_is_not_trusted_until_a_matching_certificate_arrives() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        assert!(store.verified(ASTATION).is_none());
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        let trust = store.verified(ASTATION).unwrap();
        assert_eq!(
            (trust.data_account.as_str(), trust.epoch_floor),
            ("acct", 5)
        );
    }

    #[test]
    fn certificate_for_other_keys_or_signer_is_rejected() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        let mut other = certificate(&keys, 5);
        other.device_pub = [9; 32];
        assert!(
            store
                .confirm(ASTATION, &fake.sign(&other.encode()))
                .is_err()
        );
        assert!(
            store
                .confirm(
                    ASTATION,
                    &FakeAstation::new().sign(&certificate(&keys, 5).encode())
                )
                .is_err()
        );
        assert!(store.verified(ASTATION).is_none());
    }

    #[test]
    fn account_state_needs_verification_floor_and_order() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        assert!(
            store
                .accept_account_state(ASTATION, &fake.sign(&state(EncryptionMode::On, 6).encode()))
                .is_err()
        );
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();

        assert!(
            store
                .accept_account_state(ASTATION, &fake.sign(&state(EncryptionMode::On, 4).encode()))
                .is_err()
        );
        let on = fake.sign(&state(EncryptionMode::On, 6).encode());
        assert_eq!(
            store
                .accept_account_state(ASTATION, &on)
                .unwrap()
                .unwrap()
                .mode,
            EncryptionMode::On
        );
        assert!(store.accept_account_state(ASTATION, &on).unwrap().is_none());
        assert!(
            store
                .accept_account_state(
                    ASTATION,
                    &fake.sign(&state(EncryptionMode::Off, 6).encode())
                )
                .is_err()
        );
        assert!(
            store
                .accept_account_state(
                    ASTATION,
                    &fake.sign(&state(EncryptionMode::Off, 5).encode())
                )
                .is_err()
        );

        let mut wrong_account = state(EncryptionMode::Off, 7);
        wrong_account.account = "other".into();
        assert!(
            store
                .accept_account_state(ASTATION, &fake.sign(&wrong_account.encode()))
                .is_err()
        );
        let mut wrong_gen = state(EncryptionMode::Off, 7);
        wrong_gen.sign_gen = 2;
        assert!(
            store
                .accept_account_state(ASTATION, &fake.sign(&wrong_gen.encode()))
                .is_err()
        );
    }

    #[test]
    fn re_signed_same_state_at_same_epoch_is_a_repeat() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        let statement = state(EncryptionMode::On, 6).encode();
        let first = fake.sign(&statement);
        let second = fake.sign_randomized(&statement);
        assert_eq!(first.statement, second.statement);
        assert_ne!(first.signature, second.signature);
        assert!(
            store
                .accept_account_state(ASTATION, &first)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .accept_account_state(ASTATION, &second)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.verified(ASTATION).unwrap().account_state.as_ref(),
            Some(&first)
        );
    }

    #[test]
    fn certificate_from_another_ceremony_is_rejected() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        let mut replayed = certificate(&keys, 5);
        replayed.transcript = [9; 32];
        let error = store
            .confirm(ASTATION, &fake.sign(&replayed.encode()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("different verification attempt"), "{error}");
        assert!(store.verified(ASTATION).is_none());
    }

    /// Re-verifies `keys` with a fresh pending entry and a certificate at `epoch`.
    fn reverify(
        store: &mut TrustStore,
        fake: &FakeAstation,
        keys: &DeviceKeys,
        epoch: u64,
    ) -> Result<DeviceVerified> {
        let astation = AstationKeys {
            sign_pub: fake.sign_pub(),
            enc_pub: [5; 32],
            recovery_sign_pub: [6; 32],
            nonce_s: [7; 32],
            genesis_hash: [9; 32],
        };
        store.set_pending(
            ASTATION,
            "dev-1",
            keys,
            &astation,
            "DDDD-EEEE-FFFF",
            &TRANSCRIPT,
        );
        store.confirm(ASTATION, &fake.sign(&certificate(keys, epoch).encode()))
    }

    #[test]
    fn re_verification_never_lowers_the_floor_or_drops_the_state() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 1).encode()))
            .unwrap();
        let on = fake.sign(&state(EncryptionMode::On, 2).encode());
        store.accept_account_state(ASTATION, &on).unwrap().unwrap();

        // A certificate older than the applied state is refused outright.
        assert!(reverify(&mut store, &fake, &keys, 1).is_err());
        store.remove_pending(ASTATION);
        let trust = store.verified(ASTATION).unwrap();
        assert_eq!((trust.epoch_floor, trust.account_epoch), (1, 2));

        reverify(&mut store, &fake, &keys, 10).unwrap();
        let trust = store.verified(ASTATION).unwrap();
        assert_eq!(trust.epoch_floor, 10);
        assert_eq!(trust.account_state.as_ref(), Some(&on));
        assert_eq!(trust.account_epoch, 2);
        assert_eq!(trust.safety_code, "DDDD-EEEE-FFFF");

        // A legitimate re-verification with an older certificate epoch.
        reverify(&mut store, &fake, &keys, 5).unwrap();
        let trust = store.verified(ASTATION).unwrap();
        assert_eq!(trust.epoch_floor, 10, "the floor never goes down");
        assert_eq!(trust.account_state.as_ref(), Some(&on));
        assert_eq!(trust.account_epoch, 2);
        assert!(
            store
                .accept_account_state(
                    ASTATION,
                    &fake.sign(&state(EncryptionMode::Off, 9).encode())
                )
                .is_err()
        );
    }

    #[test]
    fn the_escrowed_storage_kid_is_never_picked_again() {
        let mut store = TrustStore::default();
        store.set_escrowed_kid("cccccccc");
        let mut offered = ["cccccccc", "dddddddd"].into_iter().map(String::from);
        assert_eq!(
            store.pick_storage_kid("", || offered.next().unwrap()),
            "dddddddd"
        );
    }

    #[test]
    fn abandoned_storage_kids_are_kept_and_never_picked_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        let mut store = TrustStore::default();
        store.record_abandoned("aaaaaaaa");
        store.save_to(&path).unwrap();
        let loaded = TrustStore::load_from(&path).unwrap();
        assert!(loaded.was_abandoned("aaaaaaaa"));
        assert!(!loaded.was_abandoned("bbbbbbbb"));
        let mut offered = ["aaaaaaaa", "0a1b2c3d", "bbbbbbbb"]
            .into_iter()
            .map(String::from);
        assert_eq!(
            loaded.pick_storage_kid("0a1b2c3d", || offered.next().unwrap()),
            "bbbbbbbb"
        );
    }

    #[test]
    fn store_round_trips_and_shows_a_line() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        store.save_to(&path).unwrap();
        let loaded = TrustStore::load_from(&path).unwrap();
        assert!(loaded.verified(ASTATION).is_some());
        assert_eq!(
            loaded.verification_line(ASTATION),
            "Verified: yes  (safety code AAAA-BBBB-CCCC)"
        );
        assert_eq!(
            loaded.verification_line("other"),
            "Verified: no  (run 'atem pair verify' to verify this device)"
        );
        assert_eq!(
            loaded.verification_status(ASTATION),
            VerificationStatus::Verified
        );
        assert_eq!(
            loaded.verification_status("other"),
            VerificationStatus::NotVerified
        );
        let mut revoked = loaded;
        revoked.record_revoked(ASTATION, 1_700_000_000);
        assert_eq!(
            revoked.verification_status(ASTATION),
            VerificationStatus::Revoked
        );
    }

    #[test]
    fn home_is_the_verified_astation_it_was_set_to() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        assert_eq!(store.home(), None);
        store.set_home(ASTATION);
        assert_eq!(store.home(), None, "a pending Astation is not a home");
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        assert_eq!(store.home(), Some(ASTATION));
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        store.save_to(&path).unwrap();
        assert_eq!(TrustStore::load_from(&path).unwrap().home(), Some(ASTATION));
    }

    #[test]
    fn a_step_one_store_falls_back_to_its_first_verified_astation() {
        let fake = FakeAstation::new();
        let (mut store, keys) = pending(&fake);
        assert_eq!(store.home_or_first_verified(), None);
        store
            .confirm(ASTATION, &fake.sign(&certificate(&keys, 5).encode()))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        store.save_to(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("home_astation"), "no home is not written");
        let loaded = TrustStore::load_from(&path).unwrap();
        assert_eq!(loaded.home(), None);
        assert_eq!(loaded.home_or_first_verified().as_deref(), Some(ASTATION));
    }
}
