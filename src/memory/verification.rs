//! Device verification: commit-then-reveal, a 12-character safety code both
//! sides show, then applying what a verified Astation sends.
//! See designs/e2e-encryption.md "Devices → Verification".
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::path::Path;

use rand::RngCore;
use sha2::{Digest, Sha256};

use atem_client::account_key::{KeyBook, KeyMode, KeyStatus};
use atem_client::membership::Membership;

use crate::memory::cred_agent::CredAgentApi;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey};
use crate::memory::encoding::{base32_prefix, enc};
use crate::memory::statements::SignedWire;
use crate::memory::storage_key::{SealedDeviceKeys, new_storage_key, new_storage_kid};
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstationKeys {
    /// SEC1-encoded P-256 public key of Astation's Secure Enclave signing key.
    pub sign_pub: Vec<u8>,
    pub enc_pub: [u8; 32],
    pub recovery_sign_pub: [u8; 32],
    pub nonce_s: [u8; 32],
    /// r9 (§R9.2 "Pairing"): the genesis of the account's device list,
    /// which the safety code covers and the pinned log must start from.
    pub genesis_hash: [u8; 32],
}

fn decode_exact<const N: usize>(value: &str, what: &str) -> Result<[u8; N]> {
    STANDARD
        .decode(value)
        .with_context(|| format!("{what} is not base64"))?
        .try_into()
        .map_err(|_| anyhow!("{what} has the wrong length"))
}

impl AstationKeys {
    /// `verifyKeys`: keys and nonce in base64, `genesis_hash` in lowercase
    /// hex (§R9.1: hashes are hex).
    pub fn from_wire(
        sign_pub: &str,
        enc_pub: &str,
        recovery_sign_pub: &str,
        nonce: &str,
        genesis_hash: &str,
    ) -> Result<Self> {
        let sign_pub = STANDARD
            .decode(sign_pub)
            .context("Astation signing key is not base64")?;
        // CryptoKit's x963Representation: an uncompressed SEC1 point, 0x04 ‖ x ‖ y.
        if sign_pub.len() != 65
            || sign_pub[0] != 0x04
            || p256::ecdsa::VerifyingKey::from_sec1_bytes(&sign_pub).is_err()
        {
            return Err(anyhow!(
                "Astation signing key must be an uncompressed 65-byte P-256 point"
            ));
        }
        Ok(Self {
            sign_pub,
            enc_pub: decode_exact(enc_pub, "Astation encryption key")?,
            recovery_sign_pub: decode_exact(recovery_sign_pub, "recovery signing key")?,
            nonce_s: decode_exact(nonce, "Astation nonce")?,
            genesis_hash: atem_client::encoding::Hash32::from_hex(genesis_hash)
                .map_err(|_| anyhow!("the genesis hash must be 64 lowercase hex characters"))?
                .0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reveal {
    pub device_pub: [u8; 32],
    pub device_sign_pub: [u8; 32],
    pub unlock_auth_pub: [u8; 32],
    /// r9: the Ed25519 `host_channel_key` this pairing creates (§R9.6),
    /// revealed in `verifyReveal` and inside the commitment.
    pub host_channel_pub: [u8; 32],
    pub nonce_a: [u8; 32],
}

/// `SHA-256(enc("atem-verify-commit-v1", device_pub, device_sign_pub,
/// unlock_auth_pub, host_channel_pub, nonce_a))`: r9 puts the host channel
/// key inside the commitment (§R9.2 "Pairing"); the label is unchanged.
pub fn commitment_for(reveal: &Reveal) -> [u8; 32] {
    Sha256::digest(enc(&[
        b"atem-verify-commit-v1",
        &reveal.device_pub,
        &reveal.device_sign_pub,
        &reveal.unlock_auth_pub,
        &reveal.host_channel_pub,
        &reveal.nonce_a,
    ]))
    .into()
}

/// §R9.2: `base32(SHA-256(enc(["atem-safety-code-v2", device_pub,
/// device_sign_pub, unlock_auth_pub, host_channel_pub, astation_sign_pub,
/// astation_enc_pub, recovery_sign_pub, genesis_hash, nonce_a,
/// nonce_s])))[:12]`, shown as three groups of four.
pub fn safety_code(reveal: &Reveal, astation: &AstationKeys) -> String {
    let digest = Sha256::digest(enc(&[
        atem_client::domain::SAFETY_CODE.as_bytes(),
        &reveal.device_pub,
        &reveal.device_sign_pub,
        &reveal.unlock_auth_pub,
        &reveal.host_channel_pub,
        &astation.sign_pub,
        &astation.enc_pub,
        &astation.recovery_sign_pub,
        &astation.genesis_hash,
        &reveal.nonce_a,
        &astation.nonce_s,
    ]));
    let raw = base32_prefix(&digest, 12);
    format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..])
}

/// Binds a device certificate to one ceremony:
/// `SHA-256(enc("atem-verify-transcript-v1", commitment, nonce_a, nonce_s))`.
pub fn transcript_for(commitment: &[u8; 32], nonce_a: &[u8; 32], nonce_s: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(enc(&[
        b"atem-verify-transcript-v1",
        commitment,
        nonce_a,
        nonce_s,
    ]))
    .into()
}

/// One verification's ceremony: this device's fresh keys (every
/// verification draws them since unlock custody's cutover, the custody
/// plan's rows 12 and 13: the ruling of 2026-12-17; the key files this
/// device had are retired at the pin), the nonce and the host channel key.
pub struct Handshake {
    keys: DeviceKeys,
    nonce_a: [u8; 32],
    /// A fresh `host_channel_key` seed per pairing (r9: "unpair rotates
    /// it"); written to disk only when the device list is pinned.
    host_channel_seed: zeroize::Zeroizing<[u8; 32]>,
}

impl Handshake {
    pub fn start(keys: DeviceKeys) -> Self {
        let mut nonce_a = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce_a);
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Self {
            keys,
            nonce_a,
            host_channel_seed: seed,
        }
    }

    /// The host channel key's public half.
    pub fn host_channel_pub(&self) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&self.host_channel_seed)
            .verifying_key()
            .to_bytes()
    }

    /// The host channel key's seed: it vouches for the host's new
    /// encryption key (`enc_sig`, host-work-v1 §11.5) before the reveal.
    pub fn host_channel_seed(&self) -> &[u8; 32] {
        &self.host_channel_seed
    }

    pub fn reveal(&self) -> Reveal {
        Reveal {
            device_pub: self.keys.device_pub(),
            device_sign_pub: self.keys.device_sign_pub(),
            unlock_auth_pub: self.keys.unlock_auth_pub(),
            host_channel_pub: self.host_channel_pub(),
            nonce_a: self.nonce_a,
        }
    }

    pub fn commitment(&self) -> [u8; 32] {
        commitment_for(&self.reveal())
    }

    pub fn safety_code(&self, astation: &AstationKeys) -> String {
        safety_code(&self.reveal(), astation)
    }

    pub fn transcript(&self, astation: &AstationKeys) -> [u8; 32] {
        transcript_for(&self.commitment(), &self.nonce_a, &astation.nonce_s)
    }

    pub fn keys(&self) -> &DeviceKeys {
        &self.keys
    }

    #[cfg(test)]
    pub fn into_keys(self) -> DeviceKeys {
        self.keys
    }

    /// The keys, and the host channel key's seed.
    pub fn into_parts(self) -> (DeviceKeys, zeroize::Zeroizing<[u8; 32]>) {
        (self.keys, self.host_channel_seed)
    }
}

/// What counts on this host for `account`, read from its files without the
/// cred agent (K rotation v2): the counting state's mode at the committed
/// device list (the key book's applied states, `on` over `enabling`, for
/// `kids[0]` of the newest `k_backup`). `None` when none counts, the list
/// is another account's, or the list or the key book doesn't read (callers
/// that need `on` fail closed).
pub fn counting_mode(paths: &CredPaths, account: &str) -> Option<KeyMode> {
    let pairing = crate::memory::custody::pairing_of(paths);
    let (list, _) = crate::session_protocol::membership::committed_head(&pairing).ok()?;
    if list.account_id() != account {
        return None;
    }
    let trust = TrustStore::load_from(&paths.trust).ok()?;
    let book = KeyBook::from_json(trust.keys()?)?;
    book.counting_state(&list).map(|applied| applied.state.mode)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    /// What counts on this host once the certificate's items were put to
    /// the cred agent (K rotation v2; none when the agent couldn't say).
    pub key: Option<KeyStatus>,
    /// Something the user must act on although verification succeeded.
    pub warning: Option<String>,
    /// The key files the fresh keys replaced, set aside at the pin, as the
    /// line to print (none when this device had none).
    pub retired: Option<String>,
}

/// Finishes verification once the user confirmed the code on this device and
/// Astation sent its signed certificate.
///
/// The certificate is checked in memory first, and must name `list`'s
/// account (the device list it pins). The keys are fresh (every
/// verification draws them since unlock custody's cutover, the custody
/// plan's rows 12 and 13: the ruling of 2026-12-17) and replace whatever key
/// files this device has: they are sealed under a new storage key, the
/// agent drops the keys it holds and takes the new ones before anything is
/// written (if it can't, nothing is saved), the old files are set aside as
/// `<name>.retired-<stamp>` in the same write as the new ones and the pins
/// (renamed back if any of it fails, so a verification that fails keeps
/// them), every verification of the retired keys is forgotten, this
/// Astation becomes the home, and the custody state is started
/// (`custody::start_state`: this device's keys are custody's from its first
/// rotation on). The plain `device_keys` is kept until that rotation
/// completes (ruling O15). No storage key goes to any Astation: the
/// runtime's first custody rotation seals it to the custodians. Then the
/// cred agent takes the v2 key items `deviceVerified` carries (K rotation
/// v2: an optional `atem-account-state-v2` and `atem-grant-v2`s, each as its
/// wire JSON), judged as `key_put`'s are at the list just pinned, once the
/// pins and that list are saved (`KeyPut`; a pending one kept). One refused,
/// or the agent failing, is a warning, never a failed verification (a
/// pairing during the account's recovery may carry items its recovering
/// manager signed, which count only once the recovery takes effect): the
/// host asks the managers again (`key_needed`).
#[allow(clippy::too_many_arguments)]
pub fn complete_verification(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
    astation_id: &str,
    keys: DeviceKeys,
    list: &Membership,
    device_verified: &SignedWire,
    account_state: Option<&serde_json::Value>,
    grants: &[serde_json::Value],
) -> Result<VerificationOutcome> {
    let mut staged = TrustStore::load_from(&paths.trust)?;
    staged.confirm(astation_id, device_verified)?;
    let entry = staged
        .verified(astation_id)
        .expect("confirmed above")
        .clone();
    if entry.data_account != list.account_id() {
        bail!(
            "Astation's certificate names another account ({}) than the device list it pins ({})",
            entry.data_account,
            list.account_id()
        );
    }
    let storage_key = new_storage_key();
    // Never a kid custody's records name: an older generation's record
    // would read the new file as its own (plan row 12, I2); nor one a
    // sealed file on disk carries, retired ones included (the re-review's
    // M7).
    let mut recorded = crate::memory::custody::recorded_kids(paths);
    recorded.extend(sealed_kids_on_disk(paths));
    let storage_kid = staged
        .pick_storage_kid_avoiding("", &recorded, new_storage_kid)
        .ok_or_else(|| anyhow!("no free storage key id was drawn"))?;
    let sealed = SealedDeviceKeys::seal(&keys, &entry.device_id, &storage_kid, &storage_key)?;
    let unlock_auth = keys.unlock_auth_key();
    // The fresh keys replace the ones the agent may hold (retired below):
    // it takes only keys it doesn't hold any for.
    if agent.status()?.unlocked {
        agent.lock_keys()?;
    }
    agent.load_unlocked(&entry.device_id, &keys, &storage_kid, &storage_key)?;
    // The key files the fresh keys set aside: (where, aside).
    let mut retired: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut write = || -> Result<()> {
        // This device's key files are set aside first (renamed back below
        // if anything after fails).
        retire_key_files(paths, &mut retired)?;
        crash_point(paths, "after_retire");
        // The plain file stays until the first custody rotation completes,
        // so an agent that stops before that re-seals the keys from it
        // instead of losing them.
        sealed.save_to(&paths.device_keys_sealed)?;
        unlock_auth.save_to(&paths.unlock_auth_key)?;
        keys.save_to(&paths.device_keys)?;
        crash_point(paths, "after_new_files");
        // The staged changes again, on the store as it is now, under its
        // lock (never held across an agent call): another process's changes
        // since `staged` was loaded aren't lost.
        let _trust_lock = TrustStore::lock(&paths.trust)?;
        let mut current = TrustStore::load_from(&paths.trust)?;
        // The retired keys' verifications go (already, before the pin:
        // `forget_old_keys_before_pin`): only this one names the new keys,
        // which custody checks the agent's against.
        current.forget_retired_keys();
        let first = current.verified(astation_id).is_none();
        // Accounts the Astations verified before this one name: what is
        // stored for them may be theirs, so a first verification keeps it.
        // So do the accounts the retired keys' verifications named: a
        // re-pair of the same account keeps its names (the re-review's M6).
        let mut named_elsewhere: std::collections::BTreeSet<String> = current
            .verified_entries()
            .map(|entry| entry.data_account.clone())
            .collect();
        named_elsewhere.extend(current.retired_accounts().iter().cloned());
        current.confirm(astation_id, device_verified)?;
        if current.home_is_set() && current.recorded_home() != Some(astation_id) {
            bail!("another run made a different Astation this device's home");
        }
        current.set_home(astation_id);
        // These keys are custody's (the custody plan's row 13): `atem
        // status` tells a host paired before custody from one whose first
        // rotation is still to come by this state.
        crate::memory::custody::start_state(&mut current);
        if first {
            // Repo names stored for this account before it was verified
            // are dropped, not trusted, unless another verified Astation
            // names that account. Lock order: cred/state.json's lock (held)
            // before repo_names.lock.
            if !named_elsewhere.contains(&entry.data_account) {
                crate::memory::repo_names::forget_account_at(
                    &paths.repo_names,
                    &entry.data_account,
                )?;
            }
        }
        current.clear_retired_accounts();
        current.save_to(&paths.trust)?;
        Ok(())
    };
    if let Err(error) = write() {
        // Undo the fresh keys entirely: no sealed file without its
        // verification, and no agent holding keys that aren't on disk.
        // Only files this call wrote go: a concurrent pairing run's stay.
        // With the files gone the agent accepts the lock.
        if SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .is_ok_and(|file| file.is_some_and(|file| file.storage_kid == sealed.storage_kid))
        {
            let _ = remove_if_exists(&paths.device_keys_sealed);
        }
        if UnlockAuthKey::load_from(&paths.unlock_auth_key)
            .is_ok_and(|file| file.is_some_and(|file| file.public() == unlock_auth.public()))
        {
            let _ = remove_if_exists(&paths.unlock_auth_key);
        }
        if DeviceKeys::load_from(&paths.device_keys).is_ok_and(|file| {
            file.is_some_and(|file| file.device_sign_pub() == keys.device_sign_pub())
        }) {
            let _ = remove_if_exists(&paths.device_keys);
        }
        if agent
            .public_keys()
            .is_ok_and(|held| held == (keys.device_pub(), keys.device_sign_pub()))
        {
            let _ = agent.lock_keys();
        }
        // The files the fresh keys set aside are this device's again
        // (the new ones went above).
        restore_retired(&retired);
        return Err(error);
    }
    let mut warnings = Vec::new();
    // Pinned: a retired plain `device_keys` is deleted, overwritten first
    // (the coordinator's ruling M3): it holds the old keys in plain; so is
    // one an earlier run left (a crash before its wipe: the re-review's
    // M8). The retired sealed files stay aside.
    let retired_line = retirement_line(paths, &retired, &mut warnings);
    // The verification is saved: items the agent can't take now come again
    // from a manager (the host asks, `key_needed`), never a reason to fail.
    // A key book that doesn't read is set aside now (review 1 of PR B, I2):
    // re-pairing is its way out, and a fresh book is safe (the floor, the
    // wipe, the fresh-book rule and R-19).
    match set_aside_damaged_book(paths) {
        Ok(Some(line)) => warnings.push(line),
        Ok(None) => {}
        Err(error) => warnings.push(format!(
            "the damaged key book couldn't be set aside ({error:#}); K stays stopped until it is"
        )),
    }
    let (account_state, grants) = pairing_items(list, account_state, grants, &mut warnings);
    let key = if account_state.is_none() && grants.is_empty() {
        agent.key_status().map(|report| report.status)
    } else {
        agent
            .key_put_json(account_state, grants)
            .map(|done| {
                let items = done
                    .state
                    .iter()
                    .map(|r| ("the account state", r))
                    .chain(done.grants.iter().map(|r| ("a key grant", r)));
                for (what, result) in items {
                    if result.outcome == atem_client::session::keys::ItemOutcome::Refused {
                        warnings.push(format!(
                            "{what} from Astation was refused ({}{}); a manager sends it again when this host asks",
                            result.code.map_or("refused", |c| c.as_str()),
                            result
                                .detail
                                .as_deref()
                                .map(|d| format!(": {}", crate::memory::unlock::shown(d)))
                                .unwrap_or_default()
                        ));
                    }
                }
                done.report.status
            })
    };
    let key = match key {
        Ok(status) => Some(status),
        Err(error) => {
            warnings.push(format!(
                "the account key items couldn't be handed to the cred agent ({error:#}); a manager sends them again when this host asks"
            ));
            None
        }
    };
    Ok(VerificationOutcome {
        key,
        warning: (!warnings.is_empty()).then(|| warnings.join("; ")),
        retired: retired_line,
    })
}

/// Sets a key book that doesn't read aside (review 1 of PR B, I2): its value
/// copied to `cred/keys.damaged-<ms>.json`, then dropped from
/// `cred/state.json`, under its lock, so the agent starts a fresh book. The
/// line to show when it did.
pub(crate) fn set_aside_damaged_book(paths: &CredPaths) -> Result<Option<String>> {
    let mut line = None;
    TrustStore::update(&paths.trust, |store| {
        let Some(book) = store.keys() else {
            return Ok(());
        };
        if atem_client::account_key::KeyBook::from_json(book).is_some() {
            return Ok(());
        }
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let aside = paths.dir.join(format!("keys.damaged-{ms}.json"));
        crate::memory::crypto::write_private(&aside, &serde_json::to_vec_pretty(book)?)?;
        store.clear_keys();
        eprintln!(
            "atem: the damaged key book was set aside as {}",
            aside.display()
        );
        line = Some(format!(
            "the account key book in cred/state.json didn't read; it was set aside as {} and a fresh one started",
            aside.display()
        ));
        Ok(())
    })?;
    Ok(line)
}

/// `atem unpair`'s reset of the account keys' state (review 1 of PR B, I2):
/// the key book and the retired kids kept outside it go, so the next
/// pairing starts fresh. Safe: that pairing draws fresh device keys (the
/// old `K` go with the old keys), a fresh book opens only the current kid
/// until a manager's state counts over the channel (R-19), and an `on`
/// retires again what it retires.
/// Nothing is written when there is no book (cred/state.json kept byte for
/// byte); a cred/state.json that doesn't read is left to the caller's other
/// notices.
pub(crate) fn reset_key_state(paths: &CredPaths) -> Result<()> {
    // Under one lock, the book first (review of PR B, N-4): a crash between
    // the two leaves a floor with no book (it still retires its kids,
    // failing closed), never a book whose retired kids raise the floor
    // again, which would be no reset.
    let _lock = TrustStore::lock(&paths.trust)?;
    let Ok(mut store) = TrustStore::load_from(&paths.trust) else {
        return Ok(());
    };
    if store.keys().is_some() {
        store.clear_keys();
        store.save_to(&paths.trust)?;
    }
    match std::fs::remove_file(&paths.retired_kids) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// The key items of a `deviceVerified`, as the cred agent may take them
/// (review 1 of PR B, I1 and M2). They ride the Astation link, which the
/// relay reads and can rewrite: only the certificate and the list entries
/// are bound to the ceremony. So:
/// - an `enabling` state isn't handed (Atem's reading R-19): it counts only
///   when a manager sends it over the host's channel (`key_put`), and the
///   host asks for it (`need: state`) meanwhile, so a relay can't replay an
///   old `enabling` into a new host's pairing to reopen older kids or plain
///   text; an `on` for the current kid is handed and may count;
/// - an item whose signer isn't in the list this pairing pinned is refused
///   (a warning), never kept pending, so junk can't evict real pending items;
/// - at most `MAX_GRANTS` grants, as `key_put` takes.
fn pairing_items(
    list: &Membership,
    account_state: Option<&serde_json::Value>,
    grants: &[serde_json::Value],
    warnings: &mut Vec<String>,
) -> (Option<serde_json::Value>, Vec<serde_json::Value>) {
    use atem_client::account_key::{
        AccountStateV2, KGrantV2, KGrantWire, KeyMode, SignedStatement,
    };
    use atem_client::session::keys::MAX_GRANTS;
    let unknown = |what: &str, signer: &str| {
        format!(
            "{what} from Astation was refused (signer_unknown: {signer} isn't in the device list this pairing pinned); a manager sends it again when this host asks"
        )
    };
    let state = account_state.and_then(|value| {
        let Some(state) = SignedStatement::from_json(value)
            .ok()
            .and_then(|signed| AccountStateV2::parse(&signed.statement).ok())
        else {
            // The agent's judgement says why it doesn't read.
            return Some(value.clone());
        };
        if list.member(&state.signer).is_none() {
            warnings.push(unknown("the account state", &state.signer));
            None
        } else if state.mode == KeyMode::Enabling {
            eprintln!(
                "atem: the pairing's enabling state of {} isn't applied: it counts only when a manager sends it over this host's channel, which the host asks for",
                state.kid
            );
            None
        } else {
            Some(value.clone())
        }
    });
    if grants.len() > MAX_GRANTS {
        warnings.push(format!(
            "{} key grants beyond {MAX_GRANTS} from Astation were left out; a manager sends them again when this host asks",
            grants.len() - MAX_GRANTS
        ));
    }
    let grants = grants
        .iter()
        .take(MAX_GRANTS)
        .filter(|value| {
            match KGrantWire::from_json(value)
                .ok()
                .and_then(|wire| KGrantV2::parse(&wire.statement).ok())
            {
                Some(grant) if list.member(&grant.signer).is_none() => {
                    warnings.push(unknown("a key grant", &grant.signer));
                    false
                }
                _ => true,
            }
        })
        .cloned()
        .collect();
    (state, grants)
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Whether this device has keys on disk: a plain `device_keys` file, or any
/// sealed file (the current one, or a rotation's `.next` / `.prev`).
pub(crate) fn has_device_keys(paths: &CredPaths) -> bool {
    [
        &paths.device_keys,
        &paths.device_keys_sealed,
        &paths.device_keys_next,
        &paths.device_keys_prev,
    ]
    .into_iter()
    .any(|path| path.symlink_metadata().is_ok())
}

/// When an Astation revoked this device (recorded by `atem cred unlock`;
/// any one: since unlock custody the keys have no other home than the
/// Astation they were verified with, review M9) and the cred agent
/// (`agent`, the running one; `None` when none runs) is locked, its keys
/// are done with (`atem unpair` calls this): renames every key file to
/// `<name>.revoked-<stamp>` (never deletes) and forgets every pin of them
/// (`TrustStore::forget_retired_keys`: verifications, the home, the
/// revocation). The next `atem pair` verifies with fresh keys (as every
/// verification does). Returns the line to print, or `None` when nothing
/// was revoked.
///
/// The revocation signal is unsigned (it arrives over the relay). Acting on
/// it only renames the old files aside and re-verifies with a fresh safety
/// code the user compares, so a forged "revoked" can cost a re-pair but
/// never keys (the files stay on disk) or trust (nothing new is trusted
/// without the ceremony). Blocking: call it inside `cred_agent::blocking`.
pub fn set_aside_revoked_keys(
    paths: &CredPaths,
    agent: Option<&dyn CredAgentApi>,
) -> Result<Option<String>> {
    let trust = TrustStore::load_from(&paths.trust)?;
    let Some(revoked) = trust.revoked() else {
        return Ok(None);
    };
    let by = format!(" by Astation {}", revoked.astation_id);
    if let Some(agent) = agent {
        let status = agent.status()?;
        if status.older_build {
            // Another build's agent (review R1): stopped as `atem cred
            // lock` stops it; its keys are set aside below.
            agent.lock_and_stop()?;
        } else if status.unlocked {
            return Ok(None);
        }
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut moved = Vec::new();
    for path in key_files(paths) {
        if path.symlink_metadata().is_err() {
            continue;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let aside = path.with_file_name(format!("{name}.revoked-{stamp}"));
        if aside.symlink_metadata().is_ok() {
            bail!(
                "{} already exists; move it away and run `atem unpair` again",
                aside.display()
            );
        }
        std::fs::rename(path, &aside)
            .with_context(|| format!("couldn't move {} aside", path.display()))?;
        moved.push(name.into_owned());
    }
    TrustStore::update(&paths.trust, |store| {
        store.forget_retired_keys();
        Ok(())
    })?;
    let dir = paths
        .trust
        .parent()
        .map(|dir| dir.display().to_string())
        .unwrap_or_default();
    Ok(Some(format!(
        "This device was revoked{by}: its old keys were moved aside ({} renamed to *.revoked-{stamp} in {dir}); the next `atem pair` verifies it with new keys.",
        if moved.is_empty() {
            "no key files".to_string()
        } else {
            moved.join(", ")
        }
    )))
}

/// This device's key files: the sealed file, a rotation's `.next`, `.prev`
/// and `.swap`, the unlock-auth key and a plain `device_keys`.
fn key_files(paths: &CredPaths) -> [&std::path::PathBuf; 6] {
    [
        &paths.device_keys_sealed,
        &paths.device_keys_next,
        &paths.device_keys_prev,
        &paths.device_keys_swap,
        &paths.unlock_auth_key,
        &paths.device_keys,
    ]
}

/// Custody's fresh device keys (plan row 12, the ruling of 2026-12-17),
/// inside the verification's write: renames each of this device's key
/// files that exists to `<name>.retired-<stamp>` (the stamp in Unix
/// seconds, as `.revoked-<stamp>`), recording each in `moved` as it goes,
/// so [`restore_retired`] puts them back when the write fails. A name
/// already taken refuses before anything moves.
fn retire_key_files(
    paths: &CredPaths,
    moved: &mut Vec<(std::path::PathBuf, std::path::PathBuf)>,
) -> Result<()> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let present: Vec<(std::path::PathBuf, std::path::PathBuf)> = key_files(paths)
        .into_iter()
        .filter(|path| path.symlink_metadata().is_ok())
        .map(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            (
                path.clone(),
                path.with_file_name(format!("{name}.retired-{stamp}")),
            )
        })
        .collect();
    if let Some((_, aside)) = present
        .iter()
        .find(|(_, aside)| aside.symlink_metadata().is_ok())
    {
        bail!(
            "{} already exists; move it away and verify again",
            aside.display()
        );
    }
    for (path, aside) in present {
        retire_fault(paths, moved.len())?;
        std::fs::rename(&path, &aside)
            .with_context(|| format!("couldn't move {} aside", path.display()))?;
        moved.push((path, aside));
    }
    Ok(())
}

/// Once the pin is saved: deletes the retired plain `device_keys` (it holds
/// the old keys in plain; overwritten first, `wipe_file`), and the line to
/// print about the retired files, or none when there were none. A plain
/// file that can't be deleted is a warning naming it.
fn retirement_line(
    paths: &CredPaths,
    moved: &[(std::path::PathBuf, std::path::PathBuf)],
    warnings: &mut Vec<String>,
) -> Option<String> {
    let name_of = |path: &std::path::Path| {
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    for (file, error) in wipe_retired_plain(paths) {
        warnings.push(format!(
            "the old plain keys couldn't be deleted ({error}); delete {}",
            paths.dir.join(file).display()
        ));
    }
    let mut kept = Vec::new();
    let mut deleted = false;
    for (path, aside) in moved {
        if *path == paths.device_keys && aside.symlink_metadata().is_err() {
            deleted = true;
        } else {
            kept.push(name_of(path));
        }
    }
    let stamp = moved.first().and_then(|(_, aside)| {
        aside
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.rsplit_once(".retired-"))
            .map(|(_, stamp)| stamp.to_string())
    })?;
    let mut parts = Vec::new();
    if !kept.is_empty() {
        parts.push(format!(
            "{} renamed to *.retired-{stamp} in {}; they can be deleted once this pairing works",
            kept.join(", "),
            paths.dir.display()
        ));
    }
    if deleted {
        parts.push("the old plain device_keys deleted".to_string());
    }
    Some(format!(
        "This device's old keys were retired for the fresh ones this pairing verified ({}).",
        parts.join("; ")
    ))
}

/// Deletes every retired plain key file in the cred directory
/// (`device_keys.retired-<stamp>`, which only custody's fresh keys leave,
/// `retire_key_files`), each overwritten first: the one a verification just
/// retired, and one a crash between an earlier retirement and its wipe
/// left (the re-review's M8). Run once a gated verification's pins are
/// saved, and at every cred agent start: by then the old keys have no pin
/// (`forget_old_keys_before_pin`), so nothing needs them. The files that
/// couldn't be deleted, with why.
pub(crate) fn wipe_retired_plain(paths: &CredPaths) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(&paths.dir) else {
        return Vec::new();
    };
    let mut failed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_retired_plain = name
            .strip_prefix("device_keys.retired-")
            .is_some_and(|stamp| !stamp.is_empty() && stamp.bytes().all(|b| b.is_ascii_digit()));
        if is_retired_plain && let Err(error) = wipe_file(&entry.path()) {
            failed.push((name, format!("{error:#}")));
        }
    }
    failed
}

/// The storage kids of the sealed key files on disk: the current one, a
/// rotation's `.next`, `.prev` and `.swap`, and retired ones
/// (`device_keys.sealed*.retired-<stamp>`). A file that doesn't read names
/// none.
fn sealed_kids_on_disk(paths: &CredPaths) -> std::collections::BTreeSet<String> {
    let Ok(entries) = std::fs::read_dir(&paths.dir) else {
        return Default::default();
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("device_keys.sealed")
        })
        .filter_map(|entry| SealedDeviceKeys::load_from(&entry.path()).ok().flatten())
        .map(|sealed| sealed.storage_kid)
        .collect()
}

/// Overwrites `path` with zeros (its length, synced), then removes it and
/// syncs its directory: a file holding keys in plain.
pub(crate) fn wipe_file(path: &std::path::Path) -> Result<()> {
    use std::io::Write;
    let length = std::fs::symlink_metadata(path)?.len();
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(path)?;
        file.write_all(&vec![0u8; length as usize])?;
        file.sync_all()?;
    }
    crate::memory::custody::remove_synced(path)?;
    Ok(())
}

/// Puts back the key files [`retire_key_files`] set aside (a failed
/// verification keeps this device's keys), where nothing took their place;
/// best effort, each one logged when it can't be.
fn restore_retired(moved: &[(std::path::PathBuf, std::path::PathBuf)]) {
    for (path, aside) in moved.iter().rev() {
        if path.symlink_metadata().is_ok() {
            eprintln!(
                "atem: {} is in the way; {} was kept aside",
                path.display(),
                aside.display()
            );
            continue;
        }
        if let Err(error) = std::fs::rename(aside, path) {
            eprintln!(
                "atem: couldn't put {} back as {} ({error})",
                aside.display(),
                path.display()
            );
        }
    }
}

/// Unlock custody's fresh keys (plan row 12; the review's I1), before the
/// new device list is pinned: the cred agent drops the keys it holds, and
/// every verification (all of them pin the keys about to be retired) is
/// forgotten, durably. So no crash after the pin can pair the new
/// generation with the old keys: `custody_begin` finds this device
/// unverified until the new pins are saved, and an agent restarted from an
/// old plain `device_keys` finds no pins to take it under. The host's lock
/// goes with the old keys, and here: the lock state's holder looks at the
/// agent from the pin on, and a lock still kept then would shut the fresh
/// keys as they open. A ceremony that is cancelled never gets here; one that
/// fails after it keeps the old key files, its agent locked. Blocking.
pub(crate) fn forget_old_keys_before_pin(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
) -> Result<()> {
    let status = agent.status()?;
    if status.older_build {
        // Another build's agent (a previous release's, at unlock custody's
        // cutover; review R1): stopped as `atem cred lock` stops it, which
        // every build understands; the keys it holds are the ones this
        // pairing retires, and the next request starts this build's.
        agent.lock_and_stop()?;
    } else if status.unlocked {
        agent.lock_keys()?;
    }
    TrustStore::update(&paths.trust, |trust| {
        trust.forget_retired_keys();
        Ok(())
    })?;
    crate::memory::host_lock::forget(paths)
}

/// The crash points of custody's fresh keys (tests only, keyed by the cred
/// directory so parallel tests never take another's): the work there
/// stops as a crash would, by a panic, so nothing after it runs and no
/// failure path undoes anything. `after_pin` (the device list pinned, the
/// keys not yet swapped), `after_retire` (the old files set aside),
/// `after_new_files` (the new files written, the pins not saved).
#[cfg(test)]
static CRASH_AT: std::sync::Mutex<Vec<(std::path::PathBuf, &'static str)>> =
    std::sync::Mutex::new(Vec::new());

/// Test hook: the custody verification on `paths` crashes at `point` (once).
#[cfg(test)]
pub(crate) fn crash_at(paths: &CredPaths, point: &'static str) {
    CRASH_AT.lock().unwrap().push((paths.dir.clone(), point));
}

/// A crash point (`crash_at`); nothing outside tests.
pub(crate) fn crash_point(paths: &CredPaths, point: &'static str) {
    #[cfg(test)]
    {
        let mut armed = CRASH_AT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = armed
            .iter()
            .position(|(dir, p)| *dir == paths.dir && *p == point)
        {
            armed.remove(at);
            drop(armed);
            panic!("crashed at {point}");
        }
    }
    let _ = (paths, point);
}

/// Test hook: the custody retirement on `paths` fails before its rename
/// number `after` (from 0), as a failed rename would (once).
#[cfg(test)]
static FAIL_RETIRE: std::sync::Mutex<Vec<(std::path::PathBuf, usize)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn fail_retire_at(paths: &CredPaths, after: usize) {
    FAIL_RETIRE.lock().unwrap().push((paths.dir.clone(), after));
}

fn retire_fault(paths: &CredPaths, done: usize) -> Result<()> {
    #[cfg(test)]
    {
        let mut armed = FAIL_RETIRE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = armed
            .iter()
            .position(|(dir, n)| *dir == paths.dir && *n == done)
        {
            armed.remove(at);
            bail!("injected rename failure");
        }
    }
    let _ = (paths, done);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::statements::FakeAstation;

    fn astation() -> AstationKeys {
        AstationKeys {
            sign_pub: vec![4; 65],
            enc_pub: [5; 32],
            recovery_sign_pub: [6; 32],
            nonce_s: [7; 32],
            genesis_hash: [8; 32],
        }
    }

    #[test]
    fn commitment_matches_the_reveal_and_hides_the_nonce() {
        let first = Handshake::start(DeviceKeys::generate());
        assert_eq!(commitment_for(&first.reveal()), first.commitment());
        let mut changed = first.reveal();
        changed.nonce_a[0] ^= 1;
        assert_ne!(commitment_for(&changed), first.commitment());
    }

    #[test]
    fn safety_code_is_stable_formatted_and_covers_every_key() {
        let handshake = Handshake::start(DeviceKeys::generate());
        let code = handshake.safety_code(&astation());
        assert_eq!(code, handshake.safety_code(&astation()));
        assert_eq!(code.len(), 14);
        assert!(code.chars().enumerate().all(|(i, c)| if i == 4 || i == 9 {
            c == '-'
        } else {
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains(c)
        }));

        let mut swapped = astation();
        swapped.recovery_sign_pub = [9; 32];
        assert_ne!(code, handshake.safety_code(&swapped));
        let mut nonce = astation();
        nonce.nonce_s = [8; 32];
        assert_ne!(code, handshake.safety_code(&nonce));
        // r9: the genesis and the host channel key are covered too.
        let mut genesis = astation();
        genesis.genesis_hash = [9; 32];
        assert_ne!(code, handshake.safety_code(&genesis));
        let mut reveal = handshake.reveal();
        let before = safety_code(&reveal, &astation());
        reveal.host_channel_pub = [1; 32];
        assert_ne!(before, safety_code(&reveal, &astation()));
        assert_ne!(
            commitment_for(&handshake.reveal()),
            commitment_for(&reveal),
            "the host channel key is inside the commitment"
        );
    }

    #[test]
    fn astation_keys_parse_from_base64() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let keys = AstationKeys::from_wire(
            &STANDARD.encode(FakeAstation::new().sign_pub()),
            &STANDARD.encode([5u8; 32]),
            &STANDARD.encode([6u8; 32]),
            &STANDARD.encode([7u8; 32]),
            &"ab".repeat(32),
        )
        .unwrap();
        assert_eq!(keys.enc_pub, [5; 32]);
        assert_eq!(keys.genesis_hash, [0xab; 32]);
        assert!(AstationKeys::from_wire("", &STANDARD.encode([5u8; 31]), "", "", "").is_err());
        // The genesis is 64 lowercase hex characters.
        for bad in ["AB".repeat(32), "ab".repeat(31), String::new()] {
            assert!(
                AstationKeys::from_wire(
                    &STANDARD.encode(FakeAstation::new().sign_pub()),
                    &STANDARD.encode([5u8; 32]),
                    &STANDARD.encode([6u8; 32]),
                    &STANDARD.encode([7u8; 32]),
                    &bad,
                )
                .is_err(),
                "{bad}"
            );
        }
        let rest = |sign_pub: &[u8]| {
            AstationKeys::from_wire(
                &STANDARD.encode(sign_pub),
                &STANDARD.encode([5u8; 32]),
                &STANDARD.encode([6u8; 32]),
                &STANDARD.encode([7u8; 32]),
                &"ab".repeat(32),
            )
        };
        // 65 bytes but not a point on the curve.
        assert!(rest(&[4u8; 65]).is_err());
        // A real key, but compressed (33 bytes): the wire carries x963 only.
        let fake = FakeAstation::new();
        let point = fake.sign_pub();
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        assert!(rest(key.to_encoded_point(true).as_bytes()).is_err());
    }
}

#[cfg(test)]
mod ceremony_tests {
    use super::*;
    use crate::memory::cred_agent::{error_of, holds_k, test_agent};
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::fake_astation::{custodian_list, grant_by, key_mode, state_by};
    use crate::memory::statements::{DeviceVerified, FakeAstation};
    use atem_client::account_key::KeyNeed;
    use serde_json::Value;

    const ASTATION_ID: &str = "astation-1";

    /// K rotation v2: the state a `deviceVerified` carries for an account
    /// that has a key (`enabling` or `on` of `kid`), signed by `fake` as
    /// the list's genesis manager; none for an account with no key (`off`,
    /// no kid). The epoch is v1's, kept so tests read as before.
    fn state(
        fake: &FakeAstation,
        mode: EncryptionMode,
        kid: Option<&str>,
        _epoch: u64,
    ) -> Option<Value> {
        let kid = kid.filter(|_| matches!(mode, EncryptionMode::Enabling | EncryptionMode::On))?;
        Some(state_by(fake, key_mode(mode), kid))
    }

    /// K rotation v2: a grant `fake` signs for this host's `device_pub`
    /// (the account and host are the fixtures').
    fn seal_k_grant(
        fake: &FakeAstation,
        _account: &str,
        _device_id: &str,
        device_pub: [u8; 32],
        kid: &str,
        key: [u8; 32],
    ) -> Value {
        grant_by(fake, device_pub, kid, key)
    }

    /// The device list committed in `paths`' profile (the pin before
    /// `complete_verification` leaves it): `fake`'s list
    /// (`custodian_list`) unless one is committed already.
    fn pinned(paths: &CredPaths, fake: &FakeAstation) -> Membership {
        let pairing = crate::memory::custody::pairing_of(paths);
        match crate::session_protocol::membership::committed_head(&pairing) {
            Ok((list, _)) => list,
            Err(_) => custodian_list(paths, fake).log,
        }
    }

    /// `super::complete_verification` against the device list committed in
    /// `paths` (`pinned`, made by `start_with`).
    fn complete_verification(
        paths: &CredPaths,
        agent: &dyn CredAgentApi,
        astation_id: &str,
        keys: DeviceKeys,
        device_verified: &SignedWire,
        account_state: &Option<Value>,
        grants: &[Value],
    ) -> Result<VerificationOutcome> {
        let pairing = crate::memory::custody::pairing_of(paths);
        let (list, _) = crate::session_protocol::membership::committed_head(&pairing)
            .expect("start_with commits a list");
        super::complete_verification(
            paths,
            agent,
            astation_id,
            keys,
            &list,
            device_verified,
            account_state.as_ref(),
            grants,
        )
    }

    /// Starts a ceremony with `keys` and leaves its pending pin in the trust
    /// store; returns the handshake and the certificate Astation would sign.
    fn start(
        paths: &CredPaths,
        fake: &FakeAstation,
        keys: DeviceKeys,
        nonce_s: u8,
        epoch: u64,
    ) -> (Handshake, DeviceVerified) {
        start_with(paths, fake, ASTATION_ID, keys, nonce_s, epoch)
    }

    /// [`start`] with `astation_id`.
    fn start_with(
        paths: &CredPaths,
        fake: &FakeAstation,
        astation_id: &str,
        keys: DeviceKeys,
        nonce_s: u8,
        epoch: u64,
    ) -> (Handshake, DeviceVerified) {
        pinned(paths, fake);
        let handshake = Handshake::start(keys);
        let astation = AstationKeys {
            sign_pub: fake.sign_pub(),
            enc_pub: fake.enc_pub(),
            recovery_sign_pub: [6; 32],
            nonce_s: [nonce_s; 32],
            genesis_hash: [3; 32],
        };
        let code = handshake.safety_code(&astation);
        let transcript = handshake.transcript(&astation);
        let mut trust = TrustStore::load_from(&paths.trust).unwrap();
        trust.set_pending(
            astation_id,
            "dev-1",
            handshake.keys(),
            &astation,
            &code,
            &transcript,
        );
        trust.save_to(&paths.trust).unwrap();
        let reveal = handshake.reveal();
        let certificate = DeviceVerified {
            account: "acct".into(),
            sign_gen: 1,
            device_id: "dev-1".into(),
            device_pub: reveal.device_pub,
            device_sign_pub: reveal.device_sign_pub,
            unlock_auth_pub: reveal.unlock_auth_pub,
            transcript,
            epoch,
        };
        (handshake, certificate)
    }

    /// A certificate of an earlier ceremony replayed into a new one is
    /// refused (its transcript is the earlier ceremony's): the verification
    /// and what it applied stay (K rotation v2: no epoch floor any more).
    #[test]
    fn a_replayed_certificate_of_an_earlier_ceremony_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        let old_certificate = fake.sign(&certificate.encode());
        crate::memory::fake_astation::make_current(&paths, &fake, "0123abcd");
        let on = state(&fake, EncryptionMode::On, Some("0123abcd"), 2);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "0123abcd",
            [42; 32],
        );
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &old_certificate,
            &on,
            &[grant],
        )
        .unwrap();
        assert!(holds_k(&agent, ASTATION_ID));
        let (handshake, _) = start(&paths, &fake, DeviceKeys::generate(), 8, 3);
        let result = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &old_certificate,
            &None,
            &[],
        );
        assert!(result.is_err(), "a replayed certificate must be rejected");
        assert_eq!(counting_mode(&paths, "acct"), Some(KeyMode::On));
        assert!(holds_k(&agent, ASTATION_ID), "K must survive");
    }

    /// A re-verification draws fresh keys (unlock custody, the custody
    /// plan's rows 12 and 13): the applied state is kept (the key book is
    /// the account's), and the `K` the old keys held is granted again (the
    /// agent holds the new keys only): the host needs a grant.
    #[test]
    fn a_re_verification_keeps_the_state_and_needs_k_again() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        crate::memory::fake_astation::make_current(&paths, &fake, "0123abcd");
        let on = state(&fake, EncryptionMode::On, Some("0123abcd"), 2);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "0123abcd",
            [42; 32],
        );
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &on,
            &[grant],
        )
        .unwrap();
        assert!(holds_k(&agent, ASTATION_ID));
        assert_eq!(outcome.key.unwrap().need, None);
        // The next ceremony carries the same state and no grant.
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 8, 3);
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &on,
            &[],
        )
        .unwrap();
        assert_eq!(counting_mode(&paths, "acct"), Some(KeyMode::On));
        assert!(
            !holds_k(&agent, ASTATION_ID),
            "the old keys' K went with them"
        );
        assert_eq!(
            outcome.key.unwrap().need,
            Some(KeyNeed::Grant),
            "K is granted again"
        );
        assert_eq!(
            agent.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
    }

    /// Runs a first verification with certificate epoch `cert_epoch`, the
    /// given signed state and grants (built for this device).
    fn first_verification(
        dir: &Path,
        cert_epoch: u64,
        make: impl FnOnce(&FakeAstation, [u8; 32]) -> (Option<Value>, Vec<Value>),
    ) -> (CredPaths, Result<VerificationOutcome>) {
        first_verification_with(dir, cert_epoch, |_| {}, make)
    }

    /// [`first_verification`], with `setup` run once the agent has started.
    fn first_verification_with(
        dir: &Path,
        cert_epoch: u64,
        setup: impl FnOnce(&CredPaths),
        make: impl FnOnce(&FakeAstation, [u8; 32]) -> (Option<Value>, Vec<Value>),
    ) -> (CredPaths, Result<VerificationOutcome>) {
        let paths = CredPaths::in_dir(dir);
        let agent = test_agent(&paths);
        setup(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, cert_epoch);
        let (account_state, grants) = make(&fake, certificate.device_pub);
        let result = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &account_state,
            &grants,
        );
        if result.is_err() {
            assert!(
                !agent.status().unwrap().unlocked,
                "a failed verification must not hand keys to the agent"
            );
        }
        (paths, result)
    }

    /// K rotation v2: an item the host refuses (a grant for another
    /// device, a malformed state) is a warning, never a failed verification
    /// (a pairing during the account's recovery may carry items that count
    /// only once it takes effect); a pending one (its kid not listed yet) is
    /// kept. The verification is saved either way.
    #[test]
    fn a_refused_item_is_a_warning_and_a_pending_one_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            let other_device = DeviceKeys::generate().device_pub();
            (
                Some(serde_json::json!({"statement": "AA==", "signature": "AA=="})),
                vec![seal_k_grant(
                    fake,
                    "acct",
                    "dev-1",
                    other_device,
                    "0123abcd",
                    [42; 32],
                )],
            )
        });
        let outcome = result.unwrap();
        let warning = outcome.warning.unwrap();
        assert!(
            warning.contains("the account state from Astation was refused (malformed"),
            "{warning}"
        );
        assert!(
            warning.contains("a key grant from Astation was refused (mismatch"),
            "{warning}"
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).is_some(), "verified");
        // A grant and a state of a kid the pinned list doesn't list: kept.
        let dir = tempfile::tempdir().unwrap();
        let (_, result) = first_verification(dir.path(), 1, |fake, device_pub| {
            (
                state(fake, EncryptionMode::On, Some("89abcdef"), 2),
                vec![seal_k_grant(
                    fake, "acct", "dev-1", device_pub, "89abcdef", [42; 32],
                )],
            )
        });
        let outcome = result.unwrap();
        assert_eq!(outcome.warning, None);
        let key = outcome.key.unwrap();
        assert_eq!(key.pending, 2);
        assert_eq!(key.current_kid, None, "no key yet");
    }

    /// I1 (review 1 of PR B): `deviceVerified`'s items ride the link, which
    /// the relay can rewrite. An old `enabling` it kept and swaps into a new
    /// host's pairing (the honest grants of both listed kids beside it)
    /// counts for nothing: the host asks for a state (`need: state`), the
    /// older kid stays closed and plain text stays refused. A manager's same
    /// state over the channel counts. An item whose signer isn't in the list
    /// is refused (a warning), never kept pending; at most 8 grants.
    #[test]
    fn a_replayed_enabling_from_the_link_never_counts() {
        use crate::memory::crypto::EncryptionContext;
        use crate::memory::fake_astation::make_current;
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = std::sync::Arc::new(test_agent(&paths));
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        // The account rotated: `[k2, k1]`.
        make_current(&paths, &fake, "0123abcd");
        make_current(&paths, &fake, "89abcdef");
        let replayed = state(&fake, EncryptionMode::Enabling, Some("89abcdef"), 2);
        let device_pub = certificate.device_pub;
        let mut grants = vec![
            seal_k_grant(&fake, "acct", "dev-1", device_pub, "89abcdef", [8; 32]),
            seal_k_grant(&fake, "acct", "dev-1", device_pub, "0123abcd", [7; 32]),
        ];
        // A grant signed by someone the list doesn't hold, and junk past 8.
        let stranger = FakeAstation::new();
        let mut unknown = seal_k_grant(&stranger, "acct", "dev-1", device_pub, "89abcdef", [8; 32]);
        let grant: atem_client::account_key::KGrantWire =
            atem_client::account_key::KGrantWire::from_json(&unknown).unwrap();
        let mut body = atem_client::account_key::KGrantV2::parse(&grant.statement).unwrap();
        body.signer = "dev-stranger".into();
        unknown["grant"] = serde_json::to_value(stranger.sign(&body.encode())).unwrap();
        grants.push(unknown);
        grants.extend(std::iter::repeat_n(grants[0].clone(), 7));
        let outcome = complete_verification(
            &paths,
            agent.as_ref(),
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &replayed,
            &grants,
        )
        .unwrap();
        let warning = outcome.warning.unwrap();
        assert!(
            warning.contains("signer_unknown: dev-stranger"),
            "{warning}"
        );
        assert!(warning.contains("2 key grants beyond 8"), "{warning}");
        let key = outcome.key.unwrap();
        assert_eq!(key.state, None, "an enabling from the link doesn't count");
        assert_eq!(key.need, Some(KeyNeed::State));
        assert_eq!(key.held, ["89abcdef", "0123abcd"]);
        assert_eq!(key.retired, ["0123abcd"], "the older kid stays closed");
        assert_eq!(key.pending, 0, "nothing of the link's kept pending");
        assert!(!key.may_open("0123abcd"));
        let context =
            EncryptionContext::for_astation_with(ASTATION_ID, &paths, agent.clone()).unwrap();
        assert_eq!(
            context.unreadable_text("relay text"),
            Some(crate::memory::crypto::Unreadable::Plain),
            "plain text refused"
        );
        // The manager's same state over the channel counts.
        let signed =
            atem_client::account_key::SignedStatement::from_json(replayed.as_ref().unwrap())
                .unwrap();
        let done = agent.key_put(Some(&signed), &[]).unwrap();
        assert_eq!(
            done.report.status.state,
            Some(atem_client::account_key::KeyMode::Enabling)
        );
    }

    /// I2 (review 1 of PR B): a damaged key book stops `K` until the next
    /// verification, which sets it aside and starts a fresh one: the host
    /// seals again under the state and grant it carries, and the kids the
    /// floor retired stay refused.
    #[test]
    fn a_reverification_sets_a_damaged_key_book_aside() {
        use crate::memory::cred_agent::KEYS_UNREADABLE;
        use crate::memory::fake_astation::make_current;
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        make_current(&paths, &fake, "0123abcd");
        make_current(&paths, &fake, "89abcdef");
        let on = state(&fake, EncryptionMode::On, Some("89abcdef"), 2);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "89abcdef",
            [8; 32],
        );
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &on,
            &[grant],
        )
        .unwrap();
        assert_eq!(agent.key_status().unwrap().status.retired, ["0123abcd"]);
        let mut store: Value =
            serde_json::from_slice(&std::fs::read(&paths.trust).unwrap()).unwrap();
        store["keys"]["applied"] = serde_json::json!("damaged");
        std::fs::write(&paths.trust, serde_json::to_vec(&store).unwrap()).unwrap();
        let stopped = format!("{:#}", agent.key_status().unwrap_err());
        assert!(stopped.contains("key book"), "{stopped}: {KEYS_UNREADABLE}");
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 8, 3);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "89abcdef",
            [8; 32],
        );
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &on,
            &[grant],
        )
        .unwrap();
        assert!(outcome.warning.unwrap().contains("set aside as"));
        let key = outcome.key.unwrap();
        assert_eq!(key.state, Some(KeyMode::On));
        assert_eq!(key.held, ["89abcdef"]);
        assert_eq!(key.retired, ["0123abcd"], "the floor still retires it");
        assert!(key.may_seal());
        let aside: Vec<_> = std::fs::read_dir(&paths.dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("keys.damaged-"))
            .collect();
        assert_eq!(aside.len(), 1);
        // `atem unpair`'s reset: no book, no floor.
        reset_key_state(&paths).unwrap();
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .keys()
                .is_none()
        );
        assert!(!paths.retired_kids.exists());
    }

    #[test]
    fn a_first_verification_forgets_repo_names_stored_before_it() {
        let dir = tempfile::tempdir().unwrap();
        // A project name stored for the account before any Astation
        // verified it: not trusted, dropped by the first verification.
        let (paths, result) = first_verification_with(
            dir.path(),
            1,
            |paths| {
                crate::memory::repo_names::remember(
                    &paths.repo_names,
                    "acct",
                    [(
                        "h1.11112222.aa".to_string(),
                        "github.com/agora/atem".to_string(),
                    )],
                )
                .unwrap();
            },
            |fake, _| (state(fake, EncryptionMode::On, Some("89abcdef"), 2), vec![]),
        );
        result.unwrap();
        assert_eq!(
            crate::memory::repo_names::RepoNames::load_from(&paths.repo_names)
                .unwrap()
                .len("acct"),
            0
        );
    }

    /// The outcome says what the host still needs (K rotation v2): a grant
    /// when the current kid's `K` isn't held, nothing once it is, nothing
    /// for an account with no key yet.
    #[test]
    fn the_outcome_says_what_the_host_still_needs() {
        type Items = (Option<Value>, Vec<Value>);
        let need = |make: &dyn Fn(&FakeAstation, [u8; 32], &CredPaths) -> Items| {
            let dir = tempfile::tempdir().unwrap();
            let paths = CredPaths::in_dir(dir.path());
            let agent = test_agent(&paths);
            let fake = FakeAstation::new();
            let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
            let (account_state, grants) = make(&fake, certificate.device_pub, &paths);
            complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &account_state,
                &grants,
            )
            .unwrap()
            .key
            .unwrap()
            .need
        };
        assert_eq!(
            need(&|fake, _, paths| {
                crate::memory::fake_astation::make_current(paths, fake, "0123abcd");
                (state(fake, EncryptionMode::On, Some("0123abcd"), 2), vec![])
            }),
            Some(KeyNeed::Grant)
        );
        assert_eq!(
            need(&|fake, device_pub, paths| {
                crate::memory::fake_astation::make_current(paths, fake, "0123abcd");
                (
                    state(fake, EncryptionMode::On, Some("0123abcd"), 2),
                    vec![seal_k_grant(
                        fake, "acct", "dev-1", device_pub, "0123abcd", [42; 32],
                    )],
                )
            }),
            None
        );
        assert_eq!(need(&|_, _, _| (None, vec![])), None, "no key yet");
    }

    /// A first verification of fresh keys with `fake` (certificate epoch 1,
    /// state epoch 2, no grants); returns the certificate and the outcome.
    fn verified_device(
        paths: &CredPaths,
        agent: &dyn CredAgentApi,
        fake: &FakeAstation,
        mode: EncryptionMode,
        kid: Option<&str>,
    ) -> (DeviceVerified, VerificationOutcome) {
        let (handshake, certificate) = start(paths, fake, DeviceKeys::generate(), 7, 1);
        let outcome = complete_verification(
            paths,
            agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(fake, mode, kid, 2),
            &[],
        )
        .unwrap();
        (certificate, outcome)
    }

    #[test]
    fn first_verification_seals_the_keys_and_hands_them_to_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        let sealed = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap();
        assert_eq!(sealed.device_id, "dev-1");
        assert_eq!(
            UnlockAuthKey::load_from(&paths.unlock_auth_key)
                .unwrap()
                .unwrap()
                .public(),
            certificate.unlock_auth_pub
        );
        let status = agent.status().unwrap();
        assert!(
            status.unlocked && !status.custodian_held,
            "no custodian holds the storage key yet"
        );
        assert_eq!(status.storage_kid, Some(sealed.storage_kid.clone()));
        assert_eq!(
            agent.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some(ASTATION_ID));
        // No escrow: the plain file stays until the runtime's first custody
        // rotation completes (ruling O15), and the custody state is started
        // at the pin, so this host isn't one paired before custody.
        assert!(outcome.warning.is_none(), "{:?}", outcome.warning);
        assert!(paths.device_keys.exists());
        assert!(trust.custody().is_some());
        assert!(!crate::memory::custody::paired_before_custody(&paths));
    }

    /// What a pairing's first custody rotation leaves of the plain
    /// `device_keys` (`custody::complete` deletes it): a restarted agent
    /// starts locked.
    fn first_rotation_done(paths: &CredPaths) {
        std::fs::remove_file(&paths.device_keys).unwrap();
    }

    #[test]
    fn a_fresh_device_whose_agent_stops_before_its_first_rotation_re_seals_from_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, _outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        let first_kid = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap()
            .storage_kid;
        // The plain file holds exactly the verified keys, 0600.
        let plain = DeviceKeys::load_from(&paths.device_keys).unwrap().unwrap();
        assert_eq!(
            (
                plain.device_pub(),
                plain.device_sign_pub(),
                plain.unlock_auth_pub()
            ),
            (
                certificate.device_pub,
                certificate.device_sign_pub,
                certificate.unlock_auth_pub
            )
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&paths.device_keys)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // The agent exits (reboot, crash) before Astation holds the key: the
        // next agent re-seals the keys from the plain file, unlocked.
        drop(agent);
        let restarted = test_agent(&paths);
        let status = restarted.status().unwrap();
        assert!(status.unlocked && !status.custodian_held, "{status:?}");
        assert_ne!(status.storage_kid.as_deref(), Some(first_kid.as_str()));
        assert_eq!(
            restarted.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );

        // The first custody rotation then completes and the plain file
        // goes: from now on a restart starts locked.
        drop(restarted);
        first_rotation_done(&paths);
        let rebooted = test_agent(&paths);
        assert!(!rebooted.status().unwrap().unlocked);
        let _ = fake;
    }

    /// The entries of `dir` named `<name>.revoked-<stamp>`.
    fn set_aside(dir: &std::path::Path, name: &str) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|file| {
                file.strip_prefix(&format!("{name}.revoked-"))
                    .is_some_and(|stamp| {
                        !stamp.is_empty() && stamp.chars().all(|c| c.is_ascii_digit())
                    })
            })
            .collect()
    }

    #[test]
    fn a_revoked_device_sets_its_old_keys_aside_and_verifies_with_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        let sealed_before = std::fs::read(&paths.device_keys_sealed).unwrap();
        // Leftovers of a rotation and a plain file: all set aside too.
        for path in [
            &paths.device_keys_next,
            &paths.device_keys_prev,
            &paths.device_keys,
        ] {
            std::fs::write(path, b"old").unwrap();
        }
        crate::paths::write_test_file(&paths.repo_names, b"{}");
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked(ASTATION_ID, 1_700_000_000);
            Ok(())
        })
        .unwrap();
        // After a reboot the agent is locked, and Astation won't unlock it.
        let rebooted = test_agent(&paths);
        let notice = set_aside_revoked_keys(&paths, Some(&rebooted))
            .unwrap()
            .expect("the old keys are moved aside");
        assert!(notice.contains("moved aside"), "{notice}");
        for path in [
            &paths.device_keys_sealed,
            &paths.device_keys_next,
            &paths.device_keys_prev,
            &paths.unlock_auth_key,
            &paths.device_keys,
        ] {
            assert!(!path.exists(), "{} is still there", path.display());
            let name = path.file_name().unwrap().to_str().unwrap();
            let aside = set_aside(&paths.dir, name);
            assert_eq!(aside.len(), 1, "{name}: {aside:?}");
        }
        let name = paths
            .device_keys_sealed
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let aside = set_aside(&paths.dir, name);
        assert_eq!(
            std::fs::read(paths.dir.join(&aside[0])).unwrap(),
            sealed_before,
            "renamed, not rewritten"
        );
        assert_eq!(std::fs::read(&paths.repo_names).unwrap(), b"{}");
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).is_none());
        assert!(!trust.home_is_set());
        assert!(trust.revoked().is_none());

        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 8, 3);
        let outcome = complete_verification(
            &paths,
            &rebooted,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, None, 4),
            &[],
        )
        .unwrap();
        assert!(
            outcome.retired.is_none(),
            "the old keys were set aside already"
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some(ASTATION_ID));
        assert!(paths.device_keys_sealed.exists());
    }

    /// The entries of `dir` named `<name>.retired-<stamp>`.
    fn retired(dir: &std::path::Path, name: &str) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|file| {
                file.strip_prefix(&format!("{name}.retired-"))
                    .is_some_and(|stamp| {
                        !stamp.is_empty() && stamp.chars().all(|c| c.is_ascii_digit())
                    })
            })
            .collect()
    }

    /// The key files a device verified and sealed for its custodians has, plus
    /// a rotation's `.prev` left behind: each path and its bytes.
    fn old_key_files(paths: &CredPaths) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        std::fs::write(&paths.device_keys_prev, b"old prev").unwrap();
        [
            &paths.device_keys_sealed,
            &paths.unlock_auth_key,
            &paths.device_keys_prev,
        ]
        .into_iter()
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
    }

    /// Unlock custody's fresh keys (plan row 12, the ruling of 2026-12-17)
    /// on a device paired before, with Astation holding its storage key and
    /// its agent unlocked: at the pin the old key files are set aside as
    /// `<name>.retired-<stamp>` (renamed, not rewritten), the new keys are
    /// sealed under a new storage key, the plain `device_keys` kept as for a
    /// fresh device (until the first custody rotation), the agent holds the
    /// new keys unlocked, and no escrow is prepared. The retired keys'
    /// verifications are forgotten,
    /// so the only pins custody checks the agent's keys against are the new
    /// ones (no `keys_not_pinned`).
    #[test]
    fn custody_keys_retire_the_old_files_at_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        let old_kid = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap()
            .storage_kid;
        let old = old_key_files(&paths);
        // A plain file of the old keys too: deleted at the pin, overwritten
        // first (the coordinator's ruling M3), never kept aside.
        crate::paths::write_test_file(&paths.device_keys, b"old plain keys");
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked("astation-old", 1_700_000_000);
            Ok(())
        })
        .unwrap();
        assert!(agent.status().unwrap().unlocked, "the old keys, unlocked");

        let keys = DeviceKeys::generate();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, None, 4),
            &[],
        )
        .unwrap();
        let line = outcome.retired.expect("the old files were retired");
        assert!(
            line.contains("(device_keys.sealed, device_keys.sealed.prev, unlock_auth_key renamed to *.retired-"),
            "{line}"
        );
        assert!(
            line.ends_with(
                "they can be deleted once this pairing works; the old plain device_keys deleted)."
            ),
            "{line}"
        );
        assert!(
            retired(&paths.dir, "device_keys").is_empty(),
            "the old plain keys are deleted, not kept aside"
        );
        for (path, bytes) in &old {
            let name = path.file_name().unwrap().to_str().unwrap();
            let aside = retired(&paths.dir, name);
            assert_eq!(aside.len(), 1, "{name}: {aside:?}");
            assert_eq!(
                &std::fs::read(paths.dir.join(&aside[0])).unwrap(),
                bytes,
                "{name}: renamed, not rewritten"
            );
        }
        assert!(!paths.device_keys_prev.exists());
        // The new keys: sealed under a new kid, their unlock-auth key, the
        // plain file, and in the agent, unlocked.
        let sealed = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap();
        assert_ne!(sealed.storage_kid, old_kid);
        assert_eq!(
            UnlockAuthKey::load_from(&paths.unlock_auth_key)
                .unwrap()
                .unwrap()
                .public(),
            certificate.unlock_auth_pub
        );
        let plain = DeviceKeys::load_from(&paths.device_keys).unwrap().unwrap();
        assert_eq!(plain.device_sign_pub(), certificate.device_sign_pub);
        let status = agent.status().unwrap();
        assert!(status.unlocked && !status.custodian_held, "{status:?}");
        assert_eq!(status.storage_kid, Some(sealed.storage_kid.clone()));
        assert_eq!(
            agent.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
        // The trust store describes the new keys only.
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some(ASTATION_ID));
        assert!(trust.revoked().is_none());
        let pins: Vec<crate::memory::trust::AstationTrust> =
            trust.verified_entries().cloned().collect();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].device_pub, STANDARD.encode(certificate.device_pub));
        let accounts = crate::memory::account_keys::AccountKeys::default();
        crate::memory::custody::check_pins(
            &pins,
            &crate::memory::custody::Keys {
                device: &plain,
                accounts: &accounts,
                device_id: "dev-1",
                storage_kid: &sealed.storage_kid,
                storage_key: &[0; 32],
                via_prev: false,
            },
        )
        .expect("the new keys are this device's pinned keys");
        // A restarted agent re-seals them from the plain file, under the
        // new home's pins (as any fresh device's before its first custody
        // rotation).
        drop(agent);
        let restarted = test_agent(&paths);
        assert!(restarted.status().unwrap().unlocked);
        assert_eq!(
            restarted.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
    }

    /// Custody's fresh keys with another Astation than the one this
    /// device's keys were verified with: the home moves to it
    /// (the old one's verification of the retired keys is forgotten), where
    /// fresh keys without custody never verify under another home.
    #[test]
    fn custody_keys_move_the_home_to_the_astation_they_pair_with() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        let other = FakeAstation::new();
        let keys = DeviceKeys::generate();
        let (handshake, second) = start_with(&paths, &other, "astation-2", keys, 9, 1);
        complete_verification(
            &paths,
            &agent,
            "astation-2",
            handshake.into_keys(),
            &other.sign(&second.encode()),
            &state(&other, EncryptionMode::On, None, 2),
            &[],
        )
        .unwrap();
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some("astation-2"));
        assert!(trust.verified(ASTATION_ID).is_none());
        assert_eq!(
            agent.public_keys().unwrap(),
            (second.device_pub, second.device_sign_pub)
        );
    }

    /// A custody verification that fails at its last write (cred/state.json
    /// can't be saved) keeps this device's key files: the new ones go, the
    /// old ones are renamed back, byte for byte, and nothing is left aside.
    /// The agent is left locked (the keys it held went at the swap; the
    /// files are what is kept).
    #[test]
    fn a_failed_custody_verification_keeps_the_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        let old = old_key_files(&paths);
        let trust_before = TrustStore::load_from(&paths.trust).unwrap();
        let keys = DeviceKeys::generate();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let _failing = crate::memory::crypto::fail_writes_to(&paths.trust);
        assert!(
            complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &state(&fake, EncryptionMode::On, None, 4),
                &[],
            )
            .is_err()
        );
        for (path, bytes) in &old {
            assert_eq!(&std::fs::read(path).unwrap(), bytes, "{}", path.display());
            let name = path.file_name().unwrap().to_str().unwrap();
            assert!(retired(&paths.dir, name).is_empty(), "{name}");
        }
        assert!(!paths.device_keys.exists(), "no new plain keys left");
        assert!(!agent.status().unwrap().unlocked);
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(
            trust.verified(ASTATION_ID).unwrap().device_pub,
            trust_before.verified(ASTATION_ID).unwrap().device_pub
        );
        assert_eq!(trust.home(), Some(ASTATION_ID));
    }

    /// A device verified, sealed for its custodians and unlocked with its old keys, with a
    /// plain file of them on disk too (a restarted agent would re-seal and
    /// unlock them under any pin naming them): its paths, agent and
    /// Astation.
    fn old_device_unlocked(
        dir: &std::path::Path,
    ) -> (
        CredPaths,
        std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        FakeAstation,
        DeviceKeys,
    ) {
        let paths = CredPaths::in_dir(dir);
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let old = DeviceKeys::generate();
        let copy = {
            let (device, sign, unlock_auth) = old.secret_parts();
            DeviceKeys::from_secrets(*device, *sign, *unlock_auth)
        };
        let (handshake, certificate) = start(&paths, &fake, copy, 7, 1);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, None, 2),
            &[],
        )
        .unwrap();
        first_rotation_done(&paths);
        old.save_to(&paths.device_keys).unwrap();
        assert!(agent.status().unwrap().unlocked);
        (paths, agent, fake, old)
    }

    /// The lock of the keys a pairing retires goes before the new list is
    /// pinned, so before the fresh keys open: no look at the agent in
    /// between finds a lock for them.
    #[test]
    fn an_earlier_lock_is_gone_before_the_fresh_keys_open() {
        use crate::memory::host_lock;
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, _) = old_device_unlocked(dir.path());
        host_lock::update(&paths, |kept| kept.command_since = Some(7)).unwrap();
        forget_old_keys_before_pin(&paths, &agent).unwrap();
        assert!(!agent.status().unwrap().unlocked);
        assert_eq!(host_lock::load(&paths), host_lock::KeptLock::default());
    }

    /// The review's I1: under the gate the old keys' pins and the agent's
    /// hold on them go before the new list is pinned
    /// (`forget_old_keys_before_pin`), so a crash anywhere after it (the
    /// pin, the old files set aside, the new ones written, the pins not yet
    /// saved) leaves no pin of the old keys: `custody_begin` finds this
    /// device unverified (no new generation sealed with old keys), and a
    /// restarted agent takes neither the old plain keys nor the new ones
    /// (no pin to take them under).
    #[test]
    fn a_crash_after_the_old_pins_went_never_pairs_the_old_keys() {
        for point in [None, Some("after_retire"), Some("after_new_files")] {
            let dir = tempfile::tempdir().unwrap();
            let (paths, agent, fake, old) = old_device_unlocked(dir.path());
            let keys = DeviceKeys::generate();
            let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
            forget_old_keys_before_pin(&paths, &agent).unwrap();
            assert!(
                !agent.status().unwrap().unlocked,
                "{point:?}: old keys dropped"
            );
            let trust = TrustStore::load_from(&paths.trust).unwrap();
            assert_eq!(trust.verified_entries().count(), 0, "{point:?}");
            assert!(trust.home().is_none(), "{point:?}");
            // (The list is pinned here, `pair_verify::apply_device_verified`;
            // `None`: the crash comes right after it, `after_pin`.)
            if let Some(point) = point {
                crash_at(&paths, point);
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    complete_verification(
                        &paths,
                        &agent,
                        ASTATION_ID,
                        handshake.into_keys(),
                        &fake.sign(&certificate.encode()),
                        &state(&fake, EncryptionMode::On, None, 4),
                        &[],
                    )
                }));
                assert!(crashed.is_err(), "{point}: crashed");
            }
            let trust = TrustStore::load_from(&paths.trust).unwrap();
            assert_eq!(
                trust.verified_entries().count(),
                0,
                "{point:?}: no pin, so custody_begin is not_verified"
            );
            let restarted = test_agent(&paths);
            assert!(
                !restarted.status().unwrap().unlocked,
                "{point:?}: a restarted agent takes no keys without a pin"
            );
            // The old keys are no pin's and no agent's: whatever is left
            // of them is on disk only.
            assert!(
                agent
                    .public_keys()
                    .map_or(true, |held| held.1 != old.device_sign_pub()),
                "{point:?}"
            );
        }
    }

    /// A custody verification that fails part-way through setting the old
    /// files aside (the second rename) or through writing the new ones
    /// (the unlock-auth key) keeps this device's key files: every one is
    /// back, byte for byte, none is left aside and no new file stays.
    #[test]
    fn a_custody_verification_failing_mid_retire_or_mid_write_keeps_the_old_files() {
        for at in ["retire", "write"] {
            let dir = tempfile::tempdir().unwrap();
            let paths = CredPaths::in_dir(dir.path());
            let agent = test_agent(&paths);
            let fake = FakeAstation::new();
            let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
            first_rotation_done(&paths);
            let old = old_key_files(&paths);
            let keys = DeviceKeys::generate();
            let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
            if at == "retire" {
                fail_retire_at(&paths, 1);
            }
            let _failing = (at == "write")
                .then(|| crate::memory::crypto::fail_writes_to(&paths.unlock_auth_key));
            let error = error_of(complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &state(&fake, EncryptionMode::On, None, 4),
                &[],
            ));
            assert!(error.contains("injected"), "{at}: {error}");
            for (path, bytes) in &old {
                assert_eq!(
                    &std::fs::read(path).unwrap(),
                    bytes,
                    "{at}: {}",
                    path.display()
                );
                let name = path.file_name().unwrap().to_str().unwrap();
                assert!(retired(&paths.dir, name).is_empty(), "{at}: {name}");
            }
            assert!(!paths.device_keys.exists(), "{at}: no new plain keys");
        }
    }

    /// The review's I2: a fresh storage kid never names one custody's
    /// records keep (an older generation's file would read the new one as
    /// its own), at a custody verification and at the agent's sealing of a
    /// plain file: a forced draw of a recorded kid is drawn again.
    #[test]
    fn a_fresh_storage_kid_never_names_a_recorded_custody_kid() {
        let record = |paths: &CredPaths| {
            TrustStore::update(&paths.trust, |store| {
                store.set_custody(serde_json::json!({"v": 1, "last_complete": {
                    "host_trust_gen": 1, "epoch": 1, "storage_kid": "0a0b0c0d",
                    "created_at": 1, "custodians": ["dev-mac"]}}));
                Ok(())
            })
            .unwrap()
        };
        // A custody verification.
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        record(&paths);
        assert!(crate::memory::custody::recorded_kids(&paths).contains("0a0b0c0d"));
        let keys = DeviceKeys::generate();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 1);
        crate::memory::storage_key::force_kids(&["0a0b0c0d", "1a1b1c1d"]);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, None, 2),
            &[],
        )
        .unwrap();
        let kid = |paths: &CredPaths| {
            SealedDeviceKeys::load_from(&paths.device_keys_sealed)
                .unwrap()
                .unwrap()
                .storage_kid
        };
        assert_eq!(kid(&paths), "1a1b1c1d");
        // The agent sealing the plain file at its start.
        drop(agent);
        crate::memory::storage_key::force_kids(&["0a0b0c0d", "2a2b2c2d"]);
        let restarted = test_agent(&paths);
        assert!(restarted.status().unwrap().unlocked);
        assert_eq!(kid(&paths), "2a2b2c2d");
        // Bounded: every draw recorded is no kid at all.
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        let recorded = std::collections::BTreeSet::from(["0a0b0c0d".to_string()]);
        assert_eq!(
            trust.pick_storage_kid_avoiding("", &recorded, || "0a0b0c0d".into()),
            None
        );
    }

    /// The repo names remembered for the account `acct` (`h1.` hashes
    /// stay valid under the regranted `K`).
    fn names_of_acct(paths: &CredPaths) -> usize {
        crate::memory::repo_names::RepoNames::load_from(&paths.repo_names)
            .unwrap()
            .len("acct")
    }

    /// The re-review's M6: a gated re-pair of the same account keeps the
    /// repo names remembered while its earlier pairing verified it,
    /// though every verification goes before the pin (the forgotten
    /// accounts are kept until the new verification is saved, across a
    /// crash too); a re-pair under another account still drops a name
    /// stored before that account was verified.
    #[test]
    fn a_custody_re_pair_of_the_same_account_keeps_its_repo_names() {
        for crash in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (paths, agent, fake, _) = old_device_unlocked(dir.path());
            crate::memory::repo_names::remember(
                &paths.repo_names,
                "acct",
                [(
                    "h1.11112222.aa".to_string(),
                    "github.com/agora/atem".to_string(),
                )],
            )
            .unwrap();
            let keys = DeviceKeys::generate();
            let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
            forget_old_keys_before_pin(&paths, &agent).unwrap();
            if crash {
                // A crash right after the pin: the retry is a new ceremony.
                let keys = DeviceKeys::generate();
                let (retry, again) = start(&paths, &fake, keys, 9, 3);
                forget_old_keys_before_pin(&paths, &agent).unwrap();
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    retry.into_keys(),
                    &fake.sign(&again.encode()),
                    &state(&fake, EncryptionMode::On, None, 4),
                    &[],
                )
                .unwrap();
            } else {
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    handshake.into_keys(),
                    &fake.sign(&certificate.encode()),
                    &state(&fake, EncryptionMode::On, None, 4),
                    &[],
                )
                .unwrap();
            }
            assert_eq!(names_of_acct(&paths), 1, "crash {crash}: kept");
            let trust = TrustStore::load_from(&paths.trust).unwrap();
            assert!(trust.retired_accounts().is_empty(), "crash {crash}");
        }
    }

    /// The re-review's M7: the new storage kid avoids the kids of the
    /// sealed files on disk, retired ones included.
    #[test]
    fn a_custody_storage_kid_never_names_a_sealed_file_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, fake, _) = old_device_unlocked(dir.path());
        let old_kid = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap()
            .storage_kid;
        let keys = DeviceKeys::generate();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        forget_old_keys_before_pin(&paths, &agent).unwrap();
        crate::memory::storage_key::force_kids(&[&old_kid, "3a3b3c3d"]);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, None, 4),
            &[],
        )
        .unwrap();
        assert_eq!(
            SealedDeviceKeys::load_from(&paths.device_keys_sealed)
                .unwrap()
                .unwrap()
                .storage_kid,
            "3a3b3c3d"
        );
    }

    /// The re-review's M8: a crash after the old files were set aside and
    /// before the retired plain keys were wiped leaves
    /// `device_keys.retired-<stamp>`; the cred agent's next start deletes
    /// it (its keys have no pin), and so does the next gated verification
    /// once its pins are saved.
    #[test]
    fn a_retired_plain_file_a_crash_left_is_wiped_at_the_next_start_or_verification() {
        for at in ["agent", "verification"] {
            let dir = tempfile::tempdir().unwrap();
            let (paths, agent, fake, _) = old_device_unlocked(dir.path());
            let keys = DeviceKeys::generate();
            let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
            forget_old_keys_before_pin(&paths, &agent).unwrap();
            crash_at(&paths, "after_retire");
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    handshake.into_keys(),
                    &fake.sign(&certificate.encode()),
                    &state(&fake, EncryptionMode::On, None, 4),
                    &[],
                )
            }));
            assert!(crashed.is_err());
            assert_eq!(retired(&paths.dir, "device_keys").len(), 1, "{at}: left");
            if at == "agent" {
                drop(test_agent(&paths));
            } else {
                // The retry (it retires what the crashed run wrote).
                drop(agent);
                let agent = test_agent(&paths);
                // The agent's start already wiped it: put one back, as if
                // the agent never restarted.
                crate::paths::write_test_file(
                    &paths.dir.join("device_keys.retired-1700000000"),
                    b"old plain keys",
                );
                let keys = DeviceKeys::generate();
                let (handshake, certificate) = start(&paths, &fake, keys, 9, 3);
                forget_old_keys_before_pin(&paths, &agent).unwrap();
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    handshake.into_keys(),
                    &fake.sign(&certificate.encode()),
                    &state(&fake, EncryptionMode::On, None, 4),
                    &[],
                )
                .unwrap();
            }
            assert!(retired(&paths.dir, "device_keys").is_empty(), "{at}: wiped");
        }
    }

    /// A cred agent of another build (a previous release's, still running
    /// at unlock custody's cutover), unlocked: what it was asked.
    struct OtherBuild {
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl OtherBuild {
        fn new() -> Self {
            Self {
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl CredAgentApi for OtherBuild {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            use crate::memory::cred_agent::{Reply, Request};
            match request {
                Request::Status => {
                    self.asked.lock().unwrap().push("status".into());
                    Ok(Reply::Status {
                        unlocked: true,
                        open: None,
                        storage_kid: Some("0a1b2c3d".into()),
                        custodian_held: false,
                        build: "0.0.0+older".into(),
                        frames: None,
                        creds: None,
                        custody: None,
                    })
                }
                Request::Lock { stop } => {
                    self.asked.lock().unwrap().push(format!("lock stop={stop}"));
                    Ok(Reply::Done)
                }
                _ => bail!("an older agent: not in this test"),
            }
        }
    }

    /// Review R1 of the custody plan's row 13: the pin's forget stops a
    /// running agent of another build as `atem cred lock` does (a previous
    /// release's agent at the cutover: its keys are the ones this pairing
    /// retires), then forgets the old pins as for any agent.
    #[test]
    fn the_forget_before_the_pin_stops_an_agent_of_another_build() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        let older = OtherBuild::new();
        forget_old_keys_before_pin(&paths, &older).unwrap();
        assert_eq!(older.asked(), ["status", "lock stop=true"]);
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified_entries()
                .next()
                .is_none()
        );
    }

    /// Review R1: `atem unpair`'s set-aside stops a running agent of another
    /// build too, then sets the revoked keys aside as with no agent.
    #[test]
    fn the_revoked_set_aside_stops_an_agent_of_another_build() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked(ASTATION_ID, 1_700_000_000);
            Ok(())
        })
        .unwrap();
        let older = OtherBuild::new();
        let notice = set_aside_revoked_keys(&paths, Some(&older))
            .unwrap()
            .expect("set aside");
        assert!(notice.contains("moved aside"), "{notice}");
        assert_eq!(older.asked(), ["status", "lock stop=true"]);
        assert!(!paths.device_keys_sealed.exists());
    }

    #[test]
    fn without_a_recorded_revocation_a_locked_agent_still_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let _ = verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        first_rotation_done(&paths);
        let rebooted = test_agent(&paths);
        assert_eq!(
            set_aside_revoked_keys(&paths, Some(&rebooted)).unwrap(),
            None
        );
        // Revoked by an Astation that isn't the home (no home rule since
        // unlock custody, review M9): an unlocked agent keeps its keys...
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked("astation-2", 1_700_000_000);
            Ok(())
        })
        .unwrap();
        assert_eq!(set_aside_revoked_keys(&paths, Some(&agent)).unwrap(), None);
        assert!(paths.device_keys_sealed.exists());
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
        // ...and a locked one's are set aside, with every pin of them.
        let notice = set_aside_revoked_keys(&paths, Some(&rebooted))
            .unwrap()
            .expect("set aside");
        assert!(notice.contains("by Astation astation-2"), "{notice}");
        assert!(!paths.device_keys_sealed.exists());
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified_entries().next().is_none());
        assert!(trust.revoked().is_none() && trust.recorded_home().is_none());
    }

    #[test]
    fn a_second_astation_naming_a_verified_account_purges_nothing_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        // Names of "acct", which astation-1 (verified) names.
        crate::memory::repo_names::remember(
            &paths.repo_names,
            "acct",
            [("h1.0123abcd.aa".to_string(), "p".to_string())],
        )
        .unwrap();

        let other = FakeAstation::new();
        let handshake = Handshake::start(DeviceKeys::generate());
        let astation = AstationKeys {
            sign_pub: other.sign_pub(),
            enc_pub: [5; 32],
            recovery_sign_pub: [6; 32],
            nonce_s: [9; 32],
            genesis_hash: [3; 32],
        };
        let transcript = handshake.transcript(&astation);
        let mut trust = TrustStore::load_from(&paths.trust).unwrap();
        trust.set_pending(
            "astation-2",
            "dev-1",
            handshake.keys(),
            &astation,
            &handshake.safety_code(&astation),
            &transcript,
        );
        trust.save_to(&paths.trust).unwrap();
        let reveal = handshake.reveal();
        let second = DeviceVerified {
            account: "acct".into(),
            sign_gen: 1,
            device_id: "dev-1".into(),
            device_pub: reveal.device_pub,
            device_sign_pub: reveal.device_sign_pub,
            unlock_auth_pub: reveal.unlock_auth_pub,
            transcript,
            epoch: 1,
        };
        complete_verification(
            &paths,
            &agent,
            "astation-2",
            handshake.into_keys(),
            &other.sign(&second.encode()),
            &state(&other, EncryptionMode::On, None, 2),
            &[],
        )
        .unwrap();
        assert_eq!(
            crate::memory::repo_names::RepoNames::load_from(&paths.repo_names)
                .unwrap()
                .len("acct"),
            1,
            "astation-1 still names it"
        );
    }

    /// Forwards to `agent`, failing `KeyPut` with a non-lock error (a socket
    /// or protocol failure).
    struct FailingAfterWrite {
        agent: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
    }

    impl CredAgentApi for FailingAfterWrite {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            use crate::memory::cred_agent::Request;
            match request {
                Request::KeyPut { .. } => bail!("the cred agent closed the connection"),
                _ => self.agent.call(request),
            }
        }
    }

    /// A first verification (state on, kid 0123abcd current, its grant)
    /// through `agent`.
    fn verify_on_with_grant(
        paths: &CredPaths,
        agent: &dyn CredAgentApi,
    ) -> Result<VerificationOutcome> {
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(paths, &fake, DeviceKeys::generate(), 7, 1);
        crate::memory::fake_astation::make_current(paths, &fake, "0123abcd");
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "0123abcd",
            [42; 32],
        );
        complete_verification(
            paths,
            agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, Some("0123abcd"), 2),
            &[grant],
        )
    }

    /// The verification is saved before the items go to the agent: a
    /// failure there is a warning (a manager sends them again when the host
    /// asks), never a failed verification.
    #[test]
    fn a_failed_key_put_after_a_saved_verification_is_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = FailingAfterWrite {
            agent: test_agent(&paths),
        };
        let outcome = verify_on_with_grant(&paths, &agent).expect("the verification is saved");
        let warning = outcome.warning.expect("a warning");
        assert!(
            warning.contains("couldn't be handed to the cred agent"),
            "{warning}"
        );
        assert_eq!(outcome.key, None);
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
        assert!(!holds_k(&agent.agent, ASTATION_ID));
    }

    /// The items go to the agent once the pins and the list are saved: the
    /// state applies and the grant installs, with the fresh keys.
    #[test]
    fn a_verification_hands_its_items_to_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let outcome = verify_on_with_grant(&paths, &agent).unwrap();
        assert_eq!(outcome.warning, None);
        let key = outcome.key.unwrap();
        assert_eq!(key.held, ["0123abcd"]);
        assert_eq!(key.need, None);
        assert!(holds_k(&agent, ASTATION_ID));
        assert_eq!(counting_mode(&paths, "acct"), Some(KeyMode::On));
    }

    #[test]
    fn a_failed_write_on_a_fresh_device_leaves_no_sealed_keys() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        // cred/state.json can't be saved: the last write, after the key
        // files, fails.
        let _failing = crate::memory::crypto::fail_writes_to(&paths.trust);
        assert!(
            complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &state(&fake, EncryptionMode::On, None, 2),
                &[],
            )
            .is_err()
        );
        assert!(
            !agent.status().unwrap().unlocked,
            "the agent is left locked"
        );
        assert!(!paths.device_keys_sealed.exists(), "no sealed keys left");
        assert!(!paths.unlock_auth_key.exists(), "no unlock_auth_key left");
        assert!(!paths.device_keys.exists(), "no plain keys left");
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_none()
        );
    }

    /// Any sealed file (a rotation's `.next`, a `.prev`) or a plain file
    /// means this device has keys (`atem status`, and a host paired before
    /// custody: `custody::paired_before_custody`).
    #[test]
    fn any_sealed_file_means_this_device_has_keys() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        assert!(!has_device_keys(&paths));
        let keys = DeviceKeys::generate();
        let storage_key = new_storage_key();
        for (path, kid) in [
            (&paths.device_keys_next, "0a1b2c3d"),
            (&paths.device_keys_prev, "1a2b3c4d"),
        ] {
            SealedDeviceKeys::seal(&keys, "dev-1", kid, &storage_key)
                .unwrap()
                .save_to(path)
                .unwrap();
            assert!(has_device_keys(&paths), "{}", path.display());
            std::fs::remove_file(path).unwrap();
        }
        keys.save_to(&paths.device_keys).unwrap();
        assert!(has_device_keys(&paths));
    }

    /// Forwards to `agent`. Right after the keys are loaded, a concurrent
    /// pairing run writes its own key files, and this run's write of the
    /// sealed file fails.
    struct RacedByAnotherRun {
        agent: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        paths: CredPaths,
        other: DeviceKeys,
        failing: std::sync::Mutex<Option<crate::memory::crypto::FailingWrite>>,
    }

    impl CredAgentApi for RacedByAnotherRun {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            let load = matches!(
                request,
                crate::memory::cred_agent::Request::LoadUnlocked { .. }
            );
            let reply = self.agent.call(request)?;
            if load {
                SealedDeviceKeys::seal(&self.other, "dev-1", "7a7b7c7d", &new_storage_key())
                    .unwrap()
                    .save_to(&self.paths.device_keys_sealed)
                    .unwrap();
                self.other
                    .unlock_auth_key()
                    .save_to(&self.paths.unlock_auth_key)
                    .unwrap();
                self.other.save_to(&self.paths.device_keys).unwrap();
                // This run's own write of device_keys.sealed then fails.
                *self.failing.lock().unwrap() = Some(crate::memory::crypto::fail_writes_to(
                    &self.paths.device_keys_sealed,
                ));
            }
            Ok(reply)
        }
    }

    /// Forwards to `agent`; right after the keys are loaded, another atem
    /// process changes cred/state.json (here: a field a later build writes).
    struct ChangedMeanwhile {
        agent: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        paths: CredPaths,
    }

    impl CredAgentApi for ChangedMeanwhile {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            let load = matches!(
                request,
                crate::memory::cred_agent::Request::LoadUnlocked { .. }
            );
            let reply = self.agent.call(request)?;
            if load {
                let raw = std::fs::read_to_string(&self.paths.trust)?;
                let mut value: serde_json::Value = serde_json::from_str(&raw)?;
                value["later_field"] = serde_json::json!("5a5b5c5d");
                crate::paths::write_test_file(&self.paths.trust, value.to_string());
            }
            Ok(reply)
        }
    }

    #[test]
    fn verification_keeps_changes_made_to_trust_state_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = ChangedMeanwhile {
            agent: test_agent(&paths),
            paths: paths.clone(),
        };
        let fake = FakeAstation::new();
        verified_device(&paths, &agent, &fake, EncryptionMode::On, None);
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).is_some());
        assert_eq!(trust.home(), Some(ASTATION_ID));
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.trust).unwrap()).unwrap();
        assert_eq!(
            written["later_field"], "5a5b5c5d",
            "the other change survives"
        );
    }

    #[test]
    fn a_failed_fresh_write_leaves_another_runs_key_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let other = DeviceKeys::generate();
        let (other_unlock_auth, other_sign) = (other.unlock_auth_pub(), other.device_sign_pub());
        let agent = RacedByAnotherRun {
            agent: test_agent(&paths),
            paths: paths.clone(),
            other,
            failing: Default::default(),
        };
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        assert!(
            complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &state(&fake, EncryptionMode::On, None, 2),
                &[],
            )
            .is_err()
        );
        assert_eq!(
            SealedDeviceKeys::load_from(&paths.device_keys_sealed)
                .unwrap()
                .expect("the other run's sealed file stays")
                .storage_kid,
            "7a7b7c7d"
        );
        assert_eq!(
            UnlockAuthKey::load_from(&paths.unlock_auth_key)
                .unwrap()
                .expect("the other run's unlock_auth_key stays")
                .public(),
            other_unlock_auth
        );
        assert_eq!(
            DeviceKeys::load_from(&paths.device_keys)
                .unwrap()
                .expect("the other run's plain keys stay")
                .device_sign_pub(),
            other_sign
        );
        assert!(
            !agent.status().unwrap().unlocked,
            "this run's keys are dropped"
        );
    }
}
