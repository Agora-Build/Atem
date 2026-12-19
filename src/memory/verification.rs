//! Device verification: commit-then-reveal, a 12-character safety code both
//! sides show, then applying what a verified Astation sends.
//! See designs/e2e-encryption.md "Devices → Verification".
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::path::Path;

use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::memory::cred_agent::{CredAgentApi, LOCKED};
use crate::memory::crypto::EncryptionMode;
use crate::memory::device_keys::{DeviceKeys, DevicePublics, PublicKeys, UnlockAuthKey};
use crate::memory::encoding::{base32_prefix, dec, enc};
use crate::memory::grant::{GrantWire, open_grant};
use crate::memory::statements::{AccountState, SignedWire};
use crate::memory::storage_key::{
    SealedDeviceKeys, StorageRotation, new_storage_key, new_storage_kid,
};
use crate::memory::trust::{AstationTrust, TrustStore};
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

/// The keys a verification reveals: fresh ones (first verification, secrets
/// in hand), or this device's sealed keys, which only the cred agent opens.
// One short-lived value per verification: boxing the larger variant buys nothing.
#[allow(clippy::large_enum_variant)]
pub enum VerificationKeys {
    Fresh(DeviceKeys),
    Sealed(DevicePublics),
    /// Fresh keys drawn under unlock custody's gate (plan row 12, the
    /// ruling of 2026-12-17): every pairing's verification draws them,
    /// whatever key files this device has. Those are retired at the pin
    /// (`<name>.retired-<stamp>`; a verification that fails keeps them), and
    /// no storage key goes to the home Astation: the runtime's first custody
    /// rotation seals it to the custodians, the plain `device_keys` file
    /// kept until it completes (ruling O15).
    Custody(DeviceKeys),
}

impl VerificationKeys {
    /// The secret keys in hand: fresh ones, under custody's gate or not.
    fn fresh(&self) -> Option<&DeviceKeys> {
        match self {
            Self::Fresh(keys) | Self::Custody(keys) => Some(keys),
            Self::Sealed(_) => None,
        }
    }
}

impl From<DeviceKeys> for VerificationKeys {
    fn from(keys: DeviceKeys) -> Self {
        Self::Fresh(keys)
    }
}

impl PublicKeys for VerificationKeys {
    fn device_pub(&self) -> [u8; 32] {
        match self {
            Self::Fresh(keys) | Self::Custody(keys) => keys.device_pub(),
            Self::Sealed(publics) => publics.device_pub,
        }
    }
    fn device_sign_pub(&self) -> [u8; 32] {
        match self {
            Self::Fresh(keys) | Self::Custody(keys) => keys.device_sign_pub(),
            Self::Sealed(publics) => publics.device_sign_pub,
        }
    }
    fn unlock_auth_pub(&self) -> [u8; 32] {
        match self {
            Self::Fresh(keys) | Self::Custody(keys) => keys.unlock_auth_pub(),
            Self::Sealed(publics) => publics.unlock_auth_pub,
        }
    }
}

pub struct Handshake {
    keys: VerificationKeys,
    nonce_a: [u8; 32],
    /// A fresh `host_channel_key` seed per pairing (r9: "unpair rotates
    /// it"); written to disk only when the device list is pinned.
    host_channel_seed: zeroize::Zeroizing<[u8; 32]>,
}

impl Handshake {
    pub fn start(keys: impl Into<VerificationKeys>) -> Self {
        let mut nonce_a = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce_a);
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Self {
            keys: keys.into(),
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

    pub fn keys(&self) -> &VerificationKeys {
        &self.keys
    }

    #[cfg(test)]
    pub fn into_keys(self) -> VerificationKeys {
        self.keys
    }

    /// The keys, and the host channel key's seed.
    pub fn into_parts(self) -> (VerificationKeys, zeroize::Zeroizing<[u8; 32]>) {
        (self.keys, self.host_channel_seed)
    }
}

#[derive(Debug)]
pub enum Applied {
    Ignored(&'static str),
    Unchanged,
    ModeChanged(AccountState),
    /// A repeated signed pending state resumes a failed or interrupted migration.
    MigrationPending(AccountState),
    KeyInstalled(String),
    /// A key grant arrived while the cred agent is locked. After
    /// `atem cred unlock`, atem asks for the key again.
    Locked,
}

/// Applies a signed account state from a verified Astation. Unsigned states,
/// and any state for a device that isn't verified, are ignored.
pub fn apply_account_state(
    paths: &CredPaths,
    astation_id: &str,
    signed: Option<&SignedWire>,
) -> Result<Applied> {
    let Some(signed) = signed else {
        return Ok(Applied::Ignored(
            "an unsigned encryption mode from the relay",
        ));
    };
    let _trust_lock = TrustStore::lock(&paths.trust)?;
    let mut trust = TrustStore::load_from(&paths.trust)?;
    if trust.verified(astation_id).is_none() {
        return Ok(Applied::Ignored(
            "an encryption mode for a device that isn't verified",
        ));
    }
    let Some(state) = trust.accept_account_state(astation_id, signed)? else {
        if let Some(state) = stored_state(trust.verified(astation_id).unwrap())?
            && matches!(
                state.mode,
                EncryptionMode::Enabling | EncryptionMode::Disabling
            )
        {
            return Ok(Applied::MigrationPending(state));
        }
        return Ok(Applied::Unchanged);
    };
    // Checked before anything is saved: a bad kid leaves the trust store
    // untouched. The signed state is the only record of mode and kid.
    check_state(&state)?;
    trust.save_to(&paths.trust)?;
    Ok(Applied::ModeChanged(state))
}

/// A signed state atem can apply: a well-formed kid, and one whenever the
/// mode needs `K`.
fn check_state(state: &AccountState) -> Result<()> {
    if let Some(kid) = state.kid.as_deref()
        && !crate::memory::crypto::valid_kid(kid)
    {
        bail!("signed account state has an invalid key id");
    }
    if state.mode.requires_key() && state.kid.is_none() {
        bail!("signed account state needs an encryption key but names no key id");
    }
    Ok(())
}

/// The account state stored for a verified Astation (already checked against
/// its signature when it was accepted).
pub(crate) fn stored_state(entry: &AstationTrust) -> Result<Option<AccountState>> {
    entry
        .account_state
        .as_ref()
        .map(|signed| {
            let bytes = STANDARD
                .decode(&signed.statement)
                .context("stored signed state is not base64")?;
            AccountState::parse(&dec(&bytes)?)
        })
        .transpose()
}

/// Every account's newest signed state (`newest_states`).
pub(crate) type NewestStates = std::collections::BTreeMap<String, Option<AccountState>>;

/// The newest signed state of every account a verified Astation names: the
/// highest epoch when two name one account (on equal epochs, the state of
/// the smallest Astation id), `None` while none of them has a signed state.
/// The one rule for which `K` an account needs, shared by the cred agent
/// (which keys it keeps and uses) and `key_needed` (which it asks for);
/// `effective_state` reads it for one Astation.
pub(crate) fn newest_states(trust: &TrustStore) -> Result<NewestStates> {
    let mut newest = std::collections::BTreeMap::new();
    for entry in trust.verified_entries() {
        let state = stored_state(entry)?;
        let slot: &mut Option<AccountState> =
            newest.entry(entry.data_account.clone()).or_insert(None);
        // Entries come in Astation id order: strictly newer replaces, so the
        // smallest id keeps an equal epoch.
        if let Some(state) = state
            && slot
                .as_ref()
                .is_none_or(|current| state.epoch > current.epoch)
        {
            *slot = Some(state);
        }
    }
    Ok(newest)
}

/// The state that governs `astation_id`'s account: `None` when this device
/// isn't verified with it, else its account and the newest signed state of
/// that account across every verified Astation naming it (`newest_states`),
/// `None` while none has sent one. Every caller that reads a mode or kid
/// (the agent's install and `Crypt`, `account_mode`, `key_needed`) uses this
/// one rule, so a stale Astation's older state can't demote a newer `K`.
pub(crate) fn effective_state(
    trust: &TrustStore,
    astation_id: &str,
) -> Result<Option<(String, Option<AccountState>)>> {
    if trust.verified(astation_id).is_none() {
        return Ok(None);
    }
    Ok(effective_state_with(
        trust,
        &newest_states(trust)?,
        astation_id,
    ))
}

/// `effective_state` over `newest`, the `newest_states` of `trust` (the
/// cred agent keeps them while cred/state.json is unchanged).
pub(crate) fn effective_state_with(
    trust: &TrustStore,
    newest: &NewestStates,
    astation_id: &str,
) -> Option<(String, Option<AccountState>)> {
    let entry = trust.verified(astation_id)?;
    let state = newest.get(&entry.data_account).cloned().flatten();
    Some((entry.data_account.clone(), state))
}

/// What the latest signed account state says for this device and
/// `astation_id` (the newest across the verified Astations naming its
/// account, `effective_state`): the one source of the encryption mode and
/// kid. `data_account` is the Astation id when it isn't verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMode {
    pub mode: EncryptionMode,
    pub data_account: String,
    pub kid: Option<String>,
}

/// Unverified devices are `off`: they never obey stored state, which may
/// come from the old unauthenticated path. A verified device without a
/// signed state yet must not guess: that is an error.
pub fn account_mode(trust_path: &Path, astation_id: &str) -> Result<AccountMode> {
    let trust = TrustStore::load_from(trust_path)?;
    let Some((data_account, state)) = effective_state(&trust, astation_id)? else {
        return Ok(AccountMode {
            mode: EncryptionMode::Off,
            data_account: astation_id.into(),
            kid: None,
        });
    };
    let state = state.ok_or_else(|| {
        anyhow!("waiting for Astation's signed encryption state; reconnect to Astation")
    })?;
    Ok(AccountMode {
        mode: state.mode,
        data_account,
        kid: state.kid,
    })
}

/// Installs a signed `K` grant for this verified device. The cred agent opens
/// it and keeps `K` sealed; nothing returns `K` to this process.
pub fn apply_grant(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
    astation_id: &str,
    grant: Option<&GrantWire>,
) -> Result<Applied> {
    let Some(grant) = grant else {
        return Ok(Applied::Ignored("an unsigned key grant from the relay"));
    };
    let trust = TrustStore::load_from(&paths.trust)?;
    if trust.verified(astation_id).is_none() {
        return Ok(Applied::Ignored(
            "a key grant for a device that isn't verified",
        ));
    }
    if !agent.status()?.unlocked {
        return Ok(Applied::Locked);
    }
    match agent.install_grant(astation_id, grant) {
        Ok(kid) => Ok(Applied::KeyInstalled(kid)),
        // Locked between the two calls.
        Err(error) if format!("{error:#}").contains(LOCKED) => Ok(Applied::Locked),
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    /// The signed mode needs `K` and this device doesn't hold it yet.
    pub key_needed: bool,
    /// After the home Astation's first verification: the new storage key for
    /// Astation (`storageKeyRotate` from old kid `""`), which the CLI must
    /// send, then confirm with the agent once Astation acks it.
    pub escrow: Option<StorageRotation>,
    /// Something the user must act on although verification succeeded.
    pub warning: Option<String>,
    /// Under unlock custody's gate (`VerificationKeys::Custody`): the key
    /// files the fresh keys replaced, set aside at the pin, as the line to
    /// print (none when this device had none).
    pub retired: Option<String>,
}

/// Finishes verification once the user confirmed the code on this device and
/// Astation sent its signed certificate.
///
/// Everything is checked in memory first: the certificate, the signed state
/// and every grant, and that sealed keys are still the ones the unlocked key
/// agent holds. Fresh keys (a device's first verification) make this
/// Astation the home: they are sealed under a new storage key and handed to
/// the cred agent before anything is written, so if the agent can't take
/// them nothing is saved. Then the sealed keys (and, for fresh keys, a
/// plain `device_keys` kept until the first escrow is confirmed), the state,
/// the pins and the home are written. On
/// any failure before that point nothing is written. Then the cred agent
/// installs the grants; a failure there is a warning (`K` is asked for again).
///
/// For fresh keys the outcome carries the storage key for the home Astation
/// (the first escrow), prepared by the agent once the home is saved.
///
/// Fresh keys under unlock custody's gate (`VerificationKeys::Custody`, plan
/// row 12) replace whatever key files this device has: the agent drops the
/// keys it holds for them, the old files are set aside as
/// `<name>.retired-<stamp>` in the same write as the new ones and the pins
/// (renamed back if any of it fails, so a verification that fails keeps
/// them), every verification of the retired keys is forgotten and this
/// Astation becomes the home. No escrow is prepared: the runtime's first
/// custody rotation seals the storage key to the custodians.
pub fn complete_verification(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
    astation_id: &str,
    keys: VerificationKeys,
    device_verified: &SignedWire,
    account_state: &SignedWire,
    grants: &[GrantWire],
) -> Result<VerificationOutcome> {
    let mut staged = TrustStore::load_from(&paths.trust)?;
    // The account state epoch the certificate is checked against here.
    let checked_epoch = staged
        .verified(astation_id)
        .map_or(0, |previous| previous.account_epoch);
    staged.confirm(astation_id, device_verified)?;
    let changed = staged.accept_account_state(astation_id, account_state)?;
    let entry = staged
        .verified(astation_id)
        .expect("confirmed above")
        .clone();
    let state = match changed {
        Some(state) => state,
        None => stored_state(&entry)?.ok_or_else(|| anyhow!("no signed account state"))?,
    };
    check_state(&state)?;
    match &keys {
        // Custody's fresh keys replace this device's keys and their home.
        VerificationKeys::Custody(_) => {}
        // New keys become the home Astation's to hold: never under another
        // home (the home never moves), which could never unlock them.
        VerificationKeys::Fresh(_) => {
            if has_device_keys(paths) {
                bail!(
                    "this device already has keys; verify with them (run `atem cred unlock`, then `atem pair verify`)"
                );
            }
            if staged.home_is_set() && staged.home() != Some(astation_id) {
                bail!(
                    "this device's home Astation is {}; verify with it, or set the device up again (move ~/.config/atem/cred into a backup folder, then `atem unpair` and `atem pair`)",
                    staged.recorded_home().unwrap_or_default()
                );
            }
        }
        // Sealed keys never leave the agent: it must hold exactly these.
        VerificationKeys::Sealed(publics) => {
            if !agent.status()?.unlocked {
                bail!("{LOCKED}, then `atem pair verify`");
            }
            if agent.public_keys()? != (publics.device_pub, publics.device_sign_pub) {
                bail!("the cred agent holds other device keys than this verification revealed");
            }
        }
    }
    // Every grant is checked before anything is written. Fresh keys are in
    // this process anyway, so their grants are opened here and `K` dropped at
    // once; sealed keys' grants are checked in the agent, which drops `K`.
    // The agent installs `K` below, once the pins it checks against are saved.
    let granted_kids = grants
        .iter()
        .map(|grant| match keys.fresh() {
            Some(fresh) => open_grant(&entry, fresh, grant).map(|opened| opened.kid),
            // The staged pins: they aren't saved until everything holds.
            None => agent.check_grant(grant, &entry),
        })
        .collect::<Result<Vec<_>>>()?;
    if granted_kids
        .iter()
        .any(|kid| Some(kid.as_str()) != state.kid.as_deref())
    {
        bail!("a key grant names a different key id than the signed account state");
    }

    let custody = matches!(keys, VerificationKeys::Custody(_));
    let sealed = match keys.fresh() {
        Some(fresh) => {
            let storage_key = new_storage_key();
            // Never a kid custody's records name: an older generation's
            // record would read the new file as its own (plan row 12, I2);
            // nor one a sealed file on disk carries, retired ones included
            // (the escrowed kid among them, which the forget before the pin
            // cleared from cred/state.json: the re-review's M7).
            let mut recorded = crate::memory::custody::recorded_kids(paths);
            recorded.extend(sealed_kids_on_disk(paths));
            let storage_kid = staged
                .pick_storage_kid_avoiding("", &recorded, new_storage_kid)
                .ok_or_else(|| anyhow!("no free storage key id was drawn"))?;
            let sealed =
                SealedDeviceKeys::seal(fresh, &entry.device_id, &storage_kid, &storage_key)?;
            // Custody's fresh keys replace the ones the agent may hold
            // (retired below): it takes only keys it doesn't hold any for.
            if custody && agent.status()?.unlocked {
                agent.lock_keys()?;
            }
            agent.load_unlocked(&entry.device_id, fresh, &storage_kid, &storage_key)?;
            Some((sealed, fresh.unlock_auth_key()))
        }
        None => None,
    };
    // The key files custody's fresh keys set aside: (where, aside).
    let mut retired: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    // Returns the kid whose grants the agent installs afterwards.
    let mut write = || -> Result<Option<String>> {
        // Custody's fresh keys: this device's key files are set aside first
        // (renamed back below if anything after fails).
        if custody {
            retire_key_files(paths, &mut retired)?;
            crash_point(paths, "after_retire");
        }
        // Fresh keys: no key file exists (checked above, or set aside). The
        // plain file stays until Astation confirms it holds the storage key
        // (the agent deletes it then), or, under custody's gate, until the
        // first custody rotation completes, so an agent that stops before
        // that re-seals the keys from it instead of losing them.
        if let (Some((sealed, unlock_auth)), Some(fresh)) = (&sealed, keys.fresh()) {
            sealed.save_to(&paths.device_keys_sealed)?;
            unlock_auth.save_to(&paths.unlock_auth_key)?;
            fresh.save_to(&paths.device_keys)?;
            crash_point(paths, "after_new_files");
        }
        // The staged changes again, on the store as it is now, under its
        // lock (never held across an agent call): another process's changes
        // since `staged` was loaded aren't lost, and a newer signed state it
        // applied meanwhile is kept, never rolled back.
        let _trust_lock = TrustStore::lock(&paths.trust)?;
        let mut current = TrustStore::load_from(&paths.trust)?;
        // The retired keys' verifications go (already, before the pin:
        // `forget_old_keys_before_pin`): only this one names the new keys,
        // which custody checks the agent's against.
        if custody {
            current.forget_retired_keys();
        }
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
        current.confirm_since(astation_id, device_verified, checked_epoch)?;
        let newer = current
            .verified(astation_id)
            .filter(|entry| entry.account_state.is_some() && entry.account_epoch > state.epoch)
            .map(stored_state)
            .transpose()?
            .flatten();
        if newer.is_none() {
            current.accept_account_state(astation_id, account_state)?;
        }
        if sealed.is_some() {
            if current.home_is_set() && current.recorded_home() != Some(astation_id) {
                bail!("another run made a different Astation this device's home");
            }
            current.set_home(astation_id);
        }
        if first {
            // Project names stored for this account before it was verified
            // are dropped, not trusted, unless another verified Astation
            // names that account. Lock order: cred/state.json's lock (held)
            // before project_names.lock.
            if !named_elsewhere.contains(&state.account) {
                crate::memory::project_names::forget_account_at(
                    &paths.project_names,
                    &state.account,
                )?;
            }
        }
        if custody {
            current.clear_retired_accounts();
        }
        current.save_to(&paths.trust)?;
        // Grants are for this verification's state's kid: installed unless
        // the newer state moved to another key (its own grant brings that).
        Ok(newer.map_or(state.kid.clone(), |newer| newer.kid))
    };
    let install_kid = match write() {
        Ok(kid) => kid,
        Err(error) => {
            if let (Some((written, unlock_auth)), Some(fresh)) = (&sealed, keys.fresh()) {
                // Undo the fresh keys entirely: no sealed file without its
                // verification, and no agent holding keys that aren't on disk.
                // Only files this call wrote go: a concurrent pairing run's stay.
                // With the files gone the agent accepts the lock.
                if SealedDeviceKeys::load_from(&paths.device_keys_sealed).is_ok_and(|file| {
                    file.is_some_and(|file| file.storage_kid == written.storage_kid)
                }) {
                    let _ = remove_if_exists(&paths.device_keys_sealed);
                }
                if UnlockAuthKey::load_from(&paths.unlock_auth_key).is_ok_and(|file| {
                    file.is_some_and(|file| file.public() == unlock_auth.public())
                }) {
                    let _ = remove_if_exists(&paths.unlock_auth_key);
                }
                if DeviceKeys::load_from(&paths.device_keys).is_ok_and(|file| {
                    file.is_some_and(|file| file.device_sign_pub() == fresh.device_sign_pub())
                }) {
                    let _ = remove_if_exists(&paths.device_keys);
                }
                if agent
                    .public_keys()
                    .is_ok_and(|held| held == (fresh.device_pub(), fresh.device_sign_pub()))
                {
                    let _ = agent.lock_keys();
                }
            }
            // The files custody's fresh keys set aside are this device's
            // again (the new ones went above).
            restore_retired(&retired);
            return Err(error);
        }
    };
    let mut warnings = Vec::new();
    // Pinned: a retired plain `device_keys` is deleted, overwritten first
    // (the coordinator's ruling M3): it holds the old keys in plain; so is
    // one an earlier run left (a crash before its wipe: the re-review's
    // M8). The retired sealed files stay aside.
    let retired_line = custody
        .then(|| retirement_line(paths, &retired, &mut warnings))
        .flatten();
    // The verification is saved: a K that can't be stored now is asked for
    // again (key_needed below), never a reason to fail.
    for (grant, kid) in grants.iter().zip(&granted_kids) {
        if Some(kid) != install_kid.as_ref() {
            continue;
        }
        if let Err(error) = agent.install_grant(astation_id, grant) {
            warnings.push(format!(
                "the encryption key couldn't be stored in the cred agent ({error:#}); atem asks Astation for it again"
            ));
        }
    }
    let escrow = match sealed {
        // Custody: the runtime's first custody rotation, not the home.
        Some(_) if custody => None,
        Some(_) => match agent.begin_rotation(astation_id) {
            Ok(rotation) => Some(rotation),
            Err(error) => {
                warnings.push(format!(
                    "this device's storage key couldn't be prepared for Astation ({error:#}); run `atem cred unlock` before this machine restarts"
                ));
                None
            }
        },
        None => None,
    };
    // Saved: an agent that can't answer means K is asked for, never an error.
    let key_needed = key_needed(paths, agent, astation_id).unwrap_or_else(|error| {
        warnings.push(format!(
            "couldn't check whether the cred agent holds the encryption key ({error:#}); atem asks Astation for it"
        ));
        true
    });
    Ok(VerificationOutcome {
        key_needed,
        escrow,
        warning: (!warnings.is_empty()).then(|| warnings.join("; ")),
        retired: retired_line,
    })
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Whether this device is verified with `astation_id`, the newest signed
/// state of its account (from any verified Astation naming it, as the key
/// agent decides which keys to keep) needs `K`, and the cred agent doesn't
/// hold that `K` (a locked agent counts as not holding it): then it should
/// send `keyRequest`. Blocking: from async code call it inside
/// `cred_agent::blocking`.
pub fn key_needed(paths: &CredPaths, agent: &dyn CredAgentApi, astation_id: &str) -> Result<bool> {
    let trust = TrustStore::load_from(&paths.trust)?;
    let Some((_, Some(state))) = effective_state(&trust, astation_id)? else {
        return Ok(false);
    };
    if !state.mode.requires_key() {
        return Ok(false);
    }
    match agent.held_kid(astation_id) {
        Ok(held) => Ok(held != state.kid),
        Err(error) if format!("{error:#}").contains(LOCKED) => Ok(true),
        Err(error) => Err(error),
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

/// When the home Astation revoked this device (recorded by `atem cred
/// unlock`) and the cred agent (`agent`, the running one; `None` when none
/// runs) is locked, its keys can never unlock again (`atem unpair` calls this):
/// renames every key file to `<name>.revoked-<stamp>` (never deletes),
/// forgets that Astation's verification, the home and the escrow state, so
/// `device_keys_for_verification` then gives fresh keys. Returns the line to
/// print, or `None` when nothing was revoked.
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
    if trust.recorded_home() != Some(revoked.astation_id.as_str()) {
        return Ok(None);
    }
    if let Some(agent) = agent
        && agent.status()?.unlocked
    {
        return Ok(None);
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
    let revoked = TrustStore::update(&paths.trust, |store| Ok(store.forget_revoked_keys()))?;
    let by = revoked.map_or_else(String::new, |revoked| {
        format!(" by Astation {}", revoked.astation_id)
    });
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
fn wipe_file(path: &std::path::Path) -> Result<()> {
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
/// old plain `device_keys` finds no pins to take it under. A ceremony that
/// is cancelled never gets here; one that fails after it keeps the old key
/// files, its agent locked. Blocking.
pub(crate) fn forget_old_keys_before_pin(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
) -> Result<()> {
    if agent.status()?.unlocked {
        agent.lock_keys()?;
    }
    TrustStore::update(&paths.trust, |trust| {
        trust.forget_retired_keys();
        Ok(())
    })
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

/// What a verified device needs before `atem pair verify` can verify it
/// again to pin a device list (a rerun), from its key files and whether
/// the cred agent holds them unlocked: the one rule for the rerun's check
/// and `atem status`'s hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RerunKeys {
    /// The keys can be used.
    Ready,
    /// Sealed keys, locked: `atem cred unlock` first.
    Unlock,
    /// Key files that can't be used (the problem): the reset. A rerun never
    /// makes fresh keys over the ones Astation pinned.
    Reset(String),
}

/// `RerunKeys` for the key files in `paths`, the agent holding them
/// unlocked or not. Read only.
pub fn rerun_keys(paths: &CredPaths, unlocked: bool) -> RerunKeys {
    if !has_device_keys(paths) {
        // Whatever the store records as home (an old one records none).
        return RerunKeys::Reset(key_file_problem(paths).unwrap_or_else(|| NO_KEY_FILES.into()));
    }
    if !unlocked {
        return key_file_problem(paths).map_or(RerunKeys::Unlock, RerunKeys::Reset);
    }
    match UnlockAuthKey::load_from(&paths.unlock_auth_key) {
        Ok(Some(_)) => RerunKeys::Ready,
        Ok(None) => RerunKeys::Reset("unlock_auth_key is missing".into()),
        Err(error) => RerunKeys::Reset(format!("unlock_auth_key is unreadable ({error:#})")),
    }
}

/// A verified device with no key files at all (whatever home its store
/// records): a rerun's reset, never fresh keys.
const NO_KEY_FILES: &str = "no key files on disk";

/// The refusal for key files that can't be used: the problem, then the
/// reset steps.
fn reset_error(problem: String) -> anyhow::Error {
    anyhow!(
        "this device's key files are broken ({problem}). {}",
        crate::memory::cred_agent::RESET
    )
}

/// What is wrong with the key files of a device with a verified home
/// (`unlock::key_file_problem`); none when the store can't be read.
fn key_file_problem(paths: &CredPaths) -> Option<String> {
    let trust = TrustStore::load_from(&paths.trust).ok()?;
    crate::memory::unlock::key_file_problem(paths, &trust)
}

/// `atem pair verify`'s check before anything moves (no rebind, no
/// `verifyCommit`): the keys `device_keys_for_verification` would verify
/// with can be used. Sealed keys need the cred agent unlocked (`atem cred
/// unlock`). Key files `atem status` shows broken on a verified home (none
/// on disk, or unreadable while the agent is locked) are never replaced by
/// fresh ones over the keys that Astation pinned: the reset is the way out.
/// A `rerun` (`rerun_keys`) never makes fresh keys at all. Under unlock
/// custody's gate (`custody`) every verification, a rerun included, draws
/// fresh keys (`ceremony_keys`), so this device's key files need nothing.
pub fn check_keys_for_verification(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
    rerun: bool,
    custody: bool,
) -> Result<()> {
    if custody {
        return Ok(());
    }
    if rerun {
        let unlocked = has_device_keys(paths) && agent.status()?.unlocked;
        return match rerun_keys(paths, unlocked) {
            RerunKeys::Ready => sealed_publics(paths, agent).map(drop),
            RerunKeys::Unlock => Err(anyhow!("{LOCKED}, then `atem pair verify`")),
            RerunKeys::Reset(problem) => Err(reset_error(problem)),
        };
    }
    if !has_device_keys(paths) {
        return key_file_problem(paths).map_or(Ok(()), |problem| Err(reset_error(problem)));
    }
    if !agent.status()?.unlocked
        && let Some(problem) = key_file_problem(paths)
    {
        return Err(reset_error(problem));
    }
    sealed_publics(paths, agent).map(drop)
}

/// The keys to verify with: this device's sealed keys when it has them (so
/// every Astation pins the same device key), fresh ones otherwise. Sealed
/// keys are revealed only while the cred agent holds them unlocked; starting
/// the agent also seals a plain `device_keys` file.
pub fn device_keys_for_verification(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
) -> Result<VerificationKeys> {
    Ok(match sealed_publics(paths, agent)? {
        Some(publics) => VerificationKeys::Sealed(publics),
        None => VerificationKeys::Fresh(DeviceKeys::generate()),
    })
}

/// The keys a ceremony verifies with (`device_keys_for_verification`). A
/// `rerun` never makes fresh ones: no key files is the reset, wherever the
/// checks before it stood (the files can go while the user answers). Under
/// unlock custody's gate (`custody`, plan row 12, the ruling of
/// 2026-12-17) every verification, a rerun included, draws fresh keys,
/// whatever key files this device has (`VerificationKeys::Custody`: they
/// are retired at the pin), and asks the cred agent nothing: a gated rerun
/// is only ever the retry of a re-pair whose ceremony failed or was
/// cancelled (`atem unpair` keeps cred/state.json; the review's C1).
pub fn ceremony_keys(
    paths: &CredPaths,
    agent: &dyn CredAgentApi,
    rerun: bool,
    custody: bool,
) -> Result<VerificationKeys> {
    if custody {
        return Ok(VerificationKeys::Custody(DeviceKeys::generate()));
    }
    if !rerun {
        return device_keys_for_verification(paths, agent);
    }
    match sealed_publics(paths, agent)? {
        Some(publics) => Ok(VerificationKeys::Sealed(publics)),
        None => Err(reset_error(
            key_file_problem(paths).unwrap_or_else(|| NO_KEY_FILES.into()),
        )),
    }
}

/// This device's sealed keys' public halves, which only the unlocked cred
/// agent reveals; `None` when it has no key files.
fn sealed_publics(paths: &CredPaths, agent: &dyn CredAgentApi) -> Result<Option<DevicePublics>> {
    if !has_device_keys(paths) {
        return Ok(None);
    }
    if !agent.status()?.unlocked {
        bail!("{LOCKED}, then `atem pair verify`");
    }
    let (device_pub, device_sign_pub) = agent.public_keys()?;
    let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?.ok_or_else(|| {
        anyhow!(
            "unlock_auth_key is missing. {}",
            crate::memory::cred_agent::RESET
        )
    })?;
    Ok(Some(DevicePublics {
        device_pub,
        device_sign_pub,
        unlock_auth_pub: unlock_auth.public(),
    }))
}

#[cfg(test)]
mod tests {

    use super::*;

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
    fn verification_reuses_the_sealed_device_keys() {
        let empty = tempfile::tempdir().unwrap();
        let empty_paths = CredPaths::in_dir(empty.path());
        let fresh_agent = test_agent(&empty_paths);
        assert!(matches!(
            device_keys_for_verification(&empty_paths, &fresh_agent).unwrap(),
            VerificationKeys::Fresh(_)
        ));

        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, device_pub) = verify(dir.path(), EncryptionMode::Off);
        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        assert!(matches!(keys, VerificationKeys::Sealed(_)));
        assert_eq!(keys.device_pub(), device_pub);
    }

    /// `atem pair verify`'s check before anything moves: a device without
    /// keys verifies with fresh ones; sealed keys need the cred agent
    /// unlocked (`atem cred unlock`); a verified home whose key files are
    /// broken (none on disk, or a locked agent over an unreadable sealed
    /// file) gets the reset, never fresh keys over the ones it pinned.
    #[test]
    fn the_keys_are_checked_before_a_verification_moves_anything() {
        for rerun in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (paths, agent, _, _) = verify(dir.path(), EncryptionMode::Off);
            check_keys_for_verification(&paths, &agent, rerun, false).unwrap();
            // Locked: only the sealed file left (Astation holds the storage
            // key), the agent restarted.
            std::fs::remove_file(&paths.device_keys).unwrap();
            let locked = test_agent(&paths);
            let error = check_keys_for_verification(&paths, &locked, rerun, false).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("{LOCKED}, then `atem pair verify`"),
                "rerun {rerun}"
            );
            // Locked over an unreadable sealed file: the reset.
            crate::paths::write_test_file(&paths.device_keys_sealed, b"{not json");
            let error = check_keys_for_verification(&paths, &locked, rerun, false).unwrap_err();
            let text = error.to_string();
            assert!(text.contains("device_keys.sealed is unreadable"), "{text}");
            assert!(text.ends_with(crate::memory::cred_agent::RESET), "{text}");
            // No key files at all on the verified home: the reset too.
            std::fs::remove_file(&paths.device_keys_sealed).unwrap();
            let error = check_keys_for_verification(&paths, &locked, rerun, false).unwrap_err();
            let text = error.to_string();
            assert!(text.contains("no sealed keys on disk"), "{text}");
            assert!(text.ends_with(crate::memory::cred_agent::RESET), "{text}");
        }
    }

    /// A first verification of a device without keys makes fresh ones; a
    /// rerun (the device verified, its list to pin) never does, whatever
    /// the store records as home: no key files is the reset.
    #[test]
    fn a_rerun_never_makes_fresh_keys() {
        let empty = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(empty.path());
        check_keys_for_verification(&paths, &test_agent(&paths), false, false).unwrap();
        let error =
            check_keys_for_verification(&paths, &test_agent(&paths), true, false).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("no key files on disk"), "{text}");
        assert!(text.ends_with(crate::memory::cred_agent::RESET), "{text}");
        assert!(matches!(rerun_keys(&paths, false), RerunKeys::Reset(_)));
        assert!(matches!(rerun_keys(&paths, true), RerunKeys::Reset(_)));
    }

    /// Where a ceremony picks its keys: a rerun never makes fresh ones,
    /// even when the key files went after the check before its question
    /// (the reset); a first verification without keys still does.
    #[test]
    fn a_rerun_ceremony_never_picks_fresh_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, device_pub) = verify(dir.path(), EncryptionMode::Off);
        let keys = ceremony_keys(&paths, &agent, true, false).unwrap();
        assert!(matches!(keys, VerificationKeys::Sealed(_)));
        assert_eq!(keys.device_pub(), device_pub);
        for file in [&paths.device_keys, &paths.device_keys_sealed] {
            std::fs::remove_file(file).unwrap();
        }
        let error = ceremony_keys(&paths, &agent, true, false)
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("no sealed keys on disk"), "{error}");
        assert!(error.ends_with(crate::memory::cred_agent::RESET), "{error}");
        let empty = tempfile::tempdir().unwrap();
        let empty_paths = CredPaths::in_dir(empty.path());
        let fresh = ceremony_keys(&empty_paths, &test_agent(&empty_paths), false, false).unwrap();
        assert!(matches!(fresh, VerificationKeys::Fresh(_)));
        let error = ceremony_keys(&empty_paths, &test_agent(&empty_paths), true, false)
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("no key files on disk"), "{error}");
    }

    /// Unlock custody's gate (plan row 12, the ruling of 2026-12-17): every
    /// verification draws fresh keys whether or not this device has key
    /// files, and whatever the cred agent holds (unlocked, or locked over a
    /// sealed file that doesn't read), asking the agent nothing and touching
    /// no file; its check before anything moves needs nothing of them. A
    /// rerun too (the review's C1). With the gate off the sealed keys are
    /// reused as before.
    #[test]
    fn under_custody_a_verification_draws_fresh_keys() {
        let empty = tempfile::tempdir().unwrap();
        let empty_paths = CredPaths::in_dir(empty.path());
        let empty_agent = test_agent(&empty_paths);
        check_keys_for_verification(&empty_paths, &empty_agent, false, true).unwrap();
        assert!(matches!(
            ceremony_keys(&empty_paths, &empty_agent, false, true).unwrap(),
            VerificationKeys::Custody(_)
        ));

        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, device_pub) = verify(dir.path(), EncryptionMode::Off);
        // The gate off: today's reuse.
        let reused = ceremony_keys(&paths, &agent, false, false).unwrap();
        assert!(matches!(reused, VerificationKeys::Sealed(_)));
        assert_eq!(reused.device_pub(), device_pub);
        let sealed_before = std::fs::read(&paths.device_keys_sealed).unwrap();
        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        assert!(matches!(keys, VerificationKeys::Custody(_)));
        assert_ne!(keys.device_pub(), device_pub, "fresh keys");
        let again = ceremony_keys(&paths, &agent, false, true).unwrap();
        assert_ne!(again.device_pub(), keys.device_pub(), "drawn each time");
        assert_eq!(
            std::fs::read(&paths.device_keys_sealed).unwrap(),
            sealed_before,
            "nothing moves before the pin"
        );
        assert!(agent.status().unwrap().unlocked, "the agent keeps its keys");
        // Locked over a sealed file that doesn't read: fresh all the same.
        std::fs::remove_file(&paths.device_keys).unwrap();
        crate::paths::write_test_file(&paths.device_keys_sealed, b"{not json");
        let locked = test_agent(&paths);
        check_keys_for_verification(&paths, &locked, false, true).unwrap();
        assert!(matches!(
            ceremony_keys(&paths, &locked, false, true).unwrap(),
            VerificationKeys::Custody(_)
        ));
        // A rerun draws fresh keys too under the gate (the review's C1: it
        // is only ever the retry of a re-pair), and reuses them without it.
        check_keys_for_verification(&paths, &locked, true, true).unwrap();
        assert!(matches!(
            ceremony_keys(&paths, &locked, true, true).unwrap(),
            VerificationKeys::Custody(_)
        ));
        assert!(check_keys_for_verification(&paths, &locked, true, false).is_err());
        assert!(ceremony_keys(&paths, &locked, true, false).is_err());
    }

    /// `rerun_keys`, the one rule for the rerun's check and `atem status`'s
    /// hint: ready with the keys unlocked, `atem cred unlock` first when
    /// they're locked, the reset when the files can't be used.
    #[test]
    fn rerun_keys_says_what_the_rerun_needs_first() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, _, _) = verify(dir.path(), EncryptionMode::Off);
        assert!(matches!(rerun_keys(&paths, true), RerunKeys::Ready));
        assert!(matches!(rerun_keys(&paths, false), RerunKeys::Unlock));
        std::fs::remove_file(&paths.unlock_auth_key).unwrap();
        let RerunKeys::Reset(problem) = rerun_keys(&paths, true) else {
            panic!("unlocked with no unlock-auth key");
        };
        assert_eq!(problem, "unlock_auth_key is missing");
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

    use crate::memory::cred_agent::{CredAgent, holds_k, test_agent};
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::grant::seal_k_grant;
    use crate::memory::statements::{AccountState, DeviceVerified, FakeAstation};
    use crate::memory::trust::TrustStore;

    const ASTATION_ID: &str = "astation-1";

    fn signed_state(
        fake: &FakeAstation,
        mode: EncryptionMode,
        epoch: u64,
    ) -> crate::memory::statements::SignedWire {
        fake.sign(
            &AccountState {
                account: "acct".into(),
                sign_gen: 1,
                mode,
                kid: Some("0123abcd".into()),
                epoch,
            }
            .encode(),
        )
    }

    /// Runs the atem side of verification against a fake Astation and returns
    /// the paths, the (unlocked) cred agent, the fake, and the device public key.
    fn verify(
        dir: &std::path::Path,
        mode: EncryptionMode,
    ) -> (
        CredPaths,
        std::sync::Mutex<CredAgent>,
        FakeAstation,
        [u8; 32],
    ) {
        let paths = CredPaths::in_dir(dir);
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let handshake = Handshake::start(DeviceKeys::generate());
        let astation = AstationKeys {
            sign_pub: fake.sign_pub(),
            enc_pub: [5; 32],
            recovery_sign_pub: [6; 32],
            nonce_s: [7; 32],
            genesis_hash: [3; 32],
        };
        let code = handshake.safety_code(&astation);
        let transcript = handshake.transcript(&astation);
        let mut trust = TrustStore::default();
        trust.set_pending(
            ASTATION_ID,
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
            epoch: 1,
        };
        let grants = if mode.requires_key() {
            vec![seal_k_grant(
                &fake,
                "acct",
                "dev-1",
                reveal.device_pub,
                "0123abcd",
                [42; 32],
            )]
        } else {
            vec![]
        };
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &signed_state(&fake, mode, 1),
            &grants,
        )
        .unwrap();
        (paths, agent, fake, reveal.device_pub)
    }

    #[test]
    fn the_mode_comes_from_the_signed_state_only() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, fake, _) = verify(dir.path(), EncryptionMode::On);
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap(),
            AccountMode {
                mode: EncryptionMode::On,
                data_account: "acct".into(),
                kid: Some("0123abcd".into()),
            }
        );
        apply_account_state(
            &paths,
            ASTATION_ID,
            Some(&signed_state(&fake, EncryptionMode::Disabling, 2)),
        )
        .unwrap();
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::Disabling
        );
        // Unverified: off, whatever any file says.
        assert_eq!(
            account_mode(&paths.trust, "astation-2").unwrap(),
            AccountMode {
                mode: EncryptionMode::Off,
                data_account: "astation-2".into(),
                kid: None,
            }
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.verified_entries().count(), 1);
    }

    #[test]
    fn a_verified_device_without_a_signed_state_has_no_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, _, _) = verify(dir.path(), EncryptionMode::Off);
        let raw = std::fs::read_to_string(&paths.trust)
            .unwrap()
            .replace("\"account_state\": {", "\"account_state_was\": {");
        crate::paths::write_test_file(&paths.trust, raw);
        let error = format!("{:#}", account_mode(&paths.trust, ASTATION_ID).unwrap_err());
        assert!(
            error.contains("waiting for Astation's signed encryption state"),
            "{error}"
        );
    }

    #[test]
    fn verification_installs_signed_state_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, _) = verify(dir.path(), EncryptionMode::On);
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On
        );
        assert!(holds_k(&agent, ASTATION_ID));
        assert!(
            paths.device_keys.exists(),
            "fresh keys stay in plain until the first escrow is confirmed"
        );
        assert!(paths.device_keys_sealed.exists() && paths.unlock_auth_key.exists());
        assert!(agent.status().unwrap().unlocked);
    }

    #[test]
    fn unsigned_or_forged_mode_changes_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, _, _) = verify(dir.path(), EncryptionMode::On);
        assert!(matches!(
            apply_account_state(&paths, ASTATION_ID, None).unwrap(),
            Applied::Ignored(_)
        ));
        let forged = signed_state(&FakeAstation::new(), EncryptionMode::Off, 9);
        assert!(apply_account_state(&paths, ASTATION_ID, Some(&forged)).is_err());
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On,
            "the mode must survive"
        );
        assert!(holds_k(&agent, ASTATION_ID), "K must survive");
    }

    #[test]
    fn signed_newer_state_is_applied() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, fake, _) = verify(dir.path(), EncryptionMode::On);
        let disabling = signed_state(&fake, EncryptionMode::Disabling, 2);
        assert!(matches!(
            apply_account_state(&paths, ASTATION_ID, Some(&disabling)).unwrap(),
            Applied::ModeChanged(_)
        ));
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::Disabling
        );
    }

    #[test]
    fn signed_state_with_invalid_kid_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, fake, _) = verify(dir.path(), EncryptionMode::On);
        let bad = fake.sign(
            &AccountState {
                account: "acct".into(),
                sign_gen: 1,
                mode: EncryptionMode::Disabling,
                kid: Some("XYZ".into()),
                epoch: 2,
            }
            .encode(),
        );
        assert!(apply_account_state(&paths, ASTATION_ID, Some(&bad)).is_err());
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.verified(ASTATION_ID).unwrap().account_epoch, 1);
    }

    #[test]
    fn signed_state_needing_a_key_without_kid_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, fake, _) = verify(dir.path(), EncryptionMode::On);
        let no_kid = fake.sign(
            &AccountState {
                account: "acct".into(),
                sign_gen: 1,
                mode: EncryptionMode::Disabling,
                kid: None,
                epoch: 2,
            }
            .encode(),
        );
        assert!(apply_account_state(&paths, ASTATION_ID, Some(&no_kid)).is_err());
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.verified(ASTATION_ID).unwrap().account_epoch, 1);
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On
        );
    }

    #[test]
    fn unverified_devices_ignore_everything() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let fake = FakeAstation::new();
        assert!(matches!(
            apply_account_state(
                &paths,
                ASTATION_ID,
                Some(&signed_state(&fake, EncryptionMode::Off, 1))
            )
            .unwrap(),
            Applied::Ignored(_)
        ));
        let grant = seal_k_grant(&fake, "acct", "dev-1", [9; 32], "0123abcd", [42; 32]);
        let agent = test_agent(&paths);
        assert!(matches!(
            apply_grant(&paths, &agent, ASTATION_ID, Some(&grant)).unwrap(),
            Applied::Ignored(_)
        ));
        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::Off
        );
    }

    #[test]
    fn verified_device_without_a_state_refuses_to_build_a_context() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, _, _) = verify(dir.path(), EncryptionMode::Off);
        // Simulate a verified entry that never received a state: an Option
        // field missing from the JSON deserializes as None.
        let raw = std::fs::read_to_string(&paths.trust)
            .unwrap()
            .replace("\"account_state\": {", "\"account_state_was\": {");
        crate::paths::write_test_file(&paths.trust, raw);
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).unwrap().account_state.is_none());
        let error = account_mode(&paths.trust, ASTATION_ID)
            .unwrap_err()
            .to_string();
        assert!(error.contains("signed encryption state"), "{error}");
    }
}

#[cfg(test)]
mod ceremony_tests {
    use super::*;
    use crate::memory::cred_agent::{error_of, holds_k, test_agent};
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::fake_astation::FakeKeyServer;
    use crate::memory::grant::seal_k_grant;
    use crate::memory::statements::{DeviceVerified, FakeAstation, StorageRotate, verify_device};

    const ASTATION_ID: &str = "astation-1";

    fn state(
        fake: &FakeAstation,
        mode: EncryptionMode,
        kid: Option<&str>,
        epoch: u64,
    ) -> SignedWire {
        fake.sign(
            &AccountState {
                account: "acct".into(),
                sign_gen: 1,
                mode,
                kid: kid.map(str::to_string),
                epoch,
            }
            .encode(),
        )
    }

    /// Starts a ceremony with `keys` and leaves its pending pin in the trust
    /// store; returns the handshake and the certificate Astation would sign.
    fn start(
        paths: &CredPaths,
        fake: &FakeAstation,
        keys: impl Into<VerificationKeys>,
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
        keys: impl Into<VerificationKeys>,
        nonce_s: u8,
        epoch: u64,
    ) -> (Handshake, DeviceVerified) {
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

    #[test]
    fn replayed_old_certificate_cannot_roll_a_verified_device_back() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        let old_certificate = fake.sign(&certificate.encode());
        let old_off = state(&fake, EncryptionMode::Off, None, 1);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &old_certificate,
            &old_off,
            &[],
        )
        .unwrap();
        // Later Astation turns encryption on and grants K.
        let device_pub = certificate.device_pub;
        let on = state(&fake, EncryptionMode::On, Some("0123abcd"), 2);
        apply_account_state(&paths, ASTATION_ID, Some(&on)).unwrap();
        let grant = seal_k_grant(&fake, "acct", "dev-1", device_pub, "0123abcd", [42; 32]);
        apply_grant(&paths, &agent, ASTATION_ID, Some(&grant)).unwrap();

        // Re-verification with the same saved keys; the relay withholds the
        // new certificate and replays the recorded old one with the old state.
        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        let (handshake, _) = start(&paths, &fake, keys, 8, 3);
        let result = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &old_certificate,
            &old_off,
            &[],
        );
        assert!(result.is_err(), "a replayed certificate must be rejected");

        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On
        );
        assert!(holds_k(&agent, ASTATION_ID), "K must survive");
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.verified(ASTATION_ID).unwrap().account_epoch, 2);
    }

    #[test]
    fn legitimate_re_verification_keeps_mode_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        let device_pub = certificate.device_pub;
        let on = state(&fake, EncryptionMode::On, Some("0123abcd"), 2);
        let grant = seal_k_grant(&fake, "acct", "dev-1", device_pub, "0123abcd", [42; 32]);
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

        // Astation signs the new certificate at epoch 3 and re-signs the
        // current state at 4; it sends no grant this time.
        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let on_again = state(&fake, EncryptionMode::On, Some("0123abcd"), 4);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &on_again,
            &[],
        )
        .unwrap();

        assert_eq!(
            account_mode(&paths.trust, ASTATION_ID).unwrap().mode,
            EncryptionMode::On
        );
        assert!(holds_k(&agent, ASTATION_ID), "K must survive");
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        let entry = trust.verified(ASTATION_ID).unwrap();
        assert_eq!((entry.epoch_floor, entry.account_epoch), (3, 4));
    }

    /// What a first verification attempt may have left on disk.
    fn assert_nothing_written(paths: &CredPaths) {
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(
            trust.verified(ASTATION_ID).is_none(),
            "no verified entry may be saved"
        );
        assert!(
            !paths.device_keys.exists() && !paths.device_keys_sealed.exists(),
            "device keys must not be written"
        );
        assert!(
            !paths.unlock_auth_key.exists(),
            "unlock_auth_key must not be written"
        );
        assert!(
            !paths.project_names.exists(),
            "project_names.json must not be written"
        );
    }

    /// Runs a first verification with certificate epoch `cert_epoch`, the
    /// given signed state and grants (built for this device).
    fn first_verification(
        dir: &Path,
        cert_epoch: u64,
        make: impl FnOnce(&FakeAstation, [u8; 32]) -> (SignedWire, Vec<GrantWire>),
    ) -> (CredPaths, Result<VerificationOutcome>) {
        first_verification_with(dir, cert_epoch, |_| {}, make)
    }

    /// [`first_verification`], with `setup` run once the agent has started.
    fn first_verification_with(
        dir: &Path,
        cert_epoch: u64,
        setup: impl FnOnce(&CredPaths),
        make: impl FnOnce(&FakeAstation, [u8; 32]) -> (SignedWire, Vec<GrantWire>),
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

    #[test]
    fn account_state_may_follow_the_certificate_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 5, |fake, _| {
            (state(fake, EncryptionMode::Off, None, 6), vec![])
        });
        result.unwrap();
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        let entry = trust.verified(ASTATION_ID).unwrap();
        assert_eq!((entry.epoch_floor, entry.account_epoch), (5, 6));
    }

    #[test]
    fn account_state_older_than_the_certificate_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 5, |fake, _| {
            (state(fake, EncryptionMode::Off, None, 4), vec![])
        });
        assert!(result.is_err());
        assert_nothing_written(&paths);
    }

    #[test]
    fn invalid_kid_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            (state(fake, EncryptionMode::On, Some("XYZ"), 2), vec![])
        });
        assert!(result.is_err());
        assert_nothing_written(&paths);
    }

    #[test]
    fn key_mode_without_kid_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            (state(fake, EncryptionMode::On, None, 2), vec![])
        });
        assert!(result.is_err());
        assert_nothing_written(&paths);
    }

    #[test]
    fn bad_grant_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            let other_device = DeviceKeys::generate().device_pub();
            (
                state(fake, EncryptionMode::On, Some("0123abcd"), 2),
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
        assert!(result.is_err());
        assert_nothing_written(&paths);
    }

    #[test]
    fn grant_for_another_kid_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, device_pub| {
            (
                state(fake, EncryptionMode::On, Some("0123abcd"), 2),
                vec![seal_k_grant(
                    fake, "acct", "dev-1", device_pub, "89abcdef", [42; 32],
                )],
            )
        });
        assert!(result.is_err());
        assert_nothing_written(&paths);
    }

    #[test]
    fn a_first_verification_forgets_project_names_stored_before_it() {
        let dir = tempfile::tempdir().unwrap();
        // A project name stored for the account before any Astation
        // verified it: not trusted, dropped by the first verification.
        let (paths, result) = first_verification_with(
            dir.path(),
            1,
            |paths| {
                crate::memory::project_names::remember(
                    &paths.project_names,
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
            crate::memory::project_names::ProjectNames::load_from(&paths.project_names)
                .unwrap()
                .len("acct"),
            0
        );
    }

    #[test]
    fn outcome_says_when_k_is_still_needed() {
        let dir = tempfile::tempdir().unwrap();
        let (_, result) = first_verification(dir.path(), 1, |fake, _| {
            (state(fake, EncryptionMode::On, Some("0123abcd"), 2), vec![])
        });
        assert!(result.unwrap().key_needed);

        let dir = tempfile::tempdir().unwrap();
        let (_, result) = first_verification(dir.path(), 1, |fake, device_pub| {
            (
                state(fake, EncryptionMode::On, Some("0123abcd"), 2),
                vec![seal_k_grant(
                    fake, "acct", "dev-1", device_pub, "0123abcd", [42; 32],
                )],
            )
        });
        assert!(!result.unwrap().key_needed);

        let dir = tempfile::tempdir().unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            (state(fake, EncryptionMode::Off, None, 2), vec![])
        });
        assert!(!result.unwrap().key_needed);
        let empty = tempfile::tempdir().unwrap();
        let locked = test_agent(&CredPaths::in_dir(empty.path()));
        assert!(
            !key_needed(&paths, &locked, ASTATION_ID).unwrap(),
            "off needs no K"
        );
        assert!(!key_needed(&paths, &locked, "never-verified").unwrap());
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
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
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
            status.unlocked && !status.escrowed,
            "Astation doesn't hold the storage key yet"
        );
        assert_eq!(status.storage_kid, Some(sealed.storage_kid.clone()));
        assert_eq!(
            agent.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
        assert_eq!(
            TrustStore::load_from(&paths.trust).unwrap().home(),
            Some(ASTATION_ID)
        );

        // The initial escrow: the current storage key, from no old key.
        let escrow = outcome
            .escrow
            .expect("the first verification escrows the storage key");
        let rotate = StorageRotate::parse(
            &verify_device(&certificate.device_sign_pub, &escrow.rotate).unwrap(),
        )
        .unwrap();
        assert_eq!(rotate.old_storage_kid, "");
        assert_eq!(rotate.new_storage_kid, sealed.storage_kid);
        let mut server = FakeKeyServer {
            astation: fake,
            device_sign_pub: certificate.device_sign_pub,
            unlock_auth_pub: certificate.unlock_auth_pub,
            storage_keys: Default::default(),
            pending: None,
            pending_statement: None,
            acked: Default::default(),
        };
        let ack = server.accept_rotation(&escrow).unwrap();
        let (kid, confirm) = agent.confirm_rotation(ASTATION_ID, &ack).unwrap();
        server.confirm(&confirm).unwrap();
        assert_eq!(kid, sealed.storage_kid);
        assert!(server.storage_keys.contains_key(&kid));
        assert!(agent.status().unwrap().escrowed);
        assert!(
            !paths.device_keys.exists(),
            "the plain file goes once Astation holds the storage key"
        );
    }

    /// A key server that holds nothing yet for the device `certificate` names.
    fn empty_server(fake: FakeAstation, certificate: &DeviceVerified) -> FakeKeyServer {
        FakeKeyServer {
            astation: fake,
            device_sign_pub: certificate.device_sign_pub,
            unlock_auth_pub: certificate.unlock_auth_pub,
            storage_keys: Default::default(),
            pending: None,
            pending_statement: None,
            acked: Default::default(),
        }
    }

    /// The first escrow of a fresh verification, as `atem pair` completes
    /// it: Astation holds the storage key and the plain file goes, so a
    /// restarted agent starts locked.
    fn escrow_first(
        agent: &dyn CredAgentApi,
        fake: &FakeAstation,
        certificate: &DeviceVerified,
        outcome: VerificationOutcome,
    ) {
        let mut server = empty_server(fake.clone(), certificate);
        let ack = server
            .accept_rotation(&outcome.escrow.expect("a fresh verification escrows"))
            .unwrap();
        agent.confirm_rotation(ASTATION_ID, &ack).unwrap();
    }

    #[test]
    fn a_fresh_device_whose_agent_stops_before_the_escrow_re_seals_from_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, _outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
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
        assert!(status.unlocked && !status.escrowed, "{status:?}");
        assert_ne!(status.storage_kid.as_deref(), Some(first_kid.as_str()));
        assert_eq!(
            restarted.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );

        // The escrow then completes and the plain file goes.
        let mut server = empty_server(fake, &certificate);
        let ack = server
            .accept_rotation(&restarted.begin_rotation(ASTATION_ID).unwrap())
            .unwrap();
        let (kid, confirm) = restarted.confirm_rotation(ASTATION_ID, &ack).unwrap();
        server.confirm(&confirm).unwrap();
        assert_eq!(Some(kid.clone()), status.storage_kid);
        assert!(!paths.device_keys.exists());

        // From now on a restart starts locked, sealed under the escrowed key.
        drop(restarted);
        let rebooted = test_agent(&paths);
        assert!(!rebooted.status().unwrap().unlocked);
        assert_eq!(
            SealedDeviceKeys::load_from(&paths.device_keys_sealed)
                .unwrap()
                .unwrap()
                .storage_kid,
            kid
        );
    }

    #[test]
    fn re_verification_with_sealed_keys_opens_grants_in_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);

        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        assert!(matches!(keys, VerificationKeys::Sealed(_)));
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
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
            &state(&fake, EncryptionMode::On, Some("0123abcd"), 4),
            &[grant],
        )
        .unwrap();
        assert!(!outcome.key_needed);
        assert!(outcome.escrow.is_none(), "the storage key isn't new");
        assert!(holds_k(&agent, ASTATION_ID));
    }

    #[test]
    fn a_locked_agent_cannot_verify_existing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        // After a reboot the agent starts locked.
        let rebooted = test_agent(&paths);
        let error = error_of(device_keys_for_verification(&paths, &rebooted));
        assert!(error.contains("atem cred unlock"), "{error}");

        // The agent restarted (locked) between the handshake and Astation's
        // certificate: nothing changes.
        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let before = std::fs::read(&paths.trust).unwrap();
        let error = error_of(complete_verification(
            &paths,
            &rebooted,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 4),
            &[],
        ));
        assert!(error.contains("atem cred unlock"), "{error}");
        assert_eq!(
            std::fs::read(&paths.trust).unwrap(),
            before,
            "nothing saved"
        );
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
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        let sealed_before = std::fs::read(&paths.device_keys_sealed).unwrap();
        // Leftovers of a rotation and a plain file: all set aside too.
        for path in [
            &paths.device_keys_next,
            &paths.device_keys_prev,
            &paths.device_keys,
        ] {
            std::fs::write(path, b"old").unwrap();
        }
        crate::paths::write_test_file(&paths.project_names, b"{}");
        TrustStore::update(&paths.trust, |store| {
            store.record_abandoned("0f0f0f0f");
            store.record_escrow_unanswered();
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
        assert_eq!(std::fs::read(&paths.project_names).unwrap(), b"{}");
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).is_none());
        assert!(!trust.home_is_set());
        assert_eq!(trust.escrowed_kid(), None);
        assert!(!trust.escrow_unanswered());
        assert!(trust.revoked().is_none());
        assert!(trust.was_abandoned("0f0f0f0f"), "abandoned kids are kept");

        let keys = device_keys_for_verification(&paths, &rebooted).unwrap();
        assert!(matches!(keys, VerificationKeys::Fresh(_)));
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let outcome = complete_verification(
            &paths,
            &rebooted,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 4),
            &[],
        )
        .unwrap();
        assert!(outcome.escrow.is_some(), "new keys go to Astation");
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

    /// The key files a device verified and escrowed with Astation has, plus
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
    /// verifications and escrow state are forgotten (abandoned kids kept),
    /// so the only pins custody checks the agent's keys against are the new
    /// ones (no `keys_not_pinned`).
    #[test]
    fn custody_keys_retire_the_old_files_at_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        let old_kid = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap()
            .storage_kid;
        let old = old_key_files(&paths);
        // A plain file of the old keys too: deleted at the pin, overwritten
        // first (the coordinator's ruling M3), never kept aside.
        crate::paths::write_test_file(&paths.device_keys, b"old plain keys");
        TrustStore::update(&paths.trust, |store| {
            store.record_abandoned("0f0f0f0f");
            store.record_revoked("astation-old", 1_700_000_000);
            Ok(())
        })
        .unwrap();
        assert!(agent.status().unwrap().unlocked, "the old keys, unlocked");

        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 4),
            &[],
        )
        .unwrap();
        assert!(outcome.escrow.is_none(), "custody's rotation, not the home");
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
        assert!(status.unlocked && !status.escrowed, "{status:?}");
        assert_eq!(status.storage_kid, Some(sealed.storage_kid.clone()));
        assert_eq!(
            agent.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
        // The trust store describes the new keys only.
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some(ASTATION_ID));
        assert_eq!(trust.escrowed_kid(), None);
        assert!(trust.revoked().is_none());
        assert!(trust.was_abandoned("0f0f0f0f"), "abandoned kids are kept");
        let pins: Vec<AstationTrust> = trust.verified_entries().cloned().collect();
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
        // new home's pins (as any fresh device's before its first escrow).
        drop(agent);
        let restarted = test_agent(&paths);
        assert!(restarted.status().unwrap().unlocked);
        assert_eq!(
            restarted.public_keys().unwrap(),
            (certificate.device_pub, certificate.device_sign_pub)
        );
    }

    /// Custody's fresh keys with another Astation than the one this
    /// device's keys were verified and escrowed with: the home moves to it
    /// (the old one's verification of the retired keys is forgotten), where
    /// fresh keys without custody never verify under another home.
    #[test]
    fn custody_keys_move_the_home_to_the_astation_they_pair_with() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        let other = FakeAstation::new();
        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        let (handshake, second) = start_with(&paths, &other, "astation-2", keys, 9, 1);
        complete_verification(
            &paths,
            &agent,
            "astation-2",
            handshake.into_keys(),
            &other.sign(&second.encode()),
            &state(&other, EncryptionMode::Off, None, 2),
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
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        let old = old_key_files(&paths);
        let trust_before = TrustStore::load_from(&paths.trust).unwrap();
        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        let _failing = crate::memory::crypto::fail_writes_to(&paths.trust);
        assert!(
            complete_verification(
                &paths,
                &agent,
                ASTATION_ID,
                handshake.into_keys(),
                &fake.sign(&certificate.encode()),
                &state(&fake, EncryptionMode::Off, None, 4),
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

    /// A device verified, escrowed and unlocked with its old keys, with a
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
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 2),
            &[],
        )
        .unwrap();
        escrow_first(&agent, &fake, &certificate, outcome);
        old.save_to(&paths.device_keys).unwrap();
        assert!(agent.status().unwrap().unlocked);
        (paths, agent, fake, old)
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
            let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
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
                        &state(&fake, EncryptionMode::Off, None, 4),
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
            let (certificate, outcome) =
                verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
            escrow_first(&agent, &fake, &certificate, outcome);
            let old = old_key_files(&paths);
            let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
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
                &state(&fake, EncryptionMode::Off, None, 4),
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
        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 1);
        crate::memory::storage_key::force_kids(&["0a0b0c0d", "1a1b1c1d"]);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 2),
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

    /// The project names remembered for the account `acct` (`h1.` hashes
    /// stay valid under the regranted `K`).
    fn names_of_acct(paths: &CredPaths) -> usize {
        crate::memory::project_names::ProjectNames::load_from(&paths.project_names)
            .unwrap()
            .len("acct")
    }

    /// The re-review's M6: a gated re-pair of the same account keeps the
    /// project names remembered while its earlier pairing verified it,
    /// though every verification goes before the pin (the forgotten
    /// accounts are kept until the new verification is saved, across a
    /// crash too); a re-pair under another account still drops a name
    /// stored before that account was verified.
    #[test]
    fn a_custody_re_pair_of_the_same_account_keeps_its_project_names() {
        for crash in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (paths, agent, fake, _) = old_device_unlocked(dir.path());
            crate::memory::project_names::remember(
                &paths.project_names,
                "acct",
                [(
                    "h1.11112222.aa".to_string(),
                    "github.com/agora/atem".to_string(),
                )],
            )
            .unwrap();
            let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
            let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
            forget_old_keys_before_pin(&paths, &agent).unwrap();
            if crash {
                // A crash right after the pin: the retry is a new ceremony.
                let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
                let (retry, again) = start(&paths, &fake, keys, 9, 3);
                forget_old_keys_before_pin(&paths, &agent).unwrap();
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    retry.into_keys(),
                    &fake.sign(&again.encode()),
                    &state(&fake, EncryptionMode::Off, None, 4),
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
                    &state(&fake, EncryptionMode::Off, None, 4),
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
    /// sealed files on disk, retired ones included (the escrowed kid the
    /// forget before the pin cleared from cred/state.json among them).
    #[test]
    fn a_custody_storage_kid_never_names_a_sealed_file_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, agent, fake, _) = old_device_unlocked(dir.path());
        let old_kid = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap()
            .storage_kid;
        let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
        forget_old_keys_before_pin(&paths, &agent).unwrap();
        assert_eq!(
            TrustStore::load_from(&paths.trust).unwrap().escrowed_kid(),
            None
        );
        crate::memory::storage_key::force_kids(&[&old_kid, "3a3b3c3d"]);
        complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 4),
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
            let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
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
                    &state(&fake, EncryptionMode::Off, None, 4),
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
                let keys = ceremony_keys(&paths, &agent, false, true).unwrap();
                let (handshake, certificate) = start(&paths, &fake, keys, 9, 3);
                forget_old_keys_before_pin(&paths, &agent).unwrap();
                complete_verification(
                    &paths,
                    &agent,
                    ASTATION_ID,
                    handshake.into_keys(),
                    &fake.sign(&certificate.encode()),
                    &state(&fake, EncryptionMode::Off, None, 4),
                    &[],
                )
                .unwrap();
            }
            assert!(retired(&paths.dir, "device_keys").is_empty(), "{at}: wiped");
        }
    }

    #[test]
    fn without_a_recorded_revocation_a_locked_agent_still_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        escrow_first(&agent, &fake, &certificate, outcome);
        let rebooted = test_agent(&paths);
        assert_eq!(
            set_aside_revoked_keys(&paths, Some(&rebooted)).unwrap(),
            None
        );
        let error = error_of(device_keys_for_verification(&paths, &rebooted));
        assert!(error.contains("atem cred unlock"), "{error}");
        // Revoked by an Astation that isn't the home: nothing moves either.
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked("astation-2", 1_700_000_000);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            set_aside_revoked_keys(&paths, Some(&rebooted)).unwrap(),
            None
        );
        // An unlocked agent verifies with the keys it holds, as before.
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked(ASTATION_ID, 1_700_000_000);
            Ok(())
        })
        .unwrap();
        assert_eq!(set_aside_revoked_keys(&paths, Some(&agent)).unwrap(), None);
        assert!(matches!(
            device_keys_for_verification(&paths, &agent).unwrap(),
            VerificationKeys::Sealed(_)
        ));
        assert!(paths.device_keys_sealed.exists());
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
    }

    #[test]
    fn a_second_astation_does_not_move_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, _) = verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        let sealed_before = std::fs::read(&paths.device_keys_sealed).unwrap();

        let other = FakeAstation::new();
        let handshake = Handshake::start(device_keys_for_verification(&paths, &agent).unwrap());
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
        let outcome = complete_verification(
            &paths,
            &agent,
            "astation-2",
            handshake.into_keys(),
            &other.sign(&second.encode()),
            &state(&other, EncryptionMode::Off, None, 2),
            &[],
        )
        .unwrap();
        assert!(
            outcome.escrow.is_none(),
            "only the home holds the storage key"
        );
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert_eq!(trust.home(), Some(ASTATION_ID));
        assert!(trust.verified("astation-2").is_some());
        assert_eq!(
            second.device_pub, certificate.device_pub,
            "one device key for both"
        );
        assert_eq!(
            std::fs::read(&paths.device_keys_sealed).unwrap(),
            sealed_before,
            "the sealed keys are not re-sealed"
        );
    }

    #[test]
    fn a_second_astation_naming_a_verified_account_purges_nothing_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        // Names of "acct", which astation-1 (verified) names.
        crate::memory::project_names::remember(
            &paths.project_names,
            "acct",
            [("h1.0123abcd.aa".to_string(), "p".to_string())],
        )
        .unwrap();

        let other = FakeAstation::new();
        let handshake = Handshake::start(device_keys_for_verification(&paths, &agent).unwrap());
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
            &state(&other, EncryptionMode::Off, None, 2),
            &[],
        )
        .unwrap();
        assert_eq!(
            crate::memory::project_names::ProjectNames::load_from(&paths.project_names)
                .unwrap()
                .len("acct"),
            1,
            "astation-1 still names it"
        );
    }

    #[test]
    fn fresh_keys_never_verify_under_another_home() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        // The key files were deleted, but this device's home is another Astation.
        let mut trust = TrustStore::default();
        trust.set_home("astation-0");
        trust.save_to(&paths.trust).unwrap();
        let (paths, result) = first_verification(dir.path(), 1, |fake, _| {
            (state(fake, EncryptionMode::Off, None, 2), vec![])
        });
        let error = error_of(result);
        assert!(error.contains("astation-0"), "{error}");
        assert_nothing_written(&paths);
    }

    #[test]
    fn grants_wait_while_the_agent_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) =
            verified_device(&paths, &agent, &fake, EncryptionMode::On, Some("0123abcd"));
        escrow_first(&agent, &fake, &certificate, outcome);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "0123abcd",
            [42; 32],
        );
        let locked = test_agent(&paths);
        assert!(matches!(
            apply_grant(&paths, &locked, ASTATION_ID, Some(&grant)).unwrap(),
            Applied::Locked
        ));
        assert!(key_needed(&paths, &locked, ASTATION_ID).unwrap());
        assert!(matches!(
            apply_grant(&paths, &agent, ASTATION_ID, Some(&grant)).unwrap(),
            Applied::KeyInstalled(_)
        ));
        assert!(!key_needed(&paths, &agent, ASTATION_ID).unwrap());
        assert!(holds_k(&agent, ASTATION_ID));
    }

    /// Answers `Status` from one agent and everything else from another
    /// (e.g. a lock between the two calls), or fails `BeginRotation`.
    struct Scripted {
        status: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        rest: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        fail_rotation: bool,
    }

    impl CredAgentApi for Scripted {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            use crate::memory::cred_agent::Request;
            match request {
                Request::Status => self.status.call(request),
                Request::BeginRotation { .. } if self.fail_rotation => {
                    bail!("Astation's encryption key is unusable")
                }
                _ => self.rest.call(request),
            }
        }
    }

    /// Forwards to `agent`, failing `InstallGrant` and/or `HeldKid` with a
    /// non-lock error (a socket or protocol failure).
    struct FailingAfterWrite {
        agent: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        fail_install: bool,
        fail_held_kid: bool,
    }

    impl CredAgentApi for FailingAfterWrite {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            use crate::memory::cred_agent::Request;
            match request {
                Request::InstallGrant { .. } if self.fail_install => {
                    bail!("the cred agent closed the connection")
                }
                Request::HeldKid { .. } if self.fail_held_kid => {
                    bail!("the cred agent sent an unreadable reply")
                }
                _ => self.agent.call(request),
            }
        }
    }

    /// A first verification (state on, kid 0123abcd, its grant) through
    /// `agent`.
    fn verify_on_with_grant(
        paths: &CredPaths,
        agent: &dyn CredAgentApi,
    ) -> Result<VerificationOutcome> {
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(paths, &fake, DeviceKeys::generate(), 7, 1);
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

    #[test]
    fn a_failed_install_after_a_saved_verification_is_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = FailingAfterWrite {
            agent: test_agent(&paths),
            fail_install: true,
            fail_held_kid: false,
        };
        let outcome = verify_on_with_grant(&paths, &agent).expect("the verification is saved");
        let warning = outcome.warning.expect("a warning");
        assert!(
            warning.contains("couldn't be stored in the cred agent"),
            "{warning}"
        );
        assert!(outcome.key_needed, "K is asked for again");
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
        assert!(!holds_k(&agent.agent, ASTATION_ID));
    }

    #[test]
    fn an_agent_error_after_a_saved_verification_means_k_is_needed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = FailingAfterWrite {
            agent: test_agent(&paths),
            fail_install: false,
            fail_held_kid: true,
        };
        let outcome = verify_on_with_grant(&paths, &agent).expect("the verification is saved");
        assert!(outcome.key_needed, "an unknown answer counts as K missing");
        let warning = outcome.warning.expect("a warning");
        assert!(warning.contains("unreadable reply"), "{warning}");
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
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
                &state(&fake, EncryptionMode::Off, None, 2),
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
        assert!(matches!(
            device_keys_for_verification(&paths, &agent).unwrap(),
            VerificationKeys::Fresh(_)
        ));
    }

    #[test]
    fn any_sealed_file_means_this_device_has_keys() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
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
        }
        let agent = test_agent(&paths);
        let error = error_of(device_keys_for_verification(&paths, &agent));
        assert!(error.contains("atem cred unlock"), "{error}");

        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        let error = error_of(complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::Off, None, 2),
            &[],
        ));
        assert!(error.contains("already has keys"), "{error}");
        assert!(!agent.status().unwrap().unlocked);
        assert!(!paths.device_keys_sealed.exists() && !paths.unlock_auth_key.exists());
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_none()
        );
    }

    #[test]
    fn a_failed_escrow_preparation_still_verifies_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let agent = Scripted {
            status: test_agent(&paths),
            rest: test_agent(&paths),
            fail_rotation: true,
        };
        let fake = FakeAstation::new();
        let (handshake, certificate) = start(&paths, &fake, DeviceKeys::generate(), 7, 1);
        let outcome = complete_verification(
            &paths,
            &agent,
            ASTATION_ID,
            handshake.into_keys(),
            &fake.sign(&certificate.encode()),
            &state(&fake, EncryptionMode::On, Some("0123abcd"), 2),
            &[],
        )
        .unwrap();
        assert!(outcome.escrow.is_none());
        let warning = outcome.warning.expect("a warning about the escrow");
        assert!(warning.contains("atem cred unlock"), "{warning}");
        assert!(outcome.key_needed, "K is still asked for");
        assert!(
            TrustStore::load_from(&paths.trust)
                .unwrap()
                .verified(ASTATION_ID)
                .is_some()
        );
    }

    #[test]
    fn a_lock_between_status_and_open_is_reported_as_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let unlocked = test_agent(&paths);
        let fake = FakeAstation::new();
        let (certificate, outcome) = verified_device(
            &paths,
            &unlocked,
            &fake,
            EncryptionMode::On,
            Some("0123abcd"),
        );
        escrow_first(&unlocked, &fake, &certificate, outcome);
        let grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "0123abcd",
            [42; 32],
        );
        let raced = Scripted {
            status: unlocked,
            rest: test_agent(&paths),
            fail_rotation: false,
        };
        assert!(matches!(
            apply_grant(&paths, &raced, ASTATION_ID, Some(&grant)).unwrap(),
            Applied::Locked
        ));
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
    /// process changes cred/state.json (here: records an abandoned kid).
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
                TrustStore::update(&self.paths.trust, |store| {
                    store.record_abandoned("5a5b5c5d");
                    Ok(())
                })?;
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
        verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);
        let trust = TrustStore::load_from(&paths.trust).unwrap();
        assert!(trust.verified(ASTATION_ID).is_some());
        assert_eq!(trust.home(), Some(ASTATION_ID));
        assert!(trust.was_abandoned("5a5b5c5d"), "the other change survives");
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
                &state(&fake, EncryptionMode::Off, None, 2),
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

    /// Forwards to `agent`; right after it first opens a grant, another
    /// atem process (the TUI's Astation link) applies `newer`, a later
    /// signed account state, as `apply_account_state` does.
    struct NewerStateMeanwhile {
        agent: std::sync::Mutex<crate::memory::cred_agent::CredAgent>,
        paths: CredPaths,
        newer: std::sync::Mutex<Option<SignedWire>>,
    }

    impl CredAgentApi for NewerStateMeanwhile {
        fn call(
            &self,
            request: crate::memory::cred_agent::Request,
        ) -> Result<crate::memory::cred_agent::Reply> {
            let open = matches!(
                request,
                crate::memory::cred_agent::Request::CheckGrant { .. }
            );
            let reply = self.agent.call(request)?;
            if open && let Some(newer) = self.newer.lock().unwrap().take() {
                assert!(matches!(
                    apply_account_state(&self.paths, ASTATION_ID, Some(&newer))?,
                    Applied::ModeChanged(_)
                ));
            }
            Ok(reply)
        }
    }

    #[test]
    fn a_newer_state_applied_during_re_verification_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let fake = FakeAstation::new();
        let agent = NewerStateMeanwhile {
            agent: test_agent(&paths),
            paths: paths.clone(),
            newer: std::sync::Mutex::new(Some(state(
                &fake,
                EncryptionMode::On,
                Some("89abcdef"),
                5,
            ))),
        };
        verified_device(&paths, &agent, &fake, EncryptionMode::Off, None);

        // Re-verification with state epoch 4 (kid 0123abcd) and its grant;
        // while it runs, Astation's epoch-5 state (a rotated K) arrives.
        let keys = device_keys_for_verification(&paths, &agent).unwrap();
        let (handshake, certificate) = start(&paths, &fake, keys, 8, 3);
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
            &state(&fake, EncryptionMode::On, Some("0123abcd"), 4),
            &[grant],
        )
        .expect("a newer state applied meanwhile doesn't fail the verification");

        let trust = TrustStore::load_from(&paths.trust).unwrap();
        let entry = trust.verified(ASTATION_ID).unwrap();
        assert_eq!(
            (entry.epoch_floor, entry.account_epoch),
            (5, 5),
            "the new certificate is recorded (the floor rises to the newer state) and that state kept"
        );
        assert!(outcome.key_needed, "K for the newer kid is still to come");
        // The signed state names the newer kid: its grant installs.
        let newer_grant = seal_k_grant(
            &fake,
            "acct",
            "dev-1",
            certificate.device_pub,
            "89abcdef",
            [43; 32],
        );
        assert!(matches!(
            apply_grant(&paths, &agent, ASTATION_ID, Some(&newer_grant)).unwrap(),
            Applied::KeyInstalled(_)
        ));
        let mode = account_mode(&paths.trust, ASTATION_ID).unwrap();
        assert_eq!(mode.mode, EncryptionMode::On);
        assert_eq!(
            mode.kid.as_deref(),
            Some("89abcdef"),
            "the older state isn't re-applied"
        );
        assert_eq!(
            agent.held_kid(ASTATION_ID).unwrap().as_deref(),
            Some("89abcdef")
        );
    }
}
