//! Test stand-in for Astation's and the custodians' side of a host's keys
//! (unlock custody, e2e-encryption.md "Unlock custody (#234)"): the pins a
//! verification leaves, a device list whose genesis manager (Astation's
//! P-256 key, `dev-mac`) is the host's custodian, the storage keys it
//! holds and the `atem-unlock-grant-v2` it releases them with. v1's unlock
//! through the home Astation and its storage-key escrow are retired at the
//! cutover (owner decision 2026-12-16).
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::memory::account_keys::AccountKeys;
use crate::memory::cred_agent::{CredAgent, CredAgentApi, build_unlock_request, test_agent};
use crate::memory::crypto::EncryptionMode;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey};
use crate::memory::grant::{GrantWire, hpke_seal, seal_k_grant};
use crate::memory::statements::{
    AccountState, DeviceVerified, FakeAstation, SignedWire, UnlockRequest, sealed_hash,
    unlock_info, unlock_request_hash, verify_device,
};
use crate::memory::storage_key::{SealedDeviceKeys, UnlockGrantWire, new_storage_key};
use crate::memory::trust::TrustStore;
use crate::memory::verification::AstationKeys;
use crate::paths::CredPaths;

pub(crate) const ASTATION_ID: &str = "astation-1";
pub(crate) const ACCOUNT: &str = "acct";
pub(crate) const DEVICE_ID: &str = "dev-1";

/// Pins `astation` for `keys` in `paths.trust`, as a finished verification
/// does; `home` also makes it the home Astation.
pub(crate) fn pin(paths: &CredPaths, astation: &FakeAstation, keys: &DeviceKeys, home: bool) {
    pin_as(paths, ASTATION_ID, astation, keys, home);
}

/// [`pin`] under another Astation id (same account and device).
pub(crate) fn pin_as(
    paths: &CredPaths,
    astation_id: &str,
    astation: &FakeAstation,
    keys: &DeviceKeys,
    home: bool,
) {
    pin_for_account(paths, astation_id, astation, keys, home, ACCOUNT);
}

/// [`pin_as`] for another data account.
pub(crate) fn pin_for_account(
    paths: &CredPaths,
    astation_id: &str,
    astation: &FakeAstation,
    keys: &DeviceKeys,
    home: bool,
    account: &str,
) {
    pin_device(paths, astation_id, astation, keys, home, account, DEVICE_ID);
}

/// [`pin_for_account`] for another device id (this host's `atem_id`).
pub(crate) fn pin_device(
    paths: &CredPaths,
    astation_id: &str,
    astation: &FakeAstation,
    keys: &DeviceKeys,
    home: bool,
    account: &str,
    device_id: &str,
) {
    let pinned = AstationKeys {
        sign_pub: astation.sign_pub(),
        enc_pub: astation.enc_pub(),
        recovery_sign_pub: [6; 32],
        nonce_s: [7; 32],
        genesis_hash: [9; 32],
    };
    let mut trust = TrustStore::load_from(&paths.trust).unwrap();
    trust.set_pending(
        astation_id,
        device_id,
        keys,
        &pinned,
        "AAAA-BBBB-CCCC",
        &[8; 32],
    );
    let certificate = DeviceVerified {
        account: account.into(),
        sign_gen: 1,
        device_id: device_id.into(),
        device_pub: keys.device_pub(),
        device_sign_pub: keys.device_sign_pub(),
        unlock_auth_pub: keys.unlock_auth_pub(),
        transcript: [8; 32],
        epoch: 1,
    };
    trust
        .confirm(astation_id, &astation.sign(&certificate.encode()))
        .unwrap();
    if home {
        trust.set_home(astation_id);
    }
    trust.save_to(&paths.trust).unwrap();
}

/// The custodian [`custodian_list`] names: the list's genesis manager,
/// whose `auth_key` is the pinned Astation's.
pub(crate) const CUSTODIAN: &str = "dev-mac";

/// A verified device in `dir`, as a pairing since unlock custody's cutover
/// leaves it: home Astation pinned, its custody state started, a device
/// list whose custodian is that Astation ([`custodian_list`]), keys sealed
/// under a storage key with id `kid` that the custodian holds, unlock-auth
/// key on disk.
pub(crate) fn sealed_device(dir: &Path, kid: &str) -> (CredPaths, FakeKeyServer, DeviceKeys) {
    let paths = CredPaths::in_dir(dir);
    let keys = DeviceKeys::generate();
    let astation = FakeAstation::new();
    pin(&paths, &astation, &keys, true);
    start_custody(&paths);
    custodian_list(&paths, &astation);
    let storage_key = new_storage_key();
    SealedDeviceKeys::seal(&keys, DEVICE_ID, kid, &storage_key)
        .unwrap()
        .save_to(&paths.device_keys_sealed)
        .unwrap();
    keys.unlock_auth_key()
        .save_to(&paths.unlock_auth_key)
        .unwrap();
    let server = FakeKeyServer {
        astation,
        unlock_auth_pub: keys.unlock_auth_pub(),
        storage_keys: HashMap::from([(kid.to_string(), *storage_key)]),
    };
    (paths, server, keys)
}

/// The custody state a pairing starts (`custody::start_state`): this
/// device's keys are custody's.
pub(crate) fn start_custody(paths: &CredPaths) {
    TrustStore::update(&paths.trust, |trust| {
        crate::memory::custody::start_state(trust);
        Ok(())
    })
    .unwrap();
}

/// The host's custodian ([`CUSTODIAN`], the pinned Astation's key) and the
/// storage keys it holds for this device, by kid.
pub(crate) struct FakeKeyServer {
    pub astation: FakeAstation,
    pub unlock_auth_pub: [u8; 32],
    /// Storage keys the custodian holds for this device, by storage_kid.
    pub storage_keys: HashMap<String, [u8; 32]>,
}

impl FakeKeyServer {
    /// The custodian, holding every storage key here.
    pub fn custodian(&self) -> FakeCustodian {
        let mut custodian =
            FakeCustodian::new(CUSTODIAN, self.astation.clone(), self.unlock_auth_pub);
        custodian.keys = self.storage_keys.clone().into_iter().collect();
        custodian
    }

    /// "The owner approved": the custodian releases the storage key the
    /// request names, as an `atem-unlock-grant-v2`.
    pub fn grant_unlock(&self, request: &SignedWire) -> Result<UnlockGrantWire> {
        let bytes = STANDARD.decode(&request.statement)?;
        let kid = UnlockRequest::parse(&bytes)?.storage_kid;
        let key = self
            .storage_keys
            .get(&kid)
            .ok_or_else(|| anyhow!("the custodian holds no storage key {kid}"))?;
        Ok(self.custodian().grant(request, &kid, key))
    }
}

/// A custodian's side of an unlock (unlock custody, #234; plan row 10): a
/// P-256 manager of the host's device list, named by its device-list id,
/// whose `auth_key` is `signer`'s. It answers an `unlockRequest` that
/// carries `unlock_id` as a custodian does, v2 only (Astation's answer on
/// #234 7777373284, items 1 and 9): the grant for the kid the request names
/// when it holds that key, else `storage_kid_not_current` naming the copy it
/// holds (`held`), or `no_custody`. The request is read with the shared
/// core's one strict reader and checked with the unlock-auth key the host
/// pinned (`unlock_auth_pub`). Grants are built directly (the statement, the
/// seal to the request's `e_pub`, the signature), so a test can make any
/// field wrong ([`FakeCustodian::grant_edited`]); the core's own custodian
/// path (`check_request`, `UnlockGrantRequest`) runs in custody_grant_tests.
pub(crate) struct FakeCustodian {
    pub device_id: String,
    pub signer: FakeAstation,
    pub unlock_auth_pub: [u8; 32],
    /// The storage keys it holds, by kid.
    pub keys: std::collections::BTreeMap<String, [u8; 32]>,
    /// Its newest copy's kid and epoch.
    pub held: Option<(String, u64)>,
}

/// What a [`FakeCustodian`] answers.
pub(crate) enum CustodianAnswer {
    Grant(UnlockGrantWire),
    Denied {
        code: String,
        reason: String,
        held: Option<serde_json::Value>,
    },
}

impl CustodianAnswer {
    /// The answer on the Astation link.
    pub fn message(self) -> crate::websocket_client::AstationMessage {
        use crate::websocket_client::AstationMessage;
        match self {
            CustodianAnswer::Grant(grant) => AstationMessage::UnlockGrant {
                grant: grant.grant,
                encapped_key: grant.encapped_key,
                ciphertext: grant.ciphertext,
            },
            CustodianAnswer::Denied { code, reason, held } => AstationMessage::UnlockDenied {
                reason,
                revoked: false,
                code: Some(code.into()),
                held,
                unlock_id: None,
            },
        }
    }
}

impl FakeCustodian {
    pub fn new(device_id: &str, signer: FakeAstation, unlock_auth_pub: [u8; 32]) -> Self {
        Self {
            device_id: device_id.into(),
            signer,
            unlock_auth_pub,
            keys: Default::default(),
            held: None,
        }
    }

    /// It holds `key` under `kid`, from a copy of epoch `epoch`, its newest.
    pub fn holding(mut self, kid: &str, key: [u8; 32], epoch: u64) -> Self {
        self.keys.insert(kid.into(), key);
        self.held = Some((kid.into(), epoch));
        self
    }

    /// The request, read and checked as a custodian does: the core's strict
    /// reader, the unlock-auth signature.
    fn read(&self, request: &SignedWire) -> Result<(UnlockRequest, Vec<u8>)> {
        verify_device(&self.unlock_auth_pub, request).context("unlock-auth signature")?;
        let statement = STANDARD.decode(&request.statement)?;
        Ok((UnlockRequest::parse(&statement)?, statement))
    }

    /// The `atem-unlock-grant-v2` releasing `key` under `kid` for `request`.
    pub fn grant(&self, request: &SignedWire, kid: &str, key: &[u8; 32]) -> UnlockGrantWire {
        self.grant_edited(request, kid, key, |_| {})
    }

    /// [`grant`](Self::grant), its statement changed by `edit` after the
    /// seal and before the signature (a forgery the signer signed).
    pub fn grant_edited(
        &self,
        request: &SignedWire,
        kid: &str,
        key: &[u8; 32],
        edit: impl FnOnce(&mut atem_client::custody::unlock::UnlockGrantV2),
    ) -> UnlockGrantWire {
        self.build(request, kid, key, None, edit)
    }

    /// A grant whose seal holds `plain` (any length), sealed to `seal_to`
    /// instead of the request's `e_pub` when given: a seal `E` doesn't open,
    /// or a plaintext that isn't a key, under a valid signature.
    pub fn grant_sealed(
        &self,
        request: &SignedWire,
        kid: &str,
        plain: &[u8],
        seal_to: Option<[u8; 32]>,
    ) -> UnlockGrantWire {
        self.build(request, kid, plain, seal_to, |_| {})
    }

    fn build(
        &self,
        request: &SignedWire,
        kid: &str,
        plain: &[u8],
        seal_to: Option<[u8; 32]>,
        edit: impl FnOnce(&mut atem_client::custody::unlock::UnlockGrantV2),
    ) -> UnlockGrantWire {
        use atem_client::custody::unlock::UnlockGrantV2;
        let (parsed, statement) = self.read(request).expect("the host's request");
        let request_hash = unlock_request_hash(&statement);
        let (encapped, ciphertext) = hpke_seal(
            &seal_to.unwrap_or(parsed.e_pub),
            &unlock_info(&parsed.account, &parsed.device_id, kid, &request_hash.0),
            plain,
        )
        .unwrap();
        let mut grant = UnlockGrantV2 {
            account: parsed.account.clone(),
            signer: self.device_id.clone(),
            device_id: parsed.device_id.clone(),
            storage_kid: kid.into(),
            request_hash,
            sealed_hash: atem_client::encoding::Hash32(sealed_hash(&encapped, &ciphertext)),
        };
        edit(&mut grant);
        UnlockGrantWire {
            grant: self.signer.sign(&grant.encode()),
            encapped_key: STANDARD.encode(encapped),
            ciphertext: STANDARD.encode(ciphertext),
        }
    }

    /// Its answer to `request`, as a custodian's checks 3 and 5 give it,
    /// with no prompt: the grant of the kid named, if it holds that key.
    pub fn answer(&self, request: &SignedWire) -> CustodianAnswer {
        let (parsed, _) = match self.read(request) {
            Ok(read) => read,
            Err(error) => {
                return CustodianAnswer::Denied {
                    code: "bad_request".into(),
                    reason: format!("{error:#}"),
                    held: None,
                };
            }
        };
        if let Some(key) = self.keys.get(&parsed.storage_kid) {
            return CustodianAnswer::Grant(self.grant(request, &parsed.storage_kid, key));
        }
        match &self.held {
            Some((kid, epoch)) => CustodianAnswer::Denied {
                code: "storage_kid_not_current".into(),
                reason: format!("the copy held is {kid}"),
                held: Some(serde_json::json!({"storage_kid": kid, "epoch": epoch})),
            },
            None => CustodianAnswer::Denied {
                code: "no_custody".into(),
                reason: "no copy for this host".into(),
                held: None,
            },
        }
    }
}

/// Writes `list` as the committed device list of `paths`' profile
/// (`pairing/membership.json` as a pin writes it, this host `host_id` at its
/// generation there): what the cred agent judges grants by.
pub(crate) fn commit_list(
    paths: &CredPaths,
    list: &atem_client::membership::Membership,
    host_id: &str,
) {
    use std::os::unix::fs::PermissionsExt;
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let mut state = list.to_stored();
    state["v"] = serde_json::json!(1);
    let generation = list.host(host_id).map_or(1, |h| h.host_trust_gen);
    state["host"] = serde_json::json!({"host_id": host_id, "host_trust_gen": generation});
    let dir = pairing.membership.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&pairing.membership, state.to_string()).unwrap();
    std::fs::set_permissions(&pairing.membership, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A device list (account [`ACCOUNT`]) whose genesis manager, `dev-mac`
/// (control, manage and view, P-256), has `astation`'s key, so the Astation
/// pinned as `astation` is a custodian; this host ([`DEVICE_ID`]) added at
/// generation 1. Committed in `paths`' profile.
pub(crate) fn custodian_list(
    paths: &CredPaths,
    astation: &FakeAstation,
) -> crate::session_protocol::membership::r9log::TestLog {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    let mut log = TestLog::genesis(ACCOUNT, &astation.sign_secret_bytes());
    log.add_host(DEVICE_ID, 1, &secret("fake host"));
    commit_list(paths, &log.log, DEVICE_ID);
    log
}

/// What `atem cred unlock` does with `agent`, against `server`'s custodian
/// (unlock custody): a request for the newest sealed file's kid, the
/// custodian's grant, the agent's finish. Gives the kid released.
pub(crate) fn unlock_with(
    agent: &dyn CredAgentApi,
    server: &FakeKeyServer,
    paths: &CredPaths,
) -> Result<String> {
    let (challenge, _) = agent.custody_unlock_begin(None)?;
    let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?
        .ok_or_else(|| anyhow!("unlock_auth_key is missing"))?;
    let request = build_unlock_request(&challenge, "boot-1", 1_760_000_000, &unlock_auth);
    let grant = server.grant_unlock(&request)?;
    Ok(agent
        .custody_unlock_finish(&request.statement, &grant)?
        .storage_kid)
}

/// Signs `mode`/`kid` at `epoch` as `astation` and accepts it into
/// `paths.trust`, as `apply_account_state` does.
pub(crate) fn set_state(
    paths: &CredPaths,
    astation: &FakeAstation,
    mode: EncryptionMode,
    kid: Option<&str>,
    epoch: u64,
) {
    set_state_as(paths, ASTATION_ID, astation, mode, kid, epoch);
}

/// [`set_state`] for the Astation pinned as `astation_id`.
pub(crate) fn set_state_as(
    paths: &CredPaths,
    astation_id: &str,
    astation: &FakeAstation,
    mode: EncryptionMode,
    kid: Option<&str>,
    epoch: u64,
) {
    let signed = astation.sign(
        &AccountState {
            account: ACCOUNT.into(),
            sign_gen: 1,
            mode,
            kid: kid.map(str::to_string),
            epoch,
        }
        .encode(),
    );
    TrustStore::update(&paths.trust, |trust| {
        trust.accept_account_state(astation_id, &signed)?;
        Ok(())
    })
    .unwrap();
}

/// The account keys in `path`, opened directly with the storage key
/// `server` holds for it (not through an agent).
pub(crate) fn sealed_account_keys(
    server: &FakeKeyServer,
    paths: &CredPaths,
    path: &Path,
) -> AccountKeys {
    let sealed = SealedDeviceKeys::load_from(path).unwrap().unwrap();
    let storage_key = server
        .storage_keys
        .get(&sealed.storage_kid)
        .copied()
        .expect("the custodian holds the storage key of the sealed file");
    let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)
        .unwrap()
        .unwrap();
    sealed
        .open_with_accounts(&storage_key, unlock_auth)
        .unwrap()
        .1
}

/// A verified device with its home Astation, unlocked through the
/// in-process agent (shared, so contexts and clients can hold it).
pub(crate) struct UnlockedDevice {
    pub paths: CredPaths,
    pub server: FakeKeyServer,
    pub keys: DeviceKeys,
    pub agent: Arc<Mutex<CredAgent>>,
    epoch: u64,
}

impl UnlockedDevice {
    pub(crate) fn new(dir: &Path) -> Self {
        let (paths, server, keys) = sealed_device(dir, "0a1b2c3d");
        let agent = Arc::new(test_agent(&paths));
        unlock_with(agent.as_ref(), &server, &paths).unwrap();
        Self {
            paths,
            server,
            keys,
            agent,
            epoch: 1,
        }
    }

    /// Signs and applies the next account state.
    pub(crate) fn state(&mut self, mode: EncryptionMode, kid: Option<&str>) {
        self.epoch += 1;
        set_state(&self.paths, &self.server.astation, mode, kid, self.epoch);
    }

    /// A signed `K` grant for this device.
    pub(crate) fn grant(&self, kid: &str, key: [u8; 32]) -> GrantWire {
        seal_k_grant(
            &self.server.astation,
            ACCOUNT,
            DEVICE_ID,
            self.keys.device_pub(),
            kid,
            key,
        )
    }

    /// A new state with `kid`, and its grant installed by the agent.
    pub(crate) fn set_key(&mut self, mode: EncryptionMode, kid: &str, key: [u8; 32]) {
        self.state(mode, Some(kid));
        self.agent
            .install_grant(ASTATION_ID, &self.grant(kid, key))
            .unwrap();
    }

    /// The account keys in the current sealed file, opened directly.
    pub(crate) fn sealed_accounts(&self) -> AccountKeys {
        sealed_account_keys(&self.server, &self.paths, &self.paths.device_keys_sealed)
    }
}
