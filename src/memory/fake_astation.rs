//! Test stand-in for Astation's and the custodians' side of a host's keys
//! (unlock custody, e2e-encryption.md "Unlock custody (#234)"): the pins a
//! verification leaves, a device list whose genesis manager (Astation's
//! P-256 key, `dev-mac`) is the host's custodian, the storage keys it
//! holds and the `atem-unlock-grant-v2` it releases them with.
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::memory::account_keys::AccountKeys;
use crate::memory::cred_agent::{CredAgent, CredAgentApi, build_unlock_request, test_agent};
use crate::memory::crypto::EncryptionMode;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey};
use crate::memory::grant::hpke_seal;
use crate::memory::statements::{
    DeviceVerified, FakeAstation, SignedWire, UnlockRequest, sealed_hash, unlock_info,
    unlock_request_hash, verify_device,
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

/// A verified device in `dir`, as a pairing leaves it once its first
/// custody rotation is done: home Astation pinned, its custody state
/// started, a device list whose custodian is that Astation
/// ([`custodian_list`]), keys sealed under a storage key with id `kid` that
/// the custodian holds, unlock-auth key on disk.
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

// ------------------------------------------------------------ K rotation v2

/// The custodian's view of the account's device list (e2e-encryption.md
/// "K rotation v2 (#234)"): the list committed in `paths`' profile, resumed
/// with `astation`'s key as its Mac ([`CUSTODIAN`]), so it can write on
/// (a `k_backup`) and sign v2 states and grants as a manager does.
pub(crate) fn manager_log(
    paths: &CredPaths,
    astation: &FakeAstation,
) -> crate::session_protocol::membership::r9log::TestLog {
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let (list, _) = crate::session_protocol::membership::committed_head(&pairing)
        .unwrap_or_else(|refused| panic!("a committed list: {}", refused.text));
    crate::session_protocol::membership::r9log::TestLog::resume(
        &list,
        &astation.sign_secret_bytes(),
    )
}

/// Commits a `k_backup` whose current kid (`kids[0]`) is `kid`, the kids
/// listed before it after it (at most 8 in all), unless `kid` is current
/// already: the manager's list, committed.
pub(crate) fn make_current(
    paths: &CredPaths,
    astation: &FakeAstation,
    kid: &str,
) -> crate::session_protocol::membership::r9log::TestLog {
    use atem_client::account_key::{current_kid, listed_kids};
    let mut log = manager_log(paths, astation);
    if current_kid(&log.log) != Some(kid) {
        let mut kids = vec![kid.to_string()];
        kids.extend(listed_kids(&log.log).iter().filter(|k| *k != kid).cloned());
        kids.truncate(8);
        log.k_backup(&kids.iter().map(String::as_str).collect::<Vec<_>>());
        commit_list(paths, &log.log, DEVICE_ID);
    }
    log
}

/// Commits a `k_backup` that lists `kid` (after the kids listed, or as the
/// first one when none is), unless it is listed already.
pub(crate) fn make_listed(
    paths: &CredPaths,
    astation: &FakeAstation,
    kid: &str,
) -> crate::session_protocol::membership::r9log::TestLog {
    use atem_client::account_key::listed_kids;
    let mut log = manager_log(paths, astation);
    if !listed_kids(&log.log).iter().any(|k| k == kid) {
        let mut kids: Vec<String> = listed_kids(&log.log).to_vec();
        kids.push(kid.to_string());
        if kids.len() > 8 {
            kids.remove(kids.len() - 2);
        }
        log.k_backup(&kids.iter().map(String::as_str).collect::<Vec<_>>());
        commit_list(paths, &log.log, DEVICE_ID);
    }
    log
}

/// A v2 `atem-account-state-v2` of `kid` (made the current kid first) with
/// `mode`, signed by the custodian with the shared core's builder.
pub(crate) fn signed_state(
    paths: &CredPaths,
    astation: &FakeAstation,
    mode: atem_client::account_key::KeyMode,
    kid: &str,
) -> atem_client::account_key::SignedStatement {
    use atem_client::account_key::{KeySigned, key_state_request, sign_key_statement};
    let log = make_current(paths, astation, kid);
    let request = key_state_request(&log.log, CUSTODIAN, mode, kid).expect("a state request");
    match sign_key_statement(
        &log.keys,
        &crate::session_protocol::membership::r9log::auth(CUSTODIAN),
        &request,
    )
    .expect("signed")
    {
        KeySigned::State(signed) => signed,
        KeySigned::Grant(_) => unreachable!("a state request"),
    }
}

/// A v2 `atem-grant-v2` of `key` under `kid` (listed first) to this host
/// ([`DEVICE_ID`], its pinned `device_pub`), signed by the custodian.
pub(crate) fn signed_grant(
    paths: &CredPaths,
    astation: &FakeAstation,
    device_pub: [u8; 32],
    kid: &str,
    key: [u8; 32],
) -> atem_client::account_key::KGrantWire {
    use atem_client::account_key::{
        HostKeyIdentity, KeySigned, key_grant_request, sign_key_statement,
    };
    let log = make_listed(paths, astation, kid);
    let host = HostKeyIdentity {
        account_id: log.log.account_id().to_owned(),
        device_id: DEVICE_ID.into(),
        device_pub,
    };
    let request =
        key_grant_request(&log.log, CUSTODIAN, &host, kid, &key).expect("a grant request");
    match sign_key_statement(
        &log.keys,
        &crate::session_protocol::membership::r9log::auth(CUSTODIAN),
        &request,
    )
    .expect("signed")
    {
        KeySigned::Grant(grant) => grant,
        KeySigned::State(_) => unreachable!("a grant request"),
    }
}

/// A v2 state `fake` signs as the list's genesis manager ([`CUSTODIAN`]) of
/// account [`ACCOUNT`], as its wire JSON, built with no builder's checks
/// (the host judges it at its committed list: one whose kid isn't listed
/// there is kept pending).
pub(crate) fn state_by(
    fake: &FakeAstation,
    mode: atem_client::account_key::KeyMode,
    kid: &str,
) -> serde_json::Value {
    state_as(fake, ACCOUNT, mode, kid)
}

/// [`state_by`] for `account`.
pub(crate) fn state_as(
    fake: &FakeAstation,
    account: &str,
    mode: atem_client::account_key::KeyMode,
    kid: &str,
) -> serde_json::Value {
    let state = atem_client::account_key::AccountStateV2 {
        account: account.into(),
        signer: CUSTODIAN.into(),
        mode,
        kid: kid.into(),
    };
    serde_json::to_value(fake.sign(&state.encode())).unwrap()
}

/// A v2 grant of `key` under `kid` to this host ([`DEVICE_ID`],
/// `device_pub`) `fake` signs as [`CUSTODIAN`], as its wire JSON, built with
/// no builder's checks.
pub(crate) fn grant_by(
    fake: &FakeAstation,
    device_pub: [u8; 32],
    kid: &str,
    key: [u8; 32],
) -> serde_json::Value {
    grant_as(fake, ACCOUNT, DEVICE_ID, device_pub, kid, key)
}

/// [`grant_by`] for `account`'s host `device_id`.
pub(crate) fn grant_as(
    fake: &FakeAstation,
    account: &str,
    device_id: &str,
    device_pub: [u8; 32],
    kid: &str,
    key: [u8; 32],
) -> serde_json::Value {
    use atem_client::account_key::{KGrantV2, KGrantWire, k_grant_info};
    let info = k_grant_info(account, device_id, &device_pub, kid);
    let (encapped_key, ciphertext) = hpke_seal(&device_pub, &info, &key).unwrap();
    let sealed = KGrantWire {
        statement: Vec::new(),
        signature: Vec::new(),
        encapped_key: encapped_key.clone(),
        ciphertext: ciphertext.clone(),
    };
    let grant = KGrantV2 {
        account: account.into(),
        signer: CUSTODIAN.into(),
        device_id: device_id.into(),
        device_pub,
        kid: kid.into(),
        sealed_hash: sealed.sealed_hash(),
    };
    serde_json::json!({
        "grant": serde_json::to_value(fake.sign(&grant.encode())).unwrap(),
        "encapped_key": STANDARD.encode(encapped_key),
        "ciphertext": STANDARD.encode(ciphertext),
    })
}

/// What `atem cred unlock` does with `agent`, against `server`'s custodian
/// (unlock custody): a request for the newest sealed file's kid, the
/// custodian's grant, the agent's finish. Gives the kid released.
pub(crate) fn unlock_with(
    agent: &dyn CredAgentApi,
    server: &FakeKeyServer,
    paths: &CredPaths,
) -> Result<String> {
    let (challenge, _) = agent.custody_unlock_begin(None, None)?;
    let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?
        .ok_or_else(|| anyhow!("unlock_auth_key is missing"))?;
    let request = build_unlock_request(&challenge, "boot-1", 1_760_000_000, &unlock_auth);
    let grant = server.grant_unlock(&request)?;
    Ok(agent
        .custody_unlock_finish(&request.statement, &grant)?
        .storage_kid)
}

/// The v2 key mode of a test's `mode`.
pub(crate) fn key_mode(mode: EncryptionMode) -> atem_client::account_key::KeyMode {
    use atem_client::account_key::KeyMode;
    match mode {
        EncryptionMode::Enabling => KeyMode::Enabling,
        EncryptionMode::On => KeyMode::On,
    }
}

/// Makes `kid` the current kid (a `k_backup`) and applies `astation`'s
/// (the custodian's) v2 state of it with `mode` to the host's key book in
/// `paths.trust` (`write_book_state`: book only, no agent). `_epoch` is
/// v1's, kept so callers read as before.
pub(crate) fn set_state(
    paths: &CredPaths,
    astation: &FakeAstation,
    mode: EncryptionMode,
    kid: Option<&str>,
    _epoch: u64,
) {
    let kid = kid.expect("a v2 state names its kid");
    let signed = signed_state(paths, astation, key_mode(mode), kid);
    write_book_state(paths, &signed);
}

/// Applies `signed` to the host's key book in `paths.trust` at the committed
/// head; it must apply (or repeat). **Book only** (review 1 of PR B, M6):
/// it writes the book directly, bypassing the cred agent, so an `on` it
/// applies retires kids the floor (`cred/retired_kids.json`) doesn't hold
/// yet (the agent raises the floor at its next request) and wipes no `K`;
/// tests of that order put the state through the agent (`UnlockedDevice::state`).
pub(crate) fn write_book_state(
    paths: &CredPaths,
    signed: &atem_client::account_key::SignedStatement,
) {
    use atem_client::account_key::{KeyBook, Outcome};
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let (list, _) = crate::session_protocol::membership::committed_head(&pairing)
        .unwrap_or_else(|refused| panic!("a committed list: {}", refused.text));
    TrustStore::update(&paths.trust, |trust| {
        let mut book = trust
            .keys()
            .and_then(KeyBook::from_json)
            .filter(|book| book.account() == list.account_id())
            .unwrap_or_else(|| KeyBook::new(list.account_id()));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let outcome = book.offer_state(&list, signed, now);
        assert!(
            matches!(outcome, Outcome::Applied | Outcome::Duplicate),
            "{outcome:?}"
        );
        trust.set_keys(book.to_json());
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
        }
    }

    /// The custodian's v2 state of `kid` (made the current kid first) with
    /// `mode`, put to the agent (`KeyPut`): applied, or a repeat.
    pub(crate) fn state(&mut self, mode: EncryptionMode, kid: Option<&str>) {
        let kid = kid.expect("a v2 state names its kid");
        let signed = signed_state(&self.paths, &self.server.astation, key_mode(mode), kid);
        let done = self.agent.key_put(Some(&signed), &[]).unwrap();
        let outcome = done.state.expect("a state result").outcome;
        assert!(
            matches!(
                outcome,
                atem_client::session::keys::ItemOutcome::Applied
                    | atem_client::session::keys::ItemOutcome::Duplicate
            ),
            "{outcome:?}"
        );
    }

    /// The custodian's v2 grant of `key` under `kid` (listed first) to this
    /// device.
    pub(crate) fn grant(&self, kid: &str, key: [u8; 32]) -> atem_client::account_key::KGrantWire {
        signed_grant(
            &self.paths,
            &self.server.astation,
            self.keys.device_pub(),
            kid,
            key,
        )
    }

    /// A state of `kid` with `mode`, and its grant put to the agent: `kid`
    /// current, its `K` held.
    pub(crate) fn set_key(&mut self, mode: EncryptionMode, kid: &str, key: [u8; 32]) {
        self.state(mode, Some(kid));
        let done = self.agent.key_put(None, &[self.grant(kid, key)]).unwrap();
        let outcome = done.grants[0].outcome;
        assert!(
            matches!(
                outcome,
                atem_client::session::keys::ItemOutcome::Applied
                    | atem_client::session::keys::ItemOutcome::Duplicate
            ),
            "{outcome:?}"
        );
    }

    /// The device in a group that has `repos`, the group's repos document
    /// kept as the runtime keeps it.
    pub(crate) fn group(&self, repos: &[&str]) {
        use crate::session_protocol::membership::r9log::group_id;
        let document =
            atem_client::group_repos::ReposDocument::build(&group_id("Fake-Group"), repos).unwrap();
        let hash = document.repos_hash();
        let mut log = manager_log(&self.paths, &self.server.astation);
        log.set_group_repos("Fake-Group", &[DEVICE_ID], false, Some(hash));
        let kept = crate::runtime::state_dir(self.paths.profile_dir())
            .join(crate::runtime::group_documents::DIR)
            .join(hash.to_hex());
        crate::memory::crypto::write_private(&kept, document.bytes()).unwrap();
        commit_list(&self.paths, &log.log, DEVICE_ID);
    }

    /// No Astation verifies this profile any more: it has no encryption
    /// context, so it syncs nothing.
    pub(crate) fn unverify(&mut self) {
        TrustStore::update(&self.paths.trust, |trust| {
            trust.forget_retired_keys();
            Ok(())
        })
        .unwrap();
    }

    /// The account keys in the current sealed file, opened directly.
    pub(crate) fn sealed_accounts(&self) -> AccountKeys {
        sealed_account_keys(&self.server, &self.paths, &self.paths.device_keys_sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::account_key::{
        HostKeyIdentity, KeyBook, KeyMode, Outcome, check_k_grant, current_kid, listed_kids,
    };

    /// The custodian's v2 items are what a host takes (K rotation v2): a
    /// state of the kid it made current applies at the committed head, a
    /// grant of a listed kid opens with the device key; a newer kid made
    /// current lists the older one after it.
    #[test]
    fn the_custodians_v2_items_are_what_a_host_takes() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        assert_eq!(
            current_kid(&manager_log(&paths, &server.astation).log),
            None
        );
        let state = signed_state(&paths, &server.astation, KeyMode::Enabling, "0123abcd");
        let list = manager_log(&paths, &server.astation).log;
        assert_eq!(current_kid(&list), Some("0123abcd"));
        let mut book = KeyBook::new(ACCOUNT);
        assert_eq!(book.offer_state(&list, &state, 1), Outcome::Applied);
        let grant = signed_grant(
            &paths,
            &server.astation,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        let host = HostKeyIdentity {
            account_id: ACCOUNT.into(),
            device_id: DEVICE_ID.into(),
            device_pub: keys.device_pub(),
        };
        let checked = check_k_grant(&list, &host, &grant).unwrap();
        assert_eq!(
            *checked
                .open_with_secret(&keys.device_secret_bytes())
                .unwrap()
                .bytes(),
            [42; 32]
        );
        signed_state(&paths, &server.astation, KeyMode::On, "89abcdef");
        let list = manager_log(&paths, &server.astation).log;
        assert_eq!(listed_kids(&list), ["89abcdef", "0123abcd"]);
        // A grant of an older kid keeps the current one first.
        signed_grant(
            &paths,
            &server.astation,
            keys.device_pub(),
            "4567cdef",
            [7; 32],
        );
        let list = manager_log(&paths, &server.astation).log;
        assert_eq!(listed_kids(&list), ["89abcdef", "0123abcd", "4567cdef"]);
    }
}
