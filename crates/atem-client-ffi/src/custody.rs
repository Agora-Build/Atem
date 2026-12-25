//! Unlock custody (`atem_client::custody`; e2e-encryption.md "Unlock custody
//! (#234)", agreed with Astation, #120 7727695614 and #234 7777373284; W = 7
//! days, owner decision 2026-12-14): the one definition a custodian (the Mac,
//! the phones), the Station and the host share. Each export is the core's;
//! no rule is written twice.
//!
//! - **The custody object, for a custodian**: `custody_parse` (step 1's
//!   strict read), `custody_seal_info` and `custody_key_check` (the seal's
//!   HPKE `info`, the `key_check` of a key), `custody_sealed_hash`,
//!   `custody_custodians` and `custody_standing` (who is a custodian at a
//!   head); a read in two phases, because the app opens the seal itself (the
//!   Mac's `enc_key` is derived from a Secure Enclave key):
//!   `custody_check_copy` (checks 2 to 13: the `CustodyCheckedCopy` handle,
//!   with the `info`, `enc` and `ct` to open with an empty AAD), the app's
//!   own HPKE open, then the handle's `finish_open` (checks 14 and 15);
//!   `custody_read_copy` (Swift, Kotlin) does both through the app's
//!   provider's `hpke_open`. A custodian's floor (`CustodyFloor`,
//!   `custody_floor_raise`) and clock (`custodian_now`). The bridge's check
//!   (`custody_check_bridge`).
//! - **The Station**: `custody_put_check` (a put's checks and the order
//!   against the slot's copy; the read, the judgment and the write one
//!   atomic step per slot), `custody_slot_of`, `custody_station_keeps` (the
//!   deletions at a head); the frames are `station.rs`'s
//!   (`relay_decode_to_station`'s `CustodyPut`, `relay_custody_put_result`).
//!   The per-device read's challenge is Astation's own format: only its
//!   label, `custody_read_label()`, is the core's. Two more of Astation's
//!   own labels are reserved the same way, nothing built or read under
//!   them: `rows_request_label()` (an app's request to its Station for
//!   memory, skill and vault rows) and `host_unlocked_label()` (a
//!   custodian's report that a host was unlocked).
//! - **Unlock, for a custodian**: `unlock_request_parse`,
//!   `unlock_request_hash`, `unlock_info` (the HPKE `info` of a key released
//!   to a request's `e_pub`); its checks, 1 to 7 in the design's order
//!   (`unlock_check_request`: the `CheckedUnlockRequest` handle with its
//!   verdict and the confirmations the owner gives;
//!   `unlock_check_request_auto`, in `auto_unlock.rs`, for a grant with
//!   none); the release log
//!   (`unlock_released`, `unlock_release_alarm`); the grant
//!   (`UnlockGrantRequest`: built at the custodian's list and clock, sealed
//!   to the request's `e_pub` inside the core, `sign_request()` with purpose
//!   `UnlockGrant` (a fresh confirmation every time; `body_json` names the
//!   confirmations and the stale-key facts) or, for an automatic unlock,
//!   `UnlockGrantRoutine` (none), and `finish(signature,
//!   confirmed, log, now)` with the app's list and clock as they are after
//!   the prompt; `sign_unlock_grant` (Swift, Kotlin) through the app's
//!   provider, reading the list and the clock after it returns); the host's
//!   check of a grant (`unlock_check_grant`, the `UnlockCheckedGrant`
//!   handle); a grant's wire (`unlock_grant_to_json`, `unlock_grant_from_json`)
//!   and statement (`unlock_grant_parse`).
//! - **The `host.unlock` ops**: `unlock_allowed(features)`; the custodian's
//!   messages (`unlock_get_message`, `unlock_answer_message` with an
//!   `UnlockAnswerBody`: a grant, or an `UnlockDenied` from `unlock_denied`
//!   or a refusal's `denied`); the host's answers read as the core reads
//!   them (`unlock_pending_read`, `unlock_pending_matches`,
//!   `unlock_result_read`); the host's own readers (`unlock_get_read`,
//!   `unlock_answer_read`, feature `host`). The connection sends both ops
//!   (`ClientConnection::send_unlock_get`, `send_unlock_answer`), only to a
//!   host listing `host.unlock`.
//!
//! Nothing here opens an HPKE seal or makes one for the app: the seal of a
//! copy is opened by the app, and a grant's seal to `e_pub` is made inside
//! the core by `UnlockGrantRequest` (Astation's change 6, #234 7777373284).
//! The host's builders (a copy, feature `host`) are for the tests only.
//!
//! Every custody judgment is `AtemError::Custody{code, detail, denied}`
//! (`denied` set exactly when the refusal is a custodian's `unlock_answer`
//! denial, ready to send); a wire shape a reader refuses is
//! `Invalid{malformed}`. Hashes are 64 lowercase hex, kids 8 (storage) or 16
//! (`enc_kid`) lowercase hex; keys, seals and statements are raw bytes. Every
//! time is in ms (below 2^53) but a request's `time`, Unix seconds (in JS a
//! `bigint`).
use std::sync::Arc;

use atem_client::custody::unlock::{
    self as core_unlock, CheckedGrant, CheckedRequest, Confirmation, DeniedCode, GrantRefusal,
    GrantWire, HeldKid, Judge, Mode, RequestRefusal, SignRefusal,
    UnlockGrantRequest as CoreGrantRequest, UnlockGrantV2, UnlockRequest, Verdict,
};
use atem_client::custody::{
    self as core, Custodian, CustodianRef, CustodyObject, Floor, Refusal, Rotation, Slot, Standing,
};
use atem_client::encoding::Hash32;
use atem_client::provider::KeyId;
use atem_client::session::unlock as ops;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::encoding::{canonical, canonical_lossy, strict};
use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::types::{LogHead, PublicKeyData, SignRequest, SigningPurpose};

// ---------------------------------------------------------------- records

io_record! {
    /// What every copy of one rotation shares (a custody body without its
    /// custodian, `key_check` and `sealed_hash`).
    pub struct CustodyRotation {
        /// 1 to 128 bytes of UTF-8.
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        /// The host's unlock-auth key (Ed25519, 32 bytes).
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub unlock_auth_pub: Vec<u8>,
        pub epoch: u64,
        pub storage_kid: String,
        /// Absent at a host's first sealing.
        pub prev_storage_kid: Option<String>,
        /// ms on the host's delegated clock.
        pub created_at: u64,
        pub signed_at_head: LogHead,
    }
}

io_record! {
    /// A copy's `custodian`: who it is sealed for, and to which `enc_key`.
    pub struct CustodyCustodianRef {
        pub device_id: String,
        pub enc_kid: String,
    }
}

io_record! {
    /// A custody object's body.
    pub struct CustodyBodyInfo {
        pub rotation: CustodyRotation,
        pub custodian: CustodyCustodianRef,
        pub key_check: String,
        pub sealed_hash: String,
    }
}

io_record! {
    /// A custodian's floor for one host, kept durably: the order and
    /// `SHA-256(jcs(body))` of the newest copy it read and opened. Keyed by
    /// the copy's own `host_id`, never the slot asked for.
    pub struct CustodyFloor {
        pub host_trust_gen: u64,
        pub epoch: u64,
        pub body_hash: String,
    }
}

record! {
    /// A custody object read strictly (`custody_parse`): not verified.
    pub struct CustodyObjectInfo {
        pub body: CustodyBodyInfo,
        /// `jcs(body)`.
        pub jcs: String,
        /// `SHA-256(jcs(body))`.
        pub body_hash: String,
        /// The floor a read of it leaves.
        pub floor: CustodyFloor,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub sig: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub enc: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub ct: Vec<u8>,
    }
}

record! {
    /// A custodian at a head, with the keys a copy for it needs.
    pub struct CustodianInfo {
        pub device_id: String,
        /// P-256: signs its grants.
        pub auth_key: PublicKeyData,
        /// X25519: its copy is sealed to it.
        pub enc_key: PublicKeyData,
        pub enc_kid: String,
    }
}

unit_enum! {
    /// A device id's standing at a head, as custody judges it.
    pub enum CustodyStanding {
        /// A native member in effect holding `manage` with a P-256
        /// `auth_key`.
        Custodian,
        /// A native manager whose `auth_key` is Ed25519: never a custodian.
        NotP256,
        /// A native member in effect without `manage`.
        NotManager,
        Service,
        /// The subject of a `recovery_add` still pending at this judge.
        Pending,
        /// The subject of a cancelled `recovery_add`.
        Cancelled,
        Removed,
        /// No member entry names it (a browser grant is never a member).
        Absent,
    }
}

record! {
    /// An accepted read. **`storage_key` crosses the boundary as plain
    /// bytes**, which no one can wipe: use it to answer a request at once
    /// and keep it no longer than the app's own key store does. Keep `floor`
    /// under `host_id` (with `custody_floor_raise` when reads of a host may
    /// run at once).
    pub struct CustodyOpened {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub storage_key: Vec<u8>,
        pub host_id: String,
        pub floor: CustodyFloor,
        pub body: CustodyBodyInfo,
    }
}

record! {
    /// A floor after `custody_floor_raise`, and whether it moved.
    pub struct CustodyFloorRaise {
        pub floor: CustodyFloor,
        pub moved: bool,
    }
}

io_record! {
    /// A Station's slot: a host's copy for one custodian.
    pub struct CustodySlot {
        pub host_id: String,
        pub device_id: String,
    }
}

io_record! {
    /// What the Station's put check decided (`custody_put_check`); written
    /// as its frame by `relay_custody_put_answer`.
    pub struct CustodyPutAnswer {
        /// The wire `outcome`: `stored`, `unchanged`, `custody_conflict`,
        /// `custody_superseded`, or a refusal (`malformed`,
        /// `not_this_host`, `binding`, `head_unknown`, `host_not_current`,
        /// `host_trust_gen_not_current`, `bad_signature`, `head_mismatch`,
        /// `not_a_custodian`, `not_for_this_key`, `bad_sealed`).
        pub outcome: String,
        pub reason: String,
        /// Where a `stored` put goes; none for `malformed` and
        /// `not_this_host`.
        pub slot: Option<CustodySlot>,
        /// The object the slot holds after the put, verbatim, as bytes (the
        /// answer's `stored`): the put's own when `stored`, else the slot's
        /// (only ever a copy that read as the slot's, so UTF-8 JSON); none
        /// when the slot is empty or the put names none.
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub stored: Option<Vec<u8>>,
        /// The slot's bytes didn't read as its copy and counted as empty:
        /// log it.
        pub slot_unreadable: bool,
    }
}

// ----------------------------------------------------------- conversions

pub(crate) fn custody_error(code: &str, detail: impl Into<String>) -> AtemError {
    AtemError::Custody {
        code: code.into(),
        detail: detail.into(),
        denied: None,
    }
}

fn malformed(detail: impl Into<String>) -> AtemError {
    custody_error("malformed", detail)
}

impl From<Refusal> for AtemError {
    fn from(r: Refusal) -> Self {
        custody_error(r.code(), r.reason)
    }
}

impl From<RequestRefusal> for AtemError {
    /// A custodian's refusal: its `denied`, ready to send.
    fn from(r: RequestRefusal) -> Self {
        AtemError::Custody {
            code: r.code().into(),
            detail: r.reason.clone(),
            denied: Some(denied_info(&ops::Denied::of(&r))),
        }
    }
}

impl From<GrantRefusal> for AtemError {
    fn from(r: GrantRefusal) -> Self {
        custody_error(r.code(), r.reason)
    }
}

impl From<SignRefusal> for AtemError {
    /// `Refused`: the custodian's `denied` (the checks again after the
    /// prompt); `Signing`: the provider, or a signature that isn't the
    /// custodian's over the held statement.
    fn from(r: SignRefusal) -> Self {
        match r {
            SignRefusal::Refused(refusal) => refusal.into(),
            SignRefusal::Signing(atem_client::Error::Provider(why)) => {
                custody_error("signing_failed", why)
            }
            SignRefusal::Signing(e) => custody_error("bad_signature", e.to_string()),
        }
    }
}

pub(crate) fn hash(text: &str, what: &str) -> Result<Hash32> {
    Hash32::from_hex(text).map_err(|_| malformed(format!("{what} isn't 64 lowercase hex")))
}

fn key32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| malformed(format!("{what} is 32 bytes")))
}

/// A secret key argument: the caller's `Vec` is wiped when this returns,
/// whatever it returns, and the key is held in a wiped array.
fn secret32(bytes: Vec<u8>, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(bytes);
    Ok(Zeroizing::new(key32(&bytes, what)?))
}

fn rotation_info(r: &Rotation) -> CustodyRotation {
    CustodyRotation {
        account_id: r.account_id.clone(),
        genesis_hash: r.genesis_hash.to_hex(),
        host_id: r.host_id.clone(),
        host_trust_gen: r.host_trust_gen,
        unlock_auth_pub: r.unlock_auth_pub.to_vec(),
        epoch: r.epoch,
        storage_kid: r.storage_kid.clone(),
        prev_storage_kid: r.prev_storage_kid.clone(),
        created_at: r.created_at,
        signed_at_head: r.signed_at_head.into(),
    }
}

/// The rotation's fields as given (their rules are the body's, checked by
/// whatever uses them: the seal's builder; `info` and `key_check` are only
/// derivations).
fn rotation_of(r: &CustodyRotation) -> Result<Rotation> {
    Ok(Rotation {
        account_id: r.account_id.clone(),
        genesis_hash: hash(&r.genesis_hash, "genesis_hash")?,
        host_id: r.host_id.clone(),
        host_trust_gen: r.host_trust_gen,
        unlock_auth_pub: key32(&r.unlock_auth_pub, "unlock_auth_pub")?,
        epoch: r.epoch,
        storage_kid: r.storage_kid.clone(),
        prev_storage_kid: r.prev_storage_kid.clone(),
        created_at: r.created_at,
        signed_at_head: r.signed_at_head.to_head()?,
    })
}

fn custodian_ref_of(c: &CustodyCustodianRef) -> CustodianRef {
    CustodianRef {
        device_id: c.device_id.clone(),
        enc_kid: c.enc_kid.clone(),
    }
}

pub(crate) fn body_info(b: &core::CustodyBody) -> CustodyBodyInfo {
    CustodyBodyInfo {
        rotation: rotation_info(&b.rotation),
        custodian: CustodyCustodianRef {
            device_id: b.custodian.device_id.clone(),
            enc_kid: b.custodian.enc_kid.clone(),
        },
        key_check: b.key_check.to_hex(),
        sealed_hash: b.sealed_hash.to_hex(),
    }
}

fn floor_info(f: &Floor) -> CustodyFloor {
    CustodyFloor {
        host_trust_gen: f.host_trust_gen,
        epoch: f.epoch,
        body_hash: f.body_hash.to_hex(),
    }
}

/// A floor as the app stored it, by the core's one rule (`Floor::from_json`:
/// both integers 1 to 2^53−1, a hash of 64 lowercase hex).
fn floor_of(f: &CustodyFloor) -> Result<Floor> {
    Floor::from_json(&json!({
        "host_trust_gen": f.host_trust_gen,
        "epoch": f.epoch,
        "body_hash": f.body_hash,
    }))
    .ok_or_else(|| {
        malformed("a floor is {host_trust_gen, epoch} from 1 to 2^53-1 and a body_hash of 64 lowercase hex")
    })
}

fn floor_opt(f: Option<&CustodyFloor>) -> Result<Option<Floor>> {
    f.map(floor_of).transpose()
}

fn object_info(o: &CustodyObject) -> CustodyObjectInfo {
    CustodyObjectInfo {
        body: body_info(o.body()),
        jcs: o.jcs().to_owned(),
        body_hash: o.body_hash().to_hex(),
        floor: floor_info(&Floor::of(o)),
        sig: o.sig().to_vec(),
        enc: o.enc().to_vec(),
        ct: o.ct().to_vec(),
    }
}

fn custodian_info(c: &Custodian) -> CustodianInfo {
    CustodianInfo {
        device_id: c.device_id.clone(),
        auth_key: (&c.auth_key).into(),
        enc_key: (&c.enc_key).into(),
        enc_kid: c.enc_kid.clone(),
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
fn custodian_of(c: &CustodianInfo) -> Result<Custodian> {
    Ok(Custodian {
        device_id: c.device_id.clone(),
        auth_key: c.auth_key.to_key()?,
        enc_key: c.enc_key.to_key()?,
        enc_kid: c.enc_kid.clone(),
    })
}

fn standing_info(s: Standing) -> CustodyStanding {
    match s {
        Standing::Custodian => CustodyStanding::Custodian,
        Standing::NotP256 => CustodyStanding::NotP256,
        Standing::NotManager => CustodyStanding::NotManager,
        Standing::Service => CustodyStanding::Service,
        Standing::Pending => CustodyStanding::Pending,
        Standing::Cancelled => CustodyStanding::Cancelled,
        Standing::Removed => CustodyStanding::Removed,
        Standing::Absent => CustodyStanding::Absent,
    }
}

fn opened_info(o: core::Opened) -> CustodyOpened {
    CustodyOpened {
        storage_key: o.storage_key.to_vec(),
        host_id: o.host_id,
        floor: floor_info(&o.floor),
        body: body_info(&o.body),
    }
}

/// A copy the app holds (the custody object's JSON as it read it), read
/// strictly; refused `malformed`.
fn object_of(object_json: &str) -> Result<CustodyObject> {
    Ok(CustodyObject::parse(object_json.as_bytes())?)
}

// ------------------------------------------------------- the custody object

/// Step 1 of every check: the custody object's strict read (at most 16 KiB,
/// strict I-JSON, exactly `body`, `sig`, `enc` and `ct`, the body's fields by
/// their rules). `Custody{malformed}` otherwise. Nothing is verified.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_parse(object_json: String) -> Result<CustodyObjectInfo> {
    Ok(object_info(&object_of(&object_json)?))
}

/// The seal's HPKE `info` for `rotation` and `custodian`:
/// `enc(["atem-custody-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), unlock_auth_pub, device_id, enc_kid, u64(epoch),
/// storage_kid, prev_storage_kid or "", u64(created_at)])`. Open with it
/// and an empty AAD (`CustodyCheckedCopy.info()` is the one a read checked).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_seal_info(
    rotation: CustodyRotation,
    custodian: CustodyCustodianRef,
) -> Result<Vec<u8>> {
    Ok(core::seal_info(
        &rotation_of(&rotation)?,
        &custodian_ref_of(&custodian),
    ))
}

/// `key_check` of the 32-byte `storage_key` under `rotation`:
/// `SHA-256(enc(["atem-custody-key-check-v1", account_id, host_id,
/// u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`. A key
/// whose `key_check` is a verified copy's is that copy's key.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_key_check(rotation: CustodyRotation, storage_key: Vec<u8>) -> Result<String> {
    let key = secret32(storage_key, "a storage key")?;
    Ok(rotation_of(&rotation)?.key_check(&*key).to_hex())
}

/// `sealed_hash = SHA-256(enc([enc, ct]))`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_sealed_hash(enc: Vec<u8>, ct: Vec<u8>) -> String {
    core::sealed_hash(&enc, &ct).to_hex()
}

/// Every custodian at `log`'s head, by device id: a native member in effect
/// holding `manage` with a P-256 `auth_key`, with its `enc_key` and
/// `enc_kid`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_custodians(log: Arc<MembershipLog>) -> Vec<CustodianInfo> {
    core::custodians(&log.lock())
        .iter()
        .map(custodian_info)
        .collect()
}

/// `device_id`'s standing at `log`'s head, as custody judges it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_standing(log: Arc<MembershipLog>, device_id: String) -> CustodyStanding {
    standing_info(core::standing(&log.lock(), &device_id))
}

/// A custodian's clock: the larger of its wall clock and its durable
/// high-water mark. Store the result as the new high-water mark before
/// acting on the reading, so a clock set back never reopens a window.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custodian_now(wall_ms: u64, high_water_ms: u64) -> u64 {
    core::custodian_now(wall_ms, high_water_ms)
}

/// Raises the floor `current` (none before a host's first read) to an
/// accepted read's `read`, never lowering it: only a higher order moves it.
/// Keep the read's key as the host's current one only when the floor kept
/// afterwards is the read's (`moved` is false both for a re-read of the
/// floor's own copy and for a lower read that finished late).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_floor_raise(
    current: Option<CustodyFloor>,
    read: CustodyFloor,
) -> Result<CustodyFloorRaise> {
    let read = floor_of(&read)?;
    Ok(match floor_opt(current.as_ref())? {
        None => CustodyFloorRaise {
            floor: floor_info(&read),
            moved: true,
        },
        Some(mut floor) => {
            let moved = floor.raise(&read);
            CustodyFloorRaise {
                floor: floor_info(&floor),
                moved,
            }
        }
    })
}

/// A copy that passed a custodian's checks 1 to 13 (`custody_check_copy`):
/// open its seal with the app's `enc_key` (RFC 9180 base mode, the
/// `info()`, an empty AAD, `enc()` and `ct()`), then hand what the open gave
/// to `finish_open`.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CustodyCheckedCopy {
    checked: core::CheckedCopy,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CustodyCheckedCopy {
    /// The seal's HPKE `info`, to open with an empty AAD.
    pub fn info(&self) -> Vec<u8> {
        self.checked.info().to_vec()
    }

    pub fn enc(&self) -> Vec<u8> {
        self.checked.enc().to_vec()
    }

    pub fn ct(&self) -> Vec<u8> {
        self.checked.ct().to_vec()
    }

    pub fn object(&self) -> CustodyObjectInfo {
        object_info(self.checked.object())
    }

    /// Steps 14 and 15 on what the app's open gave: `None` when the seal
    /// didn't open (`open_failed`); else the plaintext, exactly 32 bytes
    /// (`open_failed`) whose `key_check` is the body's
    /// (`key_check_mismatch`). Either, on a signed copy, means the host wrote
    /// a copy that doesn't open: report it to the owner. **When the key
    /// store itself fails** (the Secure Enclave or the Keystore errs, is
    /// locked, the key is gone), don't call this: nothing is decided, read
    /// again later (`None` would report the host for a copy it never wrote).
    /// The plaintext argument is wiped once used.
    pub fn finish_open(&self, opened: Option<Vec<u8>>) -> Result<CustodyOpened> {
        let opened = opened.map(Zeroizing::new);
        Ok(opened_info(
            self.checked.finish_open(opened.as_ref().map(|p| &p[..]))?,
        ))
    }
}

/// A custodian's checks 2 to 13 of `object_json` (the object as the Station
/// served it, read strictly first) by `reader` (its own device id) at
/// `log`'s head, with its `floor` for the copy's own host (none before its
/// first read of that host) and its clock `now_ms` (`custodian_now`). The
/// first check that fails decides (`Custody{code}`): `malformed`,
/// `binding`, `list_behind` (fetch the list, at most once a minute per host,
/// then read again), `host_not_current`, `host_trust_gen_not_current`,
/// `bad_signature`, `head_mismatch`, `not_for_this_device`,
/// `not_a_custodian`, `not_for_this_key`, `bad_sealed`,
/// `created_in_future`, `stale`, `conflict`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_check_copy(
    log: Arc<MembershipLog>,
    object_json: String,
    reader: String,
    floor: Option<CustodyFloor>,
    now_ms: u64,
) -> Result<Arc<CustodyCheckedCopy>> {
    let object = object_of(&object_json)?;
    let floor = floor_opt(floor.as_ref())?;
    let checked = core::check_copy(&object, &log.lock(), &reader, floor.as_ref(), now_ms)?;
    Ok(Arc::new(CustodyCheckedCopy { checked }))
}

pub(crate) fn read_copy_with(
    provider: &dyn atem_client::KeyProvider,
    log: &MembershipLog,
    object_json: &str,
    reader: &str,
    floor: Option<&CustodyFloor>,
    now_ms: u64,
    enc_key_id: &str,
) -> Result<CustodyOpened> {
    let floor = floor_opt(floor)?;
    // A copy of the list: no binding lock is held while the provider opens.
    let list = log.lock().clone();
    Ok(opened_info(core::read_copy(
        object_json.as_bytes(),
        &list,
        reader,
        floor.as_ref(),
        now_ms,
        provider,
        &KeyId::new(enc_key_id),
    )?))
}

/// A whole read, checks 1 to 15: `custody_check_copy`, the open with the
/// app's `enc_key` (`enc_key_id`) through the provider's `hpke_open`, then
/// `finish_open`. A provider failure other than `ProviderError.OpenFailed`,
/// or a key that isn't the `enc_key` the list names for `reader`, is
/// `unavailable`: nothing decided, read again later; never report the host
/// for it.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn custody_read_copy(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    log: Arc<MembershipLog>,
    object_json: String,
    reader: String,
    floor: Option<CustodyFloor>,
    now_ms: u64,
    enc_key_id: String,
) -> Result<CustodyOpened> {
    read_copy_with(
        &crate::provider::Platform(provider),
        &log,
        &object_json,
        &reader,
        floor.as_ref(),
        now_ms,
        &enc_key_id,
    )
}

/// The receiving manager's check of a manager handoff's copy and key (the
/// bridge while a host is locked): `object_json` sealed to `handing`, read
/// by `receiver` at `log`'s head with its `floor` for the copy's host and
/// its clock, `storage_key` the handed key, checked against the copy's
/// `key_check` (never opened). Gives the receiver's new floor for the host;
/// refusals as a read's (`not_for_this_device`: not sealed to `handing`;
/// `not_a_custodian`: the handing manager, then the receiver;
/// `key_check_mismatch`; never `conflict`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_check_bridge(
    log: Arc<MembershipLog>,
    object_json: String,
    handing: String,
    receiver: String,
    floor: Option<CustodyFloor>,
    now_ms: u64,
    storage_key: Vec<u8>,
) -> Result<CustodyFloor> {
    let key = secret32(storage_key, "a storage key")?;
    let object = object_of(&object_json)?;
    let floor = floor_opt(floor.as_ref())?;
    let next = core::check_bridge(
        &object,
        &log.lock(),
        &handing,
        &receiver,
        floor.as_ref(),
        now_ms,
        &key,
    )?;
    Ok(floor_info(&next))
}

// ---------------------------------------------------------- the Station

fn slot_info(s: &Slot) -> CustodySlot {
    CustodySlot {
        host_id: s.host_id.clone(),
        device_id: s.device_id.clone(),
    }
}

/// The Station's check of a host's `custody_put` (e2e-encryption.md "The
/// Station"): `object_json`, the put's object exactly as received (the
/// frame's `CustodyPut.object_json`, text by the frame's own rule);
/// `link_host`, the host the link's route proof bound it to; `log`, the
/// Station's own list of the link's account at its head; `slot`, the bytes
/// the Station holds in the slot `custody_slot_of` names, if any, as they
/// are (bytes that don't read as the slot's copy, UTF-8 or not, count as
/// empty: `slot_unreadable`). Write `stored` into the slot when the outcome
/// is `stored`, and answer with `relay_custody_put_answer` (or
/// `relay_custody_put_result` with the outcome and `stored`). **The read, this judgment and the write are one
/// atomic step per slot** (a compare-and-swap, or the slot's row locked),
/// as are the deletions (`custody_station_keeps`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_put_check(
    object_json: String,
    link_host: String,
    log: Arc<MembershipLog>,
    slot: Option<Vec<u8>>,
) -> CustodyPutAnswer {
    let answer = core::put_check(
        object_json.as_bytes(),
        &link_host,
        &log.lock(),
        slot.as_deref(),
    );
    CustodyPutAnswer {
        outcome: answer.outcome.as_str().into(),
        reason: answer.reason,
        slot: answer.slot.as_ref().map(slot_info),
        stored: answer.stored,
        slot_unreadable: answer.slot_unreadable,
    }
}

/// The core's answer of a `CustodyPutAnswer` (for its frame): the outcome
/// read by its wire name, `stored` as given.
pub(crate) fn put_answer_of(a: &CustodyPutAnswer) -> Result<core::PutAnswer> {
    Ok(core::PutAnswer {
        outcome: core::Outcome::of_str(&a.outcome)
            .ok_or_else(|| AtemError::malformed("not a put's outcome"))?,
        reason: a.reason.clone(),
        slot: a.slot.as_ref().map(|s| Slot {
            host_id: s.host_id.clone(),
            device_id: s.device_id.clone(),
        }),
        stored: a.stored.clone(),
        slot_unreadable: a.slot_unreadable,
    })
}

/// The slot a put's object names, to look up before `custody_put_check`;
/// none when the object doesn't read (`malformed`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_slot_of(object_json: String) -> Option<CustodySlot> {
    core::slot_of(object_json.as_bytes())
        .as_ref()
        .map(slot_info)
}

/// Whether the Station keeps the bytes `copy` it holds in `slot` at its
/// head `log` (as they are, UTF-8 or not): the slot's host has an `add_host` in effect, its
/// custodian is a custodian, and a copy that reads as the slot's is of its
/// host's newest generation. Otherwise delete it (in one atomic step with
/// the slot, against the bytes judged). Bytes that don't read as the slot's
/// copy are judged by the slot (kept on a live slot: log them).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_station_keeps(slot: CustodySlot, copy: Vec<u8>, log: Arc<MembershipLog>) -> bool {
    core::keeps(
        &Slot {
            host_id: slot.host_id,
            device_id: slot.device_id,
        },
        &copy,
        &log.lock(),
    )
}

/// The label the Station's per-device read challenge is signed under
/// (`astation-custody-read-v1`). The challenge's format is Astation's; the
/// core reserves the label only.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn custody_read_label() -> String {
    atem_client::domain::ASTATION_CUSTODY_READ.into()
}

/// The label an app signs its request to its Station for memory, skill and
/// vault rows under (`astation-rows-request-v1`;
/// designs/memory-and-vault-scopes.md). The request's format is Astation's
/// and the apps build it; the core reserves the label only.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn rows_request_label() -> String {
    atem_client::domain::ASTATION_ROWS_REQUEST.into()
}

/// The label a custodian signs its report to its Station that a host was
/// unlocked under (`astation-host-unlocked-v1`; designs/credentials.md
/// "Unlock"). The report's format is Astation's; the core reserves the
/// label only.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_unlocked_label() -> String {
    atem_client::domain::ASTATION_HOST_UNLOCKED.into()
}

// ------------------------------------------------- the host's builders

/// Host role (feature `host`, never in an app build): the host's copy of
/// `storage_key` for `custodian` under `rotation`, sealed with a fresh
/// ephemeral and signed with its `host_channel_key` (`host_key_id`,
/// Ed25519): the object's JSON. Fields the reader would refuse are refused.
#[cfg(all(feature = "host", feature = "uniffi"))]
pub(crate) fn seal_copy_with(
    provider: &dyn atem_client::KeyProvider,
    host_key_id: &str,
    rotation: &CustodyRotation,
    custodian: &CustodianInfo,
    storage_key: Vec<u8>,
    ikm_e: Option<Vec<u8>>,
) -> Result<String> {
    let key = secret32(storage_key, "a storage key")?;
    let rotation = rotation_of(rotation)?;
    let custodian = custodian_of(custodian)?;
    let host = KeyId::new(host_key_id);
    let object = match ikm_e {
        None => core::seal_copy(provider, &host, &rotation, &custodian, &key)?,
        #[cfg(feature = "test-vectors")]
        Some(ikm) => core::seal_copy_with_ikm(
            provider,
            &host,
            &rotation,
            &custodian,
            &key,
            &*secret32(ikm, "ikm_e")?,
        )?,
        #[cfg(not(feature = "test-vectors"))]
        Some(_) => return Err(AtemError::malformed("ikm_e is for the vectors only")),
    };
    Ok(canonical_lossy(&object.to_json()))
}

/// Host role (feature `host`, never in an app build): see `seal_copy_with`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn custody_seal_copy(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    rotation: CustodyRotation,
    custodian: CustodianInfo,
    storage_key: Vec<u8>,
) -> Result<String> {
    seal_copy_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &rotation,
        &custodian,
        storage_key,
        None,
    )
}

/// `custody_seal_copy` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`: the
/// known-answer vectors only (features `host` and `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "host", feature = "test-vectors"))]
#[uniffi::export]
pub fn custody_seal_copy_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    rotation: CustodyRotation,
    custodian: CustodianInfo,
    storage_key: Vec<u8>,
    ikm_e: Vec<u8>,
) -> Result<String> {
    seal_copy_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &rotation,
        &custodian,
        storage_key,
        Some(ikm_e),
    )
}

// ---------------------------------------------------------- unlock records

io_record! {
    /// `atem-unlock-request-v1`'s fields.
    pub struct UnlockRequestInfo {
        pub account: String,
        /// The host's `atem_device_id`: its device-list `host_id`.
        pub device_id: String,
        pub boot_id: String,
        /// Empty until auto-unlock tickets (build step 7).
        pub ticket: String,
        /// The single-use X25519 key the release is sealed to.
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub e_pub: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub nonce: Vec<u8>,
        /// Unix seconds (any u64; in JS a `bigint`).
        pub time: u64,
        pub storage_kid: String,
    }
}

io_unit_enum! {
    /// How the custodian asks the owner: for the grant, or through the
    /// stale-key confirmation the owner chose for a copy beyond W. An
    /// automatic unlock is no mode of the app's: `unlock_check_request_auto`
    /// decides it.
    pub enum UnlockMode {
        Prompt,
        Stale,
    }
}

io_unit_enum! {
    /// A confirmation the owner gives before a grant is signed.
    pub enum UnlockConfirmation {
        /// The grant's own: fresh every time (Touch ID, Face ID, the
        /// passcode); never R9.6's 5-minute reuse.
        Fresh,
        /// The stale-key confirmation, after the first and distinct from
        /// it, stating the key's age in days, the host and the date; never
        /// remembered, batched or reused.
        StaleKey,
    }
}

io_record! {
    /// The stale-key confirmation's facts, which are normative (the wording
    /// is the app's; `text` is the vectors' example wording).
    pub struct UnlockStaleKey {
        /// The key's age in whole days at the custodian's clock.
        pub days: u64,
        pub host: String,
        /// `created_at` + 24 hours, UTC, `YYYY-MM-DD`: a use of the host
        /// after it means a copy of its disk is in use.
        pub date: String,
        pub text: String,
    }
}

io_data_enum! {
    /// What a custodian does with a request every check passed.
    pub enum UnlockVerdict {
        /// Ask the owner: one fresh confirmation.
        Prompt,
        /// A copy beyond W, through the stale-key path: the fresh
        /// confirmation, then the stale-key one with these facts.
        StaleKeyPrompt { stale_key: UnlockStaleKey },
        /// An automatic unlock, every condition of it met
        /// (`unlock_check_request_auto`): no confirmation.
        AutoRelease,
    }
}

io_unit_enum! {
    /// A custodian's `denied.code`: its checks' refusals and the owner's
    /// denial, the one code that ends an unlock.
    pub enum UnlockDeniedCode {
        NotACustodian,
        BadRequest,
        NoCustody,
        StorageKidNotCurrent,
        Time,
        CopyTooOld,
        OwnerDenied,
    }
}

io_record! {
    /// The kid and epoch of the copy a custodian holds
    /// (`storage_kid_not_current`'s `held`).
    pub struct UnlockHeldKid {
        pub storage_kid: String,
        pub epoch: u64,
    }
}

io_record! {
    /// A custodian's `denied{code, reason, revoked?, held?}`: `reason` 1 to
    /// 256 bytes of UTF-8 with no control, format, line or paragraph
    /// separator character, not blank; "Deny and revoke" is `owner_denied`
    /// with `revoked: true`. Checked when an answer is built.
    pub struct UnlockDenied {
        pub code: UnlockDeniedCode,
        pub reason: String,
        pub revoked: Option<bool>,
        pub held: Option<UnlockHeldKid>,
    }
}

io_record! {
    /// A grant on the wire (`unlockGrant`'s shape): the statement's exact
    /// bytes, its 64-byte `r‖s` signature, the HPKE encapsulated key and the
    /// ciphertext.
    pub struct UnlockGrantWire {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub signature: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub encapped_key: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub ciphertext: Vec<u8>,
    }
}

record! {
    /// `atem-unlock-grant-v2`'s fields.
    pub struct UnlockGrantInfo {
        pub account: String,
        /// The custodian's device-list `device_id`.
        pub signer: String,
        /// The host's.
        pub device_id: String,
        pub storage_kid: String,
        /// `SHA-256` of the request's exact statement bytes.
        pub request_hash: String,
        /// `SHA-256(enc([encapped_key, ciphertext]))`.
        pub sealed_hash: String,
    }
}

io_record! {
    /// One entry of a custodian's release log for a host, kept durably.
    pub struct UnlockReleased {
        pub host_trust_gen: u64,
        pub epoch: u64,
        pub storage_kid: String,
        pub created_at: u64,
        pub released_at: u64,
    }
}

record! {
    /// The release log's alarm: a released key the Station had already
    /// replaced; a copy of `host`'s disk from before `date` may be open.
    pub struct UnlockReleaseAlarm {
        pub host: String,
        /// The kid of the logged release the newer copy predates.
        pub released: String,
        pub date: String,
        /// The vectors' wording.
        pub text: String,
    }
}

fn mode_of(m: UnlockMode) -> Mode {
    match m {
        UnlockMode::Prompt => Mode::Prompt,
        UnlockMode::Stale => Mode::Stale,
    }
}

fn mode_info(m: Mode) -> UnlockMode {
    match m {
        Mode::Prompt => UnlockMode::Prompt,
        Mode::Stale => UnlockMode::Stale,
    }
}

fn confirmation_info(c: Confirmation) -> UnlockConfirmation {
    match c {
        Confirmation::Fresh => UnlockConfirmation::Fresh,
        Confirmation::StaleKey => UnlockConfirmation::StaleKey,
    }
}

fn confirmations_of(cs: &[UnlockConfirmation]) -> Vec<Confirmation> {
    cs.iter()
        .map(|c| match c {
            UnlockConfirmation::Fresh => Confirmation::Fresh,
            UnlockConfirmation::StaleKey => Confirmation::StaleKey,
        })
        .collect()
}

fn stale_info(s: &core_unlock::StaleKey) -> UnlockStaleKey {
    UnlockStaleKey {
        days: s.days,
        host: s.host.clone(),
        date: s.date.clone(),
        text: s.text(),
    }
}

fn verdict_info(v: &Verdict) -> UnlockVerdict {
    match v {
        Verdict::Prompt => UnlockVerdict::Prompt,
        Verdict::StaleKeyPrompt(stale) => UnlockVerdict::StaleKeyPrompt {
            stale_key: stale_info(stale),
        },
        Verdict::AutoRelease => UnlockVerdict::AutoRelease,
    }
}

fn denied_code_info(c: DeniedCode) -> UnlockDeniedCode {
    match c {
        DeniedCode::NotACustodian => UnlockDeniedCode::NotACustodian,
        DeniedCode::BadRequest => UnlockDeniedCode::BadRequest,
        DeniedCode::NoCustody => UnlockDeniedCode::NoCustody,
        DeniedCode::StorageKidNotCurrent => UnlockDeniedCode::StorageKidNotCurrent,
        DeniedCode::Time => UnlockDeniedCode::Time,
        DeniedCode::CopyTooOld => UnlockDeniedCode::CopyTooOld,
        DeniedCode::OwnerDenied => UnlockDeniedCode::OwnerDenied,
    }
}

fn denied_code_of(c: UnlockDeniedCode) -> DeniedCode {
    match c {
        UnlockDeniedCode::NotACustodian => DeniedCode::NotACustodian,
        UnlockDeniedCode::BadRequest => DeniedCode::BadRequest,
        UnlockDeniedCode::NoCustody => DeniedCode::NoCustody,
        UnlockDeniedCode::StorageKidNotCurrent => DeniedCode::StorageKidNotCurrent,
        UnlockDeniedCode::Time => DeniedCode::Time,
        UnlockDeniedCode::CopyTooOld => DeniedCode::CopyTooOld,
        UnlockDeniedCode::OwnerDenied => DeniedCode::OwnerDenied,
    }
}

fn held_info(h: &HeldKid) -> UnlockHeldKid {
    UnlockHeldKid {
        storage_kid: h.storage_kid.clone(),
        epoch: h.epoch,
    }
}

pub(crate) fn denied_info(d: &ops::Denied) -> UnlockDenied {
    UnlockDenied {
        code: denied_code_info(d.code),
        reason: d.reason.clone(),
        revoked: d.revoked_field,
        held: d.held.as_ref().map(held_info),
    }
}

/// A denial as the app gave it, read by the wire's own reader
/// (`Denied::from_json`): every rule it applies, nothing else.
pub(crate) fn denied_of(d: &UnlockDenied) -> Result<ops::Denied> {
    let mut o = serde_json::Map::new();
    o.insert("code".into(), json!(denied_code_of(d.code).as_str()));
    o.insert("reason".into(), json!(d.reason));
    if let Some(revoked) = d.revoked {
        o.insert("revoked".into(), json!(revoked));
    }
    if let Some(held) = &d.held {
        o.insert(
            "held".into(),
            json!({"storage_kid": held.storage_kid, "epoch": held.epoch}),
        );
    }
    ops::Denied::from_json(&Value::Object(o))
        .map_err(|what| AtemError::malformed(&format!("a denial's {what}")))
}

pub(crate) fn wire_info(g: &GrantWire) -> UnlockGrantWire {
    UnlockGrantWire {
        statement: g.statement.clone(),
        signature: g.signature.clone(),
        encapped_key: g.encapped_key.clone(),
        ciphertext: g.ciphertext.clone(),
    }
}

/// A grant as the app gave it, through the wire's reader (each field at
/// most 1 KiB): its shape only.
pub(crate) fn wire_of(g: &UnlockGrantWire) -> Result<GrantWire> {
    let wire = GrantWire {
        statement: g.statement.clone(),
        signature: g.signature.clone(),
        encapped_key: g.encapped_key.clone(),
        ciphertext: g.ciphertext.clone(),
    };
    Ok(GrantWire::from_json(&wire.to_json())?)
}

fn grant_info(g: &UnlockGrantV2) -> UnlockGrantInfo {
    UnlockGrantInfo {
        account: g.account.clone(),
        signer: g.signer.clone(),
        device_id: g.device_id.clone(),
        storage_kid: g.storage_kid.clone(),
        request_hash: g.request_hash.to_hex(),
        sealed_hash: g.sealed_hash.to_hex(),
    }
}

fn request_info(r: &UnlockRequest) -> UnlockRequestInfo {
    UnlockRequestInfo {
        account: r.account.clone(),
        device_id: r.device_id.clone(),
        boot_id: r.boot_id.clone(),
        ticket: r.ticket.clone(),
        e_pub: r.e_pub.to_vec(),
        nonce: r.nonce.to_vec(),
        time: r.time,
        storage_kid: r.storage_kid.clone(),
    }
}

fn released_of(r: &UnlockReleased) -> Result<core_unlock::Released> {
    core_unlock::Released::from_json(&json!({
        "host_trust_gen": r.host_trust_gen,
        "epoch": r.epoch,
        "storage_kid": r.storage_kid,
        "created_at": r.created_at,
        "released_at": r.released_at,
    }))
    .ok_or_else(|| malformed("a release log entry's fields are a copy's"))
}

fn released_info(r: &core_unlock::Released) -> UnlockReleased {
    UnlockReleased {
        host_trust_gen: r.host_trust_gen,
        epoch: r.epoch,
        storage_kid: r.storage_kid.clone(),
        created_at: r.created_at,
        released_at: r.released_at,
    }
}

// --------------------------------------------------------- unlock requests

/// `atem-unlock-request-v1`'s one reader (at most 1 KiB, checked before
/// decoding; the label, nine fields, each by its rule): `Custody{malformed}`
/// otherwise.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_request_parse(statement: Vec<u8>) -> Result<UnlockRequestInfo> {
    let request = UnlockRequest::parse(&statement).map_err(|e| malformed(e.to_string()))?;
    Ok(request_info(&request))
}

/// `SHA-256` of a request's exact statement bytes: what a grant names and
/// an `unlock_requested` hint seals.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_request_hash(statement: Vec<u8>) -> String {
    core_unlock::request_hash(&statement).to_hex()
}

/// The HPKE `info` of a storage key released to a request's `e_pub`:
/// `enc(["atem-unlock-info-v1", account, device_id, storage_kid,
/// request_hash])`, an empty AAD.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_info(
    account: String,
    device_id: String,
    storage_kid: String,
    request_hash: String,
) -> Result<Vec<u8>> {
    let hash = hash(&request_hash, "request_hash")?;
    Ok(core_unlock::unlock_info(
        &account,
        &device_id,
        &storage_kid,
        hash.as_bytes(),
    ))
}

/// A request every check of a custodian passed (`unlock_check_request`,
/// `unlock_check_request_auto`): its verdict and the confirmations the owner
/// gives, and what the grant needs. Only the checks make one.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CheckedUnlockRequest {
    pub(crate) checked: CheckedRequest,
}

/// The copy a custodian holds, read strictly from the object it read (or a
/// handoff carried); a held copy that doesn't read is the app's error,
/// `Custody{malformed}`.
pub(crate) fn held_of(held_json: Option<&str>) -> Result<Option<core::CustodyBody>> {
    held_json
        .map(|text| Ok(object_of(text)?.body().clone()))
        .transpose()
}

/// A custodian's checks of a host's unlock request, 1 to 7 in the design's
/// order, before any prompt: `custodian` (its device id) at `log`'s head;
/// `held_json`, the custody object it holds for the request's host (the
/// copy its read accepted, or the one a handoff carried: none if it holds
/// none); the request's exact `statement` and unlock-auth `signature`
/// (`unlock_pending`'s); its clock `now_ms` (`custodian_now`); how it means
/// to ask the owner (`mode`). Refused `Custody{code, detail, denied}`, `denied`
/// the answer to send as it is (`not_a_custodian`, also on a frozen list;
/// `bad_request`; `no_custody`; `storage_kid_not_current` with `held`;
/// `time`; `copy_too_old`): each is recorded by the host and never ends the
/// unlock.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_check_request(
    log: Arc<MembershipLog>,
    custodian: String,
    held_json: Option<String>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    now_ms: u64,
    mode: UnlockMode,
) -> Result<Arc<CheckedUnlockRequest>> {
    let held = held_of(held_json.as_deref())?;
    let checked = core_unlock::check_request(
        &log.lock(),
        &custodian,
        held.as_ref(),
        &statement,
        &signature,
        now_ms,
        mode_of(mode),
    )?;
    Ok(Arc::new(CheckedUnlockRequest { checked }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CheckedUnlockRequest {
    pub fn request(&self) -> UnlockRequestInfo {
        request_info(self.checked.request())
    }

    /// The request's exact statement bytes.
    pub fn statement(&self) -> Vec<u8> {
        self.checked.statement().to_vec()
    }

    pub fn request_hash(&self) -> String {
        self.checked.request_hash().to_hex()
    }

    /// The copy held for the request's host.
    pub fn held(&self) -> CustodyBodyInfo {
        body_info(self.checked.held())
    }

    /// The custodian's device id.
    pub fn custodian(&self) -> String {
        self.checked.custodian().into()
    }

    /// The mode it was checked with; none for an automatic unlock.
    pub fn mode(&self) -> Option<UnlockMode> {
        self.checked.mode().map(mode_info)
    }

    pub fn verdict(&self) -> UnlockVerdict {
        verdict_info(self.checked.verdict())
    }

    /// The confirmations the owner gives, in order, before the grant.
    pub fn confirmations(&self) -> Vec<UnlockConfirmation> {
        self.checked
            .verdict()
            .confirmations()
            .iter()
            .copied()
            .map(confirmation_info)
            .collect()
    }
}

/// The entry a release from the copy `held_json` at `released_at` (the
/// custodian's clock) adds to its release log for the host.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_released(held_json: String, released_at: u64) -> Result<UnlockReleased> {
    let object = object_of(&held_json)?;
    Ok(released_info(&core_unlock::Released::of(
        object.body(),
        released_at,
    )))
}

/// The alarm a newer copy raises against a custodian's release `log` for its
/// host: the first logged release of a lower order that came more than 10
/// minutes after `newer_json` was made. Pass only a copy whose read passed
/// checks 2 to 13 (its `created_at` is the host's word).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_release_alarm(
    log: Vec<UnlockReleased>,
    newer_json: String,
) -> Result<Option<UnlockReleaseAlarm>> {
    let log = log.iter().map(released_of).collect::<Result<Vec<_>>>()?;
    let newer = object_of(&newer_json)?;
    Ok(
        core_unlock::release_alarm(&log, newer.body()).map(|a| UnlockReleaseAlarm {
            text: a.text(),
            host: a.host,
            released: a.released,
            date: a.date,
        }),
    )
}

// ------------------------------------------------------------- the grant

/// A grant waiting for its signature (an immutable handle): built from a
/// `CheckedUnlockRequest` and the key the custodian holds, sealed to the
/// request's `e_pub` with a fresh ephemeral, held as its exact bytes. The
/// custodian's checks are run again at the list and clock it is built by
/// (the owner may have taken a while): refused as `unlock_check_request`
/// refuses, `denied` set (a verdict that would now ask more than the owner
/// was asked, a copy that crossed W: `copy_too_old`; a key that isn't the
/// held copy's: `no_custody`). The storage key argument is wiped once used.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct UnlockGrantRequest {
    request: CoreGrantRequest,
    key_id: String,
}

impl UnlockGrantRequest {
    fn build(
        log: &MembershipLog,
        checked: &CheckedUnlockRequest,
        storage_key: Vec<u8>,
        now_ms: u64,
        key_id: String,
        ikm_e: Option<Vec<u8>>,
    ) -> Result<Self> {
        let key = secret32(storage_key, "a storage key")?;
        let list = log.lock();
        let request = match ikm_e {
            None => CoreGrantRequest::new(&list, &checked.checked, &key, now_ms)?,
            #[cfg(feature = "test-vectors")]
            Some(ikm) => CoreGrantRequest::new_with_ikm(
                &list,
                &checked.checked,
                &key,
                now_ms,
                &*secret32(ikm, "ikm_e")?,
            )?,
            #[cfg(not(feature = "test-vectors"))]
            Some(_) => return Err(AtemError::malformed("ikm_e is for the vectors only")),
        };
        Ok(UnlockGrantRequest { request, key_id })
    }

    /// What the owner confirms, for the provider: the statement's fields,
    /// the confirmations and the stale-key facts (canonical JSON).
    fn body_json(&self) -> String {
        let g = self.request.statement();
        let mut o = serde_json::Map::new();
        o.insert("type".into(), json!("atem-unlock-grant-v2"));
        o.insert("account".into(), json!(g.account));
        o.insert("signer".into(), json!(g.signer));
        o.insert("device_id".into(), json!(g.device_id));
        o.insert("storage_kid".into(), json!(g.storage_kid));
        o.insert("request_hash".into(), json!(g.request_hash.to_hex()));
        o.insert("sealed_hash".into(), json!(g.sealed_hash.to_hex()));
        o.insert(
            "confirmations".into(),
            json!(
                self.request
                    .confirmations()
                    .iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
            ),
        );
        if let Some(stale) = self.request.stale_key() {
            o.insert(
                "stale_key".into(),
                json!({"days": stale.days, "host": stale.host, "date": stale.date}),
            );
        }
        canonical_lossy(&Value::Object(o))
    }

    fn check_confirmed(&self, confirmed: &[UnlockConfirmation]) -> Result<Vec<Confirmation>> {
        let confirmed = confirmations_of(confirmed);
        if confirmed != self.request.confirmations() {
            return Err(custody_error(
                "confirmations",
                "the owner's confirmations aren't the ones the verdict asks",
            ));
        }
        Ok(confirmed)
    }

    pub(crate) fn finish_with(
        &self,
        signature: &[u8],
        confirmed: &[UnlockConfirmation],
        log: &MembershipLog,
        now_ms: u64,
    ) -> Result<UnlockGrantWire> {
        let confirmed = self.check_confirmed(confirmed)?;
        let wire = self
            .request
            .finish(signature, &confirmed, &log.lock(), now_ms)?;
        Ok(wire_info(&wire))
    }

    /// The provider's signature, asked only once `confirmed` are the
    /// verdict's (the provider asks them, in that order); `after` reads the
    /// list and the clock once the provider returned.
    pub(crate) fn sign_with(
        &self,
        sign: impl FnOnce(SignRequest) -> Result<Vec<u8>>,
        confirmed: &[UnlockConfirmation],
        after: impl FnOnce() -> (Arc<MembershipLog>, u64),
    ) -> Result<UnlockGrantWire> {
        self.check_confirmed(confirmed)?;
        let signature = sign(self.sign_request())?;
        let (log, now_ms) = after();
        self.finish_with(&signature, confirmed, &log, now_ms)
    }

    /// `sign_with` through a key provider of the core's (a software store:
    /// tests and tools, never a custodian's key).
    #[cfg(feature = "wasm")]
    pub(crate) fn sign_through(
        &self,
        provider: &dyn atem_client::KeyProvider,
        confirmed: &[UnlockConfirmation],
        log: Arc<MembershipLog>,
        now_ms: u64,
    ) -> Result<UnlockGrantWire> {
        let input = self.request.signing_input();
        self.sign_with(
            |request| {
                provider
                    .sign(&KeyId::new(request.key_id), &input)
                    .map_err(|e| custody_error("signing_failed", e.to_string()))
            },
            confirmed,
            || (log, now_ms),
        )
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn new_for_js(
        log: &MembershipLog,
        checked: &CheckedUnlockRequest,
        storage_key: Vec<u8>,
        now_ms: u64,
        key_id: String,
        ikm_e: Option<Vec<u8>>,
    ) -> Result<Self> {
        Self::build(log, checked, storage_key, now_ms, key_id, ikm_e)
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl UnlockGrantRequest {
    /// The grant for `checked` by its custodian at `log`'s head and its
    /// clock `now_ms` (`custodian_now`), releasing the 32-byte
    /// `storage_key` (the held copy's), to be signed by `key_id` (the
    /// custodian's `auth_key`).
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        log: Arc<MembershipLog>,
        checked: Arc<CheckedUnlockRequest>,
        storage_key: Vec<u8>,
        now_ms: u64,
        key_id: String,
    ) -> Result<Arc<Self>> {
        Self::build(&log, &checked, storage_key, now_ms, key_id, None).map(Arc::new)
    }

    /// What `key_id` signs: purpose `UnlockGrant` (a fresh confirmation
    /// every time), or `UnlockGrantRoutine` (none) for an automatic unlock
    /// (`AutoRelease`), `label` `atem-unlock-grant-v2`, `input` the
    /// statement itself, `body_json` the statement's fields with the
    /// `confirmations` the provider asks, in order (`[]` for an automatic
    /// unlock), and for a stale-key prompt the `stale_key` facts (`days`,
    /// `host`, `date`) its second confirmation states.
    pub fn sign_request(&self) -> SignRequest {
        let purpose = match self.request.verdict() {
            Verdict::AutoRelease => SigningPurpose::UnlockGrantRoutine,
            Verdict::Prompt | Verdict::StaleKeyPrompt(_) => SigningPurpose::UnlockGrant,
        };
        SignRequest {
            key_id: self.key_id.clone(),
            purpose,
            fresh_confirmation: purpose.needs_fresh_confirmation(),
            label: atem_client::SignLabel::UnlockGrantV2.as_str().into(),
            input: self.request.bytes().to_vec(),
            body_json: Some(self.body_json()),
        }
    }

    /// The held statement's fields, for the confirmation.
    pub fn statement(&self) -> UnlockGrantInfo {
        grant_info(self.request.statement())
    }

    /// The held statement's exact bytes.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.request.bytes().to_vec()
    }

    /// The custodian signing it.
    pub fn signer(&self) -> String {
        self.request.signer().into()
    }

    /// The confirmations the owner gives, in order (the verdict's at the
    /// clock it was built by): `finish` takes the ones given.
    pub fn confirmations(&self) -> Vec<UnlockConfirmation> {
        self.request
            .confirmations()
            .iter()
            .copied()
            .map(confirmation_info)
            .collect()
    }

    pub fn verdict(&self) -> UnlockVerdict {
        verdict_info(self.request.verdict())
    }

    /// The stale-key confirmation's facts, when the verdict asks one.
    pub fn stale_key(&self) -> Option<UnlockStaleKey> {
        self.request.stale_key().map(stale_info)
    }

    pub fn encapped_key(&self) -> Vec<u8> {
        self.request.encapped_key().to_vec()
    }

    pub fn ciphertext(&self) -> Vec<u8> {
        self.request.ciphertext().to_vec()
    }

    /// The grant on the wire, released only after the owner's prompt and
    /// only if it still holds then: `confirmed`, the confirmations the owner
    /// gave in order, exactly the verdict's (`Custody{confirmations}`: the
    /// stale-key one is never skipped); `signature` (64-byte `r‖s`, either
    /// S) normalized to low S once it verifies under the custodian's key
    /// over the held statement (`bad_signature`); then, at the app's list
    /// (`log`) and clock (`now_ms`) **as they are after the prompt
    /// returned**, every check the builder ran (a host removed, the
    /// custodian demoted, a copy past W meanwhile: `Custody{code, denied}`,
    /// the `denied` to answer with). On any refusal nothing is released.
    pub fn finish(
        &self,
        signature: Vec<u8>,
        confirmed: Vec<UnlockConfirmation>,
        log: Arc<MembershipLog>,
        now_ms: u64,
    ) -> Result<UnlockGrantWire> {
        self.finish_with(&signature, &confirmed, &log, now_ms)
    }
}

#[cfg(all(feature = "uniffi", feature = "test-vectors"))]
#[uniffi::export]
impl UnlockGrantRequest {
    /// `new` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`: the
    /// known-answer vectors only (feature `test-vectors`).
    #[uniffi::constructor]
    pub fn with_ikm(
        log: Arc<MembershipLog>,
        checked: Arc<CheckedUnlockRequest>,
        storage_key: Vec<u8>,
        now_ms: u64,
        key_id: String,
        ikm_e: Vec<u8>,
    ) -> Result<Arc<Self>> {
        Self::build(&log, &checked, storage_key, now_ms, key_id, Some(ikm_e)).map(Arc::new)
    }
}

/// The custodian's clock (`custodian_now`: the larger of its wall clock and
/// its durable high-water mark, stored before it returns), read by
/// `sign_unlock_grant` once the provider returned.
#[cfg(feature = "uniffi")]
#[uniffi::export(with_foreign)]
pub trait CustodianClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// `request` signed at once through the app's provider, then finished: the
/// provider is asked (the `sign_request()`: purpose `UnlockGrant`, a fresh
/// confirmation every time, or `UnlockGrantRoutine`, none, for an automatic
/// unlock; it asks `body_json`'s confirmations in order and returns the
/// signature only once each was given) only when `confirmed` are the
/// verdict's; once it returned, `log` (the app's live
/// list) and `clock` are read, and `finish` runs at them, so a host removed
/// during the prompt is never released to. `Custody{cancelled}` when the
/// owner declined (`ProviderError.Cancelled`: answer nothing, the unlock
/// stays open for the other custodians), `Custody{signing_failed}` when the
/// provider failed otherwise; the rest as `finish`.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_unlock_grant(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    request: Arc<UnlockGrantRequest>,
    confirmed: Vec<UnlockConfirmation>,
    log: Arc<MembershipLog>,
    clock: Arc<dyn CustodianClock>,
) -> Result<UnlockGrantWire> {
    request.sign_with(
        |sign_request| {
            provider.sign(sign_request).map_err(|e| match e {
                // The owner declined: answer nothing (no denial).
                crate::provider::ProviderError::Cancelled { reason } => {
                    custody_error("cancelled", reason)
                }
                other => custody_error("signing_failed", other.to_string()),
            })
        },
        &confirmed,
        || (log.clone(), clock.now_ms()),
    )
}

/// A grant's statement read strictly (`atem-unlock-grant-v2`: the label,
/// seven fields): `Custody{malformed}` otherwise (a v1 grant included).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_grant_parse(statement: Vec<u8>) -> Result<UnlockGrantInfo> {
    Ok(grant_info(&UnlockGrantV2::parse(&statement)?))
}

/// A grant's wire JSON (`{"grant": {"statement", "signature"},
/// "encapped_key", "ciphertext"}`, standard base64): `unlock_answer`'s
/// `grant` and the Mac link's `unlockGrant`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_grant_to_json(grant: UnlockGrantWire) -> Result<String> {
    canonical(&wire_of(&grant)?.to_json())
}

/// A grant's wire JSON read strictly (exactly its fields, standard base64
/// with canonical padding, each at most 1 KiB): its shape only
/// (`Custody{malformed}` otherwise).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_grant_from_json(json: String) -> Result<UnlockGrantWire> {
    let value = strict(&json)?;
    Ok(wire_info(&GrantWire::from_json(&value)?))
}

/// A grant that passed the host's checks 1 to 4 (`unlock_check_grant`):
/// open its seal with `E` (`info()`, an empty AAD, `encapped_key()`,
/// `ciphertext()`), then `finish_open`.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct UnlockCheckedGrant {
    checked: CheckedGrant,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl UnlockCheckedGrant {
    pub fn grant(&self) -> UnlockGrantInfo {
        grant_info(self.checked.grant())
    }

    /// The custodian whose standing at the host's head the check found and
    /// whose `auth_key` the signature verified under.
    pub fn signer(&self) -> String {
        self.checked.signer().into()
    }

    pub fn storage_kid(&self) -> String {
        self.checked.storage_kid().into()
    }

    pub fn info(&self) -> Vec<u8> {
        self.checked.info().to_vec()
    }

    pub fn encapped_key(&self) -> Vec<u8> {
        self.checked.encapped_key().to_vec()
    }

    pub fn ciphertext(&self) -> Vec<u8> {
        self.checked.ciphertext().to_vec()
    }

    /// Step 5 on what the open with `E` gave: `None` when it didn't open,
    /// else exactly 32 bytes (`open_failed` either way); the key.
    pub fn finish_open(&self, opened: Option<Vec<u8>>) -> Result<Vec<u8>> {
        let opened = opened.map(Zeroizing::new);
        Ok(self
            .checked
            .finish_open(opened.as_ref().map(|p| &p[..]))?
            .to_vec())
    }
}

/// The host's check of `grant` for its request in flight (`request`, its
/// exact statement bytes), steps 1 to 4, at `log`'s head (the host's
/// committed list), as the host `account_id`/`device_id`: `malformed`;
/// `signer_unknown`, `signer_not_p256`, `signer_not_custodian`;
/// `bad_signature`; `mismatch`. A custodian may check its own grant so.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_check_grant(
    log: Arc<MembershipLog>,
    grant: UnlockGrantWire,
    request: Vec<u8>,
    account_id: String,
    device_id: String,
) -> Result<Arc<UnlockCheckedGrant>> {
    let wire = wire_of(&grant)?;
    let checked = core_unlock::check_grant(
        &wire,
        &request,
        Judge::list(&log.lock()),
        &account_id,
        &device_id,
    )?;
    Ok(Arc::new(UnlockCheckedGrant { checked }))
}

// -------------------------------------------------------- host.unlock ops

io_record! {
    /// An open `unlock_requested` hint's sealed plaintext: the SHA-256 of
    /// the request the host asks about (what `UnlockHint.open` gives and
    /// `send_unlock_get` takes).
    pub struct UnlockPlain {
        pub request_hash: String,
    }
}

io_record! {
    /// An `unlock_pending` (the host's answer to `unlock_get` and
    /// `unlock_begin`): the request's exact statement bytes and its
    /// unlock-auth signature, and who asks (`ask`, not signed).
    pub struct UnlockPendingInfo {
        pub id: String,
        /// The `unlock_get`'s or `unlock_begin`'s `id`.
        pub re: String,
        pub unlock_id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub request: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub signature: Vec<u8>,
        /// `SHA-256(request)`.
        pub request_hash: String,
        pub ask: crate::auto_unlock::UnlockAsk,
    }
}

io_data_enum! {
    /// An `unlock_answer`'s one answer.
    pub enum UnlockAnswerBody {
        Grant { grant: UnlockGrantWire },
        Denied { denied: UnlockDenied },
    }
}

unit_enum! {
    /// What the host did with an answer (`unlock_result.outcome`).
    pub enum UnlockOutcome {
        /// It ended the unlock: a grant whose key opened the host's file, or
        /// the owner's denial.
        Accepted,
        /// An automatic refusal, recorded; the unlock stays open.
        Recorded,
        /// A grant that didn't verify or open; the unlock stays open (tell
        /// the owner the host couldn't open the key sent).
        Refused,
        /// The unlock had ended before.
        Ended,
    }
}

record! {
    /// An `unlock_result` (the host's answer to `unlock_answer`).
    pub struct UnlockResultInfo {
        pub id: String,
        /// The `unlock_answer`'s `id`.
        pub re: String,
        pub unlock_id: String,
        pub outcome: UnlockOutcome,
    }
}

#[cfg(feature = "host")]
record! {
    /// An `unlock_get` as the host reads it (feature `host`).
    pub struct UnlockGetInfo {
        pub id: String,
        pub unlock_id: String,
    }
}

#[cfg(feature = "host")]
record! {
    /// An `unlock_answer` as the host reads it (feature `host`), with the
    /// digest a resend repeats (`SHA-256(jcs({unlock_id, grant | denied}))`).
    pub struct UnlockAnswerInfo {
        pub id: String,
        pub unlock_id: String,
        pub body: UnlockAnswerBody,
        pub digest: String,
    }
}

pub(crate) fn plain_of(p: &UnlockPlain) -> Result<atem_client::push::UnlockPlain> {
    Ok(atem_client::push::UnlockPlain {
        request_hash: hash(&p.request_hash, "request_hash")?,
    })
}

pub(crate) fn plain_info(p: &atem_client::push::UnlockPlain) -> UnlockPlain {
    UnlockPlain {
        request_hash: p.request_hash.to_hex(),
    }
}

pub(crate) fn body_of(b: &UnlockAnswerBody) -> Result<ops::AnswerBody> {
    Ok(match b {
        UnlockAnswerBody::Grant { grant } => ops::AnswerBody::Grant(wire_of(grant)?),
        UnlockAnswerBody::Denied { denied } => ops::AnswerBody::Denied(denied_of(denied)?),
    })
}

#[cfg(feature = "host")]
fn body_info_of(b: &ops::AnswerBody) -> UnlockAnswerBody {
    match b {
        ops::AnswerBody::Grant(grant) => UnlockAnswerBody::Grant {
            grant: wire_info(grant),
        },
        ops::AnswerBody::Denied(denied) => UnlockAnswerBody::Denied {
            denied: denied_info(denied),
        },
    }
}

fn outcome_info(o: ops::UnlockOutcome) -> UnlockOutcome {
    match o {
        ops::UnlockOutcome::Accepted => UnlockOutcome::Accepted,
        ops::UnlockOutcome::Recorded => UnlockOutcome::Recorded,
        ops::UnlockOutcome::Refused => UnlockOutcome::Refused,
        ops::UnlockOutcome::Ended => UnlockOutcome::Ended,
    }
}

fn read_failed(what: &str) -> AtemError {
    AtemError::malformed(what)
}

/// A host's session message as the app's `ClientEvent::Family` `json`
/// carries it (`{"type":"session","data":{…}}`), its `data`.
pub(crate) fn session_data(message_json: &str) -> Result<Value> {
    let value = strict(message_json)?;
    match value.as_object() {
        Some(o) if o.len() == 2 && value["type"] == "session" && value["data"].is_object() => {
            Ok(value["data"].clone())
        }
        _ => Err(read_failed("not a session message")),
    }
}

/// Whether a host whose welcome lists `features` serves `unlock_get` and
/// `unlock_answer` (`host.unlock`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_allowed(features: Vec<String>) -> bool {
    ops::unlock_allowed(&features)
}

/// `unlock_get{id, unlock_id}`'s message (canonical JSON). Send it with
/// `ClientConnection::send_unlock_get`, which mints the `id` and checks the
/// answer against the hint; a hand-built one through `send_json` is refused.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_get_message(id: String, unlock_id: String) -> Result<String> {
    canonical(&ops::unlock_get(&id, &unlock_id))
}

/// `unlock_answer{id, unlock_id, grant | denied}`'s message (canonical
/// JSON), read back by the host's own reader (`Invalid{malformed}` for one
/// it would refuse: a denial's reason that isn't service text, a grant's
/// field over 1 KiB, an id that isn't a UUID v4). Send it with
/// `ClientConnection::send_unlock_answer`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_answer_message(
    id: String,
    unlock_id: String,
    body: UnlockAnswerBody,
) -> Result<String> {
    let message = ops::unlock_answer(&id, &unlock_id, &body_of(&body)?);
    let text = canonical(&message)?;
    ops::UnlockAnswer::decode(text.as_bytes()).map_err(read_failed)?;
    Ok(text)
}

/// A denial with `code` and `reason` (service text: 1 to 256 bytes, no
/// control, format, line or paragraph separator character, not blank;
/// `Invalid{malformed}` otherwise). Set `revoked` ("Deny and revoke":
/// `owner_denied` with `true`) and `held` on the record.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_denied(code: UnlockDeniedCode, reason: String) -> Result<UnlockDenied> {
    let denied = ops::Denied::new(denied_code_of(code), &reason)
        .map_err(|what| AtemError::malformed(&format!("a denial's {what}")))?;
    Ok(denied_info(&denied))
}

fn pending_info(p: &ops::UnlockPending) -> UnlockPendingInfo {
    UnlockPendingInfo {
        id: p.id.clone(),
        re: p.re.clone(),
        unlock_id: p.unlock_id.clone(),
        request: p.request.clone(),
        signature: p.signature.to_vec(),
        request_hash: p.request_hash().to_hex(),
        ask: crate::auto_unlock::ask_info(&p.ask),
    }
}

/// An `unlock_pending` read strictly from the message the app's
/// `ClientEvent::Family` carries (exactly its fields, UUID v4 ids, a request
/// of 1 byte to 1 KiB, a 64-byte signature, standard base64, an `ask`).
/// `Invalid{malformed}` otherwise. The connection delivers one only for its
/// own `send_unlock_get`, and only when it is the hinted request, or for its
/// own `send_unlock_begin`; and only when the request names its host.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_pending_read(message_json: String) -> Result<UnlockPendingInfo> {
    let data = session_data(&message_json)?;
    let pending = ops::UnlockPending::from_data(&data).map_err(read_failed)?;
    Ok(pending_info(&pending))
}

/// Whether `pending`'s request is the one the hint named (its SHA-256 is the
/// hint's `request_hash`). The connection checks it already.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_pending_matches(pending: UnlockPendingInfo, hinted: UnlockPlain) -> Result<bool> {
    let hinted = plain_of(&hinted)?;
    Ok(core_unlock::request_hash(&pending.request) == hinted.request_hash)
}

/// An `unlock_result` read strictly from the message the app's
/// `ClientEvent::Family` carries (exactly its fields, UUID v4 ids, one of
/// the four outcomes). `Invalid{malformed}` otherwise. Its refusals arrive
/// as `ClientEvent::Error` instead: `forbidden` (not a custodian at the
/// host's head), `stale_target` (an `unlock_id` the host doesn't know, or
/// for `unlock_get` one that ended), `invalid_request`,
/// `unsupported_version` (no `host.unlock`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_result_read(message_json: String) -> Result<UnlockResultInfo> {
    let data = session_data(&message_json)?;
    let result = ops::UnlockResult::from_data(&data).map_err(read_failed)?;
    Ok(UnlockResultInfo {
        id: result.id,
        re: result.re,
        unlock_id: result.unlock_id,
        outcome: outcome_info(result.outcome),
    })
}

/// Host role (feature `host`): an `unlock_get` as the host reads it.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_get_read(message_json: String) -> Result<UnlockGetInfo> {
    let get = ops::UnlockGet::decode(message_json.as_bytes()).map_err(read_failed)?;
    Ok(UnlockGetInfo {
        id: get.id,
        unlock_id: get.unlock_id,
    })
}

/// Host role (feature `host`): an `unlock_answer` as the host reads it, with
/// the digest a resend repeats.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_answer_read(message_json: String) -> Result<UnlockAnswerInfo> {
    let answer = ops::UnlockAnswer::decode(message_json.as_bytes()).map_err(read_failed)?;
    Ok(UnlockAnswerInfo {
        digest: answer.digest().to_hex(),
        body: body_info_of(&answer.body),
        id: answer.id,
        unlock_id: answer.unlock_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal of the checks is a denial ready to send; every code reads
    /// back through the wire's own reader.
    #[test]
    fn a_request_refusal_carries_its_denial() {
        let refusal = RequestRefusal {
            code: DeniedCode::StorageKidNotCurrent,
            reason: "the copy held is 4e5f6a7b at epoch 1".into(),
            held: Some(HeldKid {
                storage_kid: "4e5f6a7b".into(),
                epoch: 1,
            }),
        };
        let AtemError::Custody {
            code,
            detail,
            denied,
        } = AtemError::from(refusal)
        else {
            panic!("not a custody refusal");
        };
        assert_eq!(code, "storage_kid_not_current");
        assert_eq!(detail, "the copy held is 4e5f6a7b at epoch 1");
        let denied = denied.unwrap();
        assert_eq!(denied.code, UnlockDeniedCode::StorageKidNotCurrent);
        assert_eq!(
            denied.held,
            Some(UnlockHeldKid {
                storage_kid: "4e5f6a7b".into(),
                epoch: 1
            })
        );
        assert_eq!(denied_info(&denied_of(&denied).unwrap()), denied);
        for code in DeniedCode::ALL {
            assert_eq!(denied_code_of(denied_code_info(code)), code);
        }
        // A reason that isn't service text is replaced by the code.
        let AtemError::Custody { denied, .. } =
            AtemError::from(RequestRefusal::new(DeniedCode::Time, "a\nb"))
        else {
            panic!()
        };
        assert_eq!(denied.unwrap().reason, "time");
    }

    #[test]
    fn a_floor_is_read_by_the_cores_rule() {
        let floor = CustodyFloor {
            host_trust_gen: 1,
            epoch: 2,
            body_hash: "ab".repeat(32),
        };
        assert_eq!(floor_info(&floor_of(&floor).unwrap()), floor);
        for bad in [
            CustodyFloor {
                epoch: 0,
                ..floor.clone()
            },
            CustodyFloor {
                host_trust_gen: 1 << 53,
                ..floor.clone()
            },
            CustodyFloor {
                body_hash: "AB".repeat(32),
                ..floor.clone()
            },
        ] {
            assert_eq!(floor_of(&bad).unwrap_err().code(), "malformed");
        }
        let higher = CustodyFloor {
            epoch: 3,
            ..floor.clone()
        };
        let raised = custody_floor_raise(Some(floor.clone()), higher.clone()).unwrap();
        assert_eq!((raised.floor, raised.moved), (higher.clone(), true));
        let kept = custody_floor_raise(Some(higher.clone()), floor.clone()).unwrap();
        assert_eq!((kept.floor, kept.moved), (higher, false));
        let first = custody_floor_raise(None, floor.clone()).unwrap();
        assert_eq!((first.floor, first.moved), (floor, true));
    }
}
