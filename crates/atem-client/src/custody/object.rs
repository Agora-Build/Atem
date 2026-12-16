//! The custody object (e2e-encryption.md "Unlock custody (#234)", "The
//! object", "The seal", "The signature"; agreed with Astation, #120
//! 7727695614): at each rotation the host writes one copy of its new
//! storage key per custodian, an r9 signed object with a sealed part.
//!
//! ```text
//! {"body":{"type":"atem-custody","v":1,"account_id","genesis_hash","host_id",
//!          "host_trust_gen","unlock_auth_pub","custodian":{"device_id","enc_kid"},
//!          "epoch","storage_kid","prev_storage_kid"?,"key_check","created_at",
//!          "signed_at_head":{"seq","hash"},"sealed_hash"},
//!  "sig","enc","ct"}
//! ```
//!
//! - the seal: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//!   ChaCha20-Poly1305, to the custodian's device-list `enc_key`, an empty
//!   AAD, the plaintext the 32-byte storage key, raw, and [`seal_info`];
//! - `key_check = SHA-256(enc(["atem-custody-key-check-v1", account_id,
//!   host_id, u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`
//!   ([`key_check`]); `sealed_hash = SHA-256(enc([enc, ct]))`
//!   ([`sealed_hash`]): both under the signature alone, as
//!   `signed_at_head` is;
//! - the signature: Ed25519 (`verify_strict`) by the host's
//!   `host_channel_key` over `enc(["atem-custody-v1", jcs(body)])`, whose
//!   public half is the `host_key` of the host's newest `add_host`.
//!
//! Every copy of one rotation shares its [`Rotation`] (and so its
//! `key_check`); a copy adds its custodian and its own seal.
//!
//! The host's builder comes in two steps, because the cred agent holds the
//! storage key and the runtime the `host_channel_key` (plan ruling O2: the
//! agent builds the bodies, the runtime only signs): [`seal_body`] gives a
//! [`SealedCopy`], whose [`SealedCopy::sign`] gives the [`CustodyObject`];
//! [`seal_copy`] is both. [`SealedCopy::from_parts`] reads back what the
//! agent hands the runtime.
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::custodians::{Custodian, custodians};
use super::{Code, CustodyResult, Refusal};
use crate::canonical::{self, Numbers};
use crate::domain::{self, SignLabel};
use crate::encoding::{Hash32, b64u, b64u_decode, enc, hex_decode_array, u64_field};
use crate::error::{Error, Result};
use crate::hpke::{self, Sealed};
use crate::keys::{Alg, PublicKey, enc_kid};
use crate::membership::entry::id_ok;
use crate::membership::{Head, Membership};
use crate::provider::{KeyId, KeyProvider};
use crate::signed::{self, SealedPart, SignedObject};

/// The body's `type`.
pub const BODY_TYPE: &str = "atem-custody";
/// The storage key a copy seals: 32 bytes, raw.
pub const STORAGE_KEY_BYTES: usize = 32;
/// `sig`: an Ed25519 signature.
pub const SIG_BYTES: usize = 64;
/// `enc`: the HPKE encapsulated key.
pub const ENC_BYTES: usize = 32;
/// `ct`: the 32-byte key and its 16-byte tag.
pub const CT_BYTES: usize = STORAGE_KEY_BYTES + 16;
/// `account_id`: 1 to 128 bytes of UTF-8.
pub const MAX_ACCOUNT_ID_BYTES: usize = 128;
/// A body's `jcs` is at most this long (§R9.1).
pub const MAX_BODY_BYTES: usize = signed::MAX_BODY_BYTES;
/// The object, as it arrives, is at most this long (§R9.1).
pub const MAX_OBJECT_BYTES: usize = signed::MAX_OBJECT_BYTES;

/// The order of a host's copies: `(host_trust_gen, epoch)`, compared in
/// that order ("Order"). Storage kids are random and never order anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    pub host_trust_gen: u64,
    pub epoch: u64,
}

/// What every copy of one rotation shares: the host, its generation and
/// unlock-auth key, the epoch, the new key's kid and its predecessor's, when
/// the host drew it (on its delegated clock `D`), and the head of the
/// committed list it judged the custodians at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// 1 to 128 bytes of UTF-8: the device list's account.
    pub account_id: String,
    /// The list's genesis.
    pub genesis_hash: Hash32,
    /// The list's id rule: the host's `add_host` `host_id`.
    pub host_id: String,
    /// 1 to 2^53−1: the generation of the host's newest `add_host`.
    pub host_trust_gen: u64,
    /// The host's unlock-auth key (Ed25519), which signs its unlock
    /// requests.
    pub unlock_auth_pub: [u8; 32],
    /// 1 to 2^53−1: the rotation within the generation, from 1.
    pub epoch: u64,
    /// 8 lowercase hex: the sealed key's id.
    pub storage_kid: String,
    /// 8 lowercase hex, never `storage_kid`: the kid of the sealed file
    /// this key replaces; absent at a host's first sealing.
    pub prev_storage_kid: Option<String>,
    /// 0 to 2^53−1, ms on the host's delegated clock `D`.
    pub created_at: u64,
    /// The head of the host's committed list it judged the custodians at.
    pub signed_at_head: Head,
}

impl Rotation {
    pub fn order(&self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }

    /// This rotation's `key_check` of `storage_key`.
    pub fn key_check(&self, storage_key: &[u8]) -> Hash32 {
        key_check(
            &self.account_id,
            &self.host_id,
            self.host_trust_gen,
            self.epoch,
            &self.storage_kid,
            storage_key,
        )
    }
}

/// A copy's `custodian`: who it is sealed for, and to which `enc_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodianRef {
    /// The list's id rule.
    pub device_id: String,
    /// 16 lowercase hex: R9.9's `enc_kid` of the `enc_key` sealed to.
    pub enc_kid: String,
}

/// A custody object's body, read strictly ([`CustodyObject::parse`]) or
/// built by [`seal_body`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyBody {
    pub rotation: Rotation,
    pub custodian: CustodianRef,
    /// `SHA-256(enc(["atem-custody-key-check-v1", …, storage_key]))`.
    pub key_check: Hash32,
    /// `SHA-256(enc([enc, ct]))`.
    pub sealed_hash: Hash32,
}

impl CustodyBody {
    pub fn order(&self) -> Order {
        self.rotation.order()
    }

    /// The seal's HPKE `info` for this body ([`seal_info`]).
    pub fn seal_info(&self) -> Vec<u8> {
        seal_info(&self.rotation, &self.custodian)
    }

    /// The wire body (no `prev_storage_kid` when there is none).
    pub fn to_json(&self) -> Value {
        let r = &self.rotation;
        let mut o = Map::new();
        o.insert("type".into(), json!(BODY_TYPE));
        o.insert("v".into(), json!(1));
        o.insert("account_id".into(), json!(r.account_id));
        o.insert("genesis_hash".into(), json!(r.genesis_hash.to_hex()));
        o.insert("host_id".into(), json!(r.host_id));
        o.insert("host_trust_gen".into(), json!(r.host_trust_gen));
        o.insert("unlock_auth_pub".into(), json!(b64u(&r.unlock_auth_pub)));
        o.insert(
            "custodian".into(),
            json!({"device_id": self.custodian.device_id, "enc_kid": self.custodian.enc_kid}),
        );
        o.insert("epoch".into(), json!(r.epoch));
        o.insert("storage_kid".into(), json!(r.storage_kid));
        if let Some(prev) = &r.prev_storage_kid {
            o.insert("prev_storage_kid".into(), json!(prev));
        }
        o.insert("key_check".into(), json!(self.key_check.to_hex()));
        o.insert("created_at".into(), json!(r.created_at));
        o.insert("signed_at_head".into(), r.signed_at_head.to_json());
        o.insert("sealed_hash".into(), json!(self.sealed_hash.to_hex()));
        Value::Object(o)
    }

    /// The strict reader of a body: exactly its fields, each by its rule.
    /// Every refusal is `malformed`.
    pub fn read(body: &Value) -> CustodyResult<CustodyBody> {
        const REQUIRED: [&str; 14] = [
            "type",
            "v",
            "account_id",
            "genesis_hash",
            "host_id",
            "host_trust_gen",
            "unlock_auth_pub",
            "custodian",
            "epoch",
            "storage_kid",
            "key_check",
            "created_at",
            "signed_at_head",
            "sealed_hash",
        ];
        let o = body
            .as_object()
            .ok_or_else(|| Refusal::malformed("the body isn't an object"))?;
        let optional = usize::from(o.contains_key("prev_storage_kid"));
        if o.len() != REQUIRED.len() + optional || !REQUIRED.iter().all(|k| o.contains_key(*k)) {
            return Err(Refusal::malformed(
                "the body's fields aren't exactly the custody body's",
            ));
        }
        if o["type"].as_str() != Some(BODY_TYPE) {
            return Err(Refusal::malformed("type isn't atem-custody"));
        }
        if o["v"].as_u64() != Some(1) {
            return Err(Refusal::malformed("v isn't 1"));
        }
        let text = |k: &'static str| {
            o[k].as_str()
                .ok_or_else(|| Refusal::malformed(format!("{k} isn't a string")))
        };
        let integer = |k: &'static str, low: u64| {
            o[k].as_u64()
                .filter(|n| *n >= low)
                .ok_or_else(|| Refusal::malformed(format!("{k} isn't an integer from {low}")))
        };
        let hash = |k: &'static str| {
            Hash32::from_hex(text(k)?)
                .map_err(|_| Refusal::malformed(format!("{k} isn't 64 lowercase hex")))
        };
        let account_id = text("account_id")?;
        if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_BYTES {
            return Err(Refusal::malformed("account_id isn't 1 to 128 bytes"));
        }
        let genesis_hash = hash("genesis_hash")?;
        let host_id = text("host_id")?;
        if !id_ok(host_id) {
            return Err(Refusal::malformed("host_id is outside the id rule"));
        }
        let host_trust_gen = integer("host_trust_gen", 1)?;
        let unlock_auth_pub = b64u_decode(text("unlock_auth_pub")?)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| Refusal::malformed("unlock_auth_pub isn't base64url of 32 bytes"))?;
        let custodian = read_custodian(&o["custodian"])?;
        let epoch = integer("epoch", 1)?;
        let storage_kid = text("storage_kid")?;
        if !kid_ok(storage_kid) {
            return Err(Refusal::malformed("storage_kid isn't 8 lowercase hex"));
        }
        let prev_storage_kid = match o.get("prev_storage_kid") {
            None => None,
            Some(prev) => {
                let prev = prev
                    .as_str()
                    .filter(|p| kid_ok(p))
                    .ok_or_else(|| Refusal::malformed("prev_storage_kid isn't 8 lowercase hex"))?;
                if prev == storage_kid {
                    return Err(Refusal::malformed("prev_storage_kid is storage_kid"));
                }
                Some(prev.to_owned())
            }
        };
        let key_check = hash("key_check")?;
        let created_at = integer("created_at", 0)?;
        let signed_at_head = Head::from_json(&o["signed_at_head"]).ok_or_else(|| {
            Refusal::malformed("signed_at_head isn't {seq from 1, hash of 64 lowercase hex}")
        })?;
        let sealed_hash = hash("sealed_hash")?;
        Ok(CustodyBody {
            rotation: Rotation {
                account_id: account_id.to_owned(),
                genesis_hash,
                host_id: host_id.to_owned(),
                host_trust_gen,
                unlock_auth_pub,
                epoch,
                storage_kid: storage_kid.to_owned(),
                prev_storage_kid,
                created_at,
                signed_at_head,
            },
            custodian,
            key_check,
            sealed_hash,
        })
    }
}

fn read_custodian(value: &Value) -> CustodyResult<CustodianRef> {
    let c = value
        .as_object()
        .filter(|c| c.len() == 2)
        .ok_or_else(|| Refusal::malformed("custodian isn't exactly {device_id, enc_kid}"))?;
    let device_id = c
        .get("device_id")
        .and_then(Value::as_str)
        .filter(|id| id_ok(id))
        .ok_or_else(|| Refusal::malformed("custodian.device_id is outside the id rule"))?;
    let enc_kid = c
        .get("enc_kid")
        .and_then(Value::as_str)
        .filter(|k| hex_decode_array::<8>(k).is_ok())
        .ok_or_else(|| Refusal::malformed("custodian.enc_kid isn't 16 lowercase hex"))?;
    Ok(CustodianRef {
        device_id: device_id.to_owned(),
        enc_kid: enc_kid.to_owned(),
    })
}

/// A storage kid: 8 lowercase hex.
pub(crate) fn kid_ok(kid: &str) -> bool {
    hex_decode_array::<4>(kid).is_ok()
}

/// `key_check = SHA-256(enc(["atem-custody-key-check-v1", account_id,
/// host_id, u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`:
/// lets whoever holds the key (a manager that received it another way, the
/// bridge; the host reading the Station's answers) check it against the
/// host's signature.
///
/// The key is hashed where it lies: each field goes to the hasher after its
/// 4-byte length, as `enc` lays them out, so no buffer of this crate holds a
/// copy of it (`enc` would, freed unwiped). The hasher's own 64-byte block,
/// on the stack, is the one residue (sha2 0.10 doesn't wipe it), as for
/// every hash, HMAC or HKDF of a secret in the core.
pub fn key_check(
    account_id: &str,
    host_id: &str,
    host_trust_gen: u64,
    epoch: u64,
    storage_kid: &str,
    storage_key: &[u8],
) -> Hash32 {
    let mut hasher = Sha256::new();
    for field in [
        domain::CUSTODY_KEY_CHECK.as_bytes(),
        account_id.as_bytes(),
        host_id.as_bytes(),
        &u64_field(host_trust_gen),
        &u64_field(epoch),
        storage_kid.as_bytes(),
        storage_key,
    ] {
        let len = u32::try_from(field.len()).expect("a key_check field is under 4 GiB");
        hasher.update(len.to_be_bytes());
        hasher.update(field);
    }
    Hash32(hasher.finalize().into())
}

/// The seal's HPKE `info`: `enc(["atem-custody-seal-v1", account_id,
/// genesis_hash, host_id, u64(host_trust_gen), unlock_auth_pub,
/// custodian.device_id, custodian.enc_kid, u64(epoch), storage_kid,
/// prev_storage_kid (the empty field when absent), u64(created_at)])`,
/// `genesis_hash` and `unlock_auth_pub` their 32 raw bytes, `enc_kid` its 16
/// hex characters. Everything but `type`, `v`, `key_check`, `signed_at_head`
/// and `sealed_hash`, so a sealed part opens only under the body it was made
/// for.
pub fn seal_info(rotation: &Rotation, custodian: &CustodianRef) -> Vec<u8> {
    enc(&[
        domain::CUSTODY_SEAL.as_bytes(),
        rotation.account_id.as_bytes(),
        rotation.genesis_hash.as_bytes(),
        rotation.host_id.as_bytes(),
        &u64_field(rotation.host_trust_gen),
        &rotation.unlock_auth_pub,
        custodian.device_id.as_bytes(),
        custodian.enc_kid.as_bytes(),
        &u64_field(rotation.epoch),
        rotation.storage_kid.as_bytes(),
        rotation
            .prev_storage_kid
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
        &u64_field(rotation.created_at),
    ])
}

/// `sealed_hash = SHA-256(enc([enc, ct]))`, `enc` the encapsulated key.
pub fn sealed_hash(enc: &[u8], ct: &[u8]) -> Hash32 {
    Hash32::of_enc(&[enc, ct])
}

/// A custody object, read strictly (step 1 of a read) or built and signed
/// by the host. Not yet verified: [`super::check_copy`] does that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyObject {
    object: SignedObject,
    body: CustodyBody,
    enc: [u8; ENC_BYTES],
    ct: [u8; CT_BYTES],
}

impl CustodyObject {
    /// The strict read of the wire bytes, step 1 of every check: at most 16
    /// KiB as received, strict I-JSON (no duplicate key, no `null`, integers
    /// up to 2^53−1), exactly `body`, `sig`, `enc` and `ct`, the body's exact
    /// fields by their rules and at most 4,096 bytes of `jcs`, `sig` 64
    /// bytes, `enc` 32 and `ct` 48, each base64url without padding. Every
    /// refusal is `malformed`. Nothing is verified or opened.
    pub fn parse(bytes: &[u8]) -> CustodyResult<CustodyObject> {
        let object = SignedObject::parse(bytes)
            .map_err(|e| Refusal::malformed(format!("not a signed object: {e}")))?;
        Self::from_signed(object)
    }

    fn from_signed(object: SignedObject) -> CustodyResult<CustodyObject> {
        if object.label() != SignLabel::Custody {
            return Err(Refusal::malformed("type isn't atem-custody"));
        }
        let body = CustodyBody::read(object.body())?;
        if object.sig().len() != SIG_BYTES {
            return Err(Refusal::malformed("sig isn't 64 bytes"));
        }
        let sealed = object
            .sealed()
            .ok_or_else(|| Refusal::malformed("no enc and ct beside the body"))?;
        let enc: [u8; ENC_BYTES] = sealed
            .enc
            .as_slice()
            .try_into()
            .map_err(|_| Refusal::malformed("enc isn't 32 bytes"))?;
        let ct: [u8; CT_BYTES] = sealed
            .ct
            .as_slice()
            .try_into()
            .map_err(|_| Refusal::malformed("ct isn't 48 bytes"))?;
        Ok(CustodyObject {
            object,
            body,
            enc,
            ct,
        })
    }

    pub fn body(&self) -> &CustodyBody {
        &self.body
    }

    pub fn order(&self) -> Order {
        self.body.order()
    }

    /// The signed object (its `jcs`, signature and signing input).
    pub fn object(&self) -> &SignedObject {
        &self.object
    }

    /// `jcs(body)`.
    pub fn jcs(&self) -> &str {
        self.object.jcs()
    }

    /// `SHA-256(jcs(body))`: what a custodian's floor keeps of the copy.
    pub fn body_hash(&self) -> Hash32 {
        Hash32::of(self.jcs().as_bytes())
    }

    pub fn sig(&self) -> &[u8] {
        self.object.sig()
    }

    pub fn enc(&self) -> &[u8; ENC_BYTES] {
        &self.enc
    }

    pub fn ct(&self) -> &[u8; CT_BYTES] {
        &self.ct
    }

    /// Whether `sealed_hash` names this object's `enc` and `ct` (read step
    /// 11).
    pub fn sealed_ok(&self) -> bool {
        sealed_hash(&self.enc, &self.ct) == self.body.sealed_hash
    }

    /// Verifies the signature with `host_key` (the host's newest
    /// `add_host`'s, which the caller takes from its list).
    pub fn verify(&self, host_key: &PublicKey) -> bool {
        self.object.verify(host_key).is_ok()
    }

    /// The wire object.
    pub fn to_json(&self) -> Value {
        self.object.to_json()
    }

    /// The wire object's bytes (compact JSON).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_json().to_string().into_bytes()
    }
}

/// A copy sealed and not yet signed: what the cred agent hands the runtime
/// (plan ruling O2), its body and its sealed part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCopy {
    body: CustodyBody,
    enc: [u8; ENC_BYTES],
    ct: [u8; CT_BYTES],
}

impl SealedCopy {
    /// Reads back a body and a sealed part as the agent hands them: the
    /// body's JSON bytes strictly (at most 16 KiB as received, strict I-JSON:
    /// a duplicate key is refused, never collapsed; then the body's rules and
    /// at most 4,096 bytes of `jcs`), `enc` 32 and `ct` 48 bytes, and
    /// `sealed_hash` naming them. Refused `malformed`, or `bad_sealed` for a
    /// `sealed_hash` that names another sealed part.
    pub fn from_parts(body: &[u8], enc: &[u8], ct: &[u8]) -> CustodyResult<SealedCopy> {
        let value = canonical::parse_strict(body, MAX_OBJECT_BYTES, Numbers::IntegersOnly)
            .map_err(|e| Refusal::malformed(format!("the body isn't strict I-JSON: {e:?}")))?;
        let body = check_built(&value)?;
        let enc: [u8; ENC_BYTES] = enc
            .try_into()
            .map_err(|_| Refusal::malformed("enc isn't 32 bytes"))?;
        let ct: [u8; CT_BYTES] = ct
            .try_into()
            .map_err(|_| Refusal::malformed("ct isn't 48 bytes"))?;
        if sealed_hash(&enc, &ct) != body.sealed_hash {
            return Err(Refusal::new(
                Code::BadSealed,
                "sealed_hash names another sealed part",
            ));
        }
        Ok(SealedCopy { body, enc, ct })
    }

    pub fn body(&self) -> &CustodyBody {
        &self.body
    }

    /// The body's compact JSON, as the agent hands it to the runtime.
    pub fn body_json(&self) -> String {
        self.body.to_json().to_string()
    }

    pub fn enc(&self) -> &[u8; ENC_BYTES] {
        &self.enc
    }

    pub fn ct(&self) -> &[u8; CT_BYTES] {
        &self.ct
    }

    /// Signs the body with the host's `host_channel_key` behind `provider`
    /// (Ed25519 only; another algorithm is `Error::WrongAlg`), the sealed
    /// part beside it.
    pub fn sign(&self, provider: &dyn KeyProvider, host_key: &KeyId) -> Result<CustodyObject> {
        if provider.public_key(host_key)?.alg() != Alg::Ed25519 {
            return Err(Error::WrongAlg);
        }
        let object =
            SignedObject::sign(provider, host_key, self.body.to_json())?.with_sealed(SealedPart {
                enc: self.enc.to_vec(),
                ct: self.ct.to_vec(),
            });
        CustodyObject::from_signed(object).map_err(|_| Error::Malformed("not a custody object"))
    }
}

/// Seals `storage_key` for `custodian` under `rotation` with a fresh
/// ephemeral (the cred agent's side): the `info` of this body, an empty
/// AAD, the custodian's `enc_key` (X25519), then the body with its
/// `key_check` and `sealed_hash`. The fields are checked by the body's own
/// reader before anything is sealed: anything it would refuse is refused
/// here, `Error::Malformed`. Nothing here checks the rotation against a
/// device list: [`seal_rotation`] does, and seals to its custodians.
pub fn seal_body(
    rotation: &Rotation,
    custodian: &Custodian,
    storage_key: &[u8; STORAGE_KEY_BYTES],
) -> Result<SealedCopy> {
    let (custodian, recipient, info) = prepare(rotation, custodian)?;
    let sealed = hpke::seal(&recipient, &info, b"", storage_key)?;
    finish_body(rotation, custodian, storage_key, sealed)
}

/// One copy of a rotation per custodian at `list`'s head (the host's
/// committed list), each sealed with a fresh ephemeral ([`seal_body`]), by
/// device id. It fails closed (`Error::Malformed`), sealing nothing:
/// - on a frozen list: the host writes no new copies until its list is
///   reconciled (e2e-encryption.md "The host's head");
/// - unless the rotation is the list's: its account and genesis,
///   `signed_at_head` the list's head, and the host current there at the
///   rotation's generation (a copy every reader would refuse,
///   `head_mismatch`, `not_a_custodian` or a generation not current, is
///   never sealed);
/// - with no custodian at the head: an unlocked host with no custodian
///   writes nothing ("No custodian left"), so no `.next` is ever promoted
///   that nobody holds.
pub fn seal_rotation(
    list: &Membership,
    rotation: &Rotation,
    storage_key: &[u8; STORAGE_KEY_BYTES],
) -> Result<Vec<SealedCopy>> {
    if list.frozen().is_some() {
        return Err(Error::Malformed(
            "the list is frozen: no new copies until it is reconciled",
        ));
    }
    if rotation.account_id != list.account_id() || rotation.genesis_hash != list.genesis_hash() {
        return Err(Error::Malformed("the rotation is another list's"));
    }
    if rotation.signed_at_head != list.head() {
        return Err(Error::Malformed("the rotation isn't at the list's head"));
    }
    if list.host(&rotation.host_id).map(|h| h.host_trust_gen) != Some(rotation.host_trust_gen) {
        return Err(Error::Malformed(
            "the host isn't current at the rotation's generation",
        ));
    }
    let custodians = custodians(list);
    if custodians.is_empty() {
        return Err(Error::Malformed("no custodian at the list's head"));
    }
    custodians
        .iter()
        .map(|custodian| seal_body(rotation, custodian, storage_key))
        .collect()
}

/// `seal_body` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
pub fn seal_body_with_ikm(
    rotation: &Rotation,
    custodian: &Custodian,
    storage_key: &[u8; STORAGE_KEY_BYTES],
    ikm_e: &[u8; 32],
) -> Result<SealedCopy> {
    let (custodian, recipient, info) = prepare(rotation, custodian)?;
    let sealed = hpke::seal_with_ikm(&recipient, &info, b"", storage_key, ikm_e)?;
    finish_body(rotation, custodian, storage_key, sealed)
}

/// The host's whole builder: [`seal_body`], then [`SealedCopy::sign`] with
/// its `host_channel_key`.
pub fn seal_copy(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    rotation: &Rotation,
    custodian: &Custodian,
    storage_key: &[u8; STORAGE_KEY_BYTES],
) -> Result<CustodyObject> {
    seal_body(rotation, custodian, storage_key)?.sign(provider, host_key)
}

/// `seal_copy` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
pub fn seal_copy_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    rotation: &Rotation,
    custodian: &Custodian,
    storage_key: &[u8; STORAGE_KEY_BYTES],
    ikm_e: &[u8; 32],
) -> Result<CustodyObject> {
    seal_body_with_ikm(rotation, custodian, storage_key, ikm_e)?.sign(provider, host_key)
}

/// A body value by the rules of a signed body (`jcs` at most 4,096 bytes,
/// no array, `v` 1) and then the reader's: one rule for what is built and
/// what is read.
fn check_built(body: &Value) -> CustodyResult<CustodyBody> {
    signed::check_body(body)
        .ok()
        .filter(|(label, _)| *label == SignLabel::Custody)
        .ok_or_else(|| Refusal::malformed("not a custody body within its bounds"))?;
    CustodyBody::read(body)
}

/// The custodian as the body names it, its X25519 key, and the `info`,
/// once the rotation's fields pass the reader's rules (checked on the body
/// with placeholder hashes, which have the real ones' form): nothing is
/// sealed for fields a reader would refuse.
fn prepare(
    rotation: &Rotation,
    custodian: &Custodian,
) -> Result<(CustodianRef, [u8; 32], Vec<u8>)> {
    if custodian.enc_key.alg() != Alg::X25519 {
        return Err(Error::WrongAlg);
    }
    let recipient = *custodian.enc_key.as_32().ok_or(Error::BadKey)?;
    let custodian = CustodianRef {
        device_id: custodian.device_id.clone(),
        enc_kid: enc_kid(&custodian.enc_key)?,
    };
    let probe = CustodyBody {
        rotation: rotation.clone(),
        custodian: custodian.clone(),
        key_check: Hash32([0; 32]),
        sealed_hash: Hash32([0; 32]),
    };
    check_built(&probe.to_json()).map_err(|_| {
        Error::Malformed("the rotation's fields are outside the custody body's rules")
    })?;
    let info = seal_info(rotation, &custodian);
    Ok((custodian, recipient, info))
}

fn finish_body(
    rotation: &Rotation,
    custodian: CustodianRef,
    storage_key: &[u8; STORAGE_KEY_BYTES],
    sealed: Sealed,
) -> Result<SealedCopy> {
    let ct: [u8; CT_BYTES] = sealed
        .ct
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("a sealed storage key is 48 bytes"))?;
    Ok(SealedCopy {
        body: CustodyBody {
            rotation: rotation.clone(),
            custodian,
            key_check: rotation.key_check(storage_key),
            sealed_hash: sealed.hash(),
        },
        enc: sealed.enc,
        ct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::SoftwareKeys;

    const ACCOUNT: &str = "acct-test-1";

    /// A host key (Ed25519, 32 × 07) and a custodian `enc_key` (X25519,
    /// 32 × 09), and a copy of a 32 × ee key sealed to it.
    fn copy() -> (SoftwareKeys, CustodyObject) {
        let mut keys = SoftwareKeys::new();
        keys.insert_ed25519(KeyId::new("host"), &[7; 32]);
        keys.insert_x25519(KeyId::new("enc"), &[9; 32]);
        let enc_key = keys.public_key(&KeyId::new("enc")).unwrap();
        let custodian = Custodian {
            device_id: "dev-mac".into(),
            auth_key: keys.public_key(&KeyId::new("host")).unwrap(),
            enc_kid: enc_kid(&enc_key).unwrap(),
            enc_key,
        };
        let rotation = Rotation {
            account_id: ACCOUNT.into(),
            genesis_hash: Hash32([0x11; 32]),
            host_id: "host-a".into(),
            host_trust_gen: 1,
            unlock_auth_pub: [0x33; 32],
            epoch: 2,
            storage_kid: "5c6d7e8f".into(),
            prev_storage_kid: Some("4e5f6a7b".into()),
            created_at: 1_793_264_100_000,
            signed_at_head: Head {
                seq: 7,
                hash: Hash32([0x22; 32]),
            },
        };
        let object = seal_copy(
            &keys,
            &KeyId::new("host"),
            &rotation,
            &custodian,
            &[0xee; 32],
        )
        .unwrap();
        (keys, object)
    }

    fn parse(value: &Value) -> CustodyResult<CustodyObject> {
        CustodyObject::parse(value.to_string().as_bytes())
    }

    fn malformed(value: &Value, what: &str) {
        assert_eq!(
            parse(value).map(|_| ()).map_err(|r| r.code),
            Err(Code::Malformed),
            "{what}"
        );
    }

    #[test]
    fn a_built_copy_reads_back() {
        let (_, object) = copy();
        assert_eq!(parse(&object.to_json()).unwrap(), object);
        assert!(object.sealed_ok());
        assert_eq!(
            object.order(),
            Order {
                host_trust_gen: 1,
                epoch: 2
            }
        );
        assert_eq!(object.body_hash(), Hash32::of(object.jcs().as_bytes()));
        // Whitespace as received is fine within 16 KiB.
        let spaced = serde_json::to_string_pretty(&object.to_json()).unwrap();
        assert_eq!(CustodyObject::parse(spaced.as_bytes()).unwrap(), object);
    }

    /// Every field's rule, and the object's own: each refusal `malformed`.
    #[test]
    fn the_body_is_read_strictly() {
        let (_, object) = copy();
        let wire = object.to_json();
        let edit = |f: &dyn Fn(&mut Value)| {
            let mut w = wire.clone();
            f(&mut w);
            w
        };
        let body = |k: &'static str, v: Value| edit(&move |w: &mut Value| w["body"][k] = v.clone());
        for (k, v) in [
            ("v", json!(2)),
            ("v", json!("1")),
            ("type", json!("atem-envelope")),
            ("account_id", json!("")),
            ("account_id", json!("a".repeat(129))),
            ("account_id", json!(7)),
            ("genesis_hash", json!("AB".repeat(32))),
            ("genesis_hash", json!("ab".repeat(31))),
            ("host_id", json!("host a")),
            ("host_id", json!("h".repeat(129))),
            ("host_id", json!("")),
            ("host_trust_gen", json!(0)),
            ("host_trust_gen", json!(true)),
            ("host_trust_gen", json!("1")),
            ("unlock_auth_pub", json!(b64u(&[1; 33]))),
            (
                "unlock_auth_pub",
                json!("F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4="),
            ),
            (
                "unlock_auth_pub",
                json!("F8t5+ytBIPKx7GXkGY1uCLKOgT/rAeSkAIObheGAgM4"),
            ),
            ("custodian", json!({"device_id": "dev-mac"})),
            (
                "custodian",
                json!({"device_id": "dev mac", "enc_kid": "742c1f83d7133047"}),
            ),
            (
                "custodian",
                json!({"device_id": "dev-mac", "enc_kid": "742C1F83D7133047"}),
            ),
            (
                "custodian",
                json!({"device_id": "dev-mac", "enc_kid": "742c1f83d7133047", "x": 1}),
            ),
            ("custodian", json!("dev-mac")),
            ("epoch", json!(0)),
            ("epoch", json!(-1)),
            ("storage_kid", json!("5c6d7e8")),
            ("storage_kid", json!("5c6d7e8f0")),
            ("storage_kid", json!("5C6D7E8F")),
            ("prev_storage_kid", json!("5c6d7e8f")),
            ("prev_storage_kid", json!("")),
            ("key_check", json!("00")),
            ("created_at", json!(-1)),
            ("signed_at_head", json!({"seq": 0, "hash": "22".repeat(32)})),
            ("signed_at_head", json!({"seq": 7})),
            (
                "signed_at_head",
                json!({"seq": 7, "hash": "22".repeat(32), "x": 1}),
            ),
            ("sealed_hash", json!("zz".repeat(32))),
            ("extra", json!("x")),
            ("epoch", json!([2])),
        ] {
            malformed(&body(k, v.clone()), &format!("{k}: {v}"));
        }
        for k in [
            "epoch",
            "key_check",
            "custodian",
            "created_at",
            "sealed_hash",
        ] {
            malformed(
                &edit(&|w: &mut Value| {
                    w["body"].as_object_mut().unwrap().remove(k);
                }),
                &format!("no {k}"),
            );
        }
        // Beside the body: exactly sig, enc and ct, of 64, 32 and 48 bytes.
        for (k, v) in [
            ("sig", json!(b64u(&[1; 63]))),
            ("sig", json!(b64u(&[1; 65]))),
            ("enc", json!(b64u(&[1; 31]))),
            ("enc", json!(b64u(&[1; 33]))),
            ("ct", json!(b64u(&[1; 47]))),
            ("ct", json!(b64u(&[1; 49]))),
            ("kit_sig", json!(b64u(&[1; 64]))),
            ("note", json!("x")),
        ] {
            malformed(
                &edit(&|w: &mut Value| w[k] = v.clone()),
                &format!("{k}: {v}"),
            );
        }
        for k in ["enc", "ct", "sig", "body"] {
            malformed(
                &edit(&|w: &mut Value| {
                    w.as_object_mut().unwrap().remove(k);
                }),
                &format!("no {k}"),
            );
        }
        // No prev_storage_kid at all: a host's first sealing.
        let first = edit(&|w: &mut Value| {
            w["body"]
                .as_object_mut()
                .unwrap()
                .remove("prev_storage_kid");
        });
        assert!(parse(&first).is_ok());
    }

    /// What strict I-JSON refuses before the body's rules: `null`, a
    /// duplicate key, an integer beyond 2^53−1, a fraction, and an object
    /// over 16 KiB as received.
    #[test]
    fn the_object_is_strict_i_json_within_16_kib() {
        let (_, object) = copy();
        let text = object.to_json().to_string();
        let refused = |text: &str, what: &str| {
            assert_eq!(
                CustodyObject::parse(text.as_bytes())
                    .map(|_| ())
                    .map_err(|r| r.code),
                Err(Code::Malformed),
                "{what}"
            );
        };
        refused(&text.replace("\"epoch\":2", "\"epoch\":null"), "null");
        refused(
            &text.replace("\"epoch\":2", "\"epoch\":2,\"epoch\":2"),
            "duplicate",
        );
        refused(
            &text.replace("\"epoch\":2", "\"epoch\":9007199254740992"),
            "2^53",
        );
        refused(&text.replace("\"epoch\":2", "\"epoch\":2.0"), "a fraction");
        refused(&text.replace("\"epoch\":2", "\"epoch\":2e0"), "an exponent");
        // 2^53−1 is an integer the reader takes (its signature then fails).
        let max = text.replace("\"epoch\":2", "\"epoch\":9007199254740991");
        assert!(CustodyObject::parse(max.as_bytes()).is_ok());
        // Padded to 16 KiB and one byte more.
        let pad = |n: usize| format!("{}{}", " ".repeat(n - text.len()), text);
        assert!(CustodyObject::parse(pad(MAX_OBJECT_BYTES).as_bytes()).is_ok());
        refused(&pad(MAX_OBJECT_BYTES + 1), "over 16 KiB");
        refused("[]", "not an object");
        refused(
            "{\"body\":{\"type\":\"atem-custody\",\"v\":1},\"sig\":\"AA\"}",
            "no fields",
        );
    }

    #[test]
    fn key_check_and_info_follow_their_definitions() {
        let (_, object) = copy();
        let b = object.body();
        let r = &b.rotation;
        assert_eq!(
            b.key_check,
            Hash32::of_enc(&[
                b"atem-custody-key-check-v1",
                ACCOUNT.as_bytes(),
                b"host-a",
                &1u64.to_be_bytes(),
                &2u64.to_be_bytes(),
                b"5c6d7e8f",
                &[0xee; 32],
            ])
        );
        let info = crate::encoding::dec(&b.seal_info())
            .unwrap()
            .iter()
            .map(|f| f.to_vec())
            .collect::<Vec<_>>();
        assert_eq!(info.len(), 12);
        assert_eq!(info[0], b"atem-custody-seal-v1");
        assert_eq!(info[2], r.genesis_hash.0, "raw genesis");
        assert_eq!(info[5], [0x33; 32], "raw unlock_auth_pub");
        assert_eq!(
            info[7],
            b.custodian.enc_kid.as_bytes(),
            "enc_kid as hex text"
        );
        assert_eq!(info[10], b"4e5f6a7b");
        let first = Rotation {
            prev_storage_kid: None,
            ..r.clone()
        };
        assert_eq!(
            crate::encoding::dec(&seal_info(&first, &b.custodian)).unwrap()[10],
            b"",
            "the empty field when there is no prev"
        );
        assert_eq!(b.sealed_hash, sealed_hash(object.enc(), object.ct()));
    }
}
