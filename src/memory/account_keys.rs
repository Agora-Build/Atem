//! The account keys `K` as the cred agent holds them (per account, by kid),
//! and the field operations it performs for callers that never see `K`:
//! `e1.` seals and opens, `h1.` keyed hashes. Formats and associated data
//! are exactly those of build steps 0–2a, so ciphertext on the relay
//! doesn't change. Which kid counts is the host's committed device list's
//! (K rotation v2, e2e-encryption.md "K rotation v2 (#234)": `kids[0]` of
//! the newest `k_backup`, the agent's [`KeyStatus`]), never this ring's
//! order. See designs/e2e-encryption.md "Keys on disk (atem)".
use anyhow::{Context, Result, anyhow, bail};
use atem_client::account_key::{Installed, KeyStatus};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

use crate::memory::crypto::valid_kid;
use crate::memory::device_keys::decode32;
use crate::memory::encoding::SecretBytes;

/// This host lacks the account's current key (`kids[0]` of the newest
/// `k_backup` at its committed head): sealed writes queue, never in plain
/// text, never under an older kid, until a manager's grant arrives (its
/// `key_needed` hint asks the managers).
pub const MISSING_KEY: &str = "this host lacks the account's current key; Atem's runtime asks the managers while it runs, and one online sends it over the host's channel (see `atem status`)";

/// The account has no key yet (its device list holds no `k_backup`): no
/// state counts, and sealed writes queue, never in plain text.
pub const NO_KEY_YET: &str =
    "the account has no key yet (no K backup in the device list); a manager creates it";

/// The current kid is one an applied `on` retired (never sealed or opened
/// again): sealed writes queue until a manager rotates to a new key.
pub const KEY_RETIRED: &str =
    "the account's current key was retired; sealed writes wait for a manager's new key";

/// The current key is held but no manager's signed state for it counts yet
/// (`enabling` or `on`): sealed writes queue.
pub const WAITING_FOR_STATE: &str = "waiting for a manager's signed state for the account's current key, which Atem's runtime asks for while it runs";

/// The agent's refusal of a kid it doesn't hold (neither current nor a
/// retained previous generation): `"<NOT_RETAINED> <kid>"`. The runtime's
/// project scopes drop every cached hash under that kid on it
/// (`runtime::project_scope`), so the text is matched, never reworded
/// apart from this constant.
pub const NOT_RETAINED: &str = "no retained key";

/// The refusal of an encryption context with no cred agent (a device that
/// isn't verified reads `off`): no `e1.`/`h1.` operation runs. Project
/// scopes drop their cached hashes on it (fail closed).
pub const ENCRYPTION_OFF: &str = "encryption is off for this account";

/// Why a field doesn't open. All but `FIELD_UNAVAILABLE_KID` are its
/// content (`FIELD_CONTENT_FAILURES`): a pulled skill row failing with one
/// is held (`EncryptionContext::open_pulled_skills`), not the whole page.
/// `FIELD_UNAVAILABLE_KID` is this device lacking the key (a rotation it
/// hasn't received), or a key older than the current one once the counting
/// state is `on` (Atem's reading R-9): the pull stops, as for `MISSING_KEY`.
pub const FIELD_MALFORMED: &str = "encrypted field is malformed";
pub const FIELD_UNAVAILABLE_KID: &str = "encrypted field uses an unavailable key id";
pub const FIELD_INVALID: &str = "invalid encrypted field";
pub const FIELD_TOO_SHORT: &str = "encrypted field is too short";
pub const FIELD_AUTH_FAILED: &str = "encrypted field authentication failed";
pub const FIELD_CONTENT_FAILURES: [&str; 4] = [
    FIELD_MALFORMED,
    FIELD_INVALID,
    FIELD_TOO_SHORT,
    FIELD_AUTH_FAILED,
];

#[derive(Clone)]
pub struct AccountKey {
    pub kid: String,
    pub key: Zeroizing<[u8; 32]>,
}

/// Each account's keys by kid, the newest installed first. One kid never
/// names two keys ([`Installed::Conflict`]).
#[derive(Clone, Default)]
pub struct AccountKeys {
    rings: BTreeMap<String, Vec<AccountKey>>,
}

impl AccountKeys {
    pub fn is_empty(&self) -> bool {
        self.rings.values().all(Vec::is_empty)
    }

    /// The kids held for `account`.
    pub fn held(&self, account: &str) -> BTreeSet<String> {
        self.rings
            .get(account)
            .map(|ring| ring.iter().map(|key| key.kid.clone()).collect())
            .unwrap_or_default()
    }

    /// `account`'s key under `kid`.
    pub(crate) fn key(&self, account: &str, kid: &str) -> Option<&AccountKey> {
        self.rings.get(account)?.iter().find(|key| key.kid == kid)
    }

    /// The kids held for `account`, the newest installed first (tests).
    #[cfg(test)]
    pub fn kids(&self, account: &str) -> Vec<String> {
        self.rings
            .get(account)
            .map(|ring| ring.iter().map(|key| key.kid.clone()).collect())
            .unwrap_or_default()
    }

    /// Keeps `key` under `kid` for `account`: [`Installed::New`] for a kid
    /// not held, [`Installed::Same`] for the same bytes, and
    /// [`Installed::Conflict`] for other bytes under a kid held (nothing
    /// changes: one kid never names two keys, Atem's reading R-6).
    pub fn install(&mut self, account: &str, kid: &str, key: Zeroizing<[u8; 32]>) -> Installed {
        let ring = self.rings.entry(account.into()).or_default();
        if let Some(held) = ring.iter().find(|held| held.kid == kid) {
            return if *held.key == *key {
                Installed::Same
            } else {
                Installed::Conflict
            };
        }
        ring.insert(
            0,
            AccountKey {
                kid: kid.into(),
                key,
            },
        );
        Installed::New
    }

    /// Drops what the device list retired: every other account's keys, and
    /// `account`'s keys whose kid the newest `k_backup` no longer lists
    /// (`listed`, its `kids`; none, before the account's first `k_backup`:
    /// nothing of `account` goes, and nothing it holds counts). Returns
    /// whether anything changed.
    pub fn reconcile(&mut self, account: &str, listed: Option<&[String]>) -> bool {
        let before = self.shape();
        self.rings.retain(|held, _| held == account);
        if let (Some(listed), Some(ring)) = (listed, self.rings.get_mut(account)) {
            ring.retain(|key| listed.contains(&key.kid));
        }
        self.rings.retain(|_, ring| !ring.is_empty());
        before != self.shape()
    }

    /// Drops `account`'s keys under `kids` (retired for good, A-M1).
    pub fn forget(&mut self, account: &str, kids: &BTreeSet<String>) {
        if let Some(ring) = self.rings.get_mut(account) {
            ring.retain(|key| !kids.contains(&key.kid));
        }
        self.rings.retain(|_, ring| !ring.is_empty());
    }

    fn shape(&self) -> Vec<(String, Vec<String>)> {
        self.rings
            .iter()
            .map(|(account, ring)| {
                (
                    account.clone(),
                    ring.iter().map(|key| key.kid.clone()).collect(),
                )
            })
            .collect()
    }

    /// The key a seal or an unnamed keyed hash uses (e2e-encryption.md "K
    /// rotation v2 (#234)", "What counts on the host"): the current kid's,
    /// only while its `K` is held and a state counts; else why not
    /// ([`NO_KEY_YET`], [`MISSING_KEY`], [`WAITING_FOR_STATE`]), and the
    /// write queues.
    fn sealing(&self, account: &str, status: &KeyStatus) -> Result<&AccountKey> {
        let current = status
            .current_kid
            .as_deref()
            .ok_or_else(|| anyhow!(NO_KEY_YET))?;
        if status.retired.iter().any(|kid| kid == current) {
            bail!(KEY_RETIRED);
        }
        if !status.held.iter().any(|kid| kid == current) {
            bail!(MISSING_KEY);
        }
        if status.state.is_none() {
            bail!(WAITING_FOR_STATE);
        }
        self.key(account, current)
            .ok_or_else(|| anyhow!(MISSING_KEY))
    }

    /// Runs `ops` for `account` under `status` (the agent's, at its
    /// committed head), results in order. Seals and unnamed hashes use the
    /// current kid while it may seal ([`KeyStatus::may_seal`]); opens the
    /// kid the field names while it may open ([`KeyStatus::may_open`]: an
    /// older listed kid only until `on`); a hash under a named kid any kid
    /// the newest `k_backup` lists and this host holds (service `projects`
    /// scopes). Any failure fails the whole batch.
    pub fn crypt(
        &self,
        account: &str,
        status: &KeyStatus,
        ops: Vec<CryptOp>,
    ) -> Result<Vec<CryptOut>> {
        ops.into_iter()
            .map(|op| match op {
                CryptOp::Seal {
                    record,
                    field,
                    plain,
                } => Ok(CryptOut::Sealed(seal_field(
                    self.sealing(account, status)?,
                    &record,
                    &field,
                    &plain,
                )?)),
                CryptOp::Open {
                    record,
                    field,
                    value,
                } => Ok(CryptOut::Opened(open_field(
                    |kid| {
                        status
                            .may_open(kid)
                            .then(|| self.key(account, kid))
                            .flatten()
                    },
                    &record,
                    &field,
                    &value,
                )?)),
                CryptOp::KeyedHash { value, kid } => {
                    let key = match kid.as_deref() {
                        None => self.sealing(account, status)?,
                        // A held kid that isn't retired (review 1 of PR B,
                        // M4: hashes under a retired kid end).
                        Some(kid) => (status.held.iter().any(|held| held == kid)
                            && !status.retired.iter().any(|retired| retired == kid))
                        .then(|| self.key(account, kid))
                        .flatten()
                        .ok_or_else(|| anyhow!("{NOT_RETAINED} {kid}"))?,
                    };
                    Ok(CryptOut::Hashed(keyed_hash(key, &value)))
                }
            })
            .collect()
    }

    /// The form stored inside the sealed payload of `device_keys.sealed`
    /// (unchanged since build step 2b: each account's newest key as `kid`,
    /// the others as `previous`), so a file written before K rotation v2
    /// reads, and one written after reads in a build before it.
    pub fn to_wire(&self) -> AccountKeysWire {
        self.rings
            .iter()
            .filter_map(|(account, ring)| {
                let (first, rest) = ring.split_first()?;
                Some((
                    account.clone(),
                    RingWire {
                        kid: first.kid.clone(),
                        key: Zeroizing::new(STANDARD.encode(&first.key[..])),
                        previous: rest
                            .iter()
                            .map(|key| KeyWire {
                                kid: key.kid.clone(),
                                key: Zeroizing::new(STANDARD.encode(&key.key[..])),
                            })
                            .collect(),
                    },
                ))
            })
            .collect()
    }

    pub fn from_wire(wire: AccountKeysWire) -> Result<Self> {
        let mut rings = BTreeMap::new();
        for (account, ring) in wire {
            let mut keys = vec![key_from_wire(ring.kid, &ring.key)?];
            for key in ring.previous {
                let key = key_from_wire(key.kid, &key.key)?;
                // A kid twice keeps its first (newest) key.
                if !keys.iter().any(|held: &AccountKey| held.kid == key.kid) {
                    keys.push(key);
                }
            }
            rings.insert(account, keys);
        }
        Ok(Self { rings })
    }
}

/// One stored key: base64, wiped when dropped.
#[derive(Serialize, Deserialize)]
pub struct KeyWire {
    kid: String,
    key: Zeroizing<String>,
}

/// One account's keys inside the sealed payload.
#[derive(Serialize, Deserialize)]
pub struct RingWire {
    kid: String,
    key: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous: Vec<KeyWire>,
}

pub type AccountKeysWire = BTreeMap<String, RingWire>;

/// What counts for a test whose only kid `kid` is current, its `K` held and
/// its state `on` (a sealed field's round trip).
#[cfg(test)]
pub(crate) fn on_status(kid: &str) -> KeyStatus {
    KeyStatus {
        head: atem_client::membership::Head {
            seq: 2,
            hash: atem_client::encoding::Hash32([2; 32]),
        },
        current_kid: Some(kid.into()),
        listed: vec![kid.into()],
        retired: Vec::new(),
        state: Some(atem_client::account_key::KeyMode::On),
        locked: false,
        held: vec![kid.into()],
        lacking: None,
        need: None,
        pending: 0,
    }
}

fn key_from_wire(kid: String, key: &str) -> Result<AccountKey> {
    if !valid_kid(&kid) {
        bail!("a sealed account key id is invalid");
    }
    Ok(AccountKey {
        kid,
        key: decode32(key, "sealed account key")?,
    })
}

/// Secret bytes as base64 text on a v2 JSON line (`Crypt` ops and results);
/// binary frames carry them raw (agent_frame.rs). Encoded into, and decoded
/// straight from the line into, `SecretBytes`: no unwiped copy.
mod secret_base64 {
    use super::SecretBytes;
    use base64::{Engine, engine::general_purpose::STANDARD};

    pub fn serialize<S: serde::Serializer>(
        bytes: &SecretBytes,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut text = SecretBytes::zeroed(super::base64_len(bytes.len()));
        let written = STANDARD
            .encode_slice(&bytes[..], &mut text[..])
            .map_err(serde::ser::Error::custom)?;
        text.truncate(written);
        serializer.serialize_str(std::str::from_utf8(&text).map_err(serde::ser::Error::custom)?)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SecretBytes, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = SecretBytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("base64 text")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<SecretBytes, E> {
                let mut bytes = SecretBytes::zeroed(base64::decoded_len_estimate(text.len()));
                let len = STANDARD
                    .decode_slice(text, &mut bytes[..])
                    .map_err(|_| E::custom("a field is not base64"))?;
                bytes.truncate(len);
                Ok(bytes)
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

/// The length of standard, padded base64 of `len` bytes.
fn base64_len(len: usize) -> usize {
    len.div_ceil(3) * 4
}

/// One operation of a `Crypt` request. Externally tagged
/// (`{"seal": {...}}`): serde reads it straight into its fields, never
/// through an unwiped buffer, so plain text stays in `SecretBytes`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptOp {
    /// The bytes to seal (base64 on a JSON line).
    Seal {
        record: String,
        field: String,
        #[serde(with = "secret_base64")]
        plain: SecretBytes,
    },
    /// `value` is an `e1.` field (empty stays empty).
    Open {
        record: String,
        field: String,
        value: String,
    },
    /// The bytes to HMAC (base64 on a JSON line); under the current key,
    /// or the retained key `kid` names (a service scope's `h1.<kid>.`
    /// entry, §R9.6).
    KeyedHash {
        #[serde(with = "secret_base64")]
        value: SecretBytes,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
    },
}

impl CryptOp {
    pub fn seal(record: &str, field: &str, plain: &[u8]) -> Self {
        Self::Seal {
            record: record.into(),
            field: field.into(),
            plain: SecretBytes::copy_of(plain),
        }
    }

    pub fn open(record: &str, field: &str, value: &str) -> Self {
        Self::Open {
            record: record.into(),
            field: field.into(),
            value: value.into(),
        }
    }

    pub fn keyed_hash(value: &[u8]) -> Self {
        Self::KeyedHash {
            value: SecretBytes::copy_of(value),
            kid: None,
        }
    }

    /// [`CryptOp::keyed_hash`] under the retained key `kid` (current or
    /// previous).
    pub fn keyed_hash_under(value: &[u8], kid: &str) -> Self {
        Self::KeyedHash {
            value: SecretBytes::copy_of(value),
            kid: Some(kid.to_string()),
        }
    }

    /// The size of the field itself, in bytes (for error messages): the
    /// plain text to seal or hash, or the `e1.` value to open.
    pub fn field_len(&self) -> usize {
        match self {
            Self::Seal { plain, .. } => plain.len(),
            Self::Open { value, .. } => value.len(),
            Self::KeyedHash { value, .. } => value.len(),
        }
    }

    /// Roughly what this op adds to a request line and its reply, for
    /// batching (with the plain text as base64, as on a JSON line).
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Seal {
                record,
                field,
                plain,
            } => Self::seal_wire_len(record.len(), field.len(), plain.len()),
            Self::Open {
                record,
                field,
                value,
            } => Self::open_wire_len(record.len(), field.len(), value.len()),
            Self::KeyedHash { value, kid } => {
                Self::keyed_hash_wire_len(value.len()) + kid.as_ref().map_or(0, |k| k.len() + 8)
            }
        }
    }

    /// [`CryptOp::wire_len`] of a seal, from the lengths of its record,
    /// field and plain text: what a batch will cost before its ops exist.
    pub fn seal_wire_len(record: usize, field: usize, plain: usize) -> usize {
        record + field + base64_len(plain) * 2 + 96
    }

    /// [`CryptOp::wire_len`] of an open of an `e1.` value of `value` bytes.
    pub fn open_wire_len(record: usize, field: usize, value: usize) -> usize {
        record + field + value * 2 + 96
    }

    /// [`CryptOp::wire_len`] of a keyed hash under the current key.
    pub fn keyed_hash_wire_len(value: usize) -> usize {
        base64_len(value) + 160
    }
}

/// The length of the `e1.` field `seal_field` makes of `plain` bytes (a kid
/// is 8 characters): a sealed skill path's length, which its file's field
/// name carries.
pub(crate) fn sealed_len(plain: usize) -> usize {
    if plain == 0 {
        return 0;
    }
    "e1.".len() + 8 + ".".len() + base64_len(24 + plain + 16)
}

/// One result of a `Crypt` request, in the order of the ops.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptOut {
    /// An `e1.` field (empty for empty plain text).
    Sealed(String),
    /// The opened bytes (base64 on a JSON line).
    Opened(#[serde(with = "secret_base64")] SecretBytes),
    /// An `h1.` keyed hash.
    Hashed(String),
}

impl CryptOut {
    pub fn into_text(self) -> Result<String> {
        match self {
            Self::Sealed(value) | Self::Hashed(value) => Ok(value),
            Self::Opened(_) => {
                bail!("the cred agent answered an open where a seal or hash was asked")
            }
        }
    }

    pub fn into_plain(self) -> Result<SecretBytes> {
        match self {
            Self::Opened(plain) => Ok(plain),
            _ => bail!("the cred agent answered a seal or hash where an open was asked"),
        }
    }
}

fn field_aad(record: &str, field: &str) -> Vec<u8> {
    format!("{record}\n{field}").into_bytes()
}

/// `e1.<kid>.<base64(nonce ‖ ciphertext)>`, XChaCha20-Poly1305, AAD
/// `"{record}\n{field}"`; empty plain text stays empty.
pub(crate) fn seal_field(
    key: &AccountKey,
    record: &str,
    field: &str,
    plain: &[u8],
) -> Result<String> {
    seal_field_with_nonce(
        key,
        record,
        field,
        plain,
        &XChaCha20Poly1305::generate_nonce(&mut OsRng),
    )
}

fn seal_field_with_nonce(
    key: &AccountKey,
    record: &str,
    field: &str,
    plain: &[u8],
    nonce: &XNonce,
) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let cipher = XChaCha20Poly1305::new((&*key.key).into());
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plain,
                aad: &field_aad(record, field),
            },
        )
        .map_err(|_| anyhow!("field encryption failed"))?;
    let mut payload = nonce.to_vec();
    payload.extend_from_slice(&ciphertext);
    Ok(format!("e1.{}.{}", key.kid, STANDARD.encode(payload)))
}

fn open_field<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a AccountKey>,
    record: &str,
    field: &str,
    value: &str,
) -> Result<SecretBytes> {
    if value.is_empty() {
        return Ok(SecretBytes::default());
    }
    let rest = value
        .strip_prefix("e1.")
        .ok_or_else(|| anyhow!(FIELD_MALFORMED))?;
    let (kid, encoded) = rest
        .split_once('.')
        .ok_or_else(|| anyhow!(FIELD_MALFORMED))?;
    let key = key_of(kid).ok_or_else(|| anyhow!(FIELD_UNAVAILABLE_KID))?;
    let payload = STANDARD.decode(encoded).context(FIELD_INVALID)?;
    if payload.len() < 40 {
        bail!(FIELD_TOO_SHORT);
    }
    let cipher = XChaCha20Poly1305::new((&*key.key).into());
    cipher
        .decrypt(
            XNonce::from_slice(&payload[..24]),
            Payload {
                msg: &payload[24..],
                aad: &field_aad(record, field),
            },
        )
        .map(SecretBytes::from_vec)
        .map_err(|_| anyhow!(FIELD_AUTH_FAILED))
}

/// `h1.<kid>.<hex HMAC-SHA256(K, value)>`.
fn keyed_hash(key: &AccountKey, value: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&key.key[..]).expect("HMAC accepts 32 bytes");
    mac.update(value);
    let digest: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("h1.{}.{digest}", key.kid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::account_key::KeyMode;
    use atem_client::encoding::Hash32;
    use atem_client::membership::Head;

    const KID: &str = "0123abcd";
    /// `e1.` of "use port 27183" for record `mem-1`, field `content`, under
    /// K = [7; 32] with nonce 00 01 … 17: the format of build steps 0–2a.
    const E1_VECTOR: &str =
        "e1.0123abcd.AAECAwQFBgcICQoLDA0ODxAREhMUFRYX3WTOpYpzKdEF9bZ23tEau96ycT/fld12nKOh2bIB";
    /// `h1.` of "github.com/agora/atem" under K = [7; 32].
    const H1_VECTOR: &str =
        "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6";

    fn key(kid: &str, byte: u8) -> AccountKey {
        AccountKey {
            kid: kid.into(),
            key: Zeroizing::new([byte; 32]),
        }
    }

    fn keys_with(kid: &str, byte: u8) -> AccountKeys {
        let mut keys = AccountKeys::default();
        assert_eq!(
            keys.install("acct", kid, Zeroizing::new([byte; 32])),
            Installed::New
        );
        keys
    }

    /// What counts at a head whose newest `k_backup` lists `listed`
    /// (current first), with `state` counting and `held` kids held (only
    /// the listed ones count as held, as the book's status says).
    fn status(listed: &[&str], state: Option<KeyMode>, held: &[&str]) -> KeyStatus {
        let listed: Vec<String> = listed.iter().map(|k| k.to_string()).collect();
        let current_kid = listed.first().cloned();
        let held: Vec<String> = listed
            .iter()
            .filter(|k| held.contains(&k.as_str()))
            .cloned()
            .collect();
        KeyStatus {
            head: Head {
                seq: 9,
                hash: Hash32([9; 32]),
            },
            lacking: current_kid.clone().filter(|kid| !held.contains(kid)),
            current_kid,
            listed,
            retired: Vec::new(),
            state,
            locked: false,
            held,
            need: None,
            pending: 0,
        }
    }

    fn on(kid: &str) -> KeyStatus {
        status(&[kid], Some(KeyMode::On), &[kid])
    }

    fn texts(results: Vec<CryptOut>) -> Vec<String> {
        results
            .into_iter()
            .map(|out| out.into_text().unwrap())
            .collect()
    }

    #[test]
    fn fields_keep_the_format_of_steps_0_to_2a() {
        let nonce: Vec<u8> = (0u8..24).collect();
        let sealed = seal_field_with_nonce(
            &key(KID, 7),
            "mem-1",
            "content",
            b"use port 27183",
            XNonce::from_slice(&nonce),
        )
        .unwrap();
        assert_eq!(sealed, E1_VECTOR);
        let keys = keys_with(KID, 7);
        let mut out = keys
            .crypt(
                "acct",
                &on(KID),
                vec![
                    CryptOp::open("mem-1", "content", E1_VECTOR),
                    CryptOp::keyed_hash(b"github.com/agora/atem"),
                ],
            )
            .unwrap()
            .into_iter();
        assert_eq!(
            &*out.next().unwrap().into_plain().unwrap(),
            b"use port 27183"
        );
        assert_eq!(out.next().unwrap().into_text().unwrap(), H1_VECTOR);
    }

    #[test]
    fn seals_round_trip_and_are_bound_to_record_and_field() {
        let keys = keys_with(KID, 7);
        let sealed = texts(
            keys.crypt(
                "acct",
                &on(KID),
                vec![CryptOp::seal("mem-1", "content", b"hello")],
            )
            .unwrap(),
        )
        .remove(0);
        assert!(sealed.starts_with("e1.0123abcd."));
        let open = |record: &str, field: &str, value: &str| {
            keys.crypt("acct", &on(KID), vec![CryptOp::open(record, field, value)])
        };
        assert_eq!(
            &*open("mem-1", "content", &sealed)
                .unwrap()
                .remove(0)
                .into_plain()
                .unwrap(),
            b"hello"
        );
        assert!(open("mem-2", "content", &sealed).is_err());
        assert!(open("mem-1", "summary", &sealed).is_err());
        let mut tampered = sealed.into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(open("mem-1", "content", std::str::from_utf8(&tampered).unwrap()).is_err());
    }

    /// §R9.6: a service scope names its `h1.` entry's kid; the hash is made
    /// under that key while the newest `k_backup` lists it and this host
    /// holds it (current or older, whatever the state), never another.
    #[test]
    fn a_keyed_hash_under_a_named_kid_uses_that_key() {
        let mut keys = keys_with(KID, 7);
        keys.install("acct", "4567cdef", Zeroizing::new([8; 32]));
        let at = status(&["4567cdef", KID], Some(KeyMode::On), &["4567cdef", KID]);
        let hash = |status: &KeyStatus, kid: Option<&str>| {
            let op = match kid {
                Some(kid) => CryptOp::keyed_hash_under(b"github.com/agora/atem", kid),
                None => CryptOp::keyed_hash(b"github.com/agora/atem"),
            };
            keys.crypt("acct", status, vec![op])
                .map(|mut out| out.remove(0).into_text().unwrap())
        };
        let previous = hash(&at, Some(KID)).unwrap();
        let current = hash(&at, None).unwrap();
        assert!(previous.starts_with(&format!("h1.{KID}.")), "{previous}");
        assert!(current.starts_with("h1.4567cdef."), "{current}");
        assert_eq!(hash(&at, Some("4567cdef")).unwrap(), current);
        // The text the runtime's project scopes match (`NOT_RETAINED`):
        // built from the shared constant, for a kid not held, and for one
        // held that the newest k_backup no longer lists.
        let refused = hash(&at, Some("89abcdef")).unwrap_err().to_string();
        assert_eq!(refused, format!("{NOT_RETAINED} 89abcdef"));
        let dropped = status(&["4567cdef"], Some(KeyMode::On), &["4567cdef"]);
        assert_eq!(
            hash(&dropped, Some(KID)).unwrap_err().to_string(),
            format!("{NOT_RETAINED} {KID}")
        );
        // A named kid needs no counting state; an unnamed one does.
        let waiting = status(&["4567cdef", KID], None, &["4567cdef", KID]);
        assert_eq!(hash(&waiting, Some(KID)).unwrap(), previous);
        assert_eq!(
            hash(&waiting, None).unwrap_err().to_string(),
            WAITING_FOR_STATE
        );
        // The wire form stays the old one without a kid.
        assert_eq!(
            serde_json::to_string(&CryptOp::keyed_hash_under(b"hi", KID)).unwrap(),
            format!(r#"{{"keyed_hash":{{"value":"aGk=","kid":"{KID}"}}}}"#)
        );
    }

    /// The shared core's project-hash helper (`atem_client::project`, what
    /// a manager uses to draft a service `projects` scope, §R9.6) makes
    /// exactly the hash the cred agent compares: the session's launch
    /// project key (`project_key_for`) HMAC'd under the named generation.
    #[test]
    fn the_shared_core_project_hash_is_the_agents() {
        let mut keys = keys_with(KID, 7);
        keys.install("acct", "4567cdef", Zeroizing::new([8; 32]));
        let at = status(
            &["4567cdef", KID],
            Some(KeyMode::Enabling),
            &["4567cdef", KID],
        );
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(repo.path())
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            )
        };
        git(&["init", "-q"]);
        git(&[
            "remote",
            "add",
            "origin",
            "git@github.com:Agora-Build/Atem.git",
        ]);
        let plain = tempfile::tempdir().unwrap();
        let in_repo = crate::memory::project::project_key_for(repo.path());
        let local = crate::memory::project::project_key_for(plain.path());
        assert_eq!(in_repo, "github.com/agora-build/atem");
        assert!(local.starts_with("local:"), "{local}");
        for project_key in [in_repo.as_str(), local.as_str(), "github.com/agora/atem"] {
            for (kid, byte) in [(KID, 7u8), ("4567cdef", 8)] {
                let agent = keys
                    .crypt(
                        "acct",
                        &at,
                        vec![CryptOp::keyed_hash_under(project_key.as_bytes(), kid)],
                    )
                    .unwrap()
                    .remove(0)
                    .into_text()
                    .unwrap();
                let core = atem_client::project::project_hash(
                    &atem_client::backup::BackupKey {
                        kid: kid.into(),
                        k: Zeroizing::new([byte; 32]),
                    },
                    project_key,
                )
                .unwrap();
                assert_eq!(core, agent, "{project_key} under {kid}");
                assert!(atem_client::project::is_project_hash(&core));
            }
        }
        assert_eq!(
            atem_client::project::project_hash(
                &atem_client::backup::BackupKey {
                    kid: KID.into(),
                    k: Zeroizing::new([7; 32]),
                },
                "github.com/agora/atem"
            )
            .unwrap(),
            H1_VECTOR
        );
    }

    #[test]
    fn empty_values_stay_empty() {
        let keys = keys_with(KID, 7);
        let mut out = keys
            .crypt(
                "acct",
                &on(KID),
                vec![CryptOp::seal("r", "f", b""), CryptOp::open("r", "f", "")],
            )
            .unwrap()
            .into_iter();
        assert_eq!(out.next().unwrap().into_text().unwrap(), "");
        assert!(out.next().unwrap().into_plain().unwrap().is_empty());
    }

    /// Sealing needs the current kid's `K` and a counting state; each gap
    /// has its own refusal, and each leaves a write queued (K rotation v2).
    #[test]
    fn a_seal_needs_the_current_key_and_a_counting_state() {
        let keys = keys_with(KID, 7);
        let seal = |status: &KeyStatus, account: &str| {
            keys.crypt(account, status, vec![CryptOp::seal("r", "f", b"x")])
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(seal(&on(KID), "acct"), None);
        assert_eq!(
            seal(&status(&[], None, &[]), "acct").as_deref(),
            Some(NO_KEY_YET)
        );
        assert_eq!(
            seal(
                &status(&["89abcdef", KID], Some(KeyMode::On), &[KID]),
                "acct"
            )
            .as_deref(),
            Some(MISSING_KEY),
            "never under an older kid"
        );
        assert_eq!(
            seal(&status(&[KID], None, &[KID]), "acct").as_deref(),
            Some(WAITING_FOR_STATE)
        );
        assert_eq!(
            seal(&status(&[KID], Some(KeyMode::Enabling), &[KID]), "acct"),
            None
        );
        assert_eq!(
            seal(&on(KID), "other").as_deref(),
            Some(MISSING_KEY),
            "another account's ring holds nothing"
        );
    }

    /// Atem's reading R-9: an older listed kid opens until the counting
    /// state is `on`; the current one always; one not listed never.
    #[test]
    fn older_listed_keys_open_until_the_state_is_on() {
        let old = seal_field(&key(KID, 1), "mem", "content", b"old").unwrap();
        let mut keys = keys_with(KID, 1);
        keys.install("acct", "89abcdef", Zeroizing::new([2; 32]));
        let open = |status: &KeyStatus| {
            keys.crypt("acct", status, vec![CryptOp::open("mem", "content", &old)])
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
        let both = ["89abcdef", KID];
        assert_eq!(open(&status(&both, Some(KeyMode::Enabling), &both)), Ok(()));
        assert_eq!(open(&status(&both, None, &both)), Ok(()));
        let refused = open(&status(&both, Some(KeyMode::On), &both)).unwrap_err();
        assert!(refused.contains(FIELD_UNAVAILABLE_KID), "{refused}");
        let unlisted = open(&status(
            &["89abcdef"],
            Some(KeyMode::Enabling),
            &["89abcdef"],
        ));
        assert!(unlisted.unwrap_err().contains(FIELD_UNAVAILABLE_KID));
        let mut locked = status(&both, Some(KeyMode::Enabling), &both);
        locked.locked = true;
        assert!(open(&locked).is_err(), "a locked status opens nothing");
    }

    /// One kid never names two keys; a repeat changes nothing; the newest
    /// install comes first in the ring.
    #[test]
    fn install_reports_new_same_and_conflict() {
        let mut keys = keys_with(KID, 1);
        assert_eq!(
            keys.install("acct", KID, Zeroizing::new([1; 32])),
            Installed::Same
        );
        assert_eq!(
            keys.install("acct", KID, Zeroizing::new([9; 32])),
            Installed::Conflict
        );
        assert_eq!(*keys.key("acct", KID).unwrap().key, [1; 32], "kept");
        assert_eq!(
            keys.install("acct", "89abcdef", Zeroizing::new([2; 32])),
            Installed::New
        );
        assert_eq!(keys.kids("acct"), ["89abcdef", KID]);
        assert_eq!(
            keys.held("acct"),
            BTreeSet::from(["89abcdef".to_string(), KID.to_string()])
        );
    }

    /// The newest `k_backup` retires a kid it no longer lists, and every
    /// other account; before the first `k_backup` nothing of the account
    /// goes.
    #[test]
    fn reconcile_drops_what_the_device_list_retired() {
        let mut keys = keys_with(KID, 1);
        keys.install("acct", "89abcdef", Zeroizing::new([2; 32]));
        keys.install("gone", "11112222", Zeroizing::new([3; 32]));
        assert!(keys.reconcile("acct", None), "another account goes");
        assert!(keys.held("gone").is_empty());
        assert_eq!(keys.kids("acct"), ["89abcdef", KID], "no k_backup yet");
        let listed = vec!["89abcdef".to_string(), KID.to_string()];
        assert!(!keys.reconcile("acct", Some(&listed)));
        assert!(keys.reconcile("acct", Some(&listed[..1])));
        assert_eq!(keys.kids("acct"), ["89abcdef"]);
        assert!(keys.reconcile("acct", Some(&[])));
        assert!(keys.is_empty());
    }

    /// The sealed payload's wire is build step 2b's (`RingWire`): a file of
    /// a build before K rotation v2 reads, every kid it names held.
    #[test]
    fn the_wire_form_round_trips_and_is_checked() {
        let mut keys = keys_with("0123abcd", 1);
        keys.install("acct", "89abcdef", Zeroizing::new([2; 32]));
        let json = serde_json::to_string(&keys.to_wire()).unwrap();
        assert!(
            json.contains(r#""kid":"89abcdef""#) && json.contains(r#""previous":"#),
            "{json}"
        );
        let back = AccountKeys::from_wire(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.kids("acct"), ["89abcdef", "0123abcd"]);
        assert_eq!(*back.key("acct", "0123abcd").unwrap().key, [1; 32]);
        // An older build's file: current and previous.
        let older = format!(
            r#"{{"acct":{{"kid":"0123abcd","key":"{}","previous":[{{"kid":"4567cdef","key":"{}"}}]}}}}"#,
            STANDARD.encode([5; 32]),
            STANDARD.encode([6; 32])
        );
        let read = AccountKeys::from_wire(serde_json::from_str(&older).unwrap()).unwrap();
        assert_eq!(read.kids("acct"), ["0123abcd", "4567cdef"]);
        let bad_kid =
            r#"{"acct":{"kid":"XYZ","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}"#;
        assert!(AccountKeys::from_wire(serde_json::from_str(bad_kid).unwrap()).is_err());
        let short_key = r#"{"acct":{"kid":"0123abcd","key":"AAAA"}}"#;
        assert!(AccountKeys::from_wire(serde_json::from_str(short_key).unwrap()).is_err());
    }

    #[test]
    fn lengths_known_before_an_op_exists_are_its_own() {
        let k = key("0123abcd", 7);
        for len in [0usize, 1, 2, 3, 4, 100, 4096] {
            let plain = vec![b'x'; len];
            assert_eq!(
                sealed_len(len),
                seal_field(&k, "r", "path", &plain).unwrap().len()
            );
            assert_eq!(
                CryptOp::seal_wire_len(3, 7, len),
                CryptOp::seal("rec", "content", &plain).wire_len()
            );
            assert_eq!(
                CryptOp::keyed_hash_wire_len(len),
                CryptOp::keyed_hash(&plain).wire_len()
            );
            let sealed = "e1.".to_string() + &"A".repeat(len);
            assert_eq!(
                CryptOp::open_wire_len(3, 7, sealed.len()),
                CryptOp::open("rec", "content", &sealed).wire_len()
            );
        }
    }

    #[test]
    fn field_len_is_the_size_of_the_field_itself() {
        for len in [0, 1, 2, 3, 4, 5, 1000] {
            let plain = vec![7u8; len];
            assert_eq!(CryptOp::seal("r", "f", &plain).field_len(), len);
            assert_eq!(CryptOp::keyed_hash(&plain).field_len(), len);
        }
        assert_eq!(CryptOp::open("r", "f", "e1.0123abcd.AAAA").field_len(), 16);
    }

    #[test]
    fn ops_and_results_are_externally_tagged() {
        assert_eq!(
            serde_json::to_string(&CryptOp::seal("r", "f", b"hi")).unwrap(),
            r#"{"seal":{"record":"r","field":"f","plain":"aGk="}}"#
        );
        assert_eq!(
            serde_json::to_string(&CryptOp::keyed_hash(b"hi")).unwrap(),
            r#"{"keyed_hash":{"value":"aGk="}}"#
        );
        let back: CryptOut = serde_json::from_str(r#"{"opened":"aGk="}"#).unwrap();
        assert_eq!(&*back.into_plain().unwrap(), b"hi");
        assert!(CryptOut::Sealed("e1.x".into()).into_plain().is_err());
    }
}
