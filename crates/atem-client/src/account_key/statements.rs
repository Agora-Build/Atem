//! K rotation v2's two statements (e2e-encryption.md "K rotation v2
//! (#234)"), each signed over its fields by a current manager's P-256
//! `auth_key` (the statement is its own signing input, `enc([label, f1,
//! …])`, as `atem-unlock-grant-v2` and the credential statements are):
//!
//! ```text
//! atem-account-state-v2 = enc(label, account, signer, mode, kid)
//! atem-grant-v2         = enc(label, account, signer, device_id, device_pub, kid, sealed_hash)
//! info                  = enc("atem-grant-info-v2", account, device_id, device_pub, kid)
//! sealed_hash           = SHA-256(enc(encapped_key, ciphertext))
//! ```
//!
//! - `account`: UTF-8, at least one byte (its value is the judgement's:
//!   the list's account);
//! - `signer`, `device_id`: the device list's id rule,
//!   `[A-Za-z0-9._:-]{1,128}`;
//! - `mode`: `enabling` or `on` (Atem's reading R-1: `off` and `disabling`
//!   are `malformed`; a v2 state only starts or finishes a key's
//!   migration);
//! - `kid`: 8 lowercase hex characters;
//! - `device_pub`: the host's X25519 device key, 32 raw bytes;
//! - `sealed_hash`: 32 raw bytes.
//!
//! A statement is at most 1 KiB ([`MAX_STATEMENT_BYTES`]), checked before
//! it is decoded, and read strictly: its exact fields, so it re-encodes to
//! the bytes received. There is no `sign_gen` and no epoch: the order comes
//! from the device list. A grant carries no `type` and no `scope_hmac`
//! (index and scope keys are `atem-cred-grant-v1`), and its HPKE `info` has
//! its own v2 label, so no v1 seal is ever reusable under a v2 statement
//! (Atem's reading R-2). The seal is otherwise v1's: RFC 9180 base mode,
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, an empty
//! AAD, to `device_pub`, the plaintext the 32-byte `K`.
//!
//! On the wire a state is `{"statement", "signature"}` ([`SignedStatement`],
//! today's `SignedWire` shape) and a grant `{"grant": {"statement",
//! "signature"}, "encapped_key", "ciphertext"}` ([`KGrantWire`], the
//! `unlockGrant` shape), each field standard base64 with canonical padding
//! and at most 1 KiB decoded.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use super::{KeyRefusal, KeyResult};
use crate::credentials::statements::kid_ok;
use crate::domain::{GRANT_INFO_V2, SignLabel, SigningInput};
use crate::encoding::{Hash32, dec, enc};
use crate::membership::entry::id_ok;

/// A statement, a signature, an encapsulated key or a ciphertext is at most
/// this many bytes.
pub const MAX_STATEMENT_BYTES: usize = 1024;

/// What an `atem-account-state-v2` says of its kid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyMode {
    /// The kid's migration started: hosts seal under it and rewrite what
    /// is sealed under older kids.
    Enabling,
    /// The migration finished: a field under an older kid is refused.
    /// Supersedes `enabling` for one kid.
    On,
}

impl KeyMode {
    pub const ALL: [KeyMode; 2] = [KeyMode::Enabling, KeyMode::On];

    pub const fn as_str(self) -> &'static str {
        match self {
            KeyMode::Enabling => "enabling",
            KeyMode::On => "on",
        }
    }

    /// Exactly `enabling` or `on`.
    pub fn of_str(mode: &str) -> Option<KeyMode> {
        KeyMode::ALL.into_iter().find(|m| m.as_str() == mode)
    }
}

/// `SHA-256` of a state's exact statement bytes: what a migration report
/// names (`state_hash`).
pub fn state_hash(statement: &[u8]) -> Hash32 {
    Hash32::of(statement)
}

/// A statement's fields, its size bounded before anything is decoded, its
/// label and count checked.
fn fields_of<'a>(
    statement: &'a [u8],
    label: SignLabel,
    count: usize,
    what: &'static str,
) -> KeyResult<Vec<&'a [u8]>> {
    if statement.len() > MAX_STATEMENT_BYTES {
        return Err(KeyRefusal::malformed("a statement is at most 1 KiB"));
    }
    let fields =
        dec(statement).map_err(|_| KeyRefusal::malformed("the statement doesn't decode"))?;
    if fields.first().copied() != Some(label.as_str().as_bytes()) {
        return Err(KeyRefusal::malformed(format!("not an {}", label.as_str())));
    }
    if fields.len() != count {
        return Err(KeyRefusal::malformed(what));
    }
    Ok(fields)
}

fn text(field: &[u8]) -> KeyResult<String> {
    String::from_utf8(field.to_vec()).map_err(|_| KeyRefusal::malformed("a text field isn't UTF-8"))
}

fn account(field: &[u8]) -> KeyResult<String> {
    let account = text(field)?;
    if account.is_empty() {
        return Err(KeyRefusal::malformed("account is empty"));
    }
    Ok(account)
}

fn id(field: &[u8], what: &'static str) -> KeyResult<String> {
    let id = text(field)?;
    if id_ok(&id) {
        Ok(id)
    } else {
        Err(KeyRefusal::malformed(what))
    }
}

fn kid(field: &[u8]) -> KeyResult<String> {
    let kid = text(field)?;
    if kid_ok(&kid) {
        Ok(kid)
    } else {
        Err(KeyRefusal::malformed("kid isn't 8 lowercase hex"))
    }
}

fn bytes32(field: &[u8], what: &'static str) -> KeyResult<[u8; 32]> {
    <[u8; 32]>::try_from(field).map_err(|_| KeyRefusal::malformed(what))
}

/// `atem-account-state-v2`: a manager's state of one kid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStateV2 {
    pub account: String,
    /// The signer's device-list `device_id`.
    pub signer: String,
    pub mode: KeyMode,
    pub kid: String,
}

impl AccountStateV2 {
    pub const LABEL: &'static str = SignLabel::AccountStateV2.as_str();
    /// The statement's fields, its label first.
    pub const FIELDS: usize = 5;

    /// The statement: its exact bytes, which are its signing input.
    pub fn encode(&self) -> Vec<u8> {
        self.signing_input().as_bytes().to_vec()
    }

    /// What the signer's `auth_key` signs: the statement itself.
    pub fn signing_input(&self) -> SigningInput {
        SigningInput::fields(
            SignLabel::AccountStateV2,
            &[
                self.account.as_bytes(),
                self.signer.as_bytes(),
                self.mode.as_str().as_bytes(),
                self.kid.as_bytes(),
            ],
        )
    }

    /// The strict reader of a statement's exact bytes. Every refusal is
    /// `malformed`.
    pub fn parse(statement: &[u8]) -> KeyResult<AccountStateV2> {
        let fields = fields_of(
            statement,
            SignLabel::AccountStateV2,
            Self::FIELDS,
            "a v2 state has five fields",
        )?;
        let mode = KeyMode::of_str(&text(fields[3])?)
            .ok_or_else(|| KeyRefusal::malformed("mode isn't enabling or on"))?;
        let state = AccountStateV2 {
            account: account(fields[1])?,
            signer: id(fields[2], "signer is outside the id rule")?,
            mode,
            kid: kid(fields[4])?,
        };
        // The statement is its own signing input: what verifies is exactly
        // the bytes received (one encoding per value, checked here, never
        // only in debug builds).
        if state.encode() != statement {
            return Err(KeyRefusal::malformed(
                "the statement isn't in its one encoding",
            ));
        }
        Ok(state)
    }
}

/// `atem-grant-v2`: a manager's grant of one `K` to one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KGrantV2 {
    pub account: String,
    /// The signer's device-list `device_id`.
    pub signer: String,
    /// The host's `atem_device_id` (its device-list `host_id`).
    pub device_id: String,
    /// The host's X25519 device key, pinned at its verification.
    pub device_pub: [u8; 32],
    pub kid: String,
    /// `SHA-256(enc(encapped_key, ciphertext))` of the seal.
    pub sealed_hash: Hash32,
}

impl KGrantV2 {
    pub const LABEL: &'static str = SignLabel::GrantV2.as_str();
    /// The statement's fields, its label first.
    pub const FIELDS: usize = 7;

    /// The statement: its exact bytes, which are its signing input.
    pub fn encode(&self) -> Vec<u8> {
        self.signing_input().as_bytes().to_vec()
    }

    /// What the signer's `auth_key` signs: the statement itself.
    pub fn signing_input(&self) -> SigningInput {
        SigningInput::fields(
            SignLabel::GrantV2,
            &[
                self.account.as_bytes(),
                self.signer.as_bytes(),
                self.device_id.as_bytes(),
                &self.device_pub,
                self.kid.as_bytes(),
                self.sealed_hash.as_bytes(),
            ],
        )
    }

    /// The seal's HPKE `info` ([`k_grant_info`]).
    pub fn info(&self) -> Vec<u8> {
        k_grant_info(&self.account, &self.device_id, &self.device_pub, &self.kid)
    }

    /// The strict reader of a statement's exact bytes. Every refusal is
    /// `malformed`.
    pub fn parse(statement: &[u8]) -> KeyResult<KGrantV2> {
        let fields = fields_of(
            statement,
            SignLabel::GrantV2,
            Self::FIELDS,
            "a v2 grant has seven fields",
        )?;
        let grant = KGrantV2 {
            account: account(fields[1])?,
            signer: id(fields[2], "signer is outside the id rule")?,
            device_id: id(fields[3], "device_id is outside the id rule")?,
            device_pub: bytes32(fields[4], "device_pub isn't 32 bytes")?,
            kid: kid(fields[5])?,
            sealed_hash: Hash32(bytes32(fields[6], "sealed_hash isn't 32 bytes")?),
        };
        // The statement is its own signing input: what verifies is exactly
        // the bytes received (one encoding per value, checked here, never
        // only in debug builds).
        if grant.encode() != statement {
            return Err(KeyRefusal::malformed(
                "the statement isn't in its one encoding",
            ));
        }
        Ok(grant)
    }
}

/// `info = enc(["atem-grant-info-v2", account, device_id, device_pub,
/// kid])`: the HPKE `info` of a `K` sealed to a host. It names neither the
/// signer nor the seal, so a manager seals before it builds the statement
/// that names the seal's hash.
pub fn k_grant_info(account: &str, device_id: &str, device_pub: &[u8; 32], kid: &str) -> Vec<u8> {
    enc(&[
        GRANT_INFO_V2.as_bytes(),
        account.as_bytes(),
        device_id.as_bytes(),
        device_pub,
        kid.as_bytes(),
    ])
}

/// Exactly `keys`, or `malformed` naming `what`.
fn exactly<'a>(
    value: &'a Value,
    keys: &[&str],
    what: &'static str,
) -> KeyResult<&'a Map<String, Value>> {
    value
        .as_object()
        .filter(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
        .ok_or_else(|| KeyRefusal::malformed(what))
}

/// A field's standard base64 with canonical padding, at most 1 KiB decoded,
/// refused by its text's length before it is decoded.
fn b64(o: &Map<String, Value>, key: &str) -> KeyResult<Vec<u8>> {
    const MAX_TEXT: usize = MAX_STATEMENT_BYTES.div_ceil(3) * 4;
    o[key]
        .as_str()
        .filter(|t| t.len() <= MAX_TEXT)
        .and_then(|t| STANDARD.decode(t).ok())
        .filter(|bytes| bytes.len() <= MAX_STATEMENT_BYTES)
        .ok_or_else(|| KeyRefusal::malformed("a field isn't standard base64 of at most 1 KiB"))
}

/// A statement as it travels: its exact bytes and its signature (64-byte
/// `r ‖ s`, whose length is the judgement's, not the reader's).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignedStatement {
    pub statement: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedStatement {
    /// `{"statement", "signature"}`, each standard base64.
    pub fn to_json(&self) -> Value {
        json!({
            "statement": STANDARD.encode(&self.statement),
            "signature": STANDARD.encode(&self.signature),
        })
    }

    /// Exactly those two fields, each standard base64 with canonical padding
    /// and at most 1 KiB decoded; anything else is `malformed`.
    pub fn from_json(value: &Value) -> KeyResult<SignedStatement> {
        let o = exactly(
            value,
            &["statement", "signature"],
            "a signed statement is exactly {statement, signature}",
        )?;
        Ok(SignedStatement {
            statement: b64(o, "statement")?,
            signature: b64(o, "signature")?,
        })
    }

    /// `SHA-256` of the statement bytes.
    pub fn statement_hash(&self) -> Hash32 {
        Hash32::of(&self.statement)
    }
}

/// A grant as it travels (the `unlockGrant` shape): the statement's exact
/// bytes and its signature, the HPKE encapsulated key and the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KGrantWire {
    pub statement: Vec<u8>,
    pub signature: Vec<u8>,
    pub encapped_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl KGrantWire {
    /// `{"grant": {"statement", "signature"}, "encapped_key",
    /// "ciphertext"}`, each standard base64.
    pub fn to_json(&self) -> Value {
        json!({
            "grant": {
                "statement": STANDARD.encode(&self.statement),
                "signature": STANDARD.encode(&self.signature),
            },
            "encapped_key": STANDARD.encode(&self.encapped_key),
            "ciphertext": STANDARD.encode(&self.ciphertext),
        })
    }

    /// Exactly those fields, each standard base64 with canonical padding and
    /// at most 1 KiB decoded; anything else is `malformed`.
    pub fn from_json(value: &Value) -> KeyResult<KGrantWire> {
        let o = exactly(
            value,
            &["grant", "encapped_key", "ciphertext"],
            "a grant is exactly {grant, encapped_key, ciphertext}",
        )?;
        let g = exactly(
            &o["grant"],
            &["statement", "signature"],
            "grant is exactly {statement, signature}",
        )?;
        Ok(KGrantWire {
            statement: b64(g, "statement")?,
            signature: b64(g, "signature")?,
            encapped_key: b64(o, "encapped_key")?,
            ciphertext: b64(o, "ciphertext")?,
        })
    }

    /// `SHA-256(enc(encapped_key, ciphertext))`: what the statement must
    /// name.
    pub fn sealed_hash(&self) -> Hash32 {
        Hash32::of_enc(&[&self.encapped_key, &self.ciphertext])
    }

    /// The statement and its signature.
    pub fn signed(&self) -> SignedStatement {
        SignedStatement {
            statement: self.statement.clone(),
            signature: self.signature.clone(),
        }
    }

    /// `SHA-256` of the statement bytes.
    pub fn statement_hash(&self) -> Hash32 {
        Hash32::of(&self.statement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_key::KeyCode;

    fn state() -> AccountStateV2 {
        AccountStateV2 {
            account: "acct-test-1".into(),
            signer: "dev-mac".into(),
            mode: KeyMode::Enabling,
            kid: "7a3c9e10".into(),
        }
    }

    fn grant() -> KGrantV2 {
        KGrantV2 {
            account: "acct-test-1".into(),
            signer: "dev-mac".into(),
            device_id: "host-a".into(),
            device_pub: [7; 32],
            kid: "7a3c9e10".into(),
            sealed_hash: Hash32([2; 32]),
        }
    }

    fn fields_of(bytes: &[u8]) -> Vec<Vec<u8>> {
        dec(bytes)
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect()
    }

    fn statement(fields: &[Vec<u8>]) -> Vec<u8> {
        enc(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    fn code<T: std::fmt::Debug>(r: KeyResult<T>) -> KeyCode {
        r.unwrap_err().code
    }

    #[test]
    fn a_state_reads_back_exactly() {
        for mode in KeyMode::ALL {
            let s = AccountStateV2 { mode, ..state() };
            assert_eq!(AccountStateV2::parse(&s.encode()), Ok(s.clone()));
        }
        let f = fields_of(&state().encode());
        assert_eq!(
            f,
            [
                b"atem-account-state-v2".to_vec(),
                b"acct-test-1".to_vec(),
                b"dev-mac".to_vec(),
                b"enabling".to_vec(),
                b"7a3c9e10".to_vec()
            ]
        );
        // Its own signing input: the statement.
        assert_eq!(state().signing_input().as_bytes(), &state().encode()[..]);
        assert_eq!(state().signing_input().label(), SignLabel::AccountStateV2);
        // At most 1 KiB, before decoding.
        let at = AccountStateV2 {
            account: "a".repeat(MAX_STATEMENT_BYTES - (state().encode().len() - 11)),
            ..state()
        };
        assert_eq!(at.encode().len(), MAX_STATEMENT_BYTES);
        assert!(AccountStateV2::parse(&at.encode()).is_ok());
        let over = AccountStateV2 {
            account: format!("{}a", at.account),
            ..state()
        };
        assert_eq!(
            code(AccountStateV2::parse(&over.encode())),
            KeyCode::Malformed
        );
        // The id rule to its bound.
        let long = AccountStateV2 {
            signer: "A-z.0_9:x".repeat(14),
            ..state()
        };
        assert_eq!(long.signer.len(), 126);
        assert_eq!(AccountStateV2::parse(&long.encode()), Ok(long));
        assert_eq!(state_hash(&state().encode()), Hash32::of(&state().encode()));
    }

    /// Every refusal is `malformed`.
    #[test]
    fn a_state_is_read_strictly() {
        let good = fields_of(&state().encode());
        let with = |i: usize, value: &[u8]| {
            let mut f = good.clone();
            f[i] = value.to_vec();
            statement(&f)
        };
        let whole = state().encode();
        for (what, bytes) in [
            ("the v1 label", with(0, b"atem-account-state-v1")),
            ("a grant's label", with(0, b"atem-grant-v2")),
            ("four fields", statement(&good[..4])),
            ("six fields", {
                let mut f = good.clone();
                f.push(b"x".to_vec());
                statement(&f)
            }),
            ("v1's six fields", {
                let mut f = good.clone();
                f.insert(2, 1u64.to_be_bytes().to_vec());
                statement(&f)
            }),
            ("an empty account", with(1, b"")),
            ("an account not UTF-8", with(1, b"\xff")),
            ("a signer outside the id rule", with(2, b"dev mac")),
            ("an empty signer", with(2, b"")),
            ("a signer of 129 bytes", with(2, &[b'd'; 129])),
            ("mode off", with(3, b"off")),
            ("mode disabling", with(3, b"disabling")),
            ("mode On", with(3, b"On")),
            ("an empty mode", with(3, b"")),
            ("an uppercase kid", with(4, b"7A3C9E10")),
            ("a kid of 7", with(4, b"7a3c9e1")),
            ("a kid of 9", with(4, b"7a3c9e100")),
            ("an empty kid", with(4, b"")),
            ("a kid not hex", with(4, b"7a3c9e1g")),
            ("truncated", whole[..whole.len() - 1].to_vec()),
            ("trailing bytes", {
                let mut w = whole.clone();
                w.push(0);
                w
            }),
            ("empty", Vec::new()),
        ] {
            assert_eq!(
                code(AccountStateV2::parse(&bytes)),
                KeyCode::Malformed,
                "{what}"
            );
        }
    }

    #[test]
    fn a_grant_reads_back_exactly() {
        let g = grant();
        assert_eq!(KGrantV2::parse(&g.encode()), Ok(g.clone()));
        let f = fields_of(&g.encode());
        assert_eq!(f[0], b"atem-grant-v2");
        assert_eq!(f[4], [7; 32]);
        assert_eq!(f.len(), KGrantV2::FIELDS);
        assert_eq!(g.signing_input().label(), SignLabel::GrantV2);
        assert_eq!(g.signing_input().as_bytes(), &g.encode()[..]);
        let at = KGrantV2 {
            account: "a".repeat(MAX_STATEMENT_BYTES - (g.encode().len() - 11)),
            ..grant()
        };
        assert_eq!(at.encode().len(), MAX_STATEMENT_BYTES);
        assert!(KGrantV2::parse(&at.encode()).is_ok());
        let over = KGrantV2 {
            account: format!("{}a", at.account),
            ..grant()
        };
        assert_eq!(code(KGrantV2::parse(&over.encode())), KeyCode::Malformed);
    }

    #[test]
    fn a_grant_is_read_strictly() {
        let good = fields_of(&grant().encode());
        let with = |i: usize, value: &[u8]| {
            let mut f = good.clone();
            f[i] = value.to_vec();
            statement(&f)
        };
        for (what, bytes) in [
            ("the v1 label", with(0, b"atem-grant-v1")),
            ("an unlock grant's label", with(0, b"atem-unlock-grant-v2")),
            ("a state's label", with(0, b"atem-account-state-v2")),
            ("six fields", statement(&good[..6])),
            ("v1's ten fields", {
                let mut f = good.clone();
                f.extend([b"K".to_vec(), Vec::new(), 1u64.to_be_bytes().to_vec()]);
                statement(&f)
            }),
            ("an empty account", with(1, b"")),
            ("a signer with a space", with(2, b"dev mac")),
            ("a device_id with a slash", with(3, b"host/a")),
            ("an empty device_id", with(3, b"")),
            (
                "a non-ASCII device_id",
                with(3, "私のパソコン-550e8400".as_bytes()),
            ),
            ("a device_pub of 31", with(4, &[7; 31])),
            ("a device_pub of 33", with(4, &[7; 33])),
            ("an uppercase kid", with(5, b"7A3C9E10")),
            ("a sealed_hash of 31", with(6, &[2; 31])),
            (
                "a sealed_hash of 64 hex",
                with(6, "02".repeat(32).as_bytes()),
            ),
            ("empty", Vec::new()),
        ] {
            assert_eq!(code(KGrantV2::parse(&bytes)), KeyCode::Malformed, "{what}");
        }
    }

    /// The seal's `info` names the account, the host and its key, and the
    /// kid: never the signer or the seal's hash.
    #[test]
    fn the_seal_info_is_independent_of_the_seal() {
        let g = grant();
        let info = g.info();
        assert_eq!(
            dec(&info).unwrap(),
            [
                &b"atem-grant-info-v2"[..],
                b"acct-test-1",
                b"host-a",
                &[7; 32],
                b"7a3c9e10"
            ]
        );
        let other = KGrantV2 {
            sealed_hash: Hash32([9; 32]),
            signer: "dev-phone".into(),
            ..grant()
        };
        assert_eq!(other.info(), info);
        assert_eq!(
            k_grant_info("acct-test-1", "host-a", &[7; 32], "7a3c9e10"),
            info
        );
        assert_ne!(
            k_grant_info("acct-test-1", "host-a", &[8; 32], "7a3c9e10"),
            info
        );
    }

    #[test]
    fn the_wires_are_read_strictly() {
        let signed = SignedStatement {
            statement: state().encode(),
            signature: vec![3; 64],
        };
        let v = signed.to_json();
        assert_eq!(SignedStatement::from_json(&v), Ok(signed.clone()));
        let wire = KGrantWire {
            statement: grant().encode(),
            signature: vec![3; 64],
            encapped_key: vec![4; 32],
            ciphertext: vec![5; 48],
        };
        let g = wire.to_json();
        assert_eq!(KGrantWire::from_json(&g), Ok(wire.clone()));
        assert_eq!(
            wire.sealed_hash(),
            Hash32::of_enc(&[&[4; 32][..], &[5; 48][..]])
        );
        assert_eq!(
            wire.signed(),
            SignedStatement {
                statement: grant().encode(),
                signature: vec![3; 64]
            }
        );
        // Each field's text is bounded before it is decoded: 1 KiB decoded.
        let at_bound = KGrantWire {
            ciphertext: vec![5; MAX_STATEMENT_BYTES],
            ..wire.clone()
        };
        assert!(KGrantWire::from_json(&at_bound.to_json()).is_ok());
        let over = KGrantWire {
            ciphertext: vec![5; MAX_STATEMENT_BYTES + 1],
            ..wire.clone()
        };
        assert_eq!(
            code(KGrantWire::from_json(&over.to_json())),
            KeyCode::Malformed
        );
        let over = SignedStatement {
            signature: vec![3; MAX_STATEMENT_BYTES + 1],
            ..signed.clone()
        };
        assert_eq!(
            code(SignedStatement::from_json(&over.to_json())),
            KeyCode::Malformed
        );
        let mut bad = vec![
            json!(null),
            json!({"statement": v["statement"]}),
            json!({"statement": v["statement"], "signature": v["signature"], "x": 1}),
            json!({"grant": g["grant"], "encapped_key": g["encapped_key"]}),
            json!({"grant": g["grant"], "encapped_key": g["encapped_key"], "ciphertext": g["ciphertext"], "x": 1}),
            json!({"grant": {"statement": g["grant"]["statement"]}, "encapped_key": g["encapped_key"], "ciphertext": g["ciphertext"]}),
        ];
        for not_b64 in [
            json!(7),
            json!("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"),
            json!("-_-_"),
            json!("BB=="),
            json!(null),
        ] {
            let mut s = v.clone();
            s["signature"] = not_b64.clone();
            bad.push(s);
            for path in [
                &["encapped_key"][..],
                &["ciphertext"],
                &["grant", "statement"],
                &["grant", "signature"],
            ] {
                let mut w = g.clone();
                let mut at = &mut w;
                for key in path {
                    at = &mut at[*key];
                }
                *at = not_b64.clone();
                bad.push(w);
            }
        }
        for b in bad {
            let state = SignedStatement::from_json(&b).map_err(|r| r.code);
            let grant = KGrantWire::from_json(&b).map_err(|r| r.code);
            assert!(
                state == Err(KeyCode::Malformed) && grant == Err(KeyCode::Malformed),
                "{b}"
            );
        }
        // A state's wire isn't a grant's, nor the other way round.
        assert!(KGrantWire::from_json(&v).is_err());
        assert!(SignedStatement::from_json(&g).is_err());
    }
}
