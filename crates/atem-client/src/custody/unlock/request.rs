//! `atem-unlock-request-v1`, the one definition (e2e-encryption.md "Wire
//! messages (build step 2a)"; unchanged by "Unlock custody (#234)", "A
//! custodian's checks of an unlock request": "account, device_id, boot_id,
//! ticket, e_pub, nonce, time, storage_kid, signed by the unlock-auth key").
//! The host builds it (the cred agent's challenge, signed by its unlock-auth
//! key) and every custodian reads it, through this one definition: the
//! host's `src/memory/statements.rs` re-exports it (plan ruling O29).
//!
//! ```text
//! enc(["atem-unlock-request-v1", account, device_id, boot_id, ticket,
//!      e_pub, nonce, u64(time), storage_kid])
//! ```
//!
//! The statement is its own signing input (the label, then the fields, as
//! the credential statements are): Ed25519 (`verify_strict`) by the host's
//! unlock-auth key, whose public half a custodian takes from the copy it
//! holds (`unlock_auth_pub`), which the host's device-list key signed.
//!
//! Two readers, both bounded at [`MAX_STATEMENT_BYTES`] before anything is
//! decoded:
//! - **a custodian's** ([`UnlockRequest::parse`]) is strict; anything it
//!   refuses is not an `atem-unlock-request-v1` (a custodian's
//!   `bad_request`, step 2). Its rules beyond the label and the field count
//!   are Atem's reading, for Astation's agreement (the design names the
//!   fields, not their bounds): `account` 1 to 128 bytes of UTF-8 (a custody
//!   copy's `account_id`); `device_id` the list's id rule (a custodian serves
//!   only hosts its list holds); `boot_id` at most 128 bytes with no control,
//!   format (bidi, zero-width), line or paragraph separator character (a
//!   custodian shows it; empty where the host's OS has none: the display
//!   rule of the Station's service texts, blank allowed); `ticket` empty
//!   (step 2a: "Require `ticket` to be empty until build step 7", which
//!   defines auto-unlock tickets); `e_pub` 32 bytes and no low-order point
//!   (no seal can be made to one, so it is refused before any prompt);
//!   `nonce` 32 bytes; `time` 8 bytes (Unix seconds); `storage_kid` 8
//!   lowercase hex;
//! - **the host's own and the home's** ([`UnlockRequest::decode`]) is step
//!   2a's: the label, the nine fields, UTF-8 texts and the three fixed
//!   lengths, nothing more. The host reads back what it wrote itself, and its
//!   `device_id` is its `atem_id`, which may keep a non-ASCII host name
//!   (atem-identity.md) on a host verified before device lists: the id rule
//!   would refuse its own request and leave it unable to unlock. A home
//!   Astation's branch reads requests as step 2a does, with its own checks.
use crate::custody::object::{MAX_ACCOUNT_ID_BYTES, kid_ok};
use crate::domain::{self, SignLabel, SigningInput};
use crate::encoding::{Hash32, dec, enc, u64_field};
use crate::error::{Error, Result};
use crate::keys::{Alg, PublicKey};
use crate::membership::entry::id_ok;

/// `boot_id`: at most this many bytes.
pub const MAX_BOOT_ID_BYTES: usize = 128;

/// A statement (a request's or a grant's) is at most this long, checked
/// before it is decoded. A real request is about 530 bytes, a grant about
/// 400.
pub const MAX_STATEMENT_BYTES: usize = 1024;

/// What a custodian shows: no control (Cc), format (Cf: bidi overrides,
/// zero-width), line or paragraph separator character (the display rule of
/// `host_route::service_text_ok`, blank allowed).
pub(crate) fn shown_ok(text: &str) -> bool {
    use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
    !text.chars().any(|c| {
        matches!(
            c.general_category(),
            GeneralCategory::Control
                | GeneralCategory::Format
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
        )
    })
}

/// Whether `public` is an X25519 point of small order: no seal can be made
/// to it (every Diffie-Hellman with it is all zero, which HPKE refuses).
pub(crate) fn low_order(public: &[u8; 32]) -> bool {
    // A clamped scalar is a multiple of the cofactor 8, so the product with a
    // point of order dividing 8 is the identity, whose u is 0.
    x25519_dalek::x25519([0x42; 32], *public) == [0u8; 32]
}

/// A host's request for its storage key, sealed back to the single-use
/// `e_pub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockRequest {
    /// The account (1 to 128 bytes of UTF-8).
    pub account: String,
    /// The host's `atem_device_id`: its device-list `host_id`.
    pub device_id: String,
    /// `/proc/sys/kernel/random/boot_id`, empty where there is none.
    pub boot_id: String,
    /// Empty until auto-unlock tickets (build step 7).
    pub ticket: String,
    /// The single-use X25519 key the release is sealed to (`E`).
    pub e_pub: [u8; 32],
    pub nonce: [u8; 32],
    /// Unix seconds.
    pub time: u64,
    /// The storage key asked for: the kid of the host's newest sealed file.
    pub storage_kid: String,
}

impl UnlockRequest {
    pub const LABEL: &'static str = SignLabel::UnlockRequest.as_str();
    /// The statement's fields, its label first.
    pub const FIELDS: usize = 9;

    /// The statement: its exact bytes, which are its signing input. Byte
    /// for byte step 2a's. It reads back ([`parse`](Self::parse)) only
    /// while its fields keep the reader's rules ([`check`](Self::check)).
    pub fn encode(&self) -> Vec<u8> {
        self.signing_input().as_bytes().to_vec()
    }

    /// What the unlock-auth key signs: the statement itself.
    pub fn signing_input(&self) -> SigningInput {
        SigningInput::fields(
            SignLabel::UnlockRequest,
            &[
                self.account.as_bytes(),
                self.device_id.as_bytes(),
                self.boot_id.as_bytes(),
                self.ticket.as_bytes(),
                &self.e_pub,
                &self.nonce,
                &u64_field(self.time),
                self.storage_kid.as_bytes(),
            ],
        )
    }

    /// The fields' rules (the module's), as the reader applies them.
    pub fn check(&self) -> Result<()> {
        if self.account.is_empty() || self.account.len() > MAX_ACCOUNT_ID_BYTES {
            return Err(Error::Malformed("account isn't 1 to 128 bytes"));
        }
        if !id_ok(&self.device_id) {
            return Err(Error::Malformed("device_id is outside the id rule"));
        }
        if self.boot_id.len() > MAX_BOOT_ID_BYTES || !shown_ok(&self.boot_id) {
            return Err(Error::Malformed(
                "boot_id isn't at most 128 bytes of text a custodian can show",
            ));
        }
        if !self.ticket.is_empty() {
            return Err(Error::Malformed(
                "ticket isn't empty (auto-unlock tickets are build step 7's)",
            ));
        }
        if !kid_ok(&self.storage_kid) {
            return Err(Error::Malformed("storage_kid isn't 8 lowercase hex"));
        }
        if low_order(&self.e_pub) {
            return Err(Error::Malformed(
                "e_pub is a low-order point: no seal can be made to it",
            ));
        }
        Ok(())
    }

    /// A custodian's strict reader of a statement's exact bytes: the label,
    /// exactly nine fields, each by its rule ([`check`](Self::check)). Every
    /// refusal is `Error::Malformed`.
    pub fn parse(statement: &[u8]) -> Result<UnlockRequest> {
        let request = Self::decode(statement)?;
        request.check()?;
        Ok(request)
    }

    /// Step 2a's decode, lossless: the label, nine fields, UTF-8 texts,
    /// `e_pub` and `nonce` of 32 bytes and `time` of 8, and no other rule.
    /// For the host reading back its own request in flight (whose
    /// `device_id`, its `atem_id`, may be outside the id rule) and for a
    /// home Astation's branch; a custodian uses [`parse`](Self::parse).
    /// Every refusal is `Error::Malformed`; over [`MAX_STATEMENT_BYTES`] is
    /// refused before anything is decoded.
    pub fn decode(statement: &[u8]) -> Result<UnlockRequest> {
        if statement.len() > MAX_STATEMENT_BYTES {
            return Err(Error::Malformed("an unlock request is at most 1 KiB"));
        }
        let fields = dec(statement)?;
        if fields.first().copied() != Some(Self::LABEL.as_bytes()) {
            return Err(Error::Malformed("not an atem-unlock-request-v1"));
        }
        if fields.len() != Self::FIELDS {
            return Err(Error::Malformed("an unlock request has nine fields"));
        }
        let text = |field: &[u8]| {
            String::from_utf8(field.to_vec())
                .map_err(|_| Error::Malformed("a text field isn't UTF-8"))
        };
        let key = |field: &[u8], what: &'static str| -> Result<[u8; 32]> {
            field.try_into().map_err(|_| Error::Malformed(what))
        };
        let time: [u8; 8] = fields[7]
            .try_into()
            .map_err(|_| Error::Malformed("time isn't 8 bytes"))?;
        let request = UnlockRequest {
            account: text(fields[1])?,
            device_id: text(fields[2])?,
            boot_id: text(fields[3])?,
            ticket: text(fields[4])?,
            e_pub: key(fields[5], "e_pub isn't 32 bytes")?,
            nonce: key(fields[6], "nonce isn't 32 bytes")?,
            time: u64::from_be_bytes(time),
            storage_kid: text(fields[8])?,
        };
        // Lossless: the statement is exactly its fields' encoding.
        debug_assert_eq!(request.encode(), statement);
        Ok(request)
    }

    /// Whether `signature` is the unlock-auth key `unlock_auth_pub`'s
    /// (Ed25519, `verify_strict`, 64 bytes) over this request's statement
    /// (a parsed request's signing input is exactly the bytes it was read
    /// from). A weak key verifies nothing.
    pub fn verify(&self, signature: &[u8], unlock_auth_pub: &[u8; 32]) -> bool {
        let Ok(key) = PublicKey::new(Alg::Ed25519, unlock_auth_pub) else {
            return false;
        };
        key.verify(&self.signing_input(), signature).is_ok()
    }
}

/// `SHA-256` of a request's exact statement bytes: what a grant names
/// (`atem-unlock-grant-v2`'s request hash) and the seal's `info` binds, and
/// what an `unlock_requested` hint seals (`request_hash`).
pub fn request_hash(statement: &[u8]) -> Hash32 {
    Hash32::of(statement)
}

/// The HPKE `info` of a storage key released to a request's `e_pub`:
/// `enc(["atem-unlock-info-v1", account, device_id, storage_kid,
/// SHA-256(request statement bytes)])` (step 2a's, unchanged; an empty
/// AAD).
pub fn unlock_info(
    account: &str,
    device_id: &str,
    storage_kid: &str,
    request_hash: &[u8; 32],
) -> Vec<u8> {
    enc(&[
        domain::UNLOCK_INFO.as_bytes(),
        account.as_bytes(),
        device_id.as_bytes(),
        storage_kid.as_bytes(),
        request_hash,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> UnlockRequest {
        UnlockRequest {
            account: "acct-1".into(),
            device_id: "dev-1".into(),
            boot_id: "0f0e5a3c-2d4b-4e6f-8a1b-3c5d7e9f1a2b".into(),
            ticket: String::new(),
            e_pub: [7; 32],
            nonce: [0xbb; 32],
            time: 1_760_000_000,
            storage_kid: "0a1b2c3d".into(),
        }
    }

    /// The fields as `enc` lays them out, for statements no builder makes.
    fn fields_of(r: &UnlockRequest) -> Vec<Vec<u8>> {
        dec(&r.encode())
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect()
    }

    fn statement(fields: &[Vec<u8>]) -> Vec<u8> {
        enc(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    #[test]
    fn a_request_reads_back_exactly() {
        let r = request();
        assert_eq!(UnlockRequest::parse(&r.encode()), Ok(r.clone()));
        // The bounds that still read.
        for ok in [
            UnlockRequest {
                account: "a".repeat(128),
                ..request()
            },
            UnlockRequest {
                boot_id: String::new(),
                ..request()
            },
            UnlockRequest {
                boot_id: "é".repeat(64),
                ..request()
            },
            UnlockRequest {
                device_id: "A-z.0_9:x".into(),
                time: u64::MAX,
                ..request()
            },
        ] {
            assert_eq!(UnlockRequest::parse(&ok.encode()), Ok(ok.clone()), "{ok:?}");
        }
    }

    /// Every refusal is `malformed`: a statement that isn't an
    /// `atem-unlock-request-v1` by the module's rules.
    #[test]
    fn the_request_is_read_strictly() {
        let r = request();
        let good = fields_of(&r);
        let with = |i: usize, value: &[u8]| {
            let mut f = good.clone();
            f[i] = value.to_vec();
            statement(&f)
        };
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("the v1 grant's label", with(0, b"atem-unlock-grant-v1")),
            ("another version", with(0, b"atem-unlock-request-v2")),
            ("eight fields", statement(&good[..8])),
            ("ten fields", {
                let mut f = good.clone();
                f.push(b"x".to_vec());
                statement(&f)
            }),
            ("an empty account", with(1, b"")),
            ("an account of 129 bytes", with(1, &[b'a'; 129])),
            ("an account not UTF-8", with(1, b"\xff")),
            ("a device_id outside the id rule", with(2, b"dev 1")),
            ("an empty device_id", with(2, b"")),
            ("a boot_id with a control character", with(3, b"boot\n1")),
            ("a boot_id with DEL", with(3, b"boot\x7f")),
            (
                "a boot_id with a C1 control",
                with(3, "boot\u{85}".as_bytes()),
            ),
            ("a boot_id of 129 bytes", with(3, &[b'b'; 129])),
            ("a ticket", with(4, b"t")),
            ("an e_pub of 31 bytes", with(5, &[7; 31])),
            ("an e_pub of 33 bytes", with(5, &[7; 33])),
            ("a nonce of 31 bytes", with(6, &[0xbb; 31])),
            ("a time of 7 bytes", with(7, &[0; 7])),
            ("a time of 9 bytes", with(7, &[0; 9])),
            ("an uppercase kid", with(8, b"0A1B2C3D")),
            ("a kid of 7", with(8, b"0a1b2c3")),
            ("a kid of 9", with(8, b"0a1b2c3d4")),
            ("an empty kid", with(8, b"")),
        ];
        let whole = r.encode();
        cases.push(("truncated", whole[..whole.len() - 1].to_vec()));
        cases.push(("empty", Vec::new()));
        for (what, bytes) in cases {
            assert!(
                matches!(UnlockRequest::parse(&bytes), Err(Error::Malformed(_))),
                "{what}"
            );
        }
    }

    /// M6 and M7: what a custodian shows has no bidi, zero-width or
    /// separator character; a low-order `e_pub` is refused before any
    /// prompt. Step 2a's decode (the host's own, the home's) takes both, and
    /// a device id outside the id rule (a non-ASCII `atem_id`), a ticket and
    /// any kid text; both refuse a statement over 1 KiB before decoding.
    #[test]
    fn the_hosts_own_decode_is_step_2as() {
        let r = request();
        for boot_id in [
            "boot\u{202e}1",
            "boot\u{200b}1",
            "boot\u{2028}1",
            "boot\u{2029}1",
        ] {
            let shown = UnlockRequest {
                boot_id: boot_id.into(),
                ..r.clone()
            };
            assert!(
                UnlockRequest::parse(&shown.encode()).is_err(),
                "{boot_id:?}"
            );
            assert_eq!(UnlockRequest::decode(&shown.encode()), Ok(shown));
        }
        let mut p_minus_1 = [0xff; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let mut one = [0; 32];
        one[0] = 1;
        // The order-8 point of RFC 7748's small-order list.
        let order_8 = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        for e_pub in [[0; 32], one, p_minus_1, order_8] {
            assert!(low_order(&e_pub));
            let bad = UnlockRequest { e_pub, ..r.clone() };
            assert!(UnlockRequest::parse(&bad.encode()).is_err());
            assert_eq!(UnlockRequest::decode(&bad.encode()), Ok(bad));
        }
        assert!(!low_order(&r.e_pub));
        let own = UnlockRequest {
            device_id: "私のパソコン端末-e29b-550e8400".into(),
            ticket: "t".into(),
            storage_kid: "0A1B2C3D".into(),
            ..r.clone()
        };
        assert!(UnlockRequest::parse(&own.encode()).is_err());
        assert_eq!(UnlockRequest::decode(&own.encode()), Ok(own));
        // The bound, before decoding.
        let at = UnlockRequest {
            boot_id: String::new(),
            account: "a".repeat(MAX_STATEMENT_BYTES - (r.encode().len() - 6 - 36)),
            ..r.clone()
        };
        let at_bytes = at.encode();
        assert_eq!(at_bytes.len(), MAX_STATEMENT_BYTES);
        assert!(UnlockRequest::decode(&at_bytes).is_ok());
        let over = UnlockRequest {
            account: format!("{}a", at.account),
            ..at
        };
        assert!(UnlockRequest::decode(&over.encode()).is_err());
        // Both refuse what isn't step 2a's shape.
        for bad in [&b"x"[..], &r.encode()[..20]] {
            assert!(UnlockRequest::decode(bad).is_err());
        }
    }

    #[test]
    fn a_request_and_its_info_are_their_fields() {
        let r = request();
        let f = fields_of(&r);
        assert_eq!(f[0], b"atem-unlock-request-v1");
        assert_eq!(f[7], 1_760_000_000u64.to_be_bytes());
        let hash = request_hash(&r.encode());
        assert_eq!(hash, Hash32::of(&r.encode()));
        assert_eq!(
            dec(&unlock_info("acct-1", "dev-1", "0a1b2c3d", hash.as_bytes())).unwrap(),
            [
                &b"atem-unlock-info-v1"[..],
                b"acct-1",
                b"dev-1",
                b"0a1b2c3d",
                hash.as_bytes()
            ]
        );
    }
}
