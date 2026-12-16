//! `designs/protocol/fixtures/custody/custody-v1.json`'s unlock parts (row 3
//! of the custody build; e2e-encryption.md "Unlock custody (#234)": "Unlock
//! requests: the carrier", "A custodian's checks of an unlock request", "The
//! home Astation's branch", "The grant back: `atem-unlock-grant-v2`", "Old
//! disk images: the time bound"), reproduced by `atem_client::custody::unlock`:
//!
//! - `requests`: each `atem-unlock-request-v1` read strictly and written back
//!   byte for byte, its unlock-auth signature (Ed25519, deterministic) and its
//!   `request_hash`; and step 2a's known answers (e2e-encryption.md "Test
//!   vectors (build step 2a)"), which the host's `src/memory/kat_tests.rs`
//!   also runs.
//!
//! The rest of the file (rows 1 and 2) is `tests/custody.rs`'s. The file
//! holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so it is read
//! with plain `serde_json`.
mod support;

use std::collections::BTreeMap;

use atem_client::custody::unlock::{UnlockRequest, request_hash, unlock_info};
use atem_client::encoding::{Hash32, hex};
use atem_client::hpke;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use serde_json::Value;
use support::{Book, fixtures_dir, strict, unhex32};

const FILE: &str = "custody/custody-v1.json";

fn vectors() -> Value {
    let bytes = std::fs::read(fixtures_dir().join(FILE)).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The verifier's clock for the chain: after every entry's `signed_at`.
const LIST_NOW: u64 = 1_793_264_500_000;

/// The file, the list at every head, its objects by name, the r9 test keys
/// and the unlock-auth keys.
struct Rig {
    v: Value,
    lists: BTreeMap<u64, Membership>,
    objects: BTreeMap<String, Value>,
    book: Book,
    unlock_keys: SoftwareKeys,
}

impl Rig {
    fn load() -> Rig {
        let v = vectors();
        let entries: Vec<Entry> = v["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| Entry::from_strict(&strict(&item["entry"])).unwrap())
            .collect();
        let genesis = Hash32::from_hex(s(&v["inputs"]["genesis_hash"])).unwrap();
        let account = s(&v["inputs"]["account_id"]);
        let now = HostNow {
            wall_ms: LIST_NOW,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        };
        let lists = (1..=entries.len())
            .map(|head| {
                let verified =
                    Membership::verify_chain(account, &genesis, &entries[..head], &now).unwrap();
                (head as u64, verified.membership)
            })
            .collect();
        let objects = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| (s(&o["name"]).to_owned(), o.clone()))
            .collect();
        let mut unlock_keys = SoftwareKeys::new();
        for name in [
            "unlock_auth",
            "unlock_auth_after_reset",
            "unlock_auth_after_again",
            "host_b_unlock_auth",
        ] {
            unlock_keys.insert_ed25519(
                KeyId::new(name),
                &unhex32(s(&v["inputs"]["keys"][name]["seed"])),
            );
        }
        Rig {
            v,
            lists,
            objects,
            book: Book::load(),
            unlock_keys,
        }
    }

    fn cases(&self, part: &str) -> &Vec<Value> {
        self.v[part].as_array().unwrap()
    }

    fn request(&self, name: &str) -> &Value {
        self.cases("requests")
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("no request {name}"))
    }

    /// `E`'s public half: every request's `e_pub`.
    fn e_pub(&self) -> [u8; 32] {
        hpke::public_of(&unhex32(s(&self.v["inputs"]["keys"]["E"]["secret"]))).unwrap()
    }
}

// ------------------------------------------------------------- requests

/// Each request reads strictly and writes back byte for byte; its
/// unlock-auth signature (deterministic Ed25519) is reproduced; its hash is
/// SHA-256 of the exact bytes.
#[test]
fn every_request_is_its_statement_signature_and_hash() {
    let rig = Rig::load();
    let requests = rig.cases("requests");
    assert_eq!(requests.len(), 10);
    for case in requests {
        let name = s(&case["name"]);
        let statement = unhex(s(&case["statement"]));
        let request = UnlockRequest::parse(&statement).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(request.encode(), statement, "{name}");
        assert_eq!(request.signing_input().as_bytes(), &statement[..], "{name}");
        assert_eq!(
            request_hash(&statement).to_hex(),
            s(&case["request_hash"]),
            "{name}"
        );
        // The fields the generator's cases vary.
        let account = if name == "other-account" {
            "acct-test-2"
        } else {
            "acct-test-1"
        };
        assert_eq!(request.account, account, "{name}");
        let device = if name == "other-host" {
            "host-b"
        } else {
            "host-a"
        };
        assert_eq!(request.device_id, device, "{name}");
        assert_eq!(request.boot_id, "boot-1");
        assert_eq!(request.ticket, "");
        assert_eq!(request.e_pub, rig.e_pub());
        assert_eq!(request.nonce, [0xbb; 32]);
        // Signed by the host's unlock-auth key, or after a reset by another.
        let signer = if name == "other-signer" {
            "unlock_auth_after_reset"
        } else {
            "unlock_auth"
        };
        let signature = rig
            .unlock_keys
            .sign(&KeyId::new(signer), &request.signing_input())
            .unwrap();
        assert_eq!(hex(&signature), s(&case["signature"]), "{name}");
        let public = rig.unlock_keys.public_key(&KeyId::new(signer)).unwrap();
        let public: [u8; 32] = public.as_bytes().try_into().unwrap();
        assert!(request.verify(&signature, &public), "{name}");
        // Any other key, and any other byte, verify nothing.
        let other = rig
            .unlock_keys
            .public_key(&KeyId::new("host_b_unlock_auth"))
            .unwrap();
        let other: [u8; 32] = other.as_bytes().try_into().unwrap();
        assert!(!request.verify(&signature, &other));
        let flipped = UnlockRequest {
            time: request.time + 1,
            ..request.clone()
        };
        assert!(!flipped.verify(&signature, &public));
        let mut bad = signature.clone();
        bad[0] ^= 1;
        assert!(!request.verify(&bad, &public));
        assert!(!request.verify(&signature[..63], &public));
    }
}

/// Step 2a's known answers (e2e-encryption.md "Test vectors (build step
/// 2a)"; src/memory/kat_tests.rs runs them through the host's re-exports):
/// the request, its hash, the unlock-auth signature and the seal's `info`.
#[test]
fn step_2as_request_is_the_one_definitions() {
    const REQUEST: &str = "000000166174656d2d756e6c6f636b2d726571756573742d763100000006616363742d31000000056465762d3100000006626f6f742d31000000000000002014ca9e4d387bccf35746e0407daaacc6b28a4f8445ef5a5158894db983e2407000000020bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb000000080000000068e77800000000083061316232633364";
    const HASH: &str = "1301ff47099849bf273dbf5b62df77365f305991efd763d2621b35670db65b9d";
    const SIGNATURE: &str = "e82afd604b8697c54433e33fc7f2f1cf168ad248e0c620edb2c2e470d7908a2cf71362934c8c33f2c9449f27f52d4de6076ad7e2fa16fa87c274192ca3b58008";
    const INFO: &str = "000000136174656d2d756e6c6f636b2d696e666f2d763100000006616363742d31000000056465762d31000000083061316232633364000000201301ff47099849bf273dbf5b62df77365f305991efd763d2621b35670db65b9d";
    let rig = Rig::load();
    let request = UnlockRequest {
        account: "acct-1".into(),
        device_id: "dev-1".into(),
        boot_id: "boot-1".into(),
        ticket: String::new(),
        e_pub: rig.e_pub(),
        nonce: [0xbb; 32],
        time: 1_760_000_000,
        storage_kid: "0a1b2c3d".into(),
    };
    let statement = request.encode();
    assert_eq!(hex(&statement), REQUEST);
    assert_eq!(UnlockRequest::parse(&statement).unwrap(), request);
    let hash = request_hash(&statement);
    assert_eq!(hash.to_hex(), HASH);
    let signature = rig
        .unlock_keys
        .sign(&KeyId::new("unlock_auth"), &request.signing_input())
        .unwrap();
    assert_eq!(hex(&signature), SIGNATURE);
    assert_eq!(
        hex(&unlock_info("acct-1", "dev-1", "0a1b2c3d", hash.as_bytes())),
        INFO
    );
}
