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
//!   also runs;
//! - `request_checks`: a custodian's checks of a request, its verdict (the
//!   prompt, the stale-key prompt with its facts, or auto-release) or its
//!   refusal (with `held` for `storage_kid_not_current`), at its head and
//!   clock (`custodian_now` of its wall clock and high-water mark);
//! - `release_logs`: the release log's alarm;
//! - `grants`: each `atem-unlock-grant-v2` (and the v1 and eight-field ones
//!   it refuses) rebuilt byte for byte: its statement, its P-256 signature
//!   (RFC 6979, which the `p256` crate reproduces; a high S from it), the
//!   seal's `info`, the seal from `ikm_e` to `E` and `sealed_hash`; the two
//!   real custodians' grants by the core's own builder;
//! - `grant_checks`: the host's check of each (steps 1 to 4 at its committed
//!   head, or the home's branch with its pinned `astation_sign_pub`), then
//!   step 5's open with `E`, to the storage key;
//! - `unlock_runs`: which answers end an unlock (a grant, the owner's denial
//!   or expiry) and which are recorded.
//!
//! The rest of the file (rows 1 and 2) is `tests/custody.rs`'s. The file
//! holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so it is read
//! with plain `serde_json`.
mod support;

use std::collections::BTreeMap;

use atem_client::custody::unlock::{
    Answer, Ended, RequestRefusal, SignRefusal, UnlockRequest, UnlockRun,
};
use atem_client::custody::unlock::{
    Confirmation, DeniedCode, GrantCode, GrantRefusal, GrantWire, HeldKid, Judge, Mode,
    REQUEST_WINDOW_MS, Released, UnlockGrantRequest, UnlockGrantV2, Verdict, W_MS, check_grant,
    check_request, release_alarm, request_hash, sign_unlock_grant, unlock_info,
};
use atem_client::custody::{
    CustodyBody, CustodyObject, Rotation, Standing, custodian_now, read_copy, standing,
};
use atem_client::domain::{SignLabel, SigningInput};
use atem_client::encoding::{Hash32, enc, hex};
use atem_client::hpke;
use atem_client::keys::Alg;
use atem_client::membership::{Action, Entry, HostNow, Membership, Role, RolesChange};
use atem_client::{KeyId, KeyProvider, PublicKey, SignedObject, SoftwareKeys};
use serde_json::{Value, json};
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

    fn list(&self, head: &Value) -> &Membership {
        &self.lists[&head.as_u64().unwrap()]
    }

    /// An object's wire bytes (compact JSON).
    fn bytes(&self, name: &str) -> Vec<u8> {
        serde_json::to_vec(&self.objects[name]["object"]).unwrap()
    }

    /// The body of a copy, as a custodian's read accepted it.
    fn body(&self, name: &str) -> CustodyBody {
        CustodyObject::parse(&self.bytes(name))
            .unwrap_or_else(|r| panic!("{name}: {r}"))
            .body()
            .clone()
    }

    /// A request's statement and signature, by name.
    fn signed(&self, name: &str) -> (Vec<u8>, Vec<u8>) {
        let r = self.request(name);
        (unhex(s(&r["statement"])), unhex(s(&r["signature"])))
    }

    /// `request` signed by the unlock-auth key `signer`.
    fn sign(&self, request: &UnlockRequest, signer: &str) -> (Vec<u8>, Vec<u8>) {
        let signature = self
            .unlock_keys
            .sign(&KeyId::new(signer), &request.signing_input())
            .unwrap();
        (request.encode(), signature)
    }

    /// The list at 7 with a sibling of C7 (another entry at seq 7, signed
    /// by dev-mac) carried to it: a fork, frozen at its committed head.
    fn frozen_at_7(&self) -> Membership {
        let body = self.lists[&6].draft(
            "dev-mac",
            LIST_NOW,
            &Action::SetRoles {
                device_id: "dev-phone".into(),
                change: RolesChange::Native([Role::Control, Role::View].into_iter().collect()),
            },
        );
        let sibling =
            SignedObject::sign(&self.book.provider, &KeyId::new("dev-mac/auth"), body).unwrap();
        let now = HostNow {
            wall_ms: LIST_NOW,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        };
        let frozen = self.lists[&7].evaluate_objects(&[sibling], &now).next;
        assert!(frozen.frozen().is_some());
        assert_eq!(frozen.head(), self.lists[&7].head());
        frozen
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

// ----------------------------------------------- a custodian's checks

/// The custodian clock the vectors' requests were checked at (their
/// `time` 10 s before it).
const CHECK_NOW: u64 = 1_793_264_160_000;

fn confirmations(verdict: &Verdict) -> Value {
    json!(
        verdict
            .confirmations()
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
    )
}

fn code_of(got: &Result<atem_client::custody::unlock::CheckedRequest, RequestRefusal>) -> &str {
    match got {
        Ok(checked) => checked.verdict().outcome(),
        Err(refusal) => refusal.code.as_str(),
    }
}

/// Every request check: its verdict with the confirmations it takes (and
/// the stale-key facts), or its refusal (with the held kid and epoch for
/// `storage_kid_not_current`).
#[test]
fn every_request_check_gives_its_outcome() {
    let rig = Rig::load();
    let cases = rig.cases("request_checks");
    assert_eq!(cases.len(), 13);
    for case in cases {
        let name = s(&case["name"]);
        let custodian = s(&case["custodian"]);
        let list = rig.list(&case["head"]);
        let held = rig.body(s(&case["held"]));
        let (statement, signature) = rig.signed(s(&case["request"]));
        let now = custodian_now(
            case["custodian_wall"].as_u64().unwrap(),
            case["custodian_high_water"].as_u64().unwrap(),
        );
        let mode = Mode::of_str(s(&case["mode"])).unwrap();
        assert_eq!(mode.as_str(), s(&case["mode"]));
        assert_eq!(case["window_ms"], json!(W_MS));
        let expect = &case["expect"];
        let got = check_request(
            list,
            custodian,
            Some(&held),
            &statement,
            &signature,
            now,
            mode,
        );
        assert_eq!(code_of(&got), s(&expect["outcome"]), "{name}: {got:?}");
        match got {
            Ok(checked) => {
                let verdict = checked.verdict();
                assert_eq!(confirmations(verdict), expect["confirmations"], "{name}");
                if let Verdict::StaleKeyPrompt(stale) = verdict {
                    assert_eq!(json!(stale.days), expect["days"], "{name}");
                    assert_eq!(stale.host, s(&expect["host"]), "{name}");
                    assert_eq!(stale.date, s(&expect["date"]), "{name}");
                    // The vectors' example wording, which the core's matches.
                    assert_eq!(stale.text(), s(&expect["text"]), "{name}");
                } else {
                    assert!(expect.get("days").is_none(), "{name}");
                }
                assert_eq!(checked.custodian(), custodian);
                assert_eq!(checked.statement(), &statement[..]);
                assert_eq!(
                    checked.request_hash().to_hex(),
                    s(&rig.request(s(&case["request"]))["request_hash"])
                );
                assert_eq!(checked.held(), &held);
            }
            Err(refusal) => match expect.get("held") {
                Some(h) => {
                    assert_eq!(
                        refusal.held.as_ref().map(HeldKid::to_json).as_ref(),
                        Some(h)
                    );
                    assert_eq!(HeldKid::from_json(h), refusal.held);
                }
                None => assert_eq!(refusal.held, None, "{name}"),
            },
        }
    }
}

/// The order of a custodian's checks: for each adjacent pair, a request
/// that fails both reports the earlier.
#[test]
fn a_request_check_reports_the_earlier_of_every_adjacent_pair() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let held = rig.body("e2-dev-mac");
    let (good, _) = rig.signed("for-epoch-2");
    let base = UnlockRequest::parse(&good).unwrap();
    let with = |change: &dyn Fn(&mut UnlockRequest)| {
        let mut r = base.clone();
        change(&mut r);
        r
    };
    let check = |list: &Membership,
                 custodian: &str,
                 held: Option<&CustodyBody>,
                 (statement, signature): (Vec<u8>, Vec<u8>),
                 now: u64| {
        let got = check_request(
            list,
            custodian,
            held,
            &statement,
            &signature,
            now,
            Mode::Prompt,
        );
        code_of(&got).to_owned()
    };
    let garbage = (b"not a request".to_vec(), vec![0; 64]);
    let other_key = |r: &UnlockRequest| rig.sign(r, "unlock_auth_after_reset");
    let other_kid = |r: &mut UnlockRequest| r.storage_kid = "4e5f6a7b".into();
    let late = |r: &mut UnlockRequest| r.time -= 311;

    // 1 before 2: not a custodian (demoted at 8; absent) with a bad request.
    assert_eq!(
        check(
            &rig.lists[&8],
            "dev-phone",
            Some(&held),
            garbage.clone(),
            CHECK_NOW
        ),
        "not_a_custodian"
    );
    assert_eq!(
        check(
            list,
            "dev-newphone",
            Some(&held),
            garbage.clone(),
            CHECK_NOW
        ),
        "not_a_custodian"
    );
    // 2 before 3: a bad request with no copy held.
    assert_eq!(
        check(list, "dev-mac", None, garbage.clone(), CHECK_NOW),
        "bad_request"
    );
    // 3 before 4: no copy held (none, or another host's), a bad signature.
    assert_eq!(
        check(list, "dev-mac", None, other_key(&base), CHECK_NOW),
        "no_custody"
    );
    let host_b = CustodyBody {
        rotation: atem_client::custody::Rotation {
            host_id: "host-b".into(),
            ..held.rotation.clone()
        },
        ..held.clone()
    };
    assert_eq!(
        check(list, "dev-mac", Some(&host_b), other_key(&base), CHECK_NOW),
        "no_custody"
    );
    // 4 before 5: a bad signature, or another account, with another kid.
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            other_key(&with(&other_kid)),
            CHECK_NOW
        ),
        "bad_request"
    );
    let other_account = with(&|r| {
        r.account = "acct-test-2".into();
        other_kid(r);
    });
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            rig.sign(&other_account, "unlock_auth"),
            CHECK_NOW
        ),
        "bad_request"
    );
    // 5 before 6: another kid, late.
    let r = with(&|r| {
        other_kid(r);
        late(r);
    });
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            rig.sign(&r, "unlock_auth"),
            CHECK_NOW
        ),
        "storage_kid_not_current"
    );
    // 6 before 7: late, and the copy past W.
    let past_w = held.rotation.created_at + W_MS + 86_400_000;
    let r = with(&|r| r.time = past_w / 1000 - 400);
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            rig.sign(&r, "unlock_auth"),
            past_w
        ),
        "time"
    );
    // Each alone, for the record.
    let r = with(&|r| r.time = past_w / 1000);
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            rig.sign(&r, "unlock_auth"),
            past_w
        ),
        "copy_too_old"
    );
    assert_eq!(
        check(
            list,
            "dev-mac",
            Some(&held),
            rig.sign(&base, "unlock_auth"),
            CHECK_NOW
        ),
        "prompt"
    );
}

/// A custodian on a frozen list (a fork, §R9.4) releases nothing: step 1,
/// `not_a_custodian`, before anything else (Atem's reading, for Astation's
/// agreement), though its read of the copy still judges at the committed
/// head (row 1's reading).
#[test]
fn a_custodian_on_a_frozen_list_releases_nothing() {
    let rig = Rig::load();
    let frozen = rig.frozen_at_7();
    let held = rig.body("e2-dev-mac");
    let (statement, signature) = rig.signed("for-epoch-2");
    let refused = check_request(
        &frozen,
        "dev-mac",
        Some(&held),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap_err();
    assert_eq!(refused.code, DeniedCode::NotACustodian);
    assert!(refused.reason.contains("frozen"), "{}", refused.reason);
    assert_eq!(
        check_request(
            &frozen,
            "dev-mac",
            None,
            b"garbage",
            &[0; 64],
            CHECK_NOW,
            Mode::Auto
        )
        .unwrap_err()
        .code,
        DeniedCode::NotACustodian
    );
    // The same at the list before the fork: the prompt.
    assert!(
        check_request(
            &rig.lists[&7],
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt
        )
        .is_ok()
    );
    // The read itself still judges at the committed head.
    let read = read_copy(
        &rig.bytes("e2-dev-mac"),
        &frozen,
        "dev-mac",
        None,
        1_793_264_500_000,
        &rig.book.provider,
        &KeyId::new("dev-mac/enc"),
    );
    assert!(read.is_ok(), "{read:?}");
}

/// The request window (300 s either way; exactly 300 s still passes) and
/// W (exactly W still releases), at the millisecond.
#[test]
fn the_request_window_and_w_at_their_bounds() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let held = rig.body("e2-dev-mac");
    let (statement, signature) = rig.signed("for-epoch-2");
    let request = UnlockRequest::parse(&statement).unwrap();
    let at = request.time * 1000;
    let check = |now: u64, mode: Mode| {
        code_of(&check_request(
            list,
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            now,
            mode,
        ))
        .to_owned()
    };
    assert_eq!(REQUEST_WINDOW_MS, 300_000);
    assert_eq!(check(at + REQUEST_WINDOW_MS, Mode::Prompt), "prompt");
    assert_eq!(check(at - REQUEST_WINDOW_MS, Mode::Prompt), "prompt");
    assert_eq!(check(at + REQUEST_WINDOW_MS + 1, Mode::Prompt), "time");
    assert_eq!(check(at - REQUEST_WINDOW_MS - 1, Mode::Prompt), "time");

    // W, with a request made at the custodian's clock.
    let created = held.rotation.created_at;
    let at_clock = |now: u64, mode: Mode| {
        let r = UnlockRequest {
            time: now / 1000,
            ..request.clone()
        };
        let (statement, signature) = rig.sign(&r, "unlock_auth");
        check_request(
            list,
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            now,
            mode,
        )
    };
    assert_eq!(code_of(&at_clock(created + W_MS, Mode::Prompt)), "prompt");
    assert_eq!(
        code_of(&at_clock(created + W_MS + 1, Mode::Prompt)),
        "copy_too_old"
    );
    assert_eq!(
        code_of(&at_clock(created + W_MS, Mode::Auto)),
        "auto_release"
    );
    assert_eq!(
        code_of(&at_clock(created + W_MS + 1, Mode::Auto)),
        "copy_too_old"
    );
    // The stale-key path asks a second confirmation only beyond W.
    let within = at_clock(created + W_MS, Mode::Stale).unwrap();
    assert_eq!(within.verdict(), &Verdict::Prompt);
    assert_eq!(within.verdict().confirmations(), [Confirmation::Fresh]);
    let beyond = at_clock(created + W_MS + 1, Mode::Stale).unwrap();
    let Verdict::StaleKeyPrompt(stale) = beyond.verdict() else {
        panic!("{:?}", beyond.verdict())
    };
    assert_eq!(
        beyond.verdict().confirmations(),
        [Confirmation::Fresh, Confirmation::StaleKey]
    );
    assert_eq!(
        (stale.days, stale.host.as_str(), stale.date.as_str()),
        (7, "host-a", "2026-10-30")
    );
    // A copy dated ahead of the clock (a read allows 5 minutes) is no older.
    assert_eq!(
        code_of(&at_clock(created - 60_000, Mode::Auto)),
        "auto_release"
    );
}

/// Plan ruling O5's consequence: a request signed by an unlock-auth key no
/// copy names (`--again`'s staged key before the new generation's first
/// rotation, or a reset's) is `bad_request`.
#[test]
fn a_request_signed_by_a_key_no_copy_names_is_a_bad_request() {
    let rig = Rig::load();
    let held = rig.body("e2-dev-mac");
    let (good, _) = rig.signed("for-epoch-2");
    let request = UnlockRequest::parse(&good).unwrap();
    for key in [
        "unlock_auth_after_again",
        "unlock_auth_after_reset",
        "host_b_unlock_auth",
    ] {
        let (statement, signature) = rig.sign(&request, key);
        let refused = check_request(
            &rig.lists[&7],
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .unwrap_err();
        assert_eq!(refused.code, DeniedCode::BadRequest, "{key}");
    }
}

#[test]
fn every_denied_code_reads_back() {
    for code in DeniedCode::ALL {
        assert_eq!(DeniedCode::of_str(code.as_str()), Some(code));
        // Only the owner's denial ends an unlock.
        assert_eq!(
            code.ends_unlock(),
            code == DeniedCode::OwnerDenied,
            "{code:?}"
        );
    }
    assert_eq!(
        DeniedCode::ALL.map(DeniedCode::as_str),
        [
            "not_a_custodian",
            "bad_request",
            "no_custody",
            "storage_kid_not_current",
            "time",
            "copy_too_old",
            "owner_denied"
        ]
    );
    assert_eq!(DeniedCode::of_str("granted"), None);
    assert_eq!(DeniedCode::of_str("expired"), None);
    for mode in [Mode::Prompt, Mode::Stale, Mode::Auto] {
        assert_eq!(Mode::of_str(mode.as_str()), Some(mode));
    }
    let held = HeldKid {
        storage_kid: "5c6d7e8f".into(),
        epoch: 2,
    };
    assert_eq!(
        held.to_json(),
        json!({"storage_kid": "5c6d7e8f", "epoch": 2})
    );
    for bad in [
        json!({"storage_kid": "5C6D7E8F", "epoch": 2}),
        json!({"storage_kid": "5c6d7e8f", "epoch": 0}),
        json!({"storage_kid": "5c6d7e8f", "epoch": 9007199254740992u64}),
        json!({"storage_kid": "5c6d7e8f"}),
        json!({"storage_kid": "5c6d7e8f", "epoch": 2, "x": 1}),
    ] {
        assert_eq!(HeldKid::from_json(&bad), None, "{bad}");
    }
}

// -------------------------------------------------------- the release log

#[test]
fn every_release_log_gives_its_alarm() {
    let rig = Rig::load();
    let cases = rig.cases("release_logs");
    assert_eq!(cases.len(), 5);
    for case in cases {
        let name = s(&case["name"]);
        let log: Vec<Released> = case["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Released::from_json(e).unwrap_or_else(|| panic!("{name}: {e}")))
            .collect();
        for (entry, json) in log.iter().zip(case["log"].as_array().unwrap()) {
            assert_eq!(&entry.to_json(), json);
        }
        let newer = rig.body(s(&case["read"]));
        let got = release_alarm(&log, &newer);
        let expect = &case["expect"];
        assert_eq!(json!(got.is_some()), expect["alarm"], "{name}");
        if let Some(alarm) = got {
            assert_eq!(alarm.released, s(&expect["released"]), "{name}");
            assert_eq!(alarm.text(), s(&expect["text"]), "{name}");
            assert_eq!(alarm.host, "host-a");
        }
    }
}

/// Beyond the file: only a release of a lower order counts (a newer
/// generation's copy too), the first such entry is reported, and no
/// arithmetic wraps.
#[test]
fn the_release_log_beyond_the_file() {
    let rig = Rig::load();
    let e2 = rig.body("e2-dev-mac");
    let created = e2.rotation.created_at;
    let entry = |generation: u64, epoch: u64, kid: &str, released_at: u64| Released {
        host_trust_gen: generation,
        epoch,
        storage_kid: kid.into(),
        created_at: 0,
        released_at,
    };
    let late = created + 3_600_000;
    // A release of the same order, or a higher one, raises none.
    assert_eq!(release_alarm(&[entry(1, 2, "5c6d7e8f", late)], &e2), None);
    assert_eq!(release_alarm(&[entry(1, 3, "6d7e8f90", late)], &e2), None);
    assert_eq!(release_alarm(&[entry(2, 1, "7e8f90a1", late)], &e2), None);
    // A newer generation's copy against a release of the older one.
    let gen2 = rig.body("g2e1-dev-mac");
    let alarm = release_alarm(
        &[entry(1, 3, "6d7e8f90", gen2.rotation.created_at + 600_001)],
        &gen2,
    )
    .unwrap();
    assert_eq!(alarm.released, "6d7e8f90");
    // The first entry that counts is reported.
    let log = [
        entry(1, 3, "6d7e8f90", late),
        entry(1, 1, "4e5f6a7b", created + 600_000),
        entry(1, 1, "aaaaaaaa", late),
        entry(1, 1, "bbbbbbbb", late),
    ];
    assert_eq!(release_alarm(&log, &e2).unwrap().released, "aaaaaaaa");
    // No wrap: a release at 0 and a copy at the top of the range.
    let top = CustodyBody {
        rotation: atem_client::custody::Rotation {
            created_at: 9_007_199_254_740_991,
            ..e2.rotation.clone()
        },
        ..e2.clone()
    };
    assert_eq!(release_alarm(&[entry(1, 1, "4e5f6a7b", 0)], &top), None);
    assert_eq!(
        release_alarm(&[entry(1, 1, "4e5f6a7b", u64::MAX)], &top)
            .unwrap()
            .date,
        "287396-10-12"
    );
}

// ------------------------------------------------------------- grants

/// The storage key every grant in the file releases (epoch 2's).
const EPOCH_2_KEY: [u8; 32] = [0xf2; 32];

/// The host the grants are checked by: its account and device.
const ACCOUNT: &str = "acct-test-1";
const HOST: &str = "host-a";

fn grant_case<'a>(rig: &'a Rig, name: &str) -> &'a Value {
    rig.cases("grants")
        .iter()
        .find(|g| g["name"] == name)
        .unwrap_or_else(|| panic!("no grant {name}"))
}

fn wire_of(rig: &Rig, name: &str) -> GrantWire {
    GrantWire::from_json(&grant_case(rig, name)["wire"]).unwrap()
}

/// The P-256 secret a grant's `details.signature` was made with: its
/// signer's own, or dev-evil's for the forgeries.
fn secret_of(rig: &Rig, grant: &str) -> [u8; 32] {
    let signer = match grant {
        "by-dev-desk" | "by-svc" | "by-unknown" | "forged" => "dev-evil",
        "by-dev-phone" => "dev-phone",
        "by-dev-ipad" => "dev-ipad",
        _ => "dev-mac",
    };
    unhex32(s(&rig.v["inputs"]["keys"][signer]["auth_secret"]))
}

/// RFC 6979 P-256 over SHA-256 of `message`, low S, with the `p256` crate.
fn p256_sign(secret: &[u8; 32], message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    let key = p256::ecdsa::SigningKey::from_slice(secret).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(message);
    signature
        .normalize_s()
        .unwrap_or(signature)
        .to_bytes()
        .to_vec()
}

/// Every grant, byte for byte: the statement (read back strictly, or
/// refused for the v1 and eight-field ones), the signature, `info`, the seal
/// from `ikm_e`, `sealed_hash` and the wire's base64.
#[test]
fn every_grant_is_rebuilt_byte_for_byte() {
    let rig = Rig::load();
    let grants = rig.cases("grants");
    assert_eq!(grants.len(), 15);
    let (r2, _) = rig.signed("for-epoch-2");
    let e_pub = rig.e_pub();
    for case in grants {
        let name = s(&case["name"]);
        let d = &case["details"];
        let statement = unhex(s(&d["statement"]));
        let signature = unhex(s(&d["signature"]));
        // The wire is the details, standard base64.
        let wire = GrantWire::from_json(&case["wire"]).unwrap();
        assert_eq!(wire.statement, statement, "{name}");
        assert_eq!(wire.signature, signature, "{name}");
        assert_eq!(hex(&wire.encapped_key), s(&d["encapped_key"]), "{name}");
        assert_eq!(hex(&wire.ciphertext), s(&d["ciphertext"]), "{name}");
        assert_eq!(wire.to_json(), case["wire"], "{name}");
        // The statement.
        match UnlockGrantV2::parse(&statement) {
            Ok(grant) => {
                assert_eq!(grant.encode(), statement, "{name}");
                assert_eq!(grant.signing_input().as_bytes(), &statement[..]);
            }
            Err(refusal) => {
                assert!(matches!(name, "v1" | "extra-field"), "{name}: {refusal}");
                assert_eq!(refusal.code, GrantCode::Malformed);
            }
        }
        // The signature: RFC 6979 by the p256 crate, a high S made from it.
        let low = p256_sign(&secret_of(&rig, name), &statement);
        if name == "high-s" {
            assert_ne!(signature, low);
            let high = p256::ecdsa::Signature::from_slice(&signature).unwrap();
            assert_eq!(high.normalize_s().unwrap().to_bytes().to_vec(), low);
        } else {
            assert_eq!(hex(&low), s(&d["signature"]), "{name}");
        }
        // Every grant answers for-epoch-2: one info, one key sealed to E.
        let info = unlock_info(ACCOUNT, HOST, "5c6d7e8f", request_hash(&r2).as_bytes());
        assert_eq!(hex(&info), s(&d["info"]), "{name}");
        let sealed =
            hpke::seal_with_ikm(&e_pub, &info, b"", &EPOCH_2_KEY, &unhex32(s(&d["ikm_e"])))
                .unwrap();
        assert_eq!(hex(&sealed.enc), s(&d["encapped_key"]), "{name}");
        assert_eq!(hex(&sealed.ct), s(&d["ciphertext"]), "{name}");
        assert_eq!(sealed.hash().to_hex(), s(&d["sealed_hash"]), "{name}");
        assert_eq!(wire.sealed_hash().to_hex(), s(&d["sealed_hash"]), "{name}");
    }
}

/// The two custodians' grants are the core's own builder's: the checked
/// request, the seal from `ikm_e`, the signature through the key provider.
#[test]
fn the_custodians_grants_are_the_builders() {
    let rig = Rig::load();
    let (statement, signature) = rig.signed("for-epoch-2");
    for (name, custodian) in [("by-dev-mac", "dev-mac"), ("by-dev-phone", "dev-phone")] {
        let case = grant_case(&rig, name);
        let held = rig.body(&format!("e2-{custodian}"));
        let checked = check_request(
            &rig.lists[&7],
            custodian,
            Some(&held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .unwrap();
        let request = UnlockGrantRequest::new_with_ikm(
            &rig.lists[&7],
            &checked,
            &EPOCH_2_KEY,
            CHECK_NOW,
            &unhex32(s(&case["details"]["ikm_e"])),
        )
        .unwrap();
        assert_eq!(request.signer(), custodian);
        assert_eq!(request.confirmations(), [Confirmation::Fresh]);
        assert_eq!(hex(request.bytes()), s(&case["details"]["statement"]));
        let wire = sign_unlock_grant(
            &rig.book.provider,
            &KeyId::new(format!("{custodian}/auth")),
            &request,
            &[Confirmation::Fresh],
            || (&rig.lists[&7], CHECK_NOW),
        )
        .unwrap();
        assert_eq!(wire.to_json(), case["wire"], "{name}");
    }
}

fn grant_outcome(got: &Result<[u8; 32], GrantRefusal>) -> String {
    match got {
        Ok(_) => "accepted".into(),
        Err(r) => r.code.as_str().into(),
    }
}

/// The host's whole acceptance of `wire` for the request `request`: steps 1
/// to 4, then step 5's open with `E`'s secret.
fn accept(
    rig: &Rig,
    wire: &GrantWire,
    request: &[u8],
    judge: Judge,
) -> Result<[u8; 32], GrantRefusal> {
    let checked = check_grant(wire, request, judge, ACCOUNT, HOST)?;
    let e = unhex32(s(&rig.v["inputs"]["keys"]["E"]["secret"]));
    let opened = hpke::open_with_secret(
        &e,
        checked.encapped_key(),
        checked.ciphertext(),
        checked.info(),
        b"",
    )
    .ok();
    checked
        .finish_open(opened.as_deref().map(|p| &p[..]))
        .map(|key| *key)
}

/// Every grant check: at the host's committed head, or with no list the
/// home's branch, then the open with `E`.
#[test]
fn every_grant_check_gives_its_outcome() {
    let rig = Rig::load();
    let cases = rig.cases("grant_checks");
    assert_eq!(cases.len(), 18);
    for case in cases {
        let name = s(&case["name"]);
        let (request, _) = rig.signed(s(&case["request"]));
        let wire = wire_of(&rig, s(&case["grant"]));
        let home;
        let judge = if case["host_head"].is_null() {
            home = PublicKey::new(Alg::P256, &unhex(s(&case["home_astation_sign_pub"]))).unwrap();
            Judge::of(None, Some(&home)).unwrap()
        } else {
            Judge::list(rig.list(&case["host_head"]))
        };
        let got = accept(&rig, &wire, &request, judge);
        let expect = &case["expect"];
        assert_eq!(
            grant_outcome(&got),
            s(&expect["outcome"]),
            "{name}: {got:?}"
        );
        if let Ok(key) = got {
            assert_eq!(hex(&key), s(&expect["storage_key"]), "{name}");
        }
    }
}

/// The order of the host's checks: for each adjacent pair, a grant that
/// fails both reports the earlier.
#[test]
fn a_grant_check_reports_the_earlier_of_every_adjacent_pair() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let by_mac = wire_of(&rig, "by-dev-mac");
    let good = UnlockGrantV2::parse(&by_mac.statement).unwrap();
    let evil = unhex32(s(&rig.v["inputs"]["keys"]["dev-evil"]["auth_secret"]));
    let mac = unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["auth_secret"]));
    // A grant of these fields, signed with `secret`, sealed as by-dev-mac.
    let make = |change: &dyn Fn(&mut UnlockGrantV2), secret: &[u8; 32]| {
        let mut g = good.clone();
        change(&mut g);
        let statement = g.encode();
        GrantWire {
            signature: p256_sign(secret, &statement),
            statement,
            ..by_mac.clone()
        }
    };
    let at = |head: u64| Judge::list(&rig.lists[&head]);
    let code = |wire: &GrantWire, judge: Judge| {
        check_grant(wire, &r2, judge, ACCOUNT, HOST)
            .map(|_| ())
            .map_err(|r| r.code)
    };
    // 1 before 2: an eighth field, by a signer the list doesn't hold.
    let mut fields: Vec<Vec<u8>> =
        atem_client::encoding::dec(&make(&|g| g.signer = "dev-newphone".into(), &evil).statement)
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
    fields.push(b"x".to_vec());
    let statement = enc(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let eight = GrantWire {
        signature: p256_sign(&evil, &statement),
        statement,
        ..by_mac.clone()
    };
    assert_eq!(code(&eight, at(7)), Err(GrantCode::Malformed));
    // 2 before 3: each class, with a signature by another key.
    assert_eq!(
        code(&make(&|g| g.signer = "dev-newphone".into(), &evil), at(7)),
        Err(GrantCode::SignerUnknown)
    );
    assert_eq!(
        code(&make(&|g| g.signer = "dev-desk".into(), &evil), at(7)),
        Err(GrantCode::SignerNotP256)
    );
    assert_eq!(
        code(&make(&|g| g.signer = "dev-phone".into(), &evil), at(8)),
        Err(GrantCode::SignerNotCustodian)
    );
    assert_eq!(
        code(&make(&|g| g.signer = "dev-ipad".into(), &evil), at(7)),
        Err(GrantCode::SignerNotCustodian)
    );
    // 3 before 4: a forged signature on a grant that names another account.
    assert_eq!(
        code(&make(&|g| g.account = "acct-test-2".into(), &evil), at(7)),
        Err(GrantCode::BadSignature)
    );
    // 4 alone: the same, signed by dev-mac.
    assert_eq!(
        code(&make(&|g| g.account = "acct-test-2".into(), &mac), at(7)),
        Err(GrantCode::Mismatch)
    );
    assert_eq!(code(&make(&|_| {}, &mac), at(7)), Ok(()));
    // The home's branch: 1 before 2, 2 (a home key that isn't P-256) before
    // 3, 3 before 4.
    let home = rig.book.public("dev-mac/auth");
    let desk = rig.book.public("dev-desk/auth");
    fn home_judge(key: &PublicKey) -> Judge<'_> {
        Judge::of(None, Some(key)).unwrap()
    }
    assert_eq!(code(&eight, home_judge(&home)), Err(GrantCode::Malformed));
    assert_eq!(
        code(&make(&|_| {}, &evil), home_judge(&desk)),
        Err(GrantCode::SignerNotP256)
    );
    assert_eq!(
        code(
            &make(&|g| g.account = "acct-test-2".into(), &evil),
            home_judge(&home)
        ),
        Err(GrantCode::BadSignature)
    );
    assert_eq!(
        code(
            &make(&|g| g.account = "acct-test-2".into(), &mac),
            home_judge(&home)
        ),
        Err(GrantCode::Mismatch)
    );
    // With no list the signer isn't judged: the home's key decides.
    assert_eq!(
        code(
            &make(&|g| g.signer = "dev-newphone".into(), &mac),
            home_judge(&home)
        ),
        Ok(())
    );
}

/// A signer the list holds but never as a member (a host, current or
/// removed, or the recovery key) is `signer_not_custodian`, not
/// `signer_unknown`: the list isn't behind (Atem's reading, for Astation's
/// agreement, as the credentials reader's `signer_not_manager`).
#[test]
fn a_host_or_the_recovery_key_is_no_custodian() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let by_mac = wire_of(&rig, "by-dev-mac");
    let evil = unhex32(s(&rig.v["inputs"]["keys"]["dev-evil"]["auth_secret"]));
    for signer in ["host-a", "host-b", atem_client::membership::RECOVERY_SIGNER] {
        let statement = UnlockGrantV2 {
            signer: signer.into(),
            ..UnlockGrantV2::parse(&by_mac.statement).unwrap()
        }
        .encode();
        let wire = GrantWire {
            signature: p256_sign(&evil, &statement),
            statement,
            ..by_mac.clone()
        };
        let refused =
            check_grant(&wire, &r2, Judge::list(&rig.lists[&13]), ACCOUNT, HOST).unwrap_err();
        assert_eq!(
            refused.code,
            GrantCode::SignerNotCustodian,
            "{signer}: {refused}"
        );
    }
}

/// Step 4's mismatches, each alone, signed by dev-mac at head 7: another
/// account or device, another request, another kid, another seal; and the
/// request in flight itself (another account or device than the host's, or
/// one that doesn't read), and a list of another account than the host's
/// (Atem's readings, fail closed).
#[test]
fn every_mismatch_is_step_4s() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let (r1, _) = rig.signed("for-epoch-1");
    let list = &rig.lists[&7];
    let mismatch = |wire: &GrantWire, request: &[u8], account: &str, device: &str| {
        check_grant(wire, request, Judge::list(list), account, device)
            .err()
            .map(|r| r.code)
    };
    let by_mac = wire_of(&rig, "by-dev-mac");
    assert_eq!(mismatch(&by_mac, &r2, ACCOUNT, HOST), None);
    for other in [
        "other-kid",
        "other-request",
        "other-sealed-hash",
        "other-account",
        "other-device",
    ] {
        assert_eq!(
            mismatch(&wire_of(&rig, other), &r2, ACCOUNT, HOST),
            Some(GrantCode::Mismatch),
            "{other}"
        );
    }
    // A grant for the request in flight, answering another one.
    assert_eq!(
        mismatch(&by_mac, &r1, ACCOUNT, HOST),
        Some(GrantCode::Mismatch)
    );
    // Another seal under the same statement.
    let other_seal = GrantWire {
        ciphertext: wire_of(&rig, "by-dev-phone").ciphertext,
        ..by_mac.clone()
    };
    assert_eq!(
        mismatch(&other_seal, &r2, ACCOUNT, HOST),
        Some(GrantCode::Mismatch)
    );
    // The host's own account or device other than the grant's.
    assert_eq!(
        mismatch(&by_mac, &r2, "acct-test-2", HOST),
        Some(GrantCode::Mismatch)
    );
    assert_eq!(
        mismatch(&by_mac, &r2, ACCOUNT, "host-b"),
        Some(GrantCode::Mismatch)
    );
    // A request in flight naming another account or device than the host's,
    // answered by a grant naming the host's own: refused all the same.
    let mac = unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["auth_secret"]));
    for other in ["other-account", "other-host"] {
        let (request, _) = rig.signed(other);
        let statement = UnlockGrantV2 {
            request_hash: request_hash(&request),
            ..UnlockGrantV2::parse(&by_mac.statement).unwrap()
        }
        .encode();
        let wire = GrantWire {
            signature: p256_sign(&mac, &statement),
            statement,
            ..by_mac.clone()
        };
        assert_eq!(
            mismatch(&wire, &request, ACCOUNT, HOST),
            Some(GrantCode::Mismatch),
            "{other}"
        );
    }
    // A request in flight that doesn't read.
    assert_eq!(
        mismatch(&by_mac, b"not a request", ACCOUNT, HOST),
        Some(GrantCode::Mismatch)
    );
}

/// Step 5: the open. A grant that passed 1 to 4 but whose seal doesn't open
/// (or doesn't hold 32 bytes) is `open_failed`; `E` is kept, and the next
/// grant for the same request opens with it (plan ruling O12, Atem's reading
/// for Astation's agreement).
#[test]
fn a_grant_that_doesnt_open_leaves_e_for_the_next() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let list = &rig.lists[&7];
    let mac = unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["auth_secret"]));
    let by_mac = wire_of(&rig, "by-dev-mac");
    // dev-mac signs over a ciphertext that doesn't open under the info.
    let mut ciphertext = by_mac.ciphertext.clone();
    ciphertext[0] ^= 1;
    let statement = UnlockGrantV2 {
        sealed_hash: Hash32::of_enc(&[&by_mac.encapped_key, &ciphertext]),
        ..UnlockGrantV2::parse(&by_mac.statement).unwrap()
    }
    .encode();
    let broken = GrantWire {
        signature: p256_sign(&mac, &statement),
        statement,
        encapped_key: by_mac.encapped_key.clone(),
        ciphertext,
    };
    assert!(check_grant(&broken, &r2, Judge::list(list), ACCOUNT, HOST).is_ok());
    assert_eq!(
        grant_outcome(&accept(&rig, &broken, &r2, Judge::list(list))),
        "open_failed"
    );
    // E still opens the next grant.
    assert_eq!(
        accept(&rig, &by_mac, &r2, Judge::list(list)).unwrap(),
        EPOCH_2_KEY
    );
    // The plaintext's length.
    let checked = check_grant(&by_mac, &r2, Judge::list(list), ACCOUNT, HOST).unwrap();
    for bad in [&[0u8; 31][..], &[0u8; 33][..], &[][..]] {
        assert_eq!(
            checked.finish_open(Some(bad)).unwrap_err().code,
            GrantCode::OpenFailed
        );
    }
    assert_eq!(
        checked.finish_open(None).unwrap_err().code,
        GrantCode::OpenFailed
    );
    assert_eq!(
        *checked.finish_open(Some(&EPOCH_2_KEY)).unwrap(),
        EPOCH_2_KEY
    );
    assert_eq!(checked.signer(), Some("dev-mac"));
    assert_eq!(checked.storage_kid(), "5c6d7e8f");
}

/// The custodian's whole path, with fresh seals: read its copy now, check
/// the request, build the grant from the key it opened, sign it through its
/// provider; the host's check accepts it and `E` opens the key.
#[test]
fn a_custodians_grant_is_what_the_host_accepts() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let (statement, signature) = rig.signed("for-epoch-2");
    let opened = read_copy(
        &rig.bytes("e2-dev-mac"),
        list,
        "dev-mac",
        None,
        CHECK_NOW,
        &rig.book.provider,
        &KeyId::new("dev-mac/enc"),
    )
    .unwrap();
    let checked = check_request(
        list,
        "dev-mac",
        Some(&opened.body),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap();
    let request = UnlockGrantRequest::new(list, &checked, &opened.storage_key, CHECK_NOW).unwrap();
    let again = UnlockGrantRequest::new(list, &checked, &opened.storage_key, CHECK_NOW).unwrap();
    assert_ne!(
        request.encapped_key(),
        again.encapped_key(),
        "a fresh ephemeral each time"
    );
    let wire = sign_unlock_grant(
        &rig.book.provider,
        &KeyId::new("dev-mac/auth"),
        &request,
        &[Confirmation::Fresh],
        || (list, CHECK_NOW),
    )
    .unwrap();
    assert_eq!(
        accept(&rig, &wire, &statement, Judge::list(list)).unwrap(),
        EPOCH_2_KEY
    );
    // And through the home's branch, when dev-mac is the home.
    let home = rig.book.public("dev-mac/auth");
    assert_eq!(
        accept(
            &rig,
            &wire,
            &statement,
            Judge::of(None, Some(&home)).unwrap()
        )
        .unwrap(),
        EPOCH_2_KEY
    );
    // The wire reads back.
    assert_eq!(GrantWire::from_json(&wire.to_json()).unwrap(), wire);
    // The stale-key path's grant takes both confirmations.
    let past = opened.body.rotation.created_at + W_MS + 1;
    let r = UnlockRequest {
        time: past / 1000,
        ..UnlockRequest::parse(&statement).unwrap()
    };
    let (late_statement, late_signature) = rig.sign(&r, "unlock_auth");
    let stale = check_request(
        list,
        "dev-mac",
        Some(&opened.body),
        &late_statement,
        &late_signature,
        past,
        Mode::Stale,
    )
    .unwrap();
    assert_eq!(
        UnlockGrantRequest::new(list, &stale, &opened.storage_key, past)
            .unwrap()
            .confirmations(),
        [Confirmation::Fresh, Confirmation::StaleKey]
    );
}

/// The builder refuses, before anything is sealed or signed, what a host
/// would refuse or a custodian mustn't release: a key that isn't the held
/// copy's (`no_custody`), a signer no longer a custodian at the list it
/// signs at, or on a frozen list (`not_a_custodian`); `finish` refuses a
/// signature by any other key.
#[test]
fn the_grant_builder_refuses_what_it_mustnt_sign() {
    let rig = Rig::load();
    let (statement, signature) = rig.signed("for-epoch-2");
    let held = rig.body("e2-dev-phone");
    let checked = check_request(
        &rig.lists[&7],
        "dev-phone",
        Some(&held),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap();
    let refused =
        UnlockGrantRequest::new(&rig.lists[&7], &checked, &[0xf3; 32], CHECK_NOW).unwrap_err();
    assert_eq!(refused.code, DeniedCode::NoCustody);
    // dev-phone demoted at 8, while the owner was asked.
    let refused =
        UnlockGrantRequest::new(&rig.lists[&8], &checked, &EPOCH_2_KEY, CHECK_NOW).unwrap_err();
    assert_eq!(refused.code, DeniedCode::NotACustodian);
    let refused =
        UnlockGrantRequest::new(&rig.frozen_at_7(), &checked, &EPOCH_2_KEY, CHECK_NOW).unwrap_err();
    assert_eq!(refused.code, DeniedCode::NotACustodian);
    // Signed by another key.
    let request =
        UnlockGrantRequest::new(&rig.lists[&7], &checked, &EPOCH_2_KEY, CHECK_NOW).unwrap();
    assert_eq!(
        hex(request.statement().request_hash.as_bytes()),
        request_hash(&statement).to_hex()
    );
    let by_mac = rig
        .book
        .provider
        .sign(&KeyId::new("dev-mac/auth"), &request.signing_input())
        .unwrap();
    assert!(
        request
            .finish(&by_mac, &[Confirmation::Fresh], &rig.lists[&7], CHECK_NOW)
            .is_err()
    );
    assert!(
        sign_unlock_grant(
            &rig.book.provider,
            &KeyId::new("dev-mac/auth"),
            &request,
            &[Confirmation::Fresh],
            || (&rig.lists[&7], CHECK_NOW)
        )
        .is_err()
    );
    assert!(
        request
            .finish(&[0; 63], &[Confirmation::Fresh], &rig.lists[&7], CHECK_NOW)
            .is_err()
    );
    // The owner's confirmations must be the verdict's (the stale-key one is
    // never skipped, never added).
    let own = rig
        .book
        .provider
        .sign(&KeyId::new("dev-phone/auth"), &request.signing_input())
        .unwrap();
    assert!(
        request
            .finish(&own, &[], &rig.lists[&7], CHECK_NOW)
            .is_err()
    );
    assert!(
        request
            .finish(
                &own,
                &[Confirmation::Fresh, Confirmation::StaleKey],
                &rig.lists[&7],
                CHECK_NOW
            )
            .is_err()
    );
    assert_eq!(request.stale_key(), None);
    let own = rig
        .book
        .provider
        .sign(&KeyId::new("dev-phone/auth"), &request.signing_input())
        .unwrap();
    // Either S verifies to the same low-S signature.
    let high = {
        let low = p256::ecdsa::Signature::from_slice(
            &request
                .finish(&own, &[Confirmation::Fresh], &rig.lists[&7], CHECK_NOW)
                .unwrap()
                .signature,
        )
        .unwrap();
        let (r, s) = low.split_scalars();
        p256::ecdsa::Signature::from_scalars(r, -*s)
            .unwrap()
            .to_bytes()
            .to_vec()
    };
    assert_eq!(
        request
            .finish(&high, &[Confirmation::Fresh], &rig.lists[&7], CHECK_NOW)
            .unwrap()
            .signature,
        request
            .finish(&own, &[Confirmation::Fresh], &rig.lists[&7], CHECK_NOW)
            .unwrap()
            .signature
    );
    // The signing input names its label.
    assert_eq!(request.signing_input().label(), SignLabel::UnlockGrantV2);
    let _ = SigningInput::fields(SignLabel::UnlockGrantV2, &[]);
}

// ----------------------------------------------------------- unlock runs

/// Each run: its answers in order (expiry by the host); which ended it, by
/// whom, and what was recorded.
#[test]
fn every_unlock_run_ends_only_by_a_grant_a_denial_or_expiry() {
    let rig = Rig::load();
    let runs = rig.cases("unlock_runs");
    assert_eq!(runs.len(), 4);
    for case in runs {
        let name = s(&case["name"]);
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        for answer in case["answers"].as_array().unwrap() {
            let custodian = s(&answer["custodian"]);
            match s(&answer["code"]) {
                "expired" => {
                    assert_eq!(custodian, "host");
                    assert!(run.expire("u-1"), "{name}");
                }
                "granted" => {
                    run.answer("u-1", custodian, Answer::Granted);
                }
                code => {
                    let code = DeniedCode::of_str(code).unwrap();
                    run.answer(
                        "u-1",
                        custodian,
                        Answer::Denied {
                            code,
                            revoked: false,
                            held: None,
                        },
                    );
                }
            }
        }
        let expect = &case["expect"];
        let (ended_by, by) = match run.ended() {
            None => (Value::Null, None),
            Some(Ended::Expired) => (json!("expired"), Some("host")),
            Some(Ended::Granted { custodian, .. }) => (json!("granted"), Some(custodian.as_str())),
            Some(Ended::OwnerDenied { custodian, .. }) => {
                (json!("owner_denied"), Some(custodian.as_str()))
            }
        };
        assert_eq!(ended_by, expect["ended_by"], "{name}");
        if let Some(by) = by {
            assert_eq!(by, s(&expect["custodian"]), "{name}");
            assert_eq!(run.ended().unwrap().by(), s(&expect["ended_by"]));
        } else {
            assert!(expect.get("custodian").is_none());
        }
        let recorded: Vec<Value> = run
            .recorded()
            .iter()
            .map(|r| json!({"custodian": r.custodian, "code": r.code.as_str()}))
            .collect();
        assert_eq!(json!(recorded), expect["recorded"], "{name}");
        assert_eq!(run.is_open("u-1"), run.ended().is_none(), "{name}");
    }
}

// ------------------------------------------------ the review's fixes (row 3)

/// A provider that counts the signatures it was asked for: a refused grant
/// never asks the owner.
struct Counting<'a> {
    keys: &'a SoftwareKeys,
    signs: std::cell::Cell<usize>,
}

impl KeyProvider for Counting<'_> {
    fn public_key(&self, key: &KeyId) -> atem_client::Result<PublicKey> {
        self.keys.public_key(key)
    }

    fn sign(&self, key: &KeyId, input: &SigningInput) -> atem_client::Result<Vec<u8>> {
        self.signs.set(self.signs.get() + 1);
        self.keys.sign(key, input)
    }

    fn x25519(
        &self,
        key: &KeyId,
        peer: &[u8; 32],
    ) -> atem_client::Result<zeroize::Zeroizing<[u8; 32]>> {
        self.keys.x25519(key, peer)
    }

    fn hpke_open(
        &self,
        key: &KeyId,
        enc: &[u8],
        ct: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> atem_client::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.keys.hpke_open(key, enc, ct, info, aad)
    }
}

/// I1: a copy is held only while a read would accept it now: its account
/// and genesis the custodian's list's, its host current there at the copy's
/// generation. A host removed (head 10), or verified again (head 9: its
/// newest generation is 2, the copy's 1), or another account's copy, is
/// `no_custody`, though the custodian is one at those heads.
#[test]
fn a_held_copy_counts_only_while_a_read_would_accept_it() {
    let rig = Rig::load();
    let held = rig.body("e2-dev-mac");
    let (statement, signature) = rig.signed("for-epoch-2");
    let check = |list: &Membership, held: &CustodyBody| {
        check_request(
            list,
            "dev-mac",
            Some(held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .map(|_| ())
        .map_err(|r| r.code)
    };
    for head in [9, 10] {
        assert_eq!(standing(&rig.lists[&head], "dev-mac"), Standing::Custodian);
    }
    assert!(rig.lists[&10].host("host-a").is_none());
    assert_eq!(check(&rig.lists[&10], &held), Err(DeniedCode::NoCustody));
    assert_eq!(rig.lists[&9].host("host-a").unwrap().host_trust_gen, 2);
    assert_eq!(check(&rig.lists[&9], &held), Err(DeniedCode::NoCustody));
    let other = |change: &dyn Fn(&mut Rotation)| {
        let mut body = held.clone();
        change(&mut body.rotation);
        body
    };
    let other_account = other(&|r| r.account_id = "acct-test-2".into());
    assert_eq!(
        check(&rig.lists[&7], &other_account),
        Err(DeniedCode::NoCustody)
    );
    let other_genesis = other(&|r| r.genesis_hash = Hash32([7; 32]));
    assert_eq!(
        check(&rig.lists[&7], &other_genesis),
        Err(DeniedCode::NoCustody)
    );
    let older = other(&|r| r.host_trust_gen = 2);
    assert_eq!(check(&rig.lists[&7], &older), Err(DeniedCode::NoCustody));
    // The same copy at 7, where host-a is current at generation 1: held.
    assert_eq!(check(&rig.lists[&7], &held), Ok(()));
    // At 9 the generation-2 copy is the one held: its own request prompts.
    let g2 = rig.body("g2e1-dev-mac");
    let signer = [
        "unlock_auth",
        "unlock_auth_after_again",
        "unlock_auth_after_reset",
    ]
    .into_iter()
    .find(|k| {
        rig.unlock_keys
            .public_key(&KeyId::new(*k))
            .unwrap()
            .as_bytes()
            == g2.rotation.unlock_auth_pub
    })
    .unwrap();
    let request = UnlockRequest {
        storage_kid: g2.rotation.storage_kid.clone(),
        ..UnlockRequest::parse(&statement).unwrap()
    };
    let (g2_statement, g2_signature) = rig.sign(&request, signer);
    let checked = check_request(
        &rig.lists[&9],
        "dev-mac",
        Some(&g2),
        &g2_statement,
        &g2_signature,
        CHECK_NOW,
        Mode::Prompt,
    );
    assert_eq!(code_of(&checked), "prompt");
}

/// I1's place in the order: the held copy's standing is step 3's, after the
/// request's own form (2) and before its signature (4) and kid (5).
#[test]
fn the_held_copys_standing_is_step_3s() {
    let rig = Rig::load();
    let held = rig.body("e2-dev-mac");
    let (good, _) = rig.signed("for-epoch-2");
    let base = UnlockRequest::parse(&good).unwrap();
    let code = |head: u64, held: &CustodyBody, (statement, signature): (Vec<u8>, Vec<u8>)| {
        check_request(
            &rig.lists[&head],
            "dev-mac",
            Some(held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .map(|_| ())
        .map_err(|r| r.code)
    };
    // 2 before 3: a bad request, for a removed host.
    assert_eq!(
        code(10, &held, (b"garbage".to_vec(), vec![0; 64])),
        Err(DeniedCode::BadRequest)
    );
    // 3 before 4: a removed host, an older generation, another account's
    // copy, each with a signature by another key.
    let other_key = rig.sign(&base, "unlock_auth_after_reset");
    assert_eq!(
        code(10, &held, other_key.clone()),
        Err(DeniedCode::NoCustody)
    );
    assert_eq!(
        code(9, &held, other_key.clone()),
        Err(DeniedCode::NoCustody)
    );
    let mut other_account = held.clone();
    other_account.rotation.account_id = "acct-test-2".into();
    assert_eq!(
        code(7, &other_account, other_key),
        Err(DeniedCode::NoCustody)
    );
    // 3 before 5: a removed host, another kid.
    let other_kid = UnlockRequest {
        storage_kid: "4e5f6a7b".into(),
        ..base.clone()
    };
    assert_eq!(
        code(10, &held, rig.sign(&other_kid, "unlock_auth")),
        Err(DeniedCode::NoCustody)
    );
}

/// I1 and M1 at signing: the builder checks again, at the list it signs at
/// and the clock it signs by, the host's standing (removed, or verified
/// again, while the owner was asked: `no_custody`), the request's time
/// (`time`) and W (`copy_too_old`, or a stale-key confirmation the owner
/// wasn't asked for).
#[test]
fn the_builder_checks_the_host_and_the_clock_again() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let held = rig.body("e2-dev-mac");
    let (statement, signature) = rig.signed("for-epoch-2");
    let checked = check_request(
        list,
        "dev-mac",
        Some(&held),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap();
    fn build(
        list: &Membership,
        checked: &atem_client::custody::unlock::CheckedRequest,
        now: u64,
    ) -> Result<(), DeniedCode> {
        UnlockGrantRequest::new(list, checked, &EPOCH_2_KEY, now)
            .map(|_| ())
            .map_err(|r| r.code)
    }
    assert_eq!(build(list, &checked, CHECK_NOW), Ok(()));
    assert_eq!(
        build(&rig.lists[&10], &checked, CHECK_NOW),
        Err(DeniedCode::NoCustody)
    );
    assert_eq!(
        build(&rig.lists[&9], &checked, CHECK_NOW),
        Err(DeniedCode::NoCustody)
    );
    // The request's time: 300 s still signs, 1 ms more doesn't.
    let at = UnlockRequest::parse(&statement).unwrap().time * 1000;
    assert_eq!(build(list, &checked, at + REQUEST_WINDOW_MS), Ok(()));
    assert_eq!(
        build(list, &checked, at + REQUEST_WINDOW_MS + 1),
        Err(DeniedCode::Time)
    );
    // W crossed while the owner was asked.
    let created = held.rotation.created_at;
    let at_w = |mode: Mode| {
        let r = UnlockRequest {
            time: (created + W_MS) / 1000,
            ..UnlockRequest::parse(&statement).unwrap()
        };
        let (statement, signature) = rig.sign(&r, "unlock_auth");
        check_request(
            list,
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            created + W_MS,
            mode,
        )
        .unwrap()
    };
    for mode in [Mode::Prompt, Mode::Auto, Mode::Stale] {
        let checked = at_w(mode);
        assert_eq!(build(list, &checked, created + W_MS), Ok(()), "{mode:?}");
        // Prompt and auto: past W. Stale: within W it was one confirmation;
        // past W it needs the stale-key one, which the owner wasn't asked.
        assert_eq!(
            build(list, &checked, created + W_MS + 1),
            Err(DeniedCode::CopyTooOld),
            "{mode:?}"
        );
    }
    // A stale-key prompt beyond W stays one: it signs later still.
    let r = UnlockRequest {
        time: (created + W_MS + 60_000) / 1000,
        ..UnlockRequest::parse(&statement).unwrap()
    };
    let (late, late_signature) = rig.sign(&r, "unlock_auth");
    let stale = check_request(
        list,
        "dev-mac",
        Some(&held),
        &late,
        &late_signature,
        created + W_MS + 60_000,
        Mode::Stale,
    )
    .unwrap();
    let request =
        UnlockGrantRequest::new(list, &stale, &EPOCH_2_KEY, created + W_MS + 120_000).unwrap();
    assert_eq!(
        request.confirmations(),
        [Confirmation::Fresh, Confirmation::StaleKey]
    );
    // M2: the stale-key facts travel with the request to the signer.
    let facts = request.stale_key().unwrap();
    assert_eq!(
        (facts.days, facts.host.as_str(), facts.date.as_str()),
        (7, "host-a", "2026-10-30")
    );
    // Without the stale-key confirmation nothing is signed, and the
    // provider (the owner's prompt) isn't even asked.
    let counting = Counting {
        keys: &rig.book.provider,
        signs: std::cell::Cell::new(0),
    };
    let mac = KeyId::new("dev-mac/auth");
    assert!(
        sign_unlock_grant(&counting, &mac, &request, &[Confirmation::Fresh], || (
            list,
            created + W_MS + 120_000
        ))
        .is_err()
    );
    assert!(
        sign_unlock_grant(&counting, &mac, &request, &[], || (
            list,
            created + W_MS + 120_000
        ))
        .is_err()
    );
    assert_eq!(counting.signs.get(), 0);
    assert!(
        sign_unlock_grant(
            &counting,
            &mac,
            &request,
            &[Confirmation::Fresh, Confirmation::StaleKey],
            || (list, created + W_MS + 120_000)
        )
        .is_ok()
    );
    assert_eq!(counting.signs.get(), 1);
}

/// M3: with a list pinned the home is a custodian like any other: the
/// home's key decides nothing, and the home's branch is only for a host
/// with no list. On that branch the grant's `signer` is the home's own
/// claim, never a verified device.
#[test]
fn the_homes_branch_is_only_for_a_host_with_no_list() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let by_mac = wire_of(&rig, "by-dev-mac");
    let mac = unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["auth_secret"]));
    let home = rig.book.public("dev-mac/auth");
    assert!(Judge::of(None, None).is_none());
    assert!(Judge::of(None, Some(&home)).unwrap().is_home());
    assert!(
        !Judge::of(Some(&rig.lists[&7]), Some(&home))
            .unwrap()
            .is_home()
    );
    assert!(!Judge::list(&rig.lists[&7]).is_home());
    // A grant the home signed naming a signer the list doesn't hold.
    let statement = UnlockGrantV2 {
        signer: "dev-newphone".into(),
        ..UnlockGrantV2::parse(&by_mac.statement).unwrap()
    }
    .encode();
    let wire = GrantWire {
        signature: p256_sign(&mac, &statement),
        statement,
        ..by_mac.clone()
    };
    let with_list = Judge::of(Some(&rig.lists[&7]), Some(&home)).unwrap();
    assert_eq!(
        check_grant(&wire, &r2, with_list, ACCOUNT, HOST)
            .unwrap_err()
            .code,
        GrantCode::SignerUnknown
    );
    let checked = check_grant(
        &wire,
        &r2,
        Judge::of(None, Some(&home)).unwrap(),
        ACCOUNT,
        HOST,
    )
    .unwrap();
    assert_eq!(checked.signer(), None);
    assert_eq!(checked.grant().signer, "dev-newphone");
    // A home demoted at 8 (dev-phone): with the list, its grant is refused.
    let phone = rig.book.public("dev-phone/auth");
    let by_phone = wire_of(&rig, "by-dev-phone");
    assert_eq!(
        check_grant(
            &by_phone,
            &r2,
            Judge::of(Some(&rig.lists[&8]), Some(&phone)).unwrap(),
            ACCOUNT,
            HOST
        )
        .unwrap_err()
        .code,
        GrantCode::SignerNotCustodian
    );
    assert!(
        check_grant(
            &by_phone,
            &r2,
            Judge::of(None, Some(&phone)).unwrap(),
            ACCOUNT,
            HOST
        )
        .is_ok()
    );
}

/// I2: a host verified before device lists may keep a non-ASCII `atem_id`
/// (atem-identity.md). A custodian's strict reader refuses its request, but
/// the host reads its own request (`decode`), and its home's v2 grant
/// naming it is accepted on the home's branch and opens with `E`.
#[test]
fn a_host_with_a_non_ascii_atem_id_unlocks_through_its_home() {
    let rig = Rig::load();
    let cjk = "私のパソコン端末-e29b-550e8400";
    let (r2, _) = rig.signed("for-epoch-2");
    let request = UnlockRequest {
        device_id: cjk.into(),
        ..UnlockRequest::parse(&r2).unwrap()
    };
    let (statement, signature) = rig.sign(&request, "unlock_auth");
    assert!(UnlockRequest::parse(&statement).is_err());
    assert_eq!(UnlockRequest::decode(&statement).unwrap(), request);
    // A custodian refuses it: no list holds such a host.
    let held = rig.body("e2-dev-mac");
    let refused = check_request(
        &rig.lists[&7],
        "dev-mac",
        Some(&held),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap_err();
    assert_eq!(refused.code, DeniedCode::BadRequest);
    // The home's v2 grant, sealed to E, naming the host.
    let hash = request_hash(&statement);
    let info = unlock_info(ACCOUNT, cjk, &request.storage_kid, hash.as_bytes());
    let sealed = hpke::seal(&rig.e_pub(), &info, b"", &EPOCH_2_KEY).unwrap();
    let grant = UnlockGrantV2 {
        account: ACCOUNT.into(),
        signer: "dev-mac".into(),
        device_id: cjk.into(),
        storage_kid: request.storage_kid.clone(),
        request_hash: hash,
        sealed_hash: sealed.hash(),
    };
    assert_eq!(UnlockGrantV2::parse(&grant.encode()).unwrap(), grant);
    let mac = unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["auth_secret"]));
    let wire = GrantWire {
        signature: p256_sign(&mac, &grant.encode()),
        statement: grant.encode(),
        encapped_key: sealed.enc.to_vec(),
        ciphertext: sealed.ct.clone(),
    };
    let home = rig.book.public("dev-mac/auth");
    let checked = check_grant(
        &wire,
        &statement,
        Judge::of(None, Some(&home)).unwrap(),
        ACCOUNT,
        cjk,
    )
    .unwrap();
    let e = unhex32(s(&rig.v["inputs"]["keys"]["E"]["secret"]));
    let opened = hpke::open_with_secret(
        &e,
        checked.encapped_key(),
        checked.ciphertext(),
        checked.info(),
        b"",
    )
    .unwrap();
    assert_eq!(*checked.finish_open(Some(&opened)).unwrap(), EPOCH_2_KEY);
    // Another host's id, or one with a control character, is no host's own.
    assert_eq!(
        check_grant(
            &wire,
            &statement,
            Judge::of(None, Some(&home)).unwrap(),
            ACCOUNT,
            "host-a"
        )
        .unwrap_err()
        .code,
        GrantCode::Mismatch
    );
}

/// M7: a request whose `e_pub` is a low-order point (no seal can be made
/// to it) is `bad_request` at step 2, before any prompt.
#[test]
fn a_low_order_e_pub_is_refused_before_the_prompt() {
    let rig = Rig::load();
    let (r2, _) = rig.signed("for-epoch-2");
    let held = rig.body("e2-dev-mac");
    let mut p_minus_1 = [0xff; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let mut one = [0; 32];
    one[0] = 1;
    for e_pub in [[0; 32], one, p_minus_1] {
        let request = UnlockRequest {
            e_pub,
            ..UnlockRequest::parse(&r2).unwrap()
        };
        let (statement, signature) = rig.sign(&request, "unlock_auth");
        let refused = check_request(
            &rig.lists[&7],
            "dev-mac",
            Some(&held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .unwrap_err();
        assert_eq!(refused.code, DeniedCode::BadRequest);
        assert!(hpke::seal(&e_pub, b"", b"", &EPOCH_2_KEY).is_err());
    }
}

/// I1-r: the owner's prompt runs between the build and the release, so
/// the release checks again after the signature, at the list and clock
/// then: a host removed (head 10) or verified again (head 9), the custodian
/// demoted (head 8) or its list frozen, the request's time past 300 s, or the
/// copy past W during the prompt, and nothing is released; the same
/// signature releases at the list and clock it was built at.
#[test]
fn a_grant_signed_during_a_change_is_never_released() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let (statement, signature) = rig.signed("for-epoch-2");
    let refused =
        |result: Result<GrantWire, SignRefusal>| result.unwrap_err().denied().map(|r| r.code);
    // dev-phone: demoted at 8. dev-mac: still a custodian at 9 and 10.
    for (custodian, at, code) in [
        ("dev-mac", 10, DeniedCode::NoCustody),
        ("dev-mac", 9, DeniedCode::NoCustody),
        ("dev-phone", 8, DeniedCode::NotACustodian),
    ] {
        let held = rig.body(&format!("e2-{custodian}"));
        let checked = check_request(
            list,
            custodian,
            Some(&held),
            &statement,
            &signature,
            CHECK_NOW,
            Mode::Prompt,
        )
        .unwrap();
        let request = UnlockGrantRequest::new(list, &checked, &EPOCH_2_KEY, CHECK_NOW).unwrap();
        let key = KeyId::new(format!("{custodian}/auth"));
        let signed = rig
            .book
            .provider
            .sign(&key, &request.signing_input())
            .unwrap();
        assert_eq!(
            refused(request.finish(&signed, &[Confirmation::Fresh], &rig.lists[&at], CHECK_NOW)),
            Some(code),
            "{custodian} at {at}"
        );
        // The one-call signer reads the list after the prompt: once the
        // provider (the owner's prompt) has returned.
        let counting = Counting {
            keys: &rig.book.provider,
            signs: std::cell::Cell::new(0),
        };
        let after = || {
            assert_eq!(counting.signs.get(), 1, "read after the prompt");
            (&rig.lists[&at], CHECK_NOW)
        };
        assert_eq!(
            refused(sign_unlock_grant(
                &counting,
                &key,
                &request,
                &[Confirmation::Fresh],
                after
            )),
            Some(code)
        );
        // The same signature releases where nothing changed.
        assert!(
            request
                .finish(&signed, &[Confirmation::Fresh], list, CHECK_NOW)
                .is_ok()
        );
    }
    let held = rig.body("e2-dev-mac");
    let checked = check_request(
        list,
        "dev-mac",
        Some(&held),
        &statement,
        &signature,
        CHECK_NOW,
        Mode::Prompt,
    )
    .unwrap();
    let request = UnlockGrantRequest::new(list, &checked, &EPOCH_2_KEY, CHECK_NOW).unwrap();
    let signed = rig
        .book
        .provider
        .sign(&KeyId::new("dev-mac/auth"), &request.signing_input())
        .unwrap();
    // The list frozen during the prompt.
    assert_eq!(
        refused(request.finish(
            &signed,
            &[Confirmation::Fresh],
            &rig.frozen_at_7(),
            CHECK_NOW
        )),
        Some(DeniedCode::NotACustodian)
    );
    // The request's time past 300 s by the end of the prompt.
    let at = UnlockRequest::parse(&statement).unwrap().time * 1000;
    assert!(
        request
            .finish(
                &signed,
                &[Confirmation::Fresh],
                list,
                at + REQUEST_WINDOW_MS
            )
            .is_ok()
    );
    assert_eq!(
        refused(request.finish(
            &signed,
            &[Confirmation::Fresh],
            list,
            at + REQUEST_WINDOW_MS + 1
        )),
        Some(DeniedCode::Time)
    );
    // A copy crossing W during the prompt, in each mode.
    let created = held.rotation.created_at;
    for mode in [Mode::Prompt, Mode::Auto, Mode::Stale] {
        let r = UnlockRequest {
            time: (created + W_MS) / 1000,
            ..UnlockRequest::parse(&statement).unwrap()
        };
        let (at_w, at_w_signature) = rig.sign(&r, "unlock_auth");
        let checked = check_request(
            list,
            "dev-mac",
            Some(&held),
            &at_w,
            &at_w_signature,
            created + W_MS,
            mode,
        )
        .unwrap();
        let request =
            UnlockGrantRequest::new(list, &checked, &EPOCH_2_KEY, created + W_MS).unwrap();
        let signed = rig
            .book
            .provider
            .sign(&KeyId::new("dev-mac/auth"), &request.signing_input())
            .unwrap();
        let confirmed = request.confirmations();
        assert_eq!(
            refused(request.finish(&signed, confirmed, list, created + W_MS + 1)),
            Some(DeniedCode::CopyTooOld),
            "{mode:?}"
        );
        assert!(
            request
                .finish(&signed, confirmed, list, created + W_MS)
                .is_ok(),
            "{mode:?}"
        );
    }
    // A wrong signature or confirmations are no `denied` answer.
    let bad = request
        .finish(&[0; 64], &[Confirmation::Fresh], list, CHECK_NOW)
        .unwrap_err();
    assert!(matches!(bad, SignRefusal::Signing(_)) && bad.denied().is_none());
}
