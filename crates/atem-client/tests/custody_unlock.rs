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
//! - `release_logs`: the release log's alarm.
//!
//! The rest of the file (rows 1 and 2) is `tests/custody.rs`'s. The file
//! holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so it is read
//! with plain `serde_json`.
mod support;

use std::collections::BTreeMap;

use atem_client::custody::unlock::{
    Confirmation, DeniedCode, HeldKid, Mode, REQUEST_WINDOW_MS, Released, Verdict, W_MS,
    check_request, release_alarm, request_hash, unlock_info,
};
use atem_client::custody::unlock::{RequestRefusal, UnlockRequest};
use atem_client::custody::{CustodyBody, CustodyObject, custodian_now, read_copy};
use atem_client::encoding::{Hash32, hex};
use atem_client::hpke;
use atem_client::membership::{Action, Entry, HostNow, Membership, Role, RolesChange};
use atem_client::{KeyId, KeyProvider, SignedObject, SoftwareKeys};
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
