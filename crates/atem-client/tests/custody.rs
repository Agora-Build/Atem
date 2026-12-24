//! `designs/protocol/fixtures/custody/custody-v1.json` (unlock custody,
//! e2e-encryption.md "Unlock custody (#234)" and its "Test vectors",
//! written and checked by `scripts/gen-custody-vectors.py`, which
//! reproduces other code's known answers first): the parts that rows 1 and
//! 2 of the custody build cover, reproduced by `atem_client::custody`:
//!
//! - `inputs.keys`: the r9 test keys (`r9-vectors-keys`), the unlock-auth
//!   keys and `E`;
//! - `chain`: log L and C7 to C13 verified by `Membership::verify_chain`,
//!   each head's hash, its `custodians` and its `host_generations`;
//! - `objects`: every one that has its making written down rebuilt byte for
//!   byte (its `jcs`, `signing_input`, `info`, and the seal from `ikm_e` and
//!   the host's Ed25519 signature), every valid copy and the host-answer
//!   copies by the core's own builder (`seal_copy_with_ikm`);
//! - `reads`: each outcome, storage key and floor, through `read_copy` and
//!   through the two phases the bindings give (`check_copy`, the app's own
//!   open, `finish_open`);
//! - `bridges`: each outcome and floor;
//! - `station`: each put's outcome and the object its slot then holds, by
//!   the core's reference store (`ReferenceStore`: `put_check` with its
//!   deletions, `keeps`, at each step's head); `station_keeps`, which copies the Station keeps at heads 6
//!   to 13;
//! - `host_answers`: the host's reading of each answer (`read_answer`), its
//!   action, epoch and why, each answer replayed through the core's
//!   reference Station but those no honest Station gives.
//!
//! The file holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so
//! it is read with plain `serde_json` and each object handed to the core as
//! the bytes of its compact JSON.
mod support;

use std::collections::BTreeMap;

use atem_client::custody::Alarm;
use atem_client::custody::object::seal_body_with_ikm;
use atem_client::custody::{
    AnswerAction, Code, Custodian, CustodyObject, Floor, HeldKeys, Order, Outcome, PutAnswer,
    PutRef, ReferenceStore, Retry, Rotation, SealedCopy, Slot, Standing, WriteLog, Written,
    check_bridge, check_copy, custodian_now, custodians, keeps, put_check, read_answer, read_copy,
    seal_copy, seal_copy_with_ikm, seal_info, slot_of, standing,
};
use atem_client::domain::{SignLabel, SigningInput};
use atem_client::encoding::{Hash32, b64u, b64u_decode, hex};
use atem_client::hpke;
use atem_client::keys::{Alg, enc_kid};
use atem_client::membership::{
    Action, Entry, Head, HostNow, Member, MemberKind, Membership, RECOVERY_SIGNER,
    RECOVERY_WAIT_MS, Role,
};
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

fn host_now(wall_ms: u64) -> HostNow {
    HostNow {
        wall_ms,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    }
}

/// The verifier's clock for the chain: after every entry's `signed_at`.
const LIST_NOW: u64 = 1_793_264_500_000;

/// The file, its chain's entries, the list at every head, its objects by
/// name and the r9 test keys.
struct Rig {
    v: Value,
    entries: Vec<Entry>,
    lists: BTreeMap<u64, Membership>,
    objects: BTreeMap<String, Value>,
    book: Book,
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
        let lists = (1..=entries.len())
            .map(|head| {
                let verified = Membership::verify_chain(
                    account,
                    &genesis,
                    &entries[..head],
                    &host_now(LIST_NOW),
                )
                .unwrap();
                assert!(verified.deferred.is_none());
                (head as u64, verified.membership)
            })
            .collect();
        let objects = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| (s(&o["name"]).to_owned(), o.clone()))
            .collect();
        Rig {
            v,
            entries,
            lists,
            objects,
            book: Book::load(),
        }
    }

    fn list(&self, head: &Value) -> &Membership {
        &self.lists[&head.as_u64().unwrap()]
    }

    /// An object's wire bytes (compact JSON).
    fn bytes(&self, name: &str) -> Vec<u8> {
        serde_json::to_vec(&self.objects[name]["object"]).unwrap()
    }

    fn parsed(&self, name: &str) -> CustodyObject {
        CustodyObject::parse(&self.bytes(name)).unwrap_or_else(|r| panic!("{name}: {r}"))
    }

    /// The device of `inputs.keys` whose `enc_kid` this is.
    fn device_of_enc_kid(&self, kid: &str) -> String {
        let keys = self.v["inputs"]["keys"].as_object().unwrap();
        keys.iter()
            .find(|(_, k)| k.get("enc_kid").and_then(Value::as_str) == Some(kid))
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| panic!("no enc_kid {kid}"))
    }

    fn enc_pub(&self, device: &str) -> PublicKey {
        self.book.public(&format!("{device}/enc"))
    }
}

/// The ids the vectors name a host key by, as `r9-vectors-keys` holds it.
fn host_key_id(name: &str) -> KeyId {
    KeyId::new(format!("{name}/host_key"))
}

fn outcome_of(
    result: &Result<atem_client::custody::Opened, atem_client::custody::Refusal>,
) -> &str {
    match result {
        Ok(_) => "accepted",
        Err(r) => r.code(),
    }
}

// ------------------------------------------------------------- the inputs

/// `inputs.keys` are the r9 test keys (`r9-vectors-keys`), and the
/// unlock-auth keys and `E` derive their public halves.
#[test]
fn the_inputs_are_the_r9_test_keys() {
    let rig = Rig::load();
    let keys = rig.v["inputs"]["keys"].as_object().unwrap();
    for (name, k) in keys {
        let book = &rig.book.keys[name];
        if let Some(auth) = k.get("auth_secret") {
            assert_eq!(auth, &book["auth"]["secret_hex"], "{name} auth");
            assert_eq!(k["auth_pub"], book["auth"]["pub_hex"], "{name} auth pub");
            assert_eq!(k["auth_alg"], book["auth"]["alg"], "{name} alg");
            assert_eq!(k["enc_secret"], book["enc"]["secret_hex"], "{name} enc");
            assert_eq!(k["enc_pub"], book["enc"]["pub_hex"], "{name} enc pub");
            assert_eq!(
                s(&k["enc_kid"]),
                enc_kid(&rig.enc_pub(name)).unwrap(),
                "{name} enc_kid"
            );
        } else if let Some(host) = k.get("host_secret") {
            assert_eq!(host, &book["host_key"]["secret_hex"], "{name} host");
            assert_eq!(
                k["host_pub"], book["host_key"]["pub_hex"],
                "{name} host pub"
            );
        }
    }
    // The unlock-auth seeds (Ed25519) and E (X25519).
    let mut p = SoftwareKeys::new();
    for name in [
        "unlock_auth",
        "unlock_auth_after_reset",
        "unlock_auth_after_again",
        "host_b_unlock_auth",
    ] {
        p.insert_ed25519(KeyId::new(name), &unhex32(s(&keys[name]["seed"])));
        let public = p.public_key(&KeyId::new(name)).unwrap();
        assert_eq!(hex(public.as_bytes()), s(&keys[name]["pub"]), "{name}");
    }
    let e = unhex32(s(&keys["E"]["secret"]));
    assert_eq!(hex(&hpke::public_of(&e).unwrap()), s(&keys["E"]["pub"]));
    assert_eq!(rig.v["inputs"]["window_ms"], json!(604_800_000u64));
}

// -------------------------------------------------------------- the chain

/// Log L and C7 to C13 verify; each head's hash, custodians (P-256
/// managers in effect) and hosts' generations are the file's.
#[test]
fn the_chain_its_custodians_and_its_hosts() {
    let rig = Rig::load();
    for (i, item) in rig.v["chain"].as_array().unwrap().iter().enumerate() {
        let entry = &rig.entries[i];
        assert_eq!(entry.object().jcs(), s(&item["jcs"]), "{}", item["label"]);
        assert_eq!(entry.hash().to_hex(), s(&item["entry_hash"]));
    }
    for (head, expected) in rig.v["heads"].as_object().unwrap() {
        let list = &rig.lists[&head.parse::<u64>().unwrap()];
        assert_eq!(list.head().to_json(), *expected, "head {head}");
    }
    for (head, expected) in rig.v["custodians"].as_object().unwrap() {
        let list = &rig.lists[&head.parse::<u64>().unwrap()];
        let got: Vec<String> = custodians(list).into_iter().map(|c| c.device_id).collect();
        assert_eq!(json!(got), *expected, "custodians at {head}");
        for c in custodians(list) {
            assert_eq!(standing(list, &c.device_id), Standing::Custodian);
            assert_eq!(c.auth_key.alg(), Alg::P256);
            assert_eq!(c.enc_key, rig.enc_pub(&c.device_id));
            assert_eq!(c.enc_kid, enc_kid(&c.enc_key).unwrap());
        }
    }
    // Each host's add_host generations since its latest remove_host (the
    // file's `host_generations`), the newest the list's current host.
    for (head, hosts) in rig.v["host_generations"].as_object().unwrap() {
        let head: u64 = head.parse().unwrap();
        let list = &rig.lists[&head];
        for (host_id, expected) in hosts.as_object().unwrap() {
            let mut tenure: Option<Vec<u64>> = None;
            for entry in &rig.entries[..head as usize] {
                match &entry.action {
                    Action::AddHost { host } if host.host_id == *host_id => tenure
                        .get_or_insert_with(Vec::new)
                        .push(host.host_trust_gen),
                    Action::RemoveHost { host_id: removed } if removed == host_id => tenure = None,
                    _ => {}
                }
            }
            assert_eq!(json!(tenure), *expected, "{host_id} at {head}");
            assert_eq!(
                list.host(host_id).map(|h| h.host_trust_gen),
                tenure.and_then(|t| t.last().copied()),
                "{host_id}'s newest generation at {head}"
            );
        }
    }
}

/// Every standing the chain reaches, and a `recovery_add` still pending
/// (a holder of nothing: never a custodian) until its wait ends, or
/// cancelled by a veto.
#[test]
fn standings_at_each_head() {
    let rig = Rig::load();
    let at = |head: u64, id: &str| standing(&rig.lists[&head], id);
    assert_eq!(at(6, "dev-mac"), Standing::Custodian);
    assert_eq!(at(6, "dev-phone"), Standing::Custodian);
    assert_eq!(at(6, "dev-ipad"), Standing::Removed);
    assert_eq!(at(6, "svc-discord"), Standing::Service);
    assert_eq!(at(7, "dev-desk"), Standing::NotP256);
    assert_eq!(at(8, "dev-phone"), Standing::NotManager);
    assert_eq!(at(11, "dev-phone"), Standing::Custodian);
    assert_eq!(at(12, "dev-newmac"), Standing::Absent);
    assert_eq!(at(13, "dev-newmac"), Standing::Custodian);
    assert_eq!(at(13, "browser"), Standing::Absent);

    // dev-evil, a P-256 manager, by a recovery_add signed by the genesis
    // recovery key: pending for 24 h on this verifier.
    let list = &rig.lists[&13];
    let evil = Member {
        device_id: "dev-evil".into(),
        auth_key: rig.book.public("dev-evil/auth"),
        kind: MemberKind::Native {
            enc_key: rig.enc_pub("dev-evil"),
            roles: [Role::Control, Role::Manage, Role::View]
                .into_iter()
                .collect(),
        },
    };
    let sign = |list: &Membership, signer: &str, key: &str, action: Action| {
        let body = list.draft(signer, LIST_NOW, &action);
        let object = SignedObject::sign(&rig.book.provider, &KeyId::new(key), body).unwrap();
        Entry::parse(object).unwrap()
    };
    let recovery = sign(
        list,
        RECOVERY_SIGNER,
        "recovery/sign",
        Action::RecoveryAdd { member: evil },
    );
    let mut entries = rig.entries.clone();
    entries.push(recovery.clone());
    let genesis = Hash32::from_hex(s(&rig.v["inputs"]["genesis_hash"])).unwrap();
    let pending = Membership::verify_chain("acct-test-1", &genesis, &entries, &host_now(LIST_NOW))
        .unwrap()
        .membership;
    assert_eq!(standing(&pending, "dev-evil"), Standing::Pending);
    assert!(
        custodians(&pending)
            .iter()
            .all(|c| c.device_id != "dev-evil")
    );

    // Its wait ended on this verifier's clock: a custodian.
    let mut waited = pending.clone();
    waited.advance(&HostNow {
        wall_ms: LIST_NOW + RECOVERY_WAIT_MS + 1,
        mono_ms: 1_000 + RECOVERY_WAIT_MS + 1,
        boot_id: "boot-1".into(),
    });
    assert_eq!(standing(&waited, "dev-evil"), Standing::Custodian);
    assert!(
        custodians(&waited)
            .iter()
            .any(|c| c.device_id == "dev-evil")
    );

    // Vetoed by dev-mac: cancelled, never a member.
    let veto = sign(
        &pending,
        "dev-mac",
        "dev-mac/auth",
        Action::RecoveryVeto {
            target: recovery.hash(),
        },
    );
    entries.push(veto);
    let vetoed = Membership::verify_chain("acct-test-1", &genesis, &entries, &host_now(LIST_NOW))
        .unwrap()
        .membership;
    assert_eq!(standing(&vetoed, "dev-evil"), Standing::Cancelled);
}

// ------------------------------------------------------------ the objects

/// Objects the core's own builder makes from their bodies, the storage key
/// and `ikm_e` (every other object with its making written down is made
/// outside the builder's rules: another label, AAD, info, key_check or
/// plaintext, or an edit after signing).
const BUILT_BY_THE_CORE: [&str; 26] = [
    "e1-dev-mac",
    "e1-dev-phone",
    "e2-dev-mac",
    "e2-dev-phone",
    "e3-dev-mac",
    "g2e1-dev-mac",
    "reset-dev-mac",
    "hostb-e1-dev-mac",
    "hostb-e1-dev-phone",
    "e2-dev-mac-again",
    "restored-e2-dev-mac",
    "forged-e4-dev-mac",
    "forged-max-current-kid",
    "own-max-dev-mac",
    "honest-e4-dev-mac",
    "e1-future-at-bound",
    "e1-future",
    "e1-conflict",
    "ipad-head-4",
    "dev-desk-copy",
    "other-enc-kid",
    "signed-by-host-evil",
    "gen-1-body-gen-2-key",
    "other-account",
    "head-7",
    "head-other-hash",
];

/// Every object with its making written down, byte for byte: its `jcs`,
/// its signing input (`atem-custody-v1`, or the push hint's label), its
/// `info` (the body's own, or the epoch-1 copy's), the seal from `ikm_e`
/// (with the AAD or the plaintext its case names) and the host's Ed25519
/// signature; and the core's builder reproducing the whole wire object of
/// every copy made within its rules.
#[test]
fn every_object_is_rebuilt_byte_for_byte() {
    let rig = Rig::load();
    let mut built = 0;
    let mut checked = 0;
    for (name, o) in &rig.objects {
        let d = &o["details"];
        if d.as_object().unwrap().is_empty() {
            continue;
        }
        checked += 1;
        let wire = &o["object"];
        let body = &wire["body"];
        // `jcs` and the signing input.
        let jcs = atem_client::canonical::jcs(body).unwrap();
        assert_eq!(jcs, s(&d["jcs"]), "{name}: jcs");
        let label = if name == "push-hint-label" {
            SignLabel::PushHint
        } else {
            SignLabel::Custody
        };
        let signing_input = unhex(s(&d["signing_input"]));
        if name != "edited-after-signing" {
            assert_eq!(
                signing_input,
                SigningInput::new(label, jcs.as_bytes()).as_bytes(),
                "{name}: signing input"
            );
        } else {
            // Signed before the edit: the input isn't the edited body's.
            assert_ne!(
                signing_input,
                SigningInput::new(label, jcs.as_bytes()).as_bytes()
            );
        }
        // The signature: Ed25519 by the named host key over that input.
        let host = PublicKey::new(
            Alg::Ed25519,
            &unhex(s(&rig.v["inputs"]["keys"][s(&d["signed_by"])]["host_pub"])),
        )
        .unwrap();
        let sig = b64u_decode(s(&wire["sig"])).unwrap();
        host.verify_raw(&signing_input, &sig)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let signed = atem_client::provider::sign(
            &rig.book.provider,
            &host_key_id(s(&d["signed_by"])),
            &SigningInput::new(
                label,
                atem_client::encoding::dec(&signing_input).unwrap()[1],
            ),
        )
        .unwrap();
        assert_eq!(b64u(&signed), s(&wire["sig"]), "{name}: sig");

        // The `info`: the body's own, but `other-info`'s (the epoch-1
        // copy's); and the `edited` one's, of the body before the edit.
        let info = unhex(s(&d["info"]));
        let parsed = CustodyObject::parse(&serde_json::to_vec(wire).unwrap());
        match name.as_str() {
            "other-info" => {
                assert_eq!(info, rig.parsed("e1-dev-mac").body().seal_info());
                assert_ne!(info, parsed.as_ref().unwrap().body().seal_info());
            }
            "edited-after-signing" => {
                assert_eq!(info, rig.parsed("e1-dev-mac").body().seal_info());
            }
            "plaintext-31" => assert!(parsed.is_err(), "ct of 47 bytes is malformed"),
            _ => assert_eq!(
                info,
                parsed.as_ref().unwrap().body().seal_info(),
                "{name}: info"
            ),
        }

        // The seal from ikm_e, to the enc_key the body's enc_kid names.
        let recipient = rig.enc_pub(&rig.device_of_enc_kid(s(&body["custodian"]["enc_kid"])));
        let storage_key = unhex32(s(&d["storage_key"]));
        let plaintext: &[u8] = if name == "plaintext-31" {
            &storage_key[..31]
        } else {
            &storage_key
        };
        let aad = d.get("aad").map(|a| unhex(s(a))).unwrap_or_default();
        let sealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            &aad,
            plaintext,
            &unhex32(s(&d["ikm_e"])),
        )
        .unwrap();
        assert_eq!(b64u(&sealed.enc), s(&wire["enc"]), "{name}: enc");
        if name == "sealed-hash-other" {
            // Its ct is e1-dev-phone's, put in after signing.
            assert_eq!(
                wire["ct"], rig.objects["e1-dev-phone"]["object"]["ct"],
                "{name}: ct"
            );
        } else {
            assert_eq!(b64u(&sealed.ct), s(&wire["ct"]), "{name}: ct");
        }

        // The core's builder makes the whole object.
        if BUILT_BY_THE_CORE.contains(&name.as_str()) {
            built += 1;
            let object = parsed.unwrap();
            let device = s(&body["custodian"]["device_id"]);
            let custodian = Custodian {
                device_id: device.into(),
                auth_key: rig.book.public(&format!("{device}/auth")),
                enc_key: recipient.clone(),
                enc_kid: enc_kid(&recipient).unwrap(),
            };
            let copy = seal_copy_with_ikm(
                &rig.book.provider,
                &host_key_id(s(&d["signed_by"])),
                &object.body().rotation,
                &custodian,
                &storage_key,
                &unhex32(s(&d["ikm_e"])),
            )
            .unwrap();
            assert_eq!(copy.to_json(), *wire, "{name}: the builder's object");
            assert_eq!(copy, object, "{name}");
            assert_eq!(object.jcs(), s(&d["jcs"]));
        }
    }
    assert_eq!(built, BUILT_BY_THE_CORE.len());
    assert_eq!(checked, 33, "every object with its making written down");
}

/// The design's own table for epoch 1's copy to dev-mac
/// (e2e-encryption.md "Test vectors (custody)"): its `enc_kid`,
/// `key_check`, `info`, seal and signature.
#[test]
fn epoch_1s_copy_to_dev_mac_is_the_designs_table() {
    let rig = Rig::load();
    let object = rig.parsed("e1-dev-mac");
    let body = object.body();
    assert_eq!(body.custodian.enc_kid, "742c1f83d7133047");
    assert_eq!(
        body.key_check.to_hex(),
        "8723f1a114c5e136335c42d29d68dc84f0e1bffba990888db98dbe490c008553"
    );
    assert_eq!(
        body.rotation.key_check(&[0xee; 32]),
        body.key_check,
        "key_check over epoch 1's key, 32 x ee"
    );
    assert_eq!(
        hex(&body.seal_info()),
        "000000146174656d2d637573746f64792d7365616c2d76310000000b616363742d746573742d310000002093501542f5f9f4a7ce3d08f79e267d4d80df3f8e35ae852f47216e3cc559cd8900000006686f73742d610000000800000000000000010000002017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000076465762d6d6163000000103734326331663833643731333330343700000008000000000000000100000008346535663661376200000008306131623263336400000008000001a186dd1c00"
    );
    assert_eq!(
        hex(object.enc()),
        "f72ee94fa3cf75736061091a696f23273b741cb94bc13273605a40b34596131c"
    );
    assert_eq!(
        hex(object.ct()),
        "a41d49300fa3d11eac488ce3f3fb5b5d94c2f2480ec371a9f3ba5ed23332a77eab1b947666142c4e71677b28938f10ba"
    );
    assert_eq!(
        body.sealed_hash.to_hex(),
        "a916a05a066d80c9943ce2e44dbce3b6c0cc47a4c08a9d4fec54f35c66beb396"
    );
    assert!(object.sealed_ok());
    assert_eq!(
        hex(object.sig()),
        "17df012e2ac2023043cd6f74896d46500644a22ff73192b37daecd4696fcd4cbc03904eb95d84f2ad0c9397f4d70681cf38f594d32bdd628a995d500409b3707"
    );
    // seal_info is the free function over the rotation and its custodian.
    assert_eq!(seal_info(&body.rotation, &body.custodian), body.seal_info());
}

// --------------------------------------------------------------- the reads

/// Every read, with `read_copy` (the open through a key provider), and
/// again in the bindings' two phases: `check_copy`, the app's own HPKE
/// open of `info`, `enc` and `ct`, then `finish_open`.
#[test]
fn every_read_gives_its_outcome_key_and_floor() {
    let rig = Rig::load();
    let mut accepted = 0;
    let reads = rig.v["reads"].as_array().unwrap();
    for case in reads {
        let name = s(&case["name"]);
        let list = rig.list(&case["head"]);
        let reader = s(&case["reader"]);
        let floor = (!case["floor"].is_null()).then(|| Floor::from_json(&case["floor"]).unwrap());
        let now = custodian_now(case["custodian_now"].as_u64().unwrap(), 0);
        let bytes = rig.bytes(s(&case["object"]));
        let expect = &case["expect"];
        let enc_key = KeyId::new(format!("{reader}/enc"));

        let got = read_copy(
            &bytes,
            list,
            reader,
            floor.as_ref(),
            now,
            &rig.book.provider,
            &enc_key,
        );
        assert_eq!(
            outcome_of(&got),
            s(&expect["outcome"]),
            "read {name}: {got:?}"
        );
        if let Ok(opened) = &got {
            accepted += 1;
            assert_eq!(
                hex(&*opened.storage_key),
                s(&expect["storage_key"]),
                "{name}"
            );
            assert_eq!(opened.floor.to_json(), expect["floor_after"], "{name}");
        } else if let Some(floor) = &floor {
            // A refused read leaves the floor as it was.
            assert_eq!(floor.to_json(), expect["floor_after"], "{name}");
        } else {
            assert!(expect.get("floor_after").is_none(), "{name}");
        }

        // The two phases.
        let secret = unhex32(s(&rig.v["inputs"]["keys"][reader]["enc_secret"]));
        let phased = CustodyObject::parse(&bytes)
            .and_then(|object| check_copy(&object, list, reader, floor.as_ref(), now))
            .and_then(|checked| {
                match hpke::open_with_secret(
                    &secret,
                    checked.enc(),
                    checked.ct(),
                    checked.info(),
                    b"",
                ) {
                    Ok(plaintext) => checked.finish_open(Some(&plaintext)),
                    // The app's open failed: the core's verdict too.
                    Err(_) => checked.finish_open(None),
                }
            });
        assert_eq!(outcome_of(&phased), outcome_of(&got), "two phases: {name}");
        if let (Ok(a), Ok(b)) = (&phased, &got) {
            assert_eq!(*a.storage_key, *b.storage_key);
            assert_eq!(a.floor, b.floor);
            // The host to keep the floor under: the copy's own.
            assert_eq!(
                a.host_id,
                rig.parsed(s(&case["object"])).body().rotation.host_id
            );
            assert_eq!(a.host_id, b.host_id);
        }
    }
    assert_eq!(reads.len(), 50);
    assert_eq!(accepted, 10);
}

/// Every bridge: the copy the handing manager verified, and the key it
/// opened, checked by the receiving manager.
#[test]
fn every_bridge_gives_its_outcome_and_floor() {
    let rig = Rig::load();
    let now = rig.v["reads"][0]["custodian_now"].as_u64().unwrap();
    let bridges = rig.v["bridges"].as_array().unwrap();
    for case in bridges {
        let name = s(&case["name"]);
        let object = rig.parsed(s(&case["object"]));
        let got = check_bridge(
            &object,
            rig.list(&case["head"]),
            s(&case["handing"]),
            s(&case["receiver"]),
            None,
            now,
            &unhex32(s(&case["storage_key"])),
        );
        let expect = &case["expect"];
        match &got {
            Ok(floor) => {
                assert_eq!(s(&expect["outcome"]), "accepted", "{name}");
                assert_eq!(floor.to_json(), expect["floor_after"], "{name}");
            }
            Err(r) => assert_eq!(r.code(), s(&expect["outcome"]), "{name}: {r}"),
        }
    }
    assert_eq!(bridges.len(), 4);
}

// ---------------------------------------------------------- beyond the file

/// The bridge's checks the file doesn't reach: the receiver's floor
/// (`stale` below it; the same order with another body is no `conflict`:
/// the receiver's own copy names itself), the clock, a forged `sealed_hash`,
/// a copy not sealed to the handing manager's `enc_key` (Atem's reading of
/// "as at a read"), and the read's steps 2 to 7 first.
#[test]
fn the_bridge_beyond_the_file() {
    let rig = Rig::load();
    let list = &rig.lists[&13];
    let object = rig.parsed("hostb-e1-dev-mac");
    let key = [0xb1; 32];
    let check = |object: &CustodyObject, floor: Option<&Floor>, now: u64| {
        check_bridge(object, list, "dev-mac", "dev-newmac", floor, now, &key).map_err(|r| r.code())
    };
    let now = 1_793_264_500_000;
    let accepted = check(&object, None, now).unwrap();
    // At its own copy's order with another body: accepted.
    let own = Floor {
        body_hash: Hash32([7; 32]),
        ..accepted.clone()
    };
    assert_eq!(check(&object, Some(&own), now), Ok(accepted.clone()));
    let above = Floor {
        epoch: 2,
        ..accepted.clone()
    };
    assert_eq!(check(&object, Some(&above), now), Err("stale"));
    // created_at is 1793264300000: more than 5 minutes ahead of this clock.
    assert_eq!(
        check(&object, None, 1_793_264_300_000 - 300_001),
        Err("created_in_future")
    );
    // Another copy's sealed part beside this body (not under the
    // signature): bad_sealed.
    let mut swapped = rig.objects["hostb-e1-dev-mac"]["object"].clone();
    swapped["ct"] = rig.objects["hostb-e1-dev-phone"]["object"]["ct"].clone();
    let swapped = CustodyObject::parse(&serde_json::to_vec(&swapped).unwrap()).unwrap();
    assert_eq!(check(&swapped, None, now), Err("bad_sealed"));
    // A copy to dev-phone sealed to dev-mac's enc_key, handed by dev-phone.
    let other_key = rig.parsed("other-enc-kid");
    assert_eq!(
        check_bridge(
            &other_key,
            &rig.lists[&6],
            "dev-phone",
            "dev-mac",
            None,
            now,
            &[0xee; 32]
        )
        .map_err(|r| r.code()),
        Err("not_for_this_key")
    );
    // The read's own checks come first: dev-mac's copy at head 6 of host-a
    // read at 13 (host-a removed at 10).
    assert_eq!(
        check(&rig.parsed("e1-dev-mac"), None, now),
        Err("host_not_current")
    );
}

/// A custodian's clock is the larger of its wall clock and its high-water
/// mark: a clock set back below the mark keeps the mark, so a copy dated
/// within 5 minutes of the mark reads and one beyond it doesn't, whatever
/// the wall clock says.
#[test]
fn the_high_water_clock() {
    assert_eq!(custodian_now(10, 7), 10);
    assert_eq!(custodian_now(7, 10), 10);
    let rig = Rig::load();
    let list = &rig.lists[&6];
    let object = rig.parsed("e1-future-at-bound");
    let created_at = object.body().rotation.created_at;
    let mark = created_at - 300_000;
    // The wall clock set back a day; the mark holds.
    let now = custodian_now(mark - 86_400_000, mark);
    assert_eq!(now, mark);
    assert!(check_copy(&object, list, "dev-mac", None, now).is_ok());
    let beyond = rig.parsed("e1-future");
    assert_eq!(
        check_copy(&beyond, list, "dev-mac", None, now)
            .map(|_| ())
            .map_err(|r| r.code),
        Err(Code::CreatedInFuture)
    );
    // 2^53−1 + 5 minutes doesn't wrap.
    assert!(check_copy(&object, list, "dev-mac", None, u64::MAX).is_ok());
}

/// The second phase on its own: a seal the app couldn't open, or a
/// plaintext that isn't 32 bytes, is `open_failed`, another key
/// `key_check_mismatch`; the floor is the copy's, under its own host.
#[test]
fn finish_open_checks_the_length_then_the_key() {
    let rig = Rig::load();
    let object = rig.parsed("e1-dev-mac");
    let checked = check_copy(&object, &rig.lists[&6], "dev-mac", None, 1_793_264_500_000).unwrap();
    assert_eq!(
        checked.finish_open(None).unwrap_err().code,
        Code::OpenFailed
    );
    for bad in [&[0xee; 31][..], &[0xee; 33][..], &[][..]] {
        assert_eq!(
            checked.finish_open(Some(bad)).unwrap_err().code,
            Code::OpenFailed
        );
    }
    assert_eq!(
        checked.finish_open(Some(&[0xef; 32])).unwrap_err().code,
        Code::KeyCheckMismatch
    );
    let opened = checked.finish_open(Some(&[0xee; 32])).unwrap();
    assert_eq!(opened.host_id, "host-a");
    assert_eq!(opened.floor, Floor::of(&object));
    assert_eq!(opened.floor.body_hash, Hash32::of(object.jcs().as_bytes()));
    assert!(!format!("{opened:?}").contains("ee, ee"), "no key in Debug");
}

/// A key provider that can't open isn't a verdict on the copy: no key by
/// that id, or a key that isn't the reader's `enc_key` in its list, is
/// `unavailable`; a seal that doesn't open under the right key is
/// `open_failed`.
#[test]
fn a_provider_failure_decides_nothing() {
    let rig = Rig::load();
    let bytes = rig.bytes("e1-dev-mac");
    let list = &rig.lists[&6];
    let now = 1_793_264_500_000;
    let read = |provider: &SoftwareKeys, id: &str| {
        read_copy(
            &bytes,
            list,
            "dev-mac",
            None,
            now,
            provider,
            &KeyId::new(id),
        )
        .map(|_| ())
        .map_err(|r| r.code)
    };
    let mut keys = SoftwareKeys::new();
    assert_eq!(read(&keys, "none"), Err(Code::Unavailable));
    keys.insert_x25519(
        KeyId::new("phone"),
        &unhex32(s(&rig.v["inputs"]["keys"]["dev-phone"]["enc_secret"])),
    );
    assert_eq!(read(&keys, "phone"), Err(Code::Unavailable));
    keys.insert_x25519(
        KeyId::new("mac"),
        &unhex32(s(&rig.v["inputs"]["keys"]["dev-mac"]["enc_secret"])),
    );
    assert_eq!(read(&keys, "mac"), Ok(()));
    let tampered = rig.bytes("tampered-aad");
    assert_eq!(
        read_copy(
            &tampered,
            list,
            "dev-mac",
            None,
            now,
            &keys,
            &KeyId::new("mac")
        )
        .map(|_| ())
        .map_err(|r| r.code),
        Err(Code::OpenFailed)
    );
}

// ------------------------------------------------------------- the builder

/// The rotation of host-a's epoch 2 at head 7 (the vectors').
fn rotation_e2(rig: &Rig) -> Rotation {
    rig.parsed("e2-dev-mac").body().rotation.clone()
}

/// The host's builder in use (fresh ephemerals): one copy per custodian at
/// the head, each read back by its custodian to the key; the agent's half
/// (`seal_body`) read back by the runtime (`SealedCopy::from_parts`) and
/// signed, the same object.
#[test]
fn the_builder_seals_a_copy_each_custodian_reads() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let rotation = rotation_e2(&rig);
    let key = [0x42; 32];
    for custodian in custodians(list) {
        let copy = seal_copy(
            &rig.book.provider,
            &host_key_id("host-a"),
            &rotation,
            &custodian,
            &key,
        )
        .unwrap();
        let opened = read_copy(
            &copy.to_bytes(),
            list,
            &custodian.device_id,
            None,
            1_793_264_500_000,
            &rig.book.provider,
            &KeyId::new(format!("{}/enc", custodian.device_id)),
        )
        .unwrap();
        assert_eq!(*opened.storage_key, key);

        // The agent seals, the runtime reads it back and signs.
        let sealed = atem_client::custody::seal_body(&rotation, &custodian, &key).unwrap();
        let handed =
            SealedCopy::from_parts(sealed.body_json().as_bytes(), sealed.enc(), sealed.ct())
                .unwrap();
        assert_eq!(handed, sealed);
        let signed = handed
            .sign(&rig.book.provider, &host_key_id("host-a"))
            .unwrap();
        assert_eq!(signed.body(), sealed.body());
        assert!(signed.sealed_ok());
        assert_eq!(CustodyObject::parse(&signed.to_bytes()).unwrap(), signed);
    }
}

/// What the builder refuses: fields outside the body's rules, a host key
/// that isn't Ed25519, a custodian key that isn't X25519; and what
/// `from_parts` refuses: a sealed part `sealed_hash` doesn't name, a `ct`
/// that isn't 48 bytes, a body that isn't a custody body.
#[test]
fn the_builder_refuses_what_a_reader_would() {
    let rig = Rig::load();
    let rotation = rotation_e2(&rig);
    let mac = atem_client::custody::custodian(&rig.lists[&7], "dev-mac").unwrap();
    let ikm = [5; 32];
    let seal = |r: &Rotation| seal_body_with_ikm(r, &mac, &[1; 32], &ikm).map(|_| ());
    assert!(seal(&rotation).is_ok());
    let bad: Vec<(&str, Rotation)> = vec![
        (
            "epoch 0",
            Rotation {
                epoch: 0,
                ..rotation.clone()
            },
        ),
        (
            "epoch 2^53",
            Rotation {
                epoch: 1 << 53,
                ..rotation.clone()
            },
        ),
        (
            "gen 0",
            Rotation {
                host_trust_gen: 0,
                ..rotation.clone()
            },
        ),
        (
            "created_at 2^53",
            Rotation {
                created_at: 1 << 53,
                ..rotation.clone()
            },
        ),
        (
            "upper kid",
            Rotation {
                storage_kid: "5C6D7E8F".into(),
                ..rotation.clone()
            },
        ),
        (
            "short kid",
            Rotation {
                storage_kid: "5c6d7e8".into(),
                ..rotation.clone()
            },
        ),
        (
            "prev is kid",
            Rotation {
                prev_storage_kid: Some("5c6d7e8f".into()),
                ..rotation.clone()
            },
        ),
        (
            "bad prev",
            Rotation {
                prev_storage_kid: Some("x".into()),
                ..rotation.clone()
            },
        ),
        (
            "empty account",
            Rotation {
                account_id: String::new(),
                ..rotation.clone()
            },
        ),
        (
            "long account",
            Rotation {
                account_id: "a".repeat(129),
                ..rotation.clone()
            },
        ),
        (
            "host id rule",
            Rotation {
                host_id: "host a".into(),
                ..rotation.clone()
            },
        ),
        (
            "head seq 0",
            Rotation {
                signed_at_head: Head {
                    seq: 0,
                    ..rotation.signed_at_head
                },
                ..rotation.clone()
            },
        ),
    ];
    for (what, r) in bad {
        assert!(seal(&r).is_err(), "{what}");
    }
    // The bounds themselves are fine: 128 bytes of account, epoch and
    // created_at 2^53−1, created_at 0, no prev.
    for r in [
        Rotation {
            account_id: "é".repeat(64),
            ..rotation.clone()
        },
        Rotation {
            epoch: (1 << 53) - 1,
            created_at: (1 << 53) - 1,
            ..rotation.clone()
        },
        Rotation {
            created_at: 0,
            prev_storage_kid: None,
            ..rotation.clone()
        },
    ] {
        assert!(seal(&r).is_ok(), "{r:?}");
    }
    // Keys of the wrong kind.
    let not_x25519 = Custodian {
        enc_key: mac.auth_key.clone(),
        ..mac.clone()
    };
    assert!(seal_body_with_ikm(&rotation, &not_x25519, &[1; 32], &ikm).is_err());
    let sealed = seal_body_with_ikm(&rotation, &mac, &[1; 32], &ikm).unwrap();
    assert!(
        sealed
            .sign(&rig.book.provider, &KeyId::new("dev-mac/auth"))
            .is_err()
    );
    assert!(
        sealed
            .sign(&rig.book.provider, &KeyId::new("no-key"))
            .is_err()
    );

    // from_parts: the body's bytes, read strictly.
    let body = sealed.body().to_json();
    let bytes = |v: &Value| v.to_string().into_bytes();
    let other = seal_body_with_ikm(&rotation, &mac, &[1; 32], &[6; 32]).unwrap();
    assert_eq!(
        SealedCopy::from_parts(&bytes(&body), other.enc(), other.ct())
            .unwrap_err()
            .code,
        Code::BadSealed
    );
    assert_eq!(
        SealedCopy::from_parts(&bytes(&body), sealed.enc(), &sealed.ct()[..47])
            .unwrap_err()
            .code,
        Code::Malformed
    );
    let mut wrong_type = body.clone();
    wrong_type["type"] = json!("atem-push-hint");
    assert_eq!(
        SealedCopy::from_parts(&bytes(&wrong_type), sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
    let mut extra = body.clone();
    extra["note"] = json!("x");
    assert_eq!(
        SealedCopy::from_parts(&bytes(&extra), sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
    // A duplicate key is refused, never collapsed (a plain serde_json parse
    // would keep the last); so is a body over 16 KiB as handed over.
    let text = sealed.body_json();
    let duplicate = text.replacen("\"epoch\":2", "\"epoch\":9,\"epoch\":2", 1);
    assert_ne!(duplicate, text);
    assert_eq!(
        SealedCopy::from_parts(duplicate.as_bytes(), sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
    let padded = format!("{}{text}", " ".repeat(16 * 1024));
    assert_eq!(
        SealedCopy::from_parts(padded.as_bytes(), sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
    assert!(SealedCopy::from_parts(text.as_bytes(), sealed.enc(), sealed.ct()).is_ok());
}

/// Orders compare the generation first.
#[test]
fn orders_compare_the_generation_first() {
    let o = |host_trust_gen, epoch| Order {
        host_trust_gen,
        epoch,
    };
    assert!(o(2, 1) > o(1, 3));
    assert!(o(1, 3) > o(1, 2));
    assert_eq!(o(1, 1), o(1, 1));
}

// ------------------------------------------------------- the checks' order

/// A copy of `base`'s rotation (an object of the file) after `edit`, for
/// `device`, sealed to `enc_device`'s `enc_key` and signed by `host_key`
/// (an `r9-vectors-keys` host).
fn copy_of(
    rig: &Rig,
    base: &str,
    edit: impl FnOnce(&mut Rotation),
    device: &str,
    enc_device: &str,
    host_key: &str,
) -> CustodyObject {
    let mut rotation = rig.parsed(base).body().rotation.clone();
    edit(&mut rotation);
    let enc_key = rig.enc_pub(enc_device);
    let custodian = Custodian {
        device_id: device.into(),
        auth_key: rig.book.public(&format!("{device}/auth")),
        enc_kid: enc_kid(&enc_key).unwrap(),
        enc_key,
    };
    seal_copy(
        &rig.book.provider,
        &host_key_id(host_key),
        &rotation,
        &custodian,
        &[0x42; 32],
    )
    .unwrap()
}

/// `object` with another object's `ct` (not under the signature): its
/// `sealed_hash` names another sealed part.
fn with_ct_of(object: &CustodyObject, other: &CustodyObject) -> CustodyObject {
    let mut wire = object.to_json();
    wire["ct"] = other.to_json()["ct"].clone();
    CustodyObject::parse(&serde_json::to_vec(&wire).unwrap()).unwrap()
}

/// A floor above epoch 1 of host-a's generation 1.
fn floor_at_epoch_2() -> Floor {
    Floor {
        host_trust_gen: 1,
        epoch: 2,
        body_hash: Hash32([9; 32]),
    }
}

/// The design's order, "the first check that fails decides", pinned for
/// every adjacent pair of a read's checks 2 to 13 (and across the phases,
/// 13 then 14): each case is a signed object that fails both checks of its
/// pair, and must report the earlier one.
#[test]
fn a_read_reports_the_earlier_of_every_adjacent_pair() {
    let rig = Rig::load();
    let now = 1_793_264_500_000;
    let e1_future = rig.parsed("e1-future");
    let other_enc_kid = rig.parsed("other-enc-kid");
    let some_ct = rig.parsed("e2-dev-mac");
    // (pair, object, head, reader, floor, the earlier check's code)
    type Case<'a> = (&'a str, CustodyObject, u64, &'a str, Option<Floor>, &'a str);
    let cases: Vec<Case> = vec![
        (
            "2/3: another account, signed beyond the reader's head",
            copy_of(
                &rig,
                "e2-dev-mac",
                |r| r.account_id = "acct-test-2".into(),
                "dev-mac",
                "dev-mac",
                "host-a",
            ),
            6,
            "dev-mac",
            None,
            "binding",
        ),
        (
            "3/4: host-b signed at 12, read at 11 where host-b isn't current",
            rig.parsed("hostb-e1-dev-phone"),
            11,
            "dev-phone",
            None,
            "list_behind",
        ),
        (
            "4/5: host-a removed at 10 (the generation needs the host)",
            rig.parsed("g2e1-dev-mac"),
            10,
            "dev-mac",
            None,
            "host_not_current",
        ),
        (
            "5/6: generation 1 at 9, signed by generation 1's key",
            rig.parsed("e3-dev-mac"),
            9,
            "dev-mac",
            None,
            "host_trust_gen_not_current",
        ),
        (
            "6/7: host-evil's signature, a forked head",
            copy_of(
                &rig,
                "e1-dev-mac",
                |r| r.signed_at_head.hash = Hash32([0xab; 32]),
                "dev-mac",
                "dev-mac",
                "host-evil",
            ),
            6,
            "dev-mac",
            None,
            "bad_signature",
        ),
        (
            "7/8: a forked head, read by another custodian",
            rig.parsed("head-other-hash"),
            6,
            "dev-phone",
            None,
            "head_mismatch",
        ),
        (
            "8/9: dev-mac's copy read by dev-phone, demoted at 8",
            rig.parsed("e3-dev-mac"),
            8,
            "dev-phone",
            None,
            "not_for_this_device",
        ),
        (
            "9/10: to dev-desk (an Ed25519 manager) sealed to dev-mac's key",
            copy_of(&rig, "e2-dev-mac", |_| {}, "dev-desk", "dev-mac", "host-a"),
            7,
            "dev-desk",
            None,
            "not_a_custodian",
        ),
        (
            "10/11: to dev-phone sealed to dev-mac's key, another ct",
            with_ct_of(&other_enc_kid, &some_ct),
            6,
            "dev-phone",
            None,
            "not_for_this_key",
        ),
        (
            "11/12: dated 5 min 1 ms ahead, another ct",
            with_ct_of(&e1_future, &some_ct),
            6,
            "dev-mac",
            None,
            "bad_sealed",
        ),
        (
            "12/13: dated 5 min 1 ms ahead, below the floor",
            e1_future.clone(),
            6,
            "dev-mac",
            Some(floor_at_epoch_2()),
            "created_in_future",
        ),
        (
            "13/14: below the floor, sealed with an AAD",
            rig.parsed("tampered-aad"),
            6,
            "dev-mac",
            Some(floor_at_epoch_2()),
            "stale",
        ),
    ];
    for (pair, object, head, reader, floor, earlier) in cases {
        let got = read_copy(
            &object.to_bytes(),
            &rig.lists[&head],
            reader,
            floor.as_ref(),
            now,
            &rig.book.provider,
            &KeyId::new(format!("{reader}/enc")),
        );
        assert_eq!(outcome_of(&got), earlier, "{pair}: {got:?}");
    }
}

/// The bridge's own order, pinned the same way: a read's checks first, then
/// the handing manager's device, the handing manager and the receiver as
/// custodians, the handing manager's `enc_key` (R1), the seal, the clock,
/// the floor and the handed key.
#[test]
fn a_bridge_reports_the_earlier_of_every_adjacent_pair() {
    let rig = Rig::load();
    let now = 1_793_264_500_000;
    let e1_future = rig.parsed("e1-future");
    let some_ct = rig.parsed("e2-dev-phone");
    let mac_to_phone_key = copy_of(&rig, "e2-dev-mac", |_| {}, "dev-mac", "dev-phone", "host-a");
    // (pair, object, head, handing, receiver, floor, key, code, the device the reason names)
    type Case<'a> = (
        &'a str,
        CustodyObject,
        u64,
        &'a str,
        &'a str,
        Option<Floor>,
        [u8; 32],
        &'a str,
        &'a str,
    );
    let cases: Vec<Case> = vec![
        (
            "7/8: a forked head, handed by another manager",
            rig.parsed("head-other-hash"),
            6,
            "dev-phone",
            "dev-mac",
            None,
            [0xee; 32],
            "head_mismatch",
            "",
        ),
        (
            "8/9: dev-mac's copy handed by dev-phone, demoted at 8",
            rig.parsed("e3-dev-mac"),
            8,
            "dev-phone",
            "dev-mac",
            None,
            [0xf3; 32],
            "not_for_this_device",
            "",
        ),
        (
            "9/9: the handing manager first, then the receiver",
            rig.parsed("e2-dev-phone"),
            8,
            "dev-phone",
            "dev-desk",
            None,
            [0xf2; 32],
            "not_a_custodian",
            "dev-phone",
        ),
        (
            "9/10: the receiver before the handing manager's key",
            mac_to_phone_key.clone(),
            7,
            "dev-mac",
            "dev-desk",
            None,
            [0x42; 32],
            "not_a_custodian",
            "dev-desk",
        ),
        (
            "10/11: not sealed to the handing manager's key, another ct",
            with_ct_of(&mac_to_phone_key, &some_ct),
            7,
            "dev-mac",
            "dev-phone",
            None,
            [0x42; 32],
            "not_for_this_key",
            "",
        ),
        (
            "11/12: dated ahead, another ct",
            with_ct_of(&e1_future, &some_ct),
            6,
            "dev-mac",
            "dev-phone",
            None,
            [0xee; 32],
            "bad_sealed",
            "",
        ),
        (
            "12/13: dated ahead, below the receiver's floor",
            e1_future.clone(),
            6,
            "dev-mac",
            "dev-phone",
            Some(floor_at_epoch_2()),
            [0xee; 32],
            "created_in_future",
            "",
        ),
        (
            "13/15: below the floor, another key",
            rig.parsed("e1-dev-mac"),
            6,
            "dev-mac",
            "dev-phone",
            Some(floor_at_epoch_2()),
            [0; 32],
            "stale",
            "",
        ),
    ];
    for (pair, object, head, handing, receiver, floor, key, earlier, names) in cases {
        let got = check_bridge(
            &object,
            &rig.lists[&head],
            handing,
            receiver,
            floor.as_ref(),
            now,
            &key,
        );
        let refusal = got.expect_err(pair);
        assert_eq!(refusal.code(), earlier, "{pair}: {refusal}");
        assert!(refusal.reason.starts_with(names), "{pair}: {refusal}");
    }
}

/// `seal_rotation`: one copy per custodian at the host's committed head,
/// each one its custodian reads; nothing for a rotation that isn't the
/// list's (another head, account or genesis, a host not current at the
/// rotation's generation).
#[test]
fn a_rotation_is_sealed_to_the_custodians_of_its_list() {
    let rig = Rig::load();
    let list = &rig.lists[&7];
    let rotation = rotation_e2(&rig);
    let key = [0x42; 32];
    let copies = atem_client::custody::seal_rotation(list, &rotation, &key).unwrap();
    let to: Vec<&str> = copies
        .iter()
        .map(|c| c.body().custodian.device_id.as_str())
        .collect();
    assert_eq!(to, ["dev-mac", "dev-phone"], "dev-desk (Ed25519) gets none");
    for copy in &copies {
        let device = &copy.body().custodian.device_id;
        let object = copy
            .sign(&rig.book.provider, &host_key_id("host-a"))
            .unwrap();
        let opened = read_copy(
            &object.to_bytes(),
            list,
            device,
            None,
            1_793_264_500_000,
            &rig.book.provider,
            &KeyId::new(format!("{device}/enc")),
        )
        .unwrap();
        assert_eq!(*opened.storage_key, key);
    }
    // At head 8 dev-phone is demoted: one copy, to dev-mac.
    let at_8 = Rotation {
        signed_at_head: rig.lists[&8].head(),
        ..rotation.clone()
    };
    assert_eq!(
        atem_client::custody::seal_rotation(&rig.lists[&8], &at_8, &key)
            .unwrap()
            .len(),
        1
    );
    let refused = |list: &Membership, r: Rotation| {
        atem_client::custody::seal_rotation(list, &r, &key).is_err()
    };
    assert!(refused(&rig.lists[&8], rotation.clone()), "another head");
    assert!(refused(
        list,
        Rotation {
            account_id: "acct-test-2".into(),
            ..rotation.clone()
        }
    ));
    assert!(refused(
        list,
        Rotation {
            genesis_hash: Hash32([1; 32]),
            ..rotation.clone()
        }
    ));
    assert!(refused(
        list,
        Rotation {
            host_trust_gen: 2,
            ..rotation.clone()
        }
    ));
    assert!(refused(
        list,
        Rotation {
            host_id: "host-b".into(),
            ..rotation.clone()
        }
    ));
    // host-a removed at 10: no copy at all.
    let at_10 = Rotation {
        signed_at_head: rig.lists[&10].head(),
        ..rotation.clone()
    };
    assert!(refused(&rig.lists[&10], at_10));
}

/// `seal_rotation` fails closed: on a frozen list (a fork) it seals nothing
/// until the list is reconciled, and with no custodian at the head it
/// seals nothing rather than an empty rotation whose `.next` nobody holds.
#[test]
fn a_rotation_is_never_sealed_on_a_frozen_list_or_to_nobody() {
    let rig = Rig::load();
    let key = [0x42; 32];
    let rotation = rotation_e2(&rig);
    let list = &rig.lists[&7];
    assert!(atem_client::custody::seal_rotation(list, &rotation, &key).is_ok());

    // A sibling of C7 (another entry at seq 7, signed by dev-mac) carried
    // to the list at 7: a fork, the list frozen at its committed head.
    let sibling = {
        let body = rig.lists[&6].draft(
            "dev-mac",
            LIST_NOW,
            &Action::SetRoles {
                device_id: "dev-phone".into(),
                change: atem_client::membership::RolesChange::Native(
                    [Role::Control, Role::View].into_iter().collect(),
                ),
            },
        );
        SignedObject::sign(&rig.book.provider, &KeyId::new("dev-mac/auth"), body).unwrap()
    };
    let frozen = list.evaluate_objects(&[sibling], &host_now(LIST_NOW)).next;
    assert!(frozen.frozen().is_some());
    assert_eq!(frozen.head(), list.head(), "frozen at its committed head");
    let refused = atem_client::custody::seal_rotation(&frozen, &rotation, &key).unwrap_err();
    assert!(refused.to_string().contains("frozen"), "{refused}");

    // A list whose only manager is Ed25519 (dev-desk), with host-a paired:
    // no custodian at its head.
    let provider = &rig.book.provider;
    let desk = Member {
        device_id: "dev-desk".into(),
        auth_key: rig.book.public("dev-desk/auth"),
        kind: MemberKind::Native {
            enc_key: rig.enc_pub("dev-desk"),
            roles: [Role::Control, Role::Manage, Role::View]
                .into_iter()
                .collect(),
        },
    };
    let genesis = atem_client::membership::sign_entry(
        provider,
        &KeyId::new("dev-desk/auth"),
        atem_client::membership::draft_on(
            "acct-test-1",
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            "dev-desk",
            LIST_NOW,
            &Action::Genesis {
                member: desk,
                recovery_key: rig.book.public("recovery/sign"),
            },
        ),
    )
    .unwrap();
    let mut no_custodian =
        Membership::from_genesis("acct-test-1", &genesis.hash(), genesis).unwrap();
    let add_host = atem_client::membership::sign_entry(
        provider,
        &KeyId::new("dev-desk/auth"),
        no_custodian.draft(
            "dev-desk",
            LIST_NOW + 1,
            &Action::AddHost {
                host: atem_client::membership::HostRecord {
                    host_id: "host-a".into(),
                    host_trust_gen: 1,
                    host_key: rig.book.public("host-a/host_key"),
                    machine: None,
                },
            },
        ),
    )
    .unwrap();
    let eval = no_custodian.evaluate_objects(&[add_host.object().clone()], &host_now(LIST_NOW));
    assert_eq!(eval.stop, None);
    no_custodian = eval.next;
    assert!(custodians(&no_custodian).is_empty());
    let at_its_head = Rotation {
        genesis_hash: no_custodian.genesis_hash(),
        signed_at_head: no_custodian.head(),
        ..rotation
    };
    let refused =
        atem_client::custody::seal_rotation(&no_custodian, &at_its_head, &key).unwrap_err();
    assert!(refused.to_string().contains("no custodian"), "{refused}");
}

// ------------------------------------------------------------ the Station

/// The Station's custody store: the core's reference store
/// (`custody::reference`), each put one atomic step (the deletions at its
/// head, `put_check` on the slot, the write).
type Slots = ReferenceStore;

fn put_into(slots: &mut Slots, list: &Membership, link_host: &str, object: &[u8]) -> PutAnswer {
    let answer = slots.put(object, link_host, list);
    if answer.outcome == Outcome::Stored {
        let slot = answer.slot.clone().expect("a stored put names its slot");
        assert_eq!(slots.get(&slot), Some(object), "the object stored verbatim");
    }
    answer
}

/// A step's `stored` (an object's name, or `null`: test notation for an
/// answer without `stored`, ruling O21) against the answer's.
fn assert_stored(rig: &Rig, expect: &Value, answer: &PutAnswer, what: &str) {
    match expect {
        Value::Null => assert_eq!(answer.stored, None, "{what}: no stored"),
        name => assert_eq!(
            answer.stored.as_deref(),
            Some(rig.bytes(s(name)).as_slice()),
            "{what}: stored {name}"
        ),
    }
}

/// Every Station sequence: each put's outcome and the object its slot then
/// holds, the deletions at each step's head included.
#[test]
fn every_station_sequence_gives_each_outcome_and_slot() {
    let rig = Rig::load();
    let sequences = rig.v["station"].as_array().unwrap();
    let mut puts = 0;
    let mut outcomes = std::collections::BTreeSet::new();
    for sequence in sequences {
        let mut slots = Slots::default();
        for (i, step) in sequence["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{} step {i}: {}", s(&sequence["name"]), s(&step["put"]));
            let answer = put_into(
                &mut slots,
                rig.list(&step["head"]),
                s(&step["link_host"]),
                &rig.bytes(s(&step["put"])),
            );
            let expect = &step["expect"];
            assert_eq!(
                answer.outcome.as_str(),
                s(&expect["outcome"]),
                "{what}: {answer:?}"
            );
            assert_stored(&rig, &expect["stored"], &answer, &what);
            outcomes.insert(answer.outcome.as_str());
            puts += 1;
        }
    }
    assert_eq!(sequences.len(), 8);
    assert_eq!(puts, 38);
    for outcome in [
        "stored",
        "unchanged",
        "custody_conflict",
        "custody_superseded",
        "malformed",
        "not_this_host",
        "binding",
        "head_unknown",
        "host_not_current",
        "host_trust_gen_not_current",
        "bad_signature",
        "head_mismatch",
        "not_a_custodian",
        "not_for_this_key",
        "bad_sealed",
    ] {
        assert!(outcomes.contains(outcome), "no step answers {outcome}");
    }
}

/// `station_keeps`: which stored copies the Station keeps at heads 6 to 13
/// (a custodian that stopped being one, a host removed, a newer `add_host`).
#[test]
fn the_station_keeps_a_copy_only_while_it_counts() {
    let rig = Rig::load();
    let cases = rig.v["station_keeps"].as_array().unwrap();
    for case in cases {
        let copy = rig.bytes(s(&case["copy"]));
        let slot = slot_of(&copy).unwrap();
        for (head, kept) in case["kept_at"].as_object().unwrap() {
            let list = &rig.lists[&head.parse::<u64>().unwrap()];
            assert_eq!(
                keeps(&slot, &copy, list),
                kept.as_bool().unwrap(),
                "{} at head {head}",
                s(&case["copy"])
            );
        }
    }
    assert_eq!(cases.len(), 5);
}

/// A copy that doesn't read as its slot's (bytes that aren't a custody
/// object, or another slot's copy) is judged by its slot, which the Station
/// holds without reading the bytes: deleted once the slot's custodian
/// stopped being one or the slot's host was removed, as a readable copy is;
/// kept (and logged) only on a live slot, whose host's next put replaces it.
#[test]
fn an_unreadable_copy_is_judged_by_its_slot() {
    let rig = Rig::load();
    let slot = |host_id: &str, device_id: &str| Slot {
        host_id: host_id.into(),
        device_id: device_id.into(),
    };
    let (mac, phone) = (slot("host-a", "dev-mac"), slot("host-a", "dev-phone"));
    for bytes in [
        b"{}".to_vec(),
        b"not json".to_vec(),
        rig.bytes("unknown-field"),
        rig.bytes("e1-dev-phone"),
    ] {
        let what = String::from_utf8_lossy(&bytes[..bytes.len().min(16)]).into_owned();
        for head in 6..=9 {
            assert!(
                keeps(&mac, &bytes, &rig.lists[&head]),
                "{what}: live at {head}"
            );
        }
        for head in 10..=13 {
            assert!(
                !keeps(&mac, &bytes, &rig.lists[&head]),
                "{what}: host-a removed, at {head}"
            );
        }
        assert!(
            keeps(&phone, &bytes, &rig.lists[&7]),
            "{what}: dev-phone at 7"
        );
        assert!(
            !keeps(&phone, &bytes, &rig.lists[&8]),
            "{what}: dev-phone demoted at 8"
        );
        assert!(
            !keeps(&slot("host-a", "dev-desk"), &bytes, &rig.lists[&7]),
            "{what}: dev-desk, an Ed25519 manager"
        );
        assert!(
            !keeps(&slot("host-b", "dev-mac"), &bytes, &rig.lists[&11]),
            "{what}: host-b, not added yet"
        );
    }
    // A readable copy of its slot is judged by its generation too.
    let e3 = rig.bytes("e3-dev-mac");
    assert!(keeps(&mac, &e3, &rig.lists[&8]));
    assert!(!keeps(&mac, &e3, &rig.lists[&9]), "a newer add_host");
}

/// The design's order for a put, "in this order", pinned for every
/// adjacent pair: each object fails both checks of its pair, on an empty
/// slot, and must be refused with the earlier one; the order's own outcomes
/// come after every refusal.
#[test]
fn a_put_reports_the_earlier_of_every_adjacent_pair() {
    let rig = Rig::load();
    let some_ct = rig.parsed("e2-dev-mac");
    let other_enc_kid = rig.parsed("other-enc-kid");
    // (pair, object bytes, head, link host, slot, the earlier check's code)
    type Case<'a> = (&'a str, Vec<u8>, u64, &'a str, Option<Vec<u8>>, &'a str);
    let cases: Vec<Case> = vec![
        (
            "1/2: malformed, on host-b's link",
            rig.bytes("unknown-field"),
            6,
            "host-b",
            None,
            "malformed",
        ),
        (
            "2/3: host-a's copy of another account, on host-b's link",
            rig.bytes("other-account"),
            6,
            "host-b",
            None,
            "not_this_host",
        ),
        (
            "3 (2/3 of a read): another account, signed beyond the Station's head",
            copy_of(
                &rig,
                "e2-dev-mac",
                |r| r.account_id = "acct-test-2".into(),
                "dev-mac",
                "dev-mac",
                "host-a",
            )
            .to_bytes(),
            6,
            "host-a",
            None,
            "binding",
        ),
        (
            "3 (3/4 of a read): host-b signed at 12, put at 11 where host-b isn't current",
            rig.bytes("hostb-e1-dev-phone"),
            11,
            "host-b",
            None,
            "head_unknown",
        ),
        (
            "3 (4/5): host-a removed at 10",
            rig.bytes("g2e1-dev-mac"),
            10,
            "host-a",
            None,
            "host_not_current",
        ),
        (
            "3 (5/6): generation 1 at 9",
            rig.bytes("e3-dev-mac"),
            9,
            "host-a",
            None,
            "host_trust_gen_not_current",
        ),
        (
            "3 (6/7): host-evil's signature, a forked head",
            copy_of(
                &rig,
                "e1-dev-mac",
                |r| r.signed_at_head.hash = Hash32([0xab; 32]),
                "dev-mac",
                "dev-mac",
                "host-evil",
            )
            .to_bytes(),
            6,
            "host-a",
            None,
            "bad_signature",
        ),
        (
            "3/4: a forked head, to dev-phone after its demotion",
            copy_of(
                &rig,
                "e2-dev-mac",
                |r| {
                    r.signed_at_head = Head {
                        seq: 8,
                        hash: Hash32([0xab; 32]),
                    }
                },
                "dev-phone",
                "dev-phone",
                "host-a",
            )
            .to_bytes(),
            8,
            "host-a",
            None,
            "head_mismatch",
        ),
        (
            "4: to dev-desk (Ed25519) sealed to dev-mac's key",
            copy_of(&rig, "e2-dev-mac", |_| {}, "dev-desk", "dev-mac", "host-a").to_bytes(),
            7,
            "host-a",
            None,
            "not_a_custodian",
        ),
        (
            "4/5: to dev-phone sealed to dev-mac's key, another ct",
            with_ct_of(&other_enc_kid, &some_ct).to_bytes(),
            6,
            "host-a",
            None,
            "not_for_this_key",
        ),
        (
            "5/6: another ct, below the slot's copy",
            with_ct_of(&rig.parsed("e1-dev-mac"), &some_ct).to_bytes(),
            7,
            "host-a",
            Some(rig.bytes("e2-dev-mac")),
            "bad_sealed",
        ),
    ];
    for (pair, object, head, link_host, slot, earlier) in cases {
        let answer = put_check(&object, link_host, &rig.lists[&head], slot.as_deref());
        assert_eq!(answer.outcome.as_str(), earlier, "{pair}: {answer:?}");
    }
}

/// The order compares a copy's content (its `jcs(body)`, `sig`, `enc` and
/// `ct`), never its text, and answers with the slot's bytes verbatim; a
/// refusal answers with the slot too, but a put that names no slot of the
/// link's host (`malformed`, `not_this_host`) answers none (Atem's
/// reading); a slot that doesn't read as a copy of the put's slot counts as
/// empty; no bound applies to the epoch.
#[test]
fn the_order_and_the_slot() {
    let rig = Rig::load();
    let at = |head: u64| &rig.lists[&head];
    let e1 = rig.bytes("e1-dev-mac");
    // The same copy written again with other white space and key order.
    let pretty = serde_json::to_vec_pretty(&rig.objects["e1-dev-mac"]["object"]).unwrap();
    assert_ne!(pretty, e1);
    let answer = put_check(&pretty, "host-a", at(6), Some(&e1));
    assert_eq!(answer.outcome, Outcome::Unchanged);
    assert!(!answer.slot_unreadable);
    assert_eq!(
        answer.stored.as_deref(),
        Some(e1.as_slice()),
        "the slot's bytes"
    );
    assert_eq!(
        answer.slot,
        Some(Slot {
            host_id: "host-a".into(),
            device_id: "dev-mac".into()
        })
    );
    // Stored over an empty slot: the put's own bytes, verbatim.
    let answer = put_check(&pretty, "host-a", at(6), None);
    assert_eq!(answer.outcome, Outcome::Stored);
    assert_eq!(answer.stored.as_deref(), Some(pretty.as_slice()));

    // A refusal answers with what the slot holds.
    let answer = put_check(&rig.bytes("e2-dev-mac"), "host-a", at(6), Some(&e1));
    assert_eq!(answer.outcome.as_str(), "head_unknown");
    assert_eq!(answer.stored.as_deref(), Some(e1.as_slice()));
    assert!(answer.slot.is_some());
    // A put for another host, or one that doesn't read, names no slot of
    // the link's host: no stored, whatever the Station looked up.
    let answer = put_check(&e1, "host-b", at(6), Some(&e1));
    assert_eq!(answer.outcome.as_str(), "not_this_host");
    assert_eq!((answer.slot, answer.stored), (None, None));
    let answer = put_check(&rig.bytes("unknown-field"), "host-a", at(6), Some(&e1));
    assert_eq!(answer.outcome.as_str(), "malformed");
    assert_eq!((answer.slot, answer.stored), (None, None));

    // A slot that doesn't read, or that holds another slot's copy, counts
    // as empty: the put is stored over it.
    for slot in [
        b"not json".to_vec(),
        b"{}".to_vec(),
        rig.bytes("e1-dev-phone"),
    ] {
        let answer = put_check(&e1, "host-a", at(6), Some(&slot));
        assert_eq!(answer.outcome, Outcome::Stored, "{slot:?}");
        assert_eq!(answer.stored.as_deref(), Some(e1.as_slice()));
        assert!(answer.slot_unreadable, "said, for the Station to log");
    }
    // Same order, other bytes: conflict; lower: superseded; higher: stored.
    let resealed = rig.bytes("e2-dev-mac-again");
    let e2 = rig.bytes("e2-dev-mac");
    assert_eq!(
        put_check(&resealed, "host-a", at(7), Some(&e2)).outcome,
        Outcome::CustodyConflict
    );
    assert_eq!(
        put_check(&e1, "host-a", at(7), Some(&e2)).outcome,
        Outcome::CustodySuperseded
    );
    assert_eq!(
        put_check(&e2, "host-a", at(7), Some(&e1)).outcome,
        Outcome::Stored
    );
    // No bound on the epoch: the host's own copy at 2^53 − 1 is stored.
    let max = rig.bytes("own-max-dev-mac");
    assert_eq!(rig.parsed("own-max-dev-mac").order().epoch, (1 << 53) - 1);
    let answer = put_check(&max, "host-a", at(8), Some(&rig.bytes("e3-dev-mac")));
    assert_eq!(answer.outcome, Outcome::Stored);
}

/// Every outcome's code reads back, and only the put's codes are outcomes.
#[test]
fn every_outcome_reads_back() {
    assert_eq!(Outcome::ALL.len(), 15);
    for outcome in Outcome::ALL {
        assert_eq!(Outcome::of_str(outcome.as_str()), Some(outcome));
    }
    for other in [
        "stale",
        "list_behind",
        "conflict",
        "open_failed",
        "unavailable",
        "Stored",
        "",
    ] {
        assert_eq!(Outcome::of_str(other), None, "{other}");
    }
    assert!(Outcome::Stored.carries_stored());
    assert!(Outcome::CustodySuperseded.carries_stored());
    assert!(!Outcome::Refused(Code::BadSealed).carries_stored());
    assert!(Outcome::Refused(Code::NotThisHost).names_no_slot());
    assert!(Outcome::Refused(Code::Malformed).names_no_slot());
    assert!(!Outcome::Refused(Code::HeadUnknown).names_no_slot());
}

// -------------------------------------------------- the host's answers

/// A host answer's `write_log` and `held_keys`.
fn host_log(rig: &Rig, case: &Value) -> (WriteLog, HeldKeys) {
    let mut log = WriteLog::default();
    for w in case["write_log"].as_array().unwrap() {
        let written = Written {
            host_trust_gen: w["host_trust_gen"].as_u64().unwrap(),
            epoch: w["epoch"].as_u64().unwrap(),
            storage_kid: s(&w["storage_kid"]).to_owned(),
            sealed_hash: Hash32::from_hex(s(&w["sealed_hash"])).unwrap(),
        };
        // Each entry is its object's.
        assert_eq!(Written::of(rig.parsed(s(&w["object"])).body()), written);
        log.write(written);
    }
    let mut held = HeldKeys::default();
    for (kid, key) in case["held_keys"].as_object().unwrap() {
        held.hold(kid, &unhex32(s(key)));
    }
    (log, held)
}

/// The host answers whose answer no honest Station gives (a Station's
/// forgery, the generator's `answer=`): read as given, never replayed.
const STATION_LIES: [&str; 5] = [
    "unverified-answer",
    "other-custodian",
    "refusal-with-a-forgery",
    "below-the-put",
    "another-generations-put",
];

/// The readings of a Station's answer: each action, its epoch and
/// why; each answer replayed through the core's Station (but the one whose
/// answer is a Station's forgery).
#[test]
fn every_host_answer_gives_its_action() {
    let rig = Rig::load();
    let cases = rig.v["host_answers"].as_array().unwrap();
    let mut actions = std::collections::BTreeSet::new();
    for case in cases {
        let name = s(&case["name"]);
        let list = rig.list(&case["head"]);
        let put = rig.parsed(s(&case["put"]));
        let (log, held) = host_log(&rig, case);
        let outcome = Outcome::of_str(s(&case["answer"]["outcome"])).unwrap();
        let stored = match &case["answer"]["stored"] {
            Value::Null => None,
            name => Some(rig.bytes(s(name))),
        };
        if !STATION_LIES.contains(&name) {
            let mut slots = Slots::default();
            for before in case["station_before"].as_array().unwrap() {
                let answer = put_into(&mut slots, list, "host-a", &rig.bytes(s(before)));
                assert_eq!(answer.outcome, Outcome::Stored, "{name}: before");
            }
            let answer = put_into(&mut slots, list, "host-a", &put.to_bytes());
            assert_eq!(
                (answer.outcome, answer.stored.clone()),
                (outcome, stored.clone()),
                "{name}: the core's Station answers so"
            );
        }
        let action = read_answer(
            outcome,
            stored.as_deref(),
            &PutRef::of(&put),
            &log,
            &held,
            list,
        );
        let expect = &case["expect"];
        assert_eq!(action.code(), s(&expect["action"]), "{name}: {action:?}");
        if let Some(epoch) = expect.get("epoch") {
            assert_eq!(
                action,
                AnswerAction::NextEpoch(epoch.as_u64().unwrap()),
                "{name}"
            );
        }
        if let Some(why) = expect.get("why") {
            assert_eq!(action.why(), s(why), "{name}");
        }
        actions.insert(action.code());
    }
    assert_eq!(cases.len(), 13);
    assert_eq!(
        actions,
        ["alarm", "done", "next_epoch", "retry"]
            .into_iter()
            .collect()
    );
}

/// A write log of `names` (the file's objects) and the keys held.
fn log_of(rig: &Rig, names: &[&str]) -> WriteLog {
    let mut log = WriteLog::default();
    for name in names {
        log.write(Written::of(rig.parsed(name).body()));
    }
    log
}

/// An answer moves nothing unless it carries a copy the host checks: a
/// refusal (whatever it carries), no `stored`, one that doesn't read or
/// verify at the host's committed head, another host's copy, or (Atem's
/// reading) this rotation's copy for another custodian than the put's.
#[test]
fn an_answer_moves_nothing_unless_its_copy_is_checked() {
    let rig = Rig::load();
    let put = PutRef::of(&rig.parsed("e2-dev-mac"));
    let log = log_of(&rig, &["e1-dev-mac", "e2-dev-mac", "e2-dev-phone"]);
    let mut held = HeldKeys::default();
    held.hold("5c6d7e8f", &[0xf2; 32]);
    let read = |outcome: Outcome, stored: Option<&[u8]>, head: u64| {
        read_answer(outcome, stored, &put, &log, &held, &rig.lists[&head])
    };
    let e3 = rig.bytes("e3-dev-mac");
    let e2 = rig.bytes("e2-dev-mac");

    // A refusal moves nothing, even with an own copy above the rotation
    // beside it (the slot's): the generator's rule.
    let refused = Outcome::Refused(Code::HeadUnknown);
    assert_eq!(
        read(refused, Some(&e3), 8),
        AnswerAction::Retry(Retry::Refused(refused))
    );
    // A code that isn't a put's outcome is no answer either.
    let stale = Outcome::Refused(Code::Stale);
    assert_eq!(read(stale, Some(&e2), 7).code(), "retry");
    // An order outcome without its object, or with one that doesn't read.
    for stored in [None, Some(&b"{}"[..]), Some(&b"not json"[..])] {
        let action = read(Outcome::Unchanged, stored, 7);
        assert!(
            matches!(action, AnswerAction::Retry(Retry::Unverified(_))),
            "{action:?}"
        );
        assert_eq!(
            action.why(),
            "the answer's object doesn't verify: nothing moves"
        );
    }
    // Signed beyond the host's committed head: unverified, not an alarm.
    let action = read(Outcome::CustodySuperseded, Some(&e3), 7);
    let AnswerAction::Retry(Retry::Unverified(why)) = action else {
        panic!("{action:?}")
    };
    assert_eq!(why.code, Code::ListBehind);
    // Another host's copy, validly signed, answering host-b's put.
    let hostb = PutRef::of(&rig.parsed("hostb-e1-dev-mac"));
    let action = read_answer(
        Outcome::Stored,
        Some(&rig.bytes("e1-dev-mac")),
        &hostb,
        &log,
        &held,
        &rig.lists[&8],
    );
    let AnswerAction::Retry(Retry::Unverified(why)) = action else {
        panic!("{action:?}")
    };
    assert_eq!(why.code, Code::NotThisHost);

    // This rotation's own copy, but dev-phone's: no answer about dev-mac's
    // slot. Answering dev-phone's own put, it is done.
    assert_eq!(
        read(Outcome::Unchanged, Some(&rig.bytes("e2-dev-phone")), 7),
        AnswerAction::Retry(Retry::OtherCustodian)
    );
    assert_eq!(
        read_answer(
            Outcome::Unchanged,
            Some(&rig.bytes("e2-dev-phone")),
            &PutRef::of(&rig.parsed("e2-dev-phone")),
            &log,
            &held,
            &rig.lists[&7],
        ),
        AnswerAction::Done
    );
    assert_eq!(read(Outcome::Stored, Some(&e2), 7), AnswerAction::Done);
}

/// Its own by `key_check` alone (the log lost it), or by the log alone (no
/// key held): the next epoch; neither: the alarm, a held kid making it a
/// forgery.
#[test]
fn an_own_copy_moves_the_epoch_and_a_foreign_one_raises_the_alarm() {
    let rig = Rig::load();
    let list = &rig.lists[&8];
    let put = PutRef::of(&rig.parsed("e2-dev-mac"));
    let e3 = rig.bytes("e3-dev-mac");
    // Logged, no key held.
    let log = log_of(&rig, &["e1-dev-mac", "e2-dev-mac", "e3-dev-mac"]);
    let none = HeldKeys::default();
    assert_eq!(
        read_answer(
            Outcome::CustodySuperseded,
            Some(&e3),
            &put,
            &log,
            &none,
            list
        ),
        AnswerAction::NextEpoch(4)
    );
    // Not logged, its key held: own by key_check.
    let log = log_of(&rig, &["e1-dev-mac", "e2-dev-mac"]);
    let mut held = HeldKeys::default();
    held.hold("6d7e8f90", &[0xf3; 32]);
    assert_eq!(
        read_answer(
            Outcome::CustodySuperseded,
            Some(&e3),
            &put,
            &log,
            &held,
            list
        ),
        AnswerAction::NextEpoch(4)
    );
    // Another kid of its own at the rotation's epoch (a `custody_conflict`):
    // logged, but not this rotation: the next epoch.
    let put_e2 = PutRef::of(&rig.parsed("e2-dev-mac"));
    let both = log_of(&rig, &["e1-dev-mac", "e2-dev-mac", "restored-e2-dev-mac"]);
    assert_eq!(rig.parsed("restored-e2-dev-mac").order(), put_e2.order);
    assert_eq!(
        read_answer(
            Outcome::CustodyConflict,
            Some(&rig.bytes("restored-e2-dev-mac")),
            &put_e2,
            &both,
            &none,
            list,
        ),
        AnswerAction::NextEpoch(3)
    );
    // Neither: never written; its kid held under another key: a forgery.
    assert_eq!(
        read_answer(
            Outcome::CustodySuperseded,
            Some(&e3),
            &put,
            &log,
            &none,
            list
        ),
        AnswerAction::Alarm(Alarm::NeverWritten)
    );
    let mut wrong = HeldKeys::default();
    wrong.hold("6d7e8f90", &[0xf4; 32]);
    assert_eq!(
        read_answer(
            Outcome::CustodySuperseded,
            Some(&e3),
            &put,
            &log,
            &wrong,
            list
        ),
        AnswerAction::Alarm(Alarm::ForgedKeyCheck)
    );
}

/// The write log: logged once, its highest order kept through pruning and
/// never lowered, the next epoch one past it and none past 2^53 − 1.
#[test]
fn the_write_log_keeps_its_highest_order() {
    let rig = Rig::load();
    let mut log = log_of(&rig, &["e1-dev-mac", "e2-dev-mac", "e3-dev-mac"]);
    log.write(Written::of(rig.parsed("e3-dev-mac").body()));
    assert_eq!(log.entries().len(), 3, "a copy logged once");
    assert_eq!(log.highest_epoch(1), 3);
    assert_eq!(log.highest_epoch(2), 0);
    // Pruned to the last complete rotation: its highest kept.
    log.retain(|w| w.epoch == 2);
    assert_eq!(log.entries().len(), 1);
    assert_eq!(log.highest_epoch(1), 3);
    assert_eq!(log.next_epoch(1, None), Some(4));
    assert_eq!(log.next_epoch(1, Some(7)), Some(8));
    // Raised from what the host's state kept, never lowered.
    log.raise_highest(Order {
        host_trust_gen: 1,
        epoch: 2,
    });
    assert_eq!(log.highest_epoch(1), 3);
    log.raise_highest(Order {
        host_trust_gen: 1,
        epoch: 9,
    });
    assert_eq!(log.next_epoch(1, None), Some(10));
    // A newer generation starts again at 1.
    log.write(Written::of(rig.parsed("g2e1-dev-mac").body()));
    assert_eq!(log.next_epoch(2, None), Some(2));
    assert_eq!(
        log.highest_epoch(1),
        2,
        "the older generation's highest only from its entries"
    );
    // 2^53 − 1 is the last epoch.
    let max = (1u64 << 53) - 1;
    assert_eq!(log.next_epoch(2, Some(max - 1)), Some(max));
    assert_eq!(log.next_epoch(2, Some(max)), None);
    assert_eq!(log.next_epoch(2, Some(u64::MAX)), None);
}

/// The held keys: replaced by kid, and never shown.
#[test]
fn held_keys_never_show_a_key() {
    let mut held = HeldKeys::default();
    held.hold("5c6d7e8f", &[0xf2; 32]);
    held.hold("5c6d7e8f", &[0xf3; 32]);
    held.hold("6d7e8f90", &[0xf4; 32]);
    assert_eq!(held.kids().collect::<Vec<_>>(), ["5c6d7e8f", "6d7e8f90"]);
    assert!(held.holds("6d7e8f90") && !held.holds("4e5f6a7b"));
    let shown = format!("{held:?}");
    assert!(shown.contains("5c6d7e8f"), "{shown}");
    for byte in ["f2", "f3", "f4", "242", "243", "244"] {
        assert!(!shown.contains(byte), "{shown}");
    }
}

/// No honest Station answers a put with a copy below it (`stored` carries
/// the put itself, `unchanged` and `custody_conflict` a copy at its order,
/// `custody_superseded` a higher one): such an answer moves nothing,
/// whatever the write log keeps. Pruned (plan ruling O1), the host's own
/// epoch-1 copy would read as never written (a false alarm); kept, it would
/// restart the rotation for nothing.
#[test]
fn a_copy_below_the_put_moves_nothing() {
    let rig = Rig::load();
    let list = &rig.lists[&8];
    let put = PutRef::of(&rig.parsed("honest-e4-dev-mac"));
    let e1 = rig.bytes("e1-dev-mac");
    let mut held = HeldKeys::default();
    held.hold("6d7e8f90", &[0xf3; 32]);
    held.hold("c3d4e5f6", &[0xf9; 32]);
    let pruned = log_of(&rig, &["e3-dev-mac", "honest-e4-dev-mac"]);
    let full = log_of(
        &rig,
        &[
            "e1-dev-mac",
            "e2-dev-mac",
            "e3-dev-mac",
            "honest-e4-dev-mac",
        ],
    );
    for outcome in [
        Outcome::Stored,
        Outcome::Unchanged,
        Outcome::CustodyConflict,
        Outcome::CustodySuperseded,
    ] {
        for (what, log) in [("pruned", &pruned), ("full", &full)] {
            let action = read_answer(outcome, Some(&e1), &put, log, &held, list);
            assert_eq!(
                action,
                AnswerAction::Retry(Retry::BelowThePut),
                "{outcome}, a {what} log"
            );
            assert_eq!(action.why(), "a copy below the put: no Station answers so");
        }
    }
    // At the put's order, the same answer is read as before.
    assert_eq!(
        read_answer(
            Outcome::Stored,
            Some(&rig.bytes("honest-e4-dev-mac")),
            &put,
            &pruned,
            &held,
            list
        ),
        AnswerAction::Done
    );
}

/// A copy the log holds (its generation, epoch, kid and `sealed_hash`) that
/// names a kid the host holds with another `key_check` is the design's
/// second alarm, not `done`: someone holding the host's key re-signed the
/// host's own sealed part under a key_check that opens nothing. The
/// Station can't tell: it stores it.
#[test]
fn a_logged_copy_under_another_key_check_is_the_second_alarm() {
    let rig = Rig::load();
    let list = &rig.lists[&8];
    let honest = rig.parsed("honest-e4-dev-mac");
    let mut body = honest.object().body().clone();
    body["key_check"] = json!(Hash32([0; 32]).to_hex());
    let forged = SignedObject::sign(&rig.book.provider, &host_key_id("host-a"), body)
        .unwrap()
        .with_sealed(atem_client::signed::SealedPart {
            enc: honest.enc().to_vec(),
            ct: honest.ct().to_vec(),
        });
    let forged = forged.to_json().to_string().into_bytes();
    let parsed = CustodyObject::parse(&forged).unwrap();
    assert_eq!(parsed.body().sealed_hash, honest.body().sealed_hash);
    let answer = put_check(&forged, "host-a", list, None);
    assert_eq!(answer.outcome, Outcome::Stored, "the Station stores it");
    let log = log_of(&rig, &["e3-dev-mac", "honest-e4-dev-mac"]);
    assert!(log.holds(parsed.body()), "it reads as logged");
    let mut held = HeldKeys::default();
    held.hold("c3d4e5f6", &[0xf9; 32]);
    let action = read_answer(
        Outcome::Stored,
        Some(&forged),
        &PutRef::of(&honest),
        &log,
        &held,
        list,
    );
    assert_eq!(action, AnswerAction::Alarm(Alarm::ForgedKeyCheck));
    // Without the key held, nothing tells it apart: done (the honest
    // reading; the host holds `.next` throughout a rotation).
    assert_eq!(
        read_answer(
            Outcome::Stored,
            Some(&forged),
            &PutRef::of(&honest),
            &log,
            &HeldKeys::default(),
            list,
        ),
        AnswerAction::Done
    );
}

/// An answer to an older generation's put, its copy of the newer one (the
/// host's own `add_host` moved meanwhile): no epoch is computed across
/// generations; nothing moves.
#[test]
fn an_answer_to_another_generations_put_moves_nothing() {
    let rig = Rig::load();
    let list = &rig.lists[&9];
    let put = PutRef::of(&rig.parsed("e3-dev-mac"));
    let log = log_of(&rig, &["e3-dev-mac", "g2e1-dev-mac"]);
    let mut held = HeldKeys::default();
    held.hold("6d7e8f90", &[0xf3; 32]);
    held.hold("7e8f90a1", &[0xf4; 32]);
    let action = read_answer(
        Outcome::Stored,
        Some(&rig.bytes("g2e1-dev-mac")),
        &put,
        &log,
        &held,
        list,
    );
    assert_eq!(action, AnswerAction::Retry(Retry::OtherGeneration));
}

/// Two puts for one slot, judged against the same slot and committed in
/// either order (two Station replicas): the reference store's
/// compare-and-swap judges the later commit again, so the slot never ends
/// below a copy it answered `stored`, and the host never reads `done` for a
/// copy the slot doesn't hold. Without the swap, the last write wins and the
/// slot goes back.
#[test]
fn two_puts_for_one_slot_never_leave_the_older() {
    let rig = Rig::load();
    let list = &rig.lists[&8];
    let (e1, e2, e3) = (
        rig.bytes("e1-dev-mac"),
        rig.bytes("e2-dev-mac"),
        rig.bytes("e3-dev-mac"),
    );
    let slot = slot_of(&e1).unwrap();
    let settle = |store: &mut ReferenceStore, judged, object: &[u8]| {
        let mut judged = judged;
        loop {
            match store.commit(judged, list) {
                Ok(answer) => return answer,
                Err(_) => judged = store.judge(object, "host-a", list),
            }
        }
    };
    for newer_first in [true, false] {
        let mut store = ReferenceStore::default();
        assert_eq!(store.put(&e1, "host-a", list).outcome, Outcome::Stored);
        let older = store.judge(&e2, "host-a", list);
        let newer = store.judge(&e3, "host-a", list);
        assert_eq!(older.answer().outcome, Outcome::Stored);
        assert_eq!(newer.answer().outcome, Outcome::Stored);
        let (older, newer) = if newer_first {
            let n = settle(&mut store, newer, &e3);
            (settle(&mut store, older, &e2), n)
        } else {
            let o = settle(&mut store, older, &e2);
            (o, settle(&mut store, newer, &e3))
        };
        assert_eq!(
            store.get(&slot),
            Some(e3.as_slice()),
            "newer first: {newer_first}"
        );
        assert_eq!(newer.outcome, Outcome::Stored);
        assert_eq!(
            older.outcome,
            if newer_first {
                Outcome::CustodySuperseded
            } else {
                Outcome::Stored
            }
        );
        // The host reads `done` for the newer put, whose copy the slot holds.
        let log = log_of(&rig, &["e1-dev-mac", "e2-dev-mac", "e3-dev-mac"]);
        let held = HeldKeys::default();
        let put3 = PutRef::of(&rig.parsed("e3-dev-mac"));
        assert_eq!(
            read_answer(
                newer.outcome,
                newer.stored.as_deref(),
                &put3,
                &log,
                &held,
                list
            ),
            AnswerAction::Done
        );
    }
    // Without the swap: both judged against e1, written blind, the newer
    // first: the slot ends at e2 though e3 was answered stored.
    let blind_newer = put_check(&e3, "host-a", list, Some(&e1));
    let blind_older = put_check(&e2, "host-a", list, Some(&e1));
    assert_eq!(
        (blind_newer.outcome, blind_older.outcome),
        (Outcome::Stored, Outcome::Stored)
    );
    let mut blind = BTreeMap::new();
    for answer in [blind_newer, blind_older] {
        blind.insert(answer.slot.unwrap(), answer.stored.unwrap());
    }
    assert_eq!(
        blind[&slot], e2,
        "the rollback the compare-and-swap prevents"
    );
}

/// A slot whose bytes don't read as a copy of it counts as empty (R7): a put
/// replaces it, and the answer and the reference store say so, for the
/// Station to log.
#[test]
fn an_unreadable_slot_is_replaced_and_counted() {
    let rig = Rig::load();
    let list = &rig.lists[&6];
    let e1 = rig.bytes("e1-dev-mac");
    let slot = slot_of(&e1).unwrap();
    let mut store = ReferenceStore::default();
    store.restore(slot.clone(), b"not a copy".to_vec());
    let answer = store.put(&e1, "host-a", list);
    assert_eq!(answer.outcome, Outcome::Stored);
    assert!(answer.slot_unreadable);
    assert_eq!(store.get(&slot), Some(e1.as_slice()));
    assert_eq!(store.unreadable_overwrites(), std::slice::from_ref(&slot));
    // Read again: a readable slot, nothing more counted.
    let again = store.put(&e1, "host-a", list);
    assert_eq!(again.outcome, Outcome::Unchanged);
    assert!(!again.slot_unreadable);
    assert_eq!(store.unreadable_overwrites().len(), 1);
    // The deletions at a head judge bytes that don't read by their slot:
    // kept on a live slot (dev-phone, a custodian at 7), deleted with the
    // slot's custodian (demoted at 8) or host (removed at 10).
    let other = Slot {
        host_id: "host-a".into(),
        device_id: "dev-phone".into(),
    };
    store.restore(other.clone(), b"{}".to_vec());
    assert_eq!(store.sync(&rig.lists[&7]), []);
    assert_eq!(store.get(&other), Some(&b"{}"[..]));
    assert_eq!(store.sync(&rig.lists[&8]), std::slice::from_ref(&other));
    assert_eq!(store.get(&other), None);
    store.restore(other.clone(), b"{}".to_vec());
    assert_eq!(store.sync(&rig.lists[&10]), [slot.clone(), other]);
    assert_eq!(store.get(&slot), None);
}

/// A judgment commits only at the head it was made at: a put judged before
/// its custodian's demotion, committed after the Station's head moved (and
/// its deletions ran), is judged again at the new head and refused.
#[test]
fn a_commit_is_judged_again_when_the_head_moved() {
    let rig = Rig::load();
    let e2_phone = rig.bytes("e2-dev-phone");
    let slot = slot_of(&e2_phone).unwrap();
    let mut store = ReferenceStore::default();
    let judged = store.judge(&e2_phone, "host-a", &rig.lists[&7]);
    assert_eq!(judged.answer().outcome, Outcome::Stored);
    assert_eq!(store.sync(&rig.lists[&8]), []);
    let judged = store
        .commit(judged, &rig.lists[&8])
        .expect_err("judged at 7, committed at 8");
    assert_eq!(
        judged.answer().outcome,
        Outcome::Stored,
        "given back as judged"
    );
    let again = store.judge(&e2_phone, "host-a", &rig.lists[&8]);
    let answer = store.commit(again, &rig.lists[&8]).unwrap();
    assert_eq!(answer.outcome.as_str(), "not_a_custodian");
    assert_eq!(store.get(&slot), None);
    // At the head it was judged at, it commits.
    let judged = store.judge(&e2_phone, "host-a", &rig.lists[&7]);
    assert_eq!(
        store.commit(judged, &rig.lists[&7]).unwrap().outcome,
        Outcome::Stored
    );
}
