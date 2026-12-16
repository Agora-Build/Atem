//! `designs/protocol/fixtures/custody/custody-v1.json` (unlock custody,
//! e2e-encryption.md "Unlock custody (#234)" and its "Test vectors",
//! written and checked by `scripts/gen-custody-vectors.py`, which
//! reproduces other code's known answers first): the parts row 1 of the
//! custody build covers, reproduced by `atem_client::custody`:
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
//! - `bridges`: each outcome and floor.
//!
//! The file holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so
//! it is read with plain `serde_json` and each object handed to the core as
//! the bytes of its compact JSON.
mod support;

use std::collections::BTreeMap;

use atem_client::custody::object::seal_body_with_ikm;
use atem_client::custody::{
    Code, Custodian, CustodyObject, Floor, Order, Rotation, SealedCopy, Standing, check_bridge,
    check_copy, custodian_now, custodians, read_copy, seal_copy, seal_copy_with_ikm, seal_info,
    standing,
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
        "98bc40ff07e9d34a5a7babf435f675d16ae3ea9c51026d1b04ed6732c6a2d16f00975e6b35c76059258530f343d06e94d2b37341b1a07fdc33b8dacba8da1a08"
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
                    Ok(plaintext) => checked.finish_open(&plaintext),
                    Err(_) => Err(atem_client::custody::Refusal::new(
                        Code::OpenFailed,
                        "the app's open failed",
                    )),
                }
            });
        assert_eq!(outcome_of(&phased), outcome_of(&got), "two phases: {name}");
        if let (Ok(a), Ok(b)) = (&phased, &got) {
            assert_eq!(*a.storage_key, *b.storage_key);
            assert_eq!(a.floor, b.floor);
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

/// The second phase on its own: a plaintext that isn't 32 bytes is
/// `open_failed`, another key `key_check_mismatch`; the floor is the
/// copy's.
#[test]
fn finish_open_checks_the_length_then_the_key() {
    let rig = Rig::load();
    let object = rig.parsed("e1-dev-mac");
    let checked = check_copy(&object, &rig.lists[&6], "dev-mac", None, 1_793_264_500_000).unwrap();
    for bad in [&[0xee; 31][..], &[0xee; 33][..], &[][..]] {
        assert_eq!(checked.finish_open(bad).unwrap_err().code, Code::OpenFailed);
    }
    assert_eq!(
        checked.finish_open(&[0xef; 32]).unwrap_err().code,
        Code::KeyCheckMismatch
    );
    let opened = checked.finish_open(&[0xee; 32]).unwrap();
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
            SealedCopy::from_parts(&sealed.body().to_json(), sealed.enc(), sealed.ct()).unwrap();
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

    // from_parts.
    let body = sealed.body().to_json();
    let other = seal_body_with_ikm(&rotation, &mac, &[1; 32], &[6; 32]).unwrap();
    assert_eq!(
        SealedCopy::from_parts(&body, other.enc(), other.ct())
            .unwrap_err()
            .code,
        Code::BadSealed
    );
    assert_eq!(
        SealedCopy::from_parts(&body, sealed.enc(), &sealed.ct()[..47])
            .unwrap_err()
            .code,
        Code::Malformed
    );
    let mut wrong_type = body.clone();
    wrong_type["type"] = json!("atem-push-hint");
    assert_eq!(
        SealedCopy::from_parts(&wrong_type, sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
    let mut extra = body.clone();
    extra["note"] = json!("x");
    assert_eq!(
        SealedCopy::from_parts(&extra, sealed.enc(), sealed.ct())
            .unwrap_err()
            .code,
        Code::Malformed
    );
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
