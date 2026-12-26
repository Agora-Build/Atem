//! `r9-vectors-held-tail` (#234 item 2, option B; owner decision
//! 2026-12-20): a pairing's device list whose tail waits for a
//! `recovery_add` still pending on the host (`membership::held`). Log L of
//! `r9-vectors-membership-log` with R7 (the Recovery Kit's `recovery_add` of
//! dev-newmac) and N8 (its subject's first entry), and entries of this file
//! signed with `r9-vectors-keys`: the subject's `add_host` of host-b and its
//! `host_enc_key`, decisions of R7 behind them, a broken signature, a
//! deferral on a kit replacement and a second recovery.
//!
//! `chains`: a whole chain verified from its genesis stops at a deferred
//! entry; [`Membership::check_held`] on the rest says whether it is held
//! (and a decision behind it), or why not. `carriages`: a carriage to a host
//! holding a tail behind R7 ([`Membership::evaluate_holding`]).
//!
//! The file is the generator's output ([`generate`]): signing is
//! deterministic (Ed25519; P-256 with RFC 6979 nonces), so a test checks the
//! file is exactly what it makes. `ATEM_WRITE_HELD_TAIL_VECTORS=1 cargo test
//! -p atem-client --test held_tail -- --ignored` writes it.
use atem_client::canonical::StrictValue;
use atem_client::encoding::{Hash32, b64u};
use atem_client::membership::entry::{Action, HostRecord, Member, MemberKind, Role, RolesChange};
use atem_client::membership::{
    Entry, HeldTail, HostNow, Membership, RecoveryState, Stop, draft_on, host_enc_key, sign_entry,
    sign_host_enc_key,
};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

const NAME: &str = "r9-vectors-held-tail";
const SIGNED_AT: u64 = 1_793_264_100_000;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../designs/protocol/fixtures")
}

fn load(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixtures().join(format!("{name}.json"))).unwrap())
        .unwrap()
}

fn unhex32(text: &str) -> [u8; 32] {
    Hash32::from_hex(text).unwrap().0
}

fn parse(wire: &Value) -> Entry {
    Entry::from_strict(&StrictValue::parse(wire.to_string().as_bytes(), usize::MAX).unwrap())
        .unwrap()
}

fn strict(wire: &Value) -> StrictValue {
    StrictValue::parse(wire.to_string().as_bytes(), usize::MAX).unwrap()
}

/// The membership log's account and genesis.
fn log_file() -> Value {
    load("r9-vectors-membership-log")
}

fn genesis() -> Hash32 {
    Hash32::from_hex(log_file()["genesis_hash"].as_str().unwrap()).unwrap()
}

fn account() -> String {
    log_file()["account_id"].as_str().unwrap().to_owned()
}

/// The membership log's entries by label (wire form).
fn log_entries() -> BTreeMap<String, Value> {
    let file = log_file();
    let mut by = BTreeMap::new();
    for list in ["log", "others"] {
        for v in file[list].as_array().unwrap() {
            by.insert(v["label"].as_str().unwrap().to_owned(), v["entry"].clone());
        }
    }
    by
}

/// The test keys this file's entries are signed with (`r9-vectors-keys`).
fn keys() -> SoftwareKeys {
    let file = load("r9-vectors-keys")["keys"].clone();
    let mut keys = SoftwareKeys::new();
    for device in ["dev-mac", "dev-newmac", "dev-phone", "dev-evil"] {
        let auth = &file[device]["auth"];
        assert_eq!(auth["alg"], "p256", "{device}");
        keys.insert_p256(
            KeyId::new(format!("{device}/auth")),
            &unhex32(auth["secret_hex"].as_str().unwrap()),
        )
        .unwrap();
    }
    keys.insert_x25519(
        KeyId::new("dev-evil/enc"),
        &unhex32(file["dev-evil"]["enc"]["secret_hex"].as_str().unwrap()),
    );
    keys.insert_ed25519(
        KeyId::new("host-b/host_key"),
        &unhex32(file["host-b"]["host_key"]["secret_hex"].as_str().unwrap()),
    );
    keys.insert_x25519(
        KeyId::new("host-b-enc-1/enc"),
        &unhex32(file["host-b-enc-1"]["enc"]["secret_hex"].as_str().unwrap()),
    );
    for kit in ["recovery", "recovery-2"] {
        keys.insert_ed25519(
            KeyId::new(format!("{kit}/sign")),
            &unhex32(file[kit]["sign_seed_hex"].as_str().unwrap()),
        );
    }
    keys
}

/// This file's entries: `(label, note, wire)`, each on the entry it names
/// as its predecessor.
fn generate() -> Vec<(&'static str, &'static str, Value)> {
    let keys = keys();
    let by = log_entries();
    let (account, genesis) = (account(), genesis());
    let on = |prev: &Entry, signer: &str, key: &str, action: Action| -> Entry {
        let body = draft_on(
            &account,
            &genesis,
            prev.seq + 1,
            &prev.hash(),
            signer,
            SIGNED_AT,
            &action,
        );
        sign_entry(&keys, &KeyId::new(key), body).unwrap()
    };
    let n8 = parse(&by["N8"]);
    let r7 = parse(&by["R7"]);
    let k7 = parse(&by["K7_lost"]);
    let host_b = HostRecord {
        host_id: "host-b".into(),
        host_trust_gen: 1,
        host_key: keys.public_key(&KeyId::new("host-b/host_key")).unwrap(),
        machine: None,
    };
    let h9 = on(
        &n8,
        "dev-newmac",
        "dev-newmac/auth",
        Action::AddHost {
            host: host_b.clone(),
        },
    );
    let enc = keys.public_key(&KeyId::new("host-b-enc-1/enc")).unwrap();
    let enc_pub: [u8; 32] = enc.as_bytes().try_into().unwrap();
    let enc_sig = sign_host_enc_key(
        &keys,
        &KeyId::new("host-b/host_key"),
        &account,
        &genesis,
        "host-b",
        1,
        &enc_pub,
    )
    .unwrap();
    let h10 = on(
        &h9,
        "dev-newmac",
        "dev-newmac/auth",
        host_enc_key("host-b", 1, &enc, &enc_sig, false, SIGNED_AT).unwrap(),
    );
    let target = r7.hash();
    let a11 = on(
        &h10,
        "dev-phone",
        "dev-phone/auth",
        Action::RecoveryApprove { target },
    );
    let v11 = on(
        &h10,
        "dev-phone",
        "dev-phone/auth",
        Action::RecoveryVeto { target },
    );
    let a11_newmac = on(
        &h10,
        "dev-newmac",
        "dev-newmac/auth",
        Action::RecoveryApprove { target },
    );
    let mut x9 = h9.object().to_json();
    let sig = x9["sig"].as_str().unwrap().to_owned();
    let mut bytes = atem_client::encoding::b64u_decode(&sig).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    x9["sig"] = json!(b64u(&bytes));
    let Action::RecoveryAdd { member: newmac } = &r7.action else {
        panic!("R7 is a recovery_add")
    };
    let r8_kit2 = on(
        &k7,
        "recovery",
        "recovery-2/sign",
        Action::RecoveryAdd {
            member: newmac.clone(),
        },
    );
    let tablet = Member {
        device_id: "dev-tablet".into(),
        auth_key: keys.public_key(&KeyId::new("dev-evil/auth")).unwrap(),
        kind: MemberKind::Native {
            enc_key: keys.public_key(&KeyId::new("dev-evil/enc")).unwrap(),
            roles: [Role::Control, Role::Manage, Role::View].into(),
        },
    };
    let r9_tablet = on(
        &n8,
        "recovery",
        "recovery/sign",
        Action::RecoveryAdd { member: tablet },
    );
    let t10_tablet = on(
        &r9_tablet,
        "dev-tablet",
        "dev-evil/auth",
        Action::AddHost { host: host_b },
    );
    // The negative cases of a decision behind the held entries (review I2).
    let flipped = |entry: &Entry| -> Value {
        let mut wire = entry.object().to_json();
        let sig = wire["sig"].as_str().unwrap().to_owned();
        let mut bytes = atem_client::encoding::b64u_decode(&sig).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        wire["sig"] = json!(b64u(&bytes));
        wire
    };
    let x11_forged = flipped(&a11);
    let sock = Member {
        device_id: "dev-sock".into(),
        auth_key: keys.public_key(&KeyId::new("dev-evil/auth")).unwrap(),
        kind: MemberKind::Native {
            enc_key: keys.public_key(&KeyId::new("dev-evil/enc")).unwrap(),
            roles: [Role::Control, Role::Manage, Role::View].into(),
        },
    };
    let s9_sock = on(
        &n8,
        "dev-newmac",
        "dev-newmac/auth",
        Action::Add { member: sock },
    );
    let a10_sock = on(
        &s9_sock,
        "dev-sock",
        "dev-evil/auth",
        Action::RecoveryApprove { target },
    );
    let v10_sock = on(
        &s9_sock,
        "dev-sock",
        "dev-evil/auth",
        Action::RecoveryVeto { target },
    );
    let d9_remove = on(
        &n8,
        "dev-newmac",
        "dev-newmac/auth",
        Action::Remove {
            device_id: "dev-phone".into(),
        },
    );
    let v10_removed = on(
        &d9_remove,
        "dev-phone",
        "dev-phone/auth",
        Action::RecoveryVeto { target },
    );
    let d9_demote = on(
        &n8,
        "dev-newmac",
        "dev-newmac/auth",
        Action::SetRoles {
            device_id: "dev-phone".into(),
            change: RolesChange::Native([Role::Control, Role::View].into()),
        },
    );
    let a10_demoted = on(
        &d9_demote,
        "dev-phone",
        "dev-phone/auth",
        Action::RecoveryApprove { target },
    );
    let a12_after_veto = on(
        &v11,
        "dev-mac",
        "dev-mac/auth",
        Action::RecoveryApprove { target },
    );
    let v12_after_approve = on(
        &a11,
        "dev-mac",
        "dev-mac/auth",
        Action::RecoveryVeto { target },
    );
    vec![
        (
            "H9_add_host_b",
            "add_host host-b (host_trust_gen 1, key \"host-b host_channel_key\") on N8, signed by dev-newmac, R7's subject: a new host's add_host deferred behind R7 while it is pending on that host",
            h9.object().to_json(),
        ),
        (
            "H10_host_enc_key_b",
            "host_enc_key host-b (host_enc_key \"host-b host_enc_key 1\", enc_sig by host-b's host_key) on H9_add_host_b, signed by dev-newmac: the revealed key's entry right after the add_host",
            h10.object().to_json(),
        ),
        (
            "A11_approve",
            "recovery_approve of R7 by dev-phone, a manager in effect at seq 7, on H10_host_enc_key_b: behind the held entries, it decides R7 at once on a host holding them",
            a11.object().to_json(),
        ),
        (
            "V11_veto",
            "recovery_veto of R7 by dev-phone on H10_host_enc_key_b: behind the held entries, it cancels R7 at once on a host holding them, whose held entries then never apply",
            v11.object().to_json(),
        ),
        (
            "A11_newmac",
            "recovery_approve of R7 by dev-newmac, R7's own subject, on H10_host_enc_key_b: valid once R7 is in effect, but its signer holds nothing while R7 is pending, so it decides nothing",
            a11_newmac.object().to_json(),
        ),
        (
            "X9_badsig",
            "H9_add_host_b with the last byte of its signature flipped: invalid, even once R7 is in effect",
            x9,
        ),
        (
            "R8_kit2_on_lost",
            "recovery_add of dev-newmac on K7_lost signed by kit 2's key, K7_lost's pending replacement: deferred on K7_lost, a kit replacement, not a recovery_add",
            r8_kit2.object().to_json(),
        ),
        (
            "R9_tablet",
            "recovery_add of dev-tablet (dev-evil's keys) on N8 signed by kit 1: valid once R7 is in effect, pending for its own 24 h",
            r9_tablet.object().to_json(),
        ),
        (
            "T10_tablet",
            "add_host host-b on R9_tablet signed by dev-tablet: deferred on R9_tablet even once R7 is in effect",
            t10_tablet.object().to_json(),
        ),
        (
            "X11_forged_approve",
            "A11_approve with the last byte of its signature flipped: a forged decision, invalid even once R7 is in effect, so it decides nothing",
            x11_forged,
        ),
        (
            "S9_add_sock",
            "add of dev-sock (dev-evil's keys), a native manager, on N8 signed by dev-newmac: a manager the held entries add",
            s9_sock.object().to_json(),
        ),
        (
            "A10_sock_approve",
            "recovery_approve of R7 by dev-sock on S9_add_sock: valid once R7 is in effect, but dev-sock holds nothing at a host's committed head where R7 is pending, so it decides nothing",
            a10_sock.object().to_json(),
        ),
        (
            "V10_sock_veto",
            "recovery_veto of R7 by dev-sock on S9_add_sock: decides nothing, as A10_sock_approve",
            v10_sock.object().to_json(),
        ),
        (
            "D9_remove_phone",
            "remove of dev-phone on N8 signed by dev-newmac: a manager in effect at the base head removed by the held entries",
            d9_remove.object().to_json(),
        ),
        (
            "V10_removed_phone_veto",
            "recovery_veto of R7 by dev-phone on D9_remove_phone: dev-phone is removed there, so it is invalid once R7 is in effect (signer_not_manager)",
            v10_removed.object().to_json(),
        ),
        (
            "D9_demote_phone",
            "set_roles of dev-phone to [control, view] on N8 signed by dev-newmac: a manager in effect at the base head demoted by the held entries",
            d9_demote.object().to_json(),
        ),
        (
            "A10_demoted_phone_approve",
            "recovery_approve of R7 by dev-phone on D9_demote_phone: dev-phone holds no manage there, so it is invalid once R7 is in effect (signer_not_manager)",
            a10_demoted.object().to_json(),
        ),
        (
            "A12_approve_after_veto",
            "recovery_approve of R7 by dev-mac on V11_veto: behind the held entries after a veto, the veto (first) wins",
            a12_after_veto.object().to_json(),
        ),
        (
            "V12_veto_after_approve",
            "recovery_veto of R7 by dev-mac on A11_approve: behind the held entries after an approval, the approval (first) wins; the veto is then a late decision with no effect",
            v12_after_approve.object().to_json(),
        ),
    ]
}

const E: [&str; 7] = ["E1", "E2", "E3", "E4", "E5", "E6", "R7"];

fn chain(more: &[&str]) -> Vec<String> {
    E.iter().chain(more).map(|l| l.to_string()).collect()
}

/// When R7 takes effect on the waiting host's clock, in `hello_refusals`.
const EFFECTIVE_AT: u64 = 1_793_350_600_000;

/// A session `error` as a host sends it (`{"type":"session","data":…}`),
/// answering hello `11111111-…`; `fields` beside `code`.
fn session_error(code: &str, fields: Value) -> Value {
    let mut data = json!({"v": 1, "op": "error", "id": "22222222-2222-4222-8222-222222222222",
        "re": "11111111-1111-4111-8111-111111111111", "code": code});
    for (k, v) in fields.as_object().unwrap() {
        data[k] = v.clone();
    }
    json!({"type": "session", "data": data})
}

/// The hello refusals and the next step a client takes after each
/// (`connect::NextStep::for_refusal`; the bindings' `refused_next_step`).
fn hello_refusals() -> Value {
    let r7 = parse(&log_entries()["R7"]).hash().to_hex();
    let waits = "this host waits for the account's recovery";
    let update = "this host needs an update";
    let unknown = json!({"seq": 9, "action": "project_archive"});
    let needs_update = json!({"type": "host_needs_update", "seq": 9, "action": "project_archive"});
    json!([
        {"case": "a host paired during the account's recovery waits for it: busy with the recovery's entry_hash and effective_at",
         "error": session_error("busy", json!({"detail": waits, "entry_hash": r7, "effective_at": EFFECTIVE_AT})),
         "next": {"type": "host_waits_for_recovery", "entry_hash": r7, "effective_at": EFFECTIVE_AT}},
        {"case": "the same with no detail: the fields decide",
         "error": session_error("busy", json!({"entry_hash": r7, "effective_at": EFFECTIVE_AT})),
         "next": {"type": "host_waits_for_recovery", "entry_hash": r7, "effective_at": EFFECTIVE_AT}},
        {"case": "a plain busy: retry later",
         "error": session_error("busy", json!({"detail": "journal halted; restart Atem"})),
         "next": {"type": "retry_later"}},
        {"case": "busy with an entry_hash alone: a plain busy",
         "error": session_error("busy", json!({"detail": waits, "entry_hash": r7})),
         "next": {"type": "retry_later"}},
        {"case": "busy with an effective_at alone: a plain busy",
         "error": session_error("busy", json!({"detail": waits, "effective_at": EFFECTIVE_AT})),
         "next": {"type": "retry_later"}},
        {"case": "a host held at an entry whose action its Atem doesn't know: busy with unknown_action, the host needs an update",
         "error": session_error("busy", json!({"detail": update, "unknown_action": unknown})),
         "next": needs_update},
        {"case": "the same with no detail: the field decides",
         "error": session_error("busy", json!({"unknown_action": unknown})),
         "next": needs_update},
        {"case": "busy with unknown_action beside a recovery's entry_hash and effective_at: the host needs an update",
         "error": session_error("busy", json!({"detail": update, "unknown_action": unknown, "entry_hash": r7, "effective_at": EFFECTIVE_AT})),
         "next": needs_update},
        {"case": "unknown_action under another code: only a busy carries it",
         "error": session_error("unauthorized", json!({"unknown_action": unknown})),
         "next": {"type": "stop"}},
        {"case": "this device the subject of the pending recovery: recovery_pending, its own wait",
         "error": session_error("recovery_pending", json!({"entry_hash": r7, "effective_at": EFFECTIVE_AT})),
         "next": {"type": "wait_for_recovery", "entry_hash": r7, "effective_at": EFFECTIVE_AT}},
        {"case": "recovery_pending without its effective_at: stop",
         "error": session_error("recovery_pending", json!({"entry_hash": r7})),
         "next": {"type": "stop"}},
        {"case": "membership_invalid naming an earlier window: reconnect with it",
         "error": session_error("membership_invalid", json!({"detail": "gap", "need_before": 3})),
         "next": {"type": "reconnect", "need_before": 3}},
        {"case": "membership_incomplete: reconnect",
         "error": session_error("membership_incomplete", json!({})),
         "next": {"type": "reconnect", "need_before": null}},
        {"case": "unauthorized: stop",
         "error": session_error("unauthorized", json!({"detail": "removed"})),
         "next": {"type": "stop"}},
        {"case": "busy with an entry_hash that isn't one: the record isn't read",
         "error": session_error("busy", json!({"detail": waits, "entry_hash": "R7", "effective_at": EFFECTIVE_AT})),
         "next": null},
        {"case": "busy with an effective_at that isn't an integer: the record isn't read",
         "error": session_error("busy", json!({"detail": waits, "entry_hash": r7, "effective_at": "tomorrow"})),
         "next": null},
        {"case": "busy with an unknown_action that has no seq: the record isn't read",
         "error": session_error("busy", json!({"detail": update, "unknown_action": {"action": "project_archive"}})),
         "next": null},
        {"case": "busy with an unknown_action at seq 0: the record isn't read",
         "error": session_error("busy", json!({"detail": update, "unknown_action": {"seq": 0, "action": "project_archive"}})),
         "next": null},
        {"case": "busy with an unknown_action whose action isn't an action's name: the record isn't read",
         "error": session_error("busy", json!({"detail": update, "unknown_action": {"seq": 9, "action": "Project Archive"}})),
         "next": null},
        {"case": "busy with an unknown_action that isn't an object: the record isn't read",
         "error": session_error("busy", json!({"detail": update, "unknown_action": "project_archive"})),
         "next": null},
    ])
}

/// The file: this module's entries and the expected verdicts.
fn file() -> Value {
    let entries: Vec<Value> = generate()
        .into_iter()
        .map(|(label, note, entry)| json!({"label": label, "note": note, "entry": entry}))
        .collect();
    let held_tail = ["N8", "H9_add_host_b", "H10_host_enc_key_b"];
    let with = |more: &[&str]| -> Vec<String> {
        chain(&held_tail.iter().chain(more).copied().collect::<Vec<_>>())
    };
    json!({
        "name": NAME,
        "kind": "vectors",
        "requires": "r9",
        "note": "A pairing's device list whose tail waits for a recovery_add pending on the host (session-v1 R9.5; designs/account-trust.md 3.6, owner decision 2026-12-20, #234 item 2, option B). Log L of r9-vectors-membership-log, R7 (the Recovery Kit's recovery_add of dev-newmac), A8 and K7_lost from there, N8 (dev-newmac's first entry), and this file's entries signed with r9-vectors-keys (signed_at fixed). chains: the whole chain verified from its genesis stops at entry stop.index, deferred on stop.on; the rest (from that index) is checked as a held tail: held, with its first decision of the recovery signed by a native manager in effect at the head (index within the tail, state; null when there is none) and the head of the preview, the list as it will stand once the recovery is in effect and every held entry applied; or refused with a code (not_a_recovery, deferred_again, invalid with its index and reason). refusals: a held tail checked directly against a base list (not_pending, not_deferred). carriages: a host pinned at R7 holding a tail behind R7 evaluates a carriage: the first decision of R7 by a native manager in effect there, valid where it stands once R7 is in effect and carried behind the held entries, applies at once (approved: the held entries apply and the approval itself is a valid entry with no effect; vetoed: R7 cancelled, its subject's entries invalid); a decision by R7's subject, by a manager the held entries add, by one they remove or demote, or a forged one decides nothing; anything else stops at the deferred entry as any carriage does. How such a decision applies is Atem's reading, for Astation's agreement: it departs from R9.5's \"decisions apply in chain order\" on a newly paired host waiting for the recovery (an existing host that first saw the recovery late still follows chain order); nothing changes on the wire. hello_refusals: a host's refusal of a hello (its session error as sent) and the next step a client takes (connect::NextStep::for_refusal, the bindings' refused_next_step): a busy carrying unknown_action {seq, action} is a host held at an entry whose action its Atem doesn't know (host_needs_update with that seq and action; designs/projects.md 8), whatever else it carries; a busy carrying both R7's entry_hash and effective_at is a host paired during the account's recovery waiting for it (host_waits_for_recovery, usable at effective_at on its clock or once a manager approves R7), a busy with either alone or neither retry_later, recovery_pending (this device R7's subject) wait_for_recovery or stop, membership_invalid with need_before and membership_incomplete reconnect, anything else stop; next null: a record the client doesn't read as a session error (malformed).",
        "entries": entries,
        "chains": [
            {"case": "the subject's add_host and host_enc_key wait behind R7: held",
             "chain": with(&[]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": null, "preview_head": "H10_host_enc_key_b"}},
            {"case": "a manager's approval behind the held entries decides R7",
             "chain": with(&["A11_approve"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": {"index": 3, "state": "active"}, "preview_head": "A11_approve"}},
            {"case": "a manager's veto behind the held entries decides R7",
             "chain": with(&["V11_veto"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": {"index": 3, "state": "cancelled"}, "preview_head": "V11_veto"}},
            {"case": "the subject's own approval decides nothing on a host where R7 is pending",
             "chain": with(&["A11_newmac"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": null, "preview_head": "A11_newmac"}},
            {"case": "a manager the held entries add approves: it decides nothing",
             "chain": chain(&["N8", "S9_add_sock", "A10_sock_approve"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": null, "preview_head": "A10_sock_approve"}},
            {"case": "a manager the held entries add vetoes: it decides nothing",
             "chain": chain(&["N8", "S9_add_sock", "V10_sock_veto"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": null, "preview_head": "V10_sock_veto"}},
            {"case": "a veto then an approval behind the held entries: the veto, first, decides",
             "chain": with(&["V11_veto", "A12_approve_after_veto"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": {"index": 3, "state": "cancelled"}, "preview_head": "A12_approve_after_veto"}},
            {"case": "an approval then a veto behind the held entries: the approval, first, decides",
             "chain": with(&["A11_approve", "V12_veto_after_approve"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "held", "decision": {"index": 3, "state": "active"}, "preview_head": "V12_veto_after_approve"}},
            {"case": "a held entry with a broken signature: refused",
             "chain": chain(&["N8", "X9_badsig"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "refused", "refusal": "invalid", "index": 1, "reason": "bad_signature"}},
            {"case": "a forged approval behind the held entries: refused",
             "chain": with(&["X11_forged_approve"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "refused", "refusal": "invalid", "index": 3, "reason": "bad_signature"}},
            {"case": "a manager the held entries remove, then vetoing: refused",
             "chain": chain(&["N8", "D9_remove_phone", "V10_removed_phone_veto"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "refused", "refusal": "invalid", "index": 2, "reason": "signer_not_manager"}},
            {"case": "a manager the held entries demote, then approving: refused",
             "chain": chain(&["N8", "D9_demote_phone", "A10_demoted_phone_approve"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "refused", "refusal": "invalid", "index": 2, "reason": "signer_not_manager"}},
            {"case": "a deferral on a kit replacement isn't held",
             "chain": ["E1", "E2", "E3", "E4", "E5", "E6", "K7_lost", "R8_kit2_on_lost"],
             "stop": {"index": 7, "on": "K7_lost"},
             "held": {"result": "refused", "refusal": "not_a_recovery"}},
            {"case": "a held entry deferred on a second recovery: refused",
             "chain": chain(&["N8", "R9_tablet", "T10_tablet"]), "stop": {"index": 7, "on": "R7"},
             "held": {"result": "refused", "refusal": "deferred_again", "index": 2, "on": "R9_tablet"}},
        ],
        "refusals": [
            {"case": "a recovery already in effect holds nothing",
             "base": chain(&["A8"]), "on": "R7", "tail": ["N8"], "refusal": "not_pending"},
            {"case": "an entry that isn't a pending recovery holds nothing",
             "base": chain(&[]), "on": "E6", "tail": ["N8"], "refusal": "not_pending"},
            {"case": "a first entry that isn't deferred isn't a held tail",
             "base": chain(&[]), "on": "R7", "tail": ["A8"], "refusal": "not_deferred"},
            {"case": "no entry isn't a held tail",
             "base": chain(&[]), "on": "R7", "tail": [], "refusal": "not_deferred"},
        ],
        "carriages": [
            {"case": "the held entries and a manager's approval behind them",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "A11_approve"],
             "head": "A11_approve", "recovery": {"state": "active", "reason": "approved"}, "stop": null},
            {"case": "the held entries and a manager's veto behind them",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "V11_veto"],
             "head": "R7", "recovery": {"state": "cancelled", "reason": "vetoed"},
             "stop": {"kind": "invalid", "index": 0, "reason": "signer_not_manager"}},
            {"case": "the held entries alone",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b"],
             "head": "R7", "recovery": {"state": "pending"}, "stop": {"kind": "deferred", "index": 0, "on": "R7"}},
            {"case": "the held entries and the subject's own approval",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "A11_newmac"],
             "head": "R7", "recovery": {"state": "pending"}, "stop": {"kind": "deferred", "index": 0, "on": "R7"}},
            {"case": "the held entries and a forged approval",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "X11_forged_approve"],
             "head": "R7", "recovery": {"state": "pending"}, "stop": {"kind": "deferred", "index": 0, "on": "R7"}},
            {"case": "a manager the held entries add, approving",
             "carry": ["N8", "S9_add_sock", "A10_sock_approve"],
             "head": "R7", "recovery": {"state": "pending"}, "stop": {"kind": "deferred", "index": 0, "on": "R7"}},
            {"case": "a manager the held entries remove, vetoing",
             "carry": ["N8", "D9_remove_phone", "V10_removed_phone_veto"],
             "head": "R7", "recovery": {"state": "pending"}, "stop": {"kind": "deferred", "index": 0, "on": "R7"}},
            {"case": "a veto then an approval: the veto wins",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "V11_veto", "A12_approve_after_veto"],
             "head": "R7", "recovery": {"state": "cancelled", "reason": "vetoed"},
             "stop": {"kind": "invalid", "index": 0, "reason": "signer_not_manager"}},
            {"case": "an approval then a veto: the approval wins, the veto a late decision",
             "carry": ["N8", "H9_add_host_b", "H10_host_enc_key_b", "A11_approve", "V12_veto_after_approve"],
             "head": "V12_veto_after_approve", "recovery": {"state": "active", "reason": "approved"}, "stop": null},
        ],
        "hello_refusals": hello_refusals(),
    })
}

/// Writes the file (`ATEM_WRITE_HELD_TAIL_VECTORS=1`).
#[test]
#[ignore = "writes designs/protocol/fixtures/r9-vectors-held-tail.json"]
fn write_the_vectors() {
    if std::env::var_os("ATEM_WRITE_HELD_TAIL_VECTORS").is_none() {
        return;
    }
    let text = serde_json::to_string_pretty(&file()).unwrap();
    std::fs::write(fixtures().join(format!("{NAME}.json")), format!("{text}\n")).unwrap();
}

#[test]
fn the_file_is_what_the_generator_makes() {
    assert_eq!(
        load(NAME),
        file(),
        "regenerate: ATEM_WRITE_HELD_TAIL_VECTORS=1 cargo test -p atem-client --test held_tail -- --ignored"
    );
}

/// Every label's entry: the membership log's and this file's.
fn all_entries(file: &Value) -> BTreeMap<String, Value> {
    let mut by = log_entries();
    for v in file["entries"].as_array().unwrap() {
        by.insert(v["label"].as_str().unwrap().to_owned(), v["entry"].clone());
    }
    by
}

fn now() -> HostNow {
    HostNow {
        wall_ms: 1_793_264_200_000,
        mono_ms: 5_000,
        boot_id: "boot".into(),
    }
}

fn state_of(text: &str) -> RecoveryState {
    match text {
        "active" => RecoveryState::Active,
        "cancelled" => RecoveryState::Cancelled,
        "pending" => RecoveryState::Pending,
        other => panic!("state {other}"),
    }
}

#[test]
fn chains() {
    let file = load(NAME);
    let by = all_entries(&file);
    let hash = |label: &str| parse(&by[label]).hash();
    let mut ran = 0;
    for case in file["chains"].as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        let entries: Vec<Entry> = case["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| parse(&by[l.as_str().unwrap()]))
            .collect();
        let verified = Membership::verify_chain(&account(), &genesis(), &entries, &now())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let (index, on) = verified.deferred.expect(name);
        assert_eq!(
            index as u64,
            case["stop"]["index"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(on, hash(case["stop"]["on"].as_str().unwrap()), "{name}");
        let tail = HeldTail {
            on,
            entries: entries[index..].to_vec(),
        };
        let held = &case["held"];
        match (
            verified.membership.check_held(&tail, &now()),
            held["result"].as_str(),
        ) {
            (Ok(check), Some("held")) => {
                let want = held["decision"].as_object().map(|d| {
                    (
                        d["index"].as_u64().unwrap() as usize,
                        state_of(d["state"].as_str().unwrap()),
                    )
                });
                assert_eq!(check.decision, want, "{name}");
                let preview = check.preview();
                assert_eq!(
                    preview.head().hash,
                    hash(held["preview_head"].as_str().unwrap()),
                    "{name}"
                );
                // With the recovery in effect, its subject is a manager and
                // a held add_host makes its host a current host.
                assert!(
                    preview.current_manager_key("dev-newmac").is_some(),
                    "{name}"
                );
                assert_eq!(
                    preview.host("host-b").map(|h| h.host_trust_gen),
                    tail.add_host("host-b").map(|h| h.host_trust_gen),
                    "{name}"
                );
                // The preview is the approved list only with an approval.
                let approved = matches!(want, Some((_, RecoveryState::Active)));
                assert_eq!(check.approved().is_some(), approved, "{name}");
                // The base list is never decided by a check.
                assert_eq!(
                    verified.membership.record(&on).unwrap().state(),
                    RecoveryState::Pending,
                    "{name}"
                );
            }
            (Err(refusal), Some("refused")) => {
                assert_eq!(refusal.code(), held["refusal"].as_str().unwrap(), "{name}");
                match refusal {
                    atem_client::membership::HeldRefusal::Invalid { index, reason } => {
                        assert_eq!(index as u64, held["index"].as_u64().unwrap(), "{name}");
                        assert_eq!(reason.code(), held["reason"].as_str().unwrap(), "{name}");
                    }
                    atem_client::membership::HeldRefusal::DeferredAgain { index, on } => {
                        assert_eq!(index as u64, held["index"].as_u64().unwrap(), "{name}");
                        assert_eq!(on, hash(held["on"].as_str().unwrap()), "{name}");
                    }
                    _ => {}
                }
            }
            (got, _) => panic!("{name}: got {got:?}, want {held}"),
        }
        ran += 1;
    }
    assert_eq!(ran, 14);
}

#[test]
fn carriages() {
    let file = load(NAME);
    let by = all_entries(&file);
    let hash = |label: &str| parse(&by[label]).hash();
    let pinned: Vec<Entry> = E.iter().map(|l| parse(&by[*l])).collect();
    let base = Membership::verify_chain(&account(), &genesis(), &pinned, &now())
        .unwrap()
        .membership;
    let r7 = hash("R7");
    let mut ran = 0;
    for case in file["carriages"].as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        let carried: Vec<StrictValue> = case["carry"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| strict(&by[l.as_str().unwrap()]))
            .collect();
        let eval = base.evaluate_holding(&carried, &r7, &now());
        assert_eq!(
            eval.next.head().hash,
            hash(case["head"].as_str().unwrap()),
            "{name}"
        );
        let record = eval.next.record(&r7).unwrap();
        assert_eq!(
            record.state(),
            state_of(case["recovery"]["state"].as_str().unwrap()),
            "{name}"
        );
        if let Some(reason) = case["recovery"]["reason"].as_str() {
            let decision = record.decision.as_ref().unwrap();
            assert_eq!(decision.reason.as_str(), reason, "{name}");
            // Decided at the host's head, where the held entries stopped.
            assert_eq!(decision.at_seq, 7, "{name}");
        }
        match (&eval.stop, case["stop"]["kind"].as_str()) {
            (None, None) => {}
            (Some(Stop::Invalid { index, reason }), Some("invalid")) => {
                assert_eq!(
                    *index as u64,
                    case["stop"]["index"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    reason.code(),
                    case["stop"]["reason"].as_str().unwrap(),
                    "{name}"
                );
            }
            (Some(Stop::Deferred { index, on }), Some("deferred")) => {
                assert_eq!(
                    *index as u64,
                    case["stop"]["index"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(*on, hash(case["stop"]["on"].as_str().unwrap()), "{name}");
            }
            (got, _) => panic!("{name}: stop {got:?}, want {}", case["stop"]),
        }
        // The committed list reads back as the host stores it.
        let stored = eval.next.to_stored();
        Membership::from_stored(&account(), &genesis(), &stored)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        ran += 1;
    }
    assert_eq!(ran, 9);
}

#[test]
fn refusals() {
    let file = load(NAME);
    let by = all_entries(&file);
    let mut ran = 0;
    for case in file["refusals"].as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        let labels = |key: &str| -> Vec<Entry> {
            case[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| parse(&by[l.as_str().unwrap()]))
                .collect()
        };
        let base = Membership::verify_chain(&account(), &genesis(), &labels("base"), &now())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(base.deferred.is_none(), "{name}");
        let tail = HeldTail {
            on: parse(&by[case["on"].as_str().unwrap()]).hash(),
            entries: labels("tail"),
        };
        let refusal = base.membership.check_held(&tail, &now()).expect_err(name);
        assert_eq!(refusal.code(), case["refusal"].as_str().unwrap(), "{name}");
        ran += 1;
    }
    assert_eq!(ran, 4);
}

/// `hello_refusals`: each refusal read as the connection reads its first
/// record, and the next step it gives.
#[test]
fn hello_refusals_give_their_next_step() {
    use atem_client::connect::NextStep;
    use atem_client::session::r9::Incoming;
    let file = load(NAME);
    let mut ran = 0;
    let (mut waits, mut updates) = (0, 0);
    for case in file["hello_refusals"].as_array().unwrap() {
        let name = case["case"].as_str().unwrap();
        let text = case["error"].to_string();
        let read = Incoming::parse(text.as_bytes());
        let want = &case["next"];
        if want.is_null() {
            assert!(read.is_err(), "{name}: {read:?}");
            ran += 1;
            continue;
        }
        let Ok(Incoming::Error(error)) = read else {
            panic!("{name}: {read:?}");
        };
        let hash = |v: &Value| Hash32::from_hex(v.as_str().unwrap()).unwrap();
        let expected = match want["type"].as_str().unwrap() {
            "host_waits_for_recovery" => {
                waits += 1;
                NextStep::HostWaitsForRecovery {
                    entry_hash: hash(&want["entry_hash"]),
                    effective_at: want["effective_at"].as_u64().unwrap(),
                }
            }
            "wait_for_recovery" => NextStep::WaitForRecovery {
                entry_hash: hash(&want["entry_hash"]),
                effective_at: want["effective_at"].as_u64().unwrap(),
            },
            "reconnect" => NextStep::Reconnect {
                need_before: want["need_before"].as_u64(),
            },
            "host_needs_update" => {
                updates += 1;
                NextStep::HostNeedsUpdate {
                    seq: want["seq"].as_u64().unwrap(),
                    action: want["action"].as_str().unwrap().to_owned(),
                }
            }
            "retry_later" => NextStep::RetryLater,
            "stop" => NextStep::Stop,
            other => panic!("{name}: next {other}"),
        };
        assert_eq!(NextStep::for_refusal(&error), expected, "{name}");
        // The recovery a waiting host names is R7, the one it holds behind.
        if let NextStep::HostWaitsForRecovery { entry_hash, .. } = expected {
            assert_eq!(entry_hash, parse(&log_entries()["R7"]).hash(), "{name}");
        }
        ran += 1;
    }
    assert_eq!((ran, waits, updates), (20, 2, 3));
}
