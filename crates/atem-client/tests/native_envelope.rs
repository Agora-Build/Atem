//! `designs/protocol/fixtures/r9-vectors-native-envelope.json`: a native
//! member's sealed object for a host's native mailbox,
//! `atem-native-envelope` (designs/offline-tasks.md §1, agreed with
//! Astation, #120 7689760742; host-work-v1 §11.5 "Native envelopes";
//! `atem_client::host_mail::native`), and what the receiver's checks give
//! each object against a device list and a receiver, the sender's `control`
//! history (`native_standing`), the phone's recipient (`native_recipient`)
//! and the claims a verdict makes.
//!
//! `write_native_envelope_vectors` (ignored) writes the file from
//! `native_envelope_vectors`, which builds every case and checks each
//! verdict written here by hand against the shared core as it goes. The
//! other tests read the file: that it is what the generator makes now, and
//! that every case comes out as it says. `scripts/check-r9-vectors.py`
//! derives every verdict independently.
mod support;

use std::collections::{BTreeMap, BTreeSet};

use atem_client::canonical::jcs;
use atem_client::domain::SignLabel;
use atem_client::encoding::{Hash32, b64u, b64u_decode, enc, hex};
use atem_client::host_mail::native::reason as native_reason;
use atem_client::host_mail::{
    EnvelopePlain, EnvelopeVerdict, HostRef, MailFields, MailItem, NativeBody, NativeFields,
    NativePlain, NativeRollback, NativeVerdict, Recipient, VerifiedNative, evidence_hash,
    native_recipient, native_seal_info, native_standing, open_envelope, open_native_envelope,
    seal_envelope_with_ikm, seal_native_envelope_with_ikm, unseal_native_envelope,
};
use atem_client::hpke;
use atem_client::keys::{enc_kid, enc_kid_bytes};
use atem_client::membership::{
    Action, Check, Entry, HostNow, HostRecord, Member, MemberKind, Membership, RECOVERY_SIGNER,
    Role, RolesChange, host_enc_key, sign_host_enc_key,
};
use atem_client::session::host_work::{ContextKind, ContextSnapshot, HostTarget, WorkTask, digest};
use atem_client::session::items::{Aim, Kind, Target};
use atem_client::session::mark::MarkTask;
use atem_client::signed::SealedPart;
use atem_client::{KeyId, KeyProvider, PublicKey, SignedObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{ACCOUNT, Book, Vectors, fixtures_dir, load, strict};

const FILE: &str = "r9-vectors-native-envelope";

/// `created_at` of the objects (but those whose times are the point).
const T0: u64 = 1_793_620_800_000;
/// Their `expires_at`: an hour later.
const EXPIRES: u64 = T0 + 3_600_000;
/// The receiver's clock, unless a check names another.
const NOW: u64 = T0 + 1_000;
/// `signed_at` of the file's entries: this plus `seq` seconds (display only).
const ENTRY_T0: u64 = T0 - 3_600_000;
/// The list every object is signed at unless its `signed_at_head` says
/// otherwise: log L and three entries (head 9).
const B: [&str; 3] = ["N7_add_host_b", "N8_enc_b", "N9_add_desk"];
/// B before dev-desk: head 8.
const B8: [&str; 2] = ["N7_add_host_b", "N8_enc_b"];
const SESSION: &str = "ses-ab23cd45ef67";

const NOTE: &str = "A native member's sealed object for a host's native mailbox (designs/offline-tasks.md §1, agreed with Astation, #120 7689760742; host-work-v1 §11.5 \"Native envelopes\"; atem_client::host_mail::native). Each object is {body, sig, enc, ct}: body {type: atem-native-envelope, v: 1, account_id, genesis_hash, sender{device_id}, recipient{host_id, host_trust_gen, enc_kid}, id (a fresh UUID v4, never a task id), created_at, expires_at, signed_at_head{seq, hash}, sealed_hash} (exactly these fields, jcs at most 4,096 bytes), signed by the sender's device-list auth_key as the list pins it (P-256: 64 raw bytes r||s, low S; or Ed25519) over enc([\"atem-native-envelope-v1\", jcs(body)]); the plaintext sealed with RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, empty AAD, to the recipient's host_enc_key, info = enc([\"atem-native-envelope-seal-v1\", account_id, genesis_hash (32 bytes), sender.device_id, recipient.host_id, u64(recipient.host_trust_gen), enc_kid, id, u64(created_at), u64(expires_at)]) (ten fields); sealed_hash = SHA-256(enc([enc, ct])). The sender's ephemeral is DeriveKeyPair(ikmE), ikmE = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). Plaintexts (strict I-JSON, no null, canonical, at most 245,760 bytes whatever the kind): {kind: task, host, task} (work_enqueue's fields and readers; host and task.target name the body's account and recipient and task.expires_at is the body's expires_at, else plaintext_mismatch; no attachments and no mark, else attachments_not_allowed; a WorkTask work_enqueue takes, else invalid_task), with, on the wire, an optional pad: spaces (U+0020) only, at most 4,096 bytes, read and dropped (anything else in it, a stop with one, or a longer one, is plaintext_malformed: no free-form field from a phone); the builder pads every task with the fewest spaces, at least one, that put its object, as a put carries it (its compact JSON), over 4,096 bytes, and never a stop, so the reserve natives' quotas keep for objects of at most 4 KiB stays free for a cancel or an interrupt, {kind: cancel, task_id}, {kind: interrupt, task_id} or {kind: interrupt, task_id, rollback: {task_id}} (stop and roll back: the rollback's task_id a UUID v4 other than task_id, the object exactly that one field); every task_id a UUID v4, a task's workflow_id too (else plaintext_malformed: no plaintext, no record; security review M1). The body's id is fresh, never an id the plaintext names (the task's, its workflow's, a stop's, a rollback's): else plaintext_mismatch (security review M2; the workflow's, review of row 2), checked first in step 6's reading of what the plaintext says; the phone's builder mints it. A plaintext whose sealed part is over the bound (ct less its 16-byte tag over 245,760 bytes) is plaintext_too_large before any open. The design's delete kind is no kind: the owner's decision of 2026-12-15 put interrupt (work_interrupt) in its place, and its optional rollback the same day, both for Astation's agreement. Device lists: log L of r9-vectors-membership-log followed by `chain`, labels of `entries` (signed by dev-mac; N10_recovery_newmac by the genesis recovery key, signer recovery); B = L + N7..N9 (head 9): host-b with its key host-b-enc-1, dev-desk an Ed25519 native with control. In L, dev-phone is a P-256 native with control, dev-ipad was removed (seq 6) and svc-discord is a service. Objects: `signed_with` names the r9-vectors-keys key whose signature `sig` is (<name>/auth, or a host's <name>/host_key); `built` objects are what seal_native_envelope (or, kind envelope, seal_envelope) make from the body's fields, `sealed.plaintext` (the bytes sealed: a task's with its pad) and ikmE; `sealed` gives the seal's inputs and outputs (`plaintext`, or `plaintext_bytes` and `plaintext_sha256` over 4 KiB); `sealed_from` names the object whose sealed part it carries, `edited_from` the object it is after a change made after signing. Checks: `call` (open_native_envelope, or open_envelope for a host's reader) on L + `chain` by `receiver` (host_id, its current host_trust_gen, the keys it accepts, `keys`, and every key it made at that generation, `generated`; r9-vectors-keys names) at `now`; `expect` is the verdict: open (with the sender's principal member:<device_id>; the plaintext is the object's, a task's pad dropped), pending (the claimed device_id), refused (before the copy is shown to be the sender's, signed and intact: `reason` and `evidence` = SHA-256(enc([jcs(body), sig, enc, ct]))) or refused_authenticated (after it: the object's id, `reason`, `device_id`, and `closed` {task_id, workflow_id, expires_at} when step 6 refused what a strictly read task says without contradicting its body, attachments_not_allowed or invalid_task: the task's ids as read (UUID v4s) and the body's expires_at, all the host's closed record needs, made after its dedup and once native_standing holds, never the task that failed its checks (review of row 2, L3); never for plaintext_mismatch, security review M1). The checks' order: 1 wrong_kind (a host's atem-envelope or atem-result), malformed, pin_mismatch; 2 not_for_this_host, recipient_generation_not_current, enc_key_not_accepted; 3, at a head the list holds, unknown_sender (no member entry names the device), not_a_native, removed_sender, sender_not_active (a recovery_add pending or cancelled), signed_at_head_before_member (the entry that named it, its add or recovery_add, after signed_at_head.seq), signed_at_head_wrong_hash; 4 bad_signature (the member's one auth_key from the list), sealed_hash_mismatch; 5 bad_times, lifetime_too_long, expired, created_too_far_ahead; 6 open_failed, plaintext_null, plaintext_too_large, plaintext_malformed, plaintext_mismatch, attachments_not_allowed, invalid_task. Beyond the list's head an object is pending unless settled at any head: not_a_native, removed_sender and a cancelled recovery_add's sender_not_active (security review L3), after the body's times; when the list holds the device's key the copy is verified first (bad_signature, sealed_hash_mismatch); a key in neither keys nor generated is enc_key_not_accepted there too, after those. control is not a check of the open (a demoted native's object opens): it is admission's. `standings`: native_standing(list, device_id, signed_seq): `expect` holds (an active native holding control at the head and at every head from signed_seq to it) or the reason, in the order signed_at_head_ahead, unknown_sender, not_a_native, removed_sender, sender_not_active, signed_at_head_before_member, no_control (not at the head), control_lapsed (not at some head since signed_seq: a regained control doesn't revive what was signed before it was lost); a recovery_add's member counts from the decision that put it in effect (Atem's reading); a case with `wait_ended` reads its list (verified at `now`) once the host clock moved 24 h and 1 ms on, so a recovery_add still pending took effect by its wait ending at the list's head then: a position local to each verifier, which may refuse what an honest recovered phone signed earlier (fail-closed; security review L2). `recipients`: native_recipient(list, host_id): the host's newest generation, its current host_enc_key (`key`, an r9-vectors-keys name) and enc_kid, or unknown_host, host_removed, no_host_enc_key. `claims`: what two checks' verdicts claim (only open and refused_authenticated claim, (device_id, id) with the object's sealed_hash): duplicate (the same sealed_hash again), id_reused (another), distinct (another key), no_claim (either claims nothing).";

/// A test id: the first 16 bytes of SHA-256(enc(["atem-r9-test-id",
/// "native-envelope " + label])) as a UUID v4.
fn id(label: &str) -> String {
    let mut b: [u8; 32] = Sha256::digest(enc(&[
        b"atem-r9-test-id",
        format!("native-envelope {label}").as_bytes(),
    ]))
    .into();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// The ephemeral's ikmE: SHA-256(enc(["atem-r9-test-ikm", label])).
fn ikm(label: &str) -> [u8; 32] {
    Sha256::digest(enc(&[b"atem-r9-test-ikm", label.as_bytes()])).into()
}

fn host_now() -> HostNow {
    HostNow {
        wall_ms: NOW,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    }
}

/// The host clock once a recovery's 24 h wait has ended.
fn waited_now() -> HostNow {
    let wait = atem_client::membership::RECOVERY_WAIT_MS + 1;
    HostNow {
        wall_ms: NOW + wait,
        mono_ms: 1_000 + wait,
        boot_id: "boot-1".into(),
    }
}

/// The verdict as a check's `expect` writes it, and the plaintext an open
/// gives (its `jcs`, no `pad`).
fn verdict_json(verdict: NativeVerdict) -> (Value, Option<Vec<u8>>) {
    match verdict {
        NativeVerdict::Open { plain, sender } => (
            json!({"verdict": "open", "sender": sender}),
            Some(plain.to_bytes().unwrap().to_vec()),
        ),
        NativeVerdict::Pending { device_id } => {
            (json!({"verdict": "pending", "device_id": device_id}), None)
        }
        NativeVerdict::Refused { reason, evidence } => (
            json!({"verdict": "refused", "reason": reason, "evidence": evidence.to_hex()}),
            None,
        ),
        NativeVerdict::RefusedAuthenticated {
            object_id,
            reason,
            device_id,
            closed,
        } => {
            let mut v = json!({"verdict": "refused_authenticated", "object_id": object_id,
                               "reason": reason, "device_id": device_id});
            // What a closed record needs, never the task that failed its
            // checks (review of row 2, L3).
            if let Some(c) = closed {
                v["closed"] = json!({"task_id": c.task_id, "workflow_id": c.workflow_id,
                                     "expires_at": c.expires_at});
            }
            (v, None)
        }
        NativeVerdict::Unavailable { error } => panic!("unavailable: {error}"),
    }
}

/// A plaintext's `jcs` (what `to_bytes` writes, refusing nothing a step-6
/// check would: the bytes a raw object sealed).
fn plaintext_bytes(plain: &NativePlain) -> Vec<u8> {
    plain.to_bytes().unwrap().to_vec()
}

/// The plaintext a receiver reads from the bytes sealed: a task's `pad`
/// dropped (the builder's spaces; review of row 2), as `jcs`.
fn unpadded(sealed: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(sealed).unwrap();
    if v["kind"] == "task" {
        v.as_object_mut().unwrap().remove("pad");
    }
    jcs(&v).unwrap().into_bytes()
}

/// A host reader's verdict on a native object (only ever a refusal).
fn host_verdict_json(verdict: EnvelopeVerdict) -> Value {
    match verdict {
        EnvelopeVerdict::Refused { reason, evidence } => {
            json!({"verdict": "refused", "reason": reason, "evidence": evidence.to_hex()})
        }
        other => panic!("a host reader opened a native object: {other:?}"),
    }
}

/// What a check's verdict claims: `(device_id, id, sealed_hash)`.
fn claim_of(expect: &Value, object: &SignedObject) -> Option<(String, String, String)> {
    let device = match expect["verdict"].as_str()? {
        "open" => expect["sender"]
            .as_str()?
            .strip_prefix("member:")?
            .to_owned(),
        "refused_authenticated" => expect["device_id"].as_str()?.to_owned(),
        _ => return None,
    };
    let body = object.body();
    Some((
        device,
        body["id"].as_str()?.to_owned(),
        body["sealed_hash"].as_str()?.to_owned(),
    ))
}

/// What a host makes of a second copy after a first (§1.9).
fn relation(
    first: Option<(String, String, String)>,
    then: Option<(String, String, String)>,
) -> &'static str {
    match (first, then) {
        (Some(a), Some(b)) if (&a.0, &a.1) == (&b.0, &b.1) => {
            if a.2 == b.2 {
                "duplicate"
            } else {
                "id_reused"
            }
        }
        (Some(_), Some(_)) => "distinct",
        _ => "no_claim",
    }
}

/// Builds the native-envelope vectors on log L with the test keys.
struct Gen<'a> {
    book: &'a Book,
    genesis: Hash32,
    log_l: Vec<Entry>,
    entries: BTreeMap<String, Entry>,
    entry_vectors: Vec<Value>,
    objects: BTreeMap<String, SignedObject>,
    object_vectors: Vec<Value>,
    checks: Vec<Value>,
    standings: Vec<Value>,
    recipients: Vec<Value>,
    claims: Vec<Value>,
}

/// A receiver: its host and generation, the keys it accepts and the keys
/// it made (r9-vectors-keys names).
#[derive(Clone, Copy)]
struct Me<'a> {
    host_id: &'static str,
    host_trust_gen: u64,
    keys: &'a [&'a str],
    generated: &'a [&'a str],
}

const HOST_B: Me<'static> = Me {
    host_id: "host-b",
    host_trust_gen: 1,
    keys: &["host-b-enc-1"],
    generated: &["host-b-enc-1", "host-b-enc-2"],
};

impl<'a> Gen<'a> {
    fn new(book: &'a Book) -> Self {
        let v = Vectors::load();
        Gen {
            book,
            genesis: v.hash("E1"),
            log_l: v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
            entries: BTreeMap::new(),
            entry_vectors: Vec::new(),
            objects: BTreeMap::new(),
            object_vectors: Vec::new(),
            checks: Vec::new(),
            standings: Vec::new(),
            recipients: Vec::new(),
            claims: Vec::new(),
        }
    }

    /// Log L followed by the file's entries `chain`.
    fn list(&self, chain: &[&str]) -> Membership {
        self.list_at(chain, false)
    }

    /// [`Gen::list`], then, when `wait_ended`, the host clock 24 h and
    /// 1 ms later: every `recovery_add` still pending takes effect by its
    /// wait ending, at this list's head (security review L2).
    fn list_at(&self, chain: &[&str], wait_ended: bool) -> Membership {
        let mut list = self.verified(chain);
        if wait_ended {
            list.advance(&waited_now());
        }
        list
    }

    fn verified(&self, chain: &[&str]) -> Membership {
        let entries: Vec<Entry> = self
            .log_l
            .iter()
            .cloned()
            .chain(chain.iter().map(|l| self.entries[*l].clone()))
            .collect();
        let verified =
            Membership::verify_chain(ACCOUNT, &self.genesis, &entries, &host_now()).unwrap();
        assert!(verified.deferred.is_none());
        verified.membership
    }

    fn public(&self, id: &str) -> PublicKey {
        self.book.public(id)
    }

    /// `action`, signed by `signer` (dev-mac, or the recovery key) as the
    /// entry after L + `chain`.
    fn entry(&mut self, label: &str, chain: &[&str], note: &str, signer: &str, action: Action) {
        let m = self.list(chain);
        let seq = m.head().seq + 1;
        let (name, key) = if signer == RECOVERY_SIGNER {
            (RECOVERY_SIGNER, KeyId::new("recovery/sign"))
        } else {
            (signer, KeyId::new(format!("{signer}/auth")))
        };
        let body = m.draft(name, ENTRY_T0 + seq * 1000, &action);
        let object = SignedObject::sign(&self.book.provider, &key, body).unwrap();
        let entry = Entry::parse(object.clone()).unwrap();
        assert_eq!(m.check_next(&entry), Check::Valid, "{label}");
        self.entry_vectors.push(json!({
            "label": label,
            "note": note,
            "chain": chain,
            "entry": object.to_json(),
            "entry_hash": entry.hash().to_hex(),
        }));
        self.entries.insert(label.to_owned(), entry);
    }

    fn native_member(&self, device: &str, roles: &[Role]) -> Member {
        Member {
            device_id: device.into(),
            auth_key: self.public(&format!("{device}/auth")),
            kind: MemberKind::Native {
                enc_key: self.public(&format!("{device}/enc")),
                roles: roles.iter().copied().collect(),
            },
        }
    }

    /// A `host_enc_key` of `enc_name` for `host_id` at `host_trust_gen`,
    /// vouched for by its host key `host_key` (r9-vectors-keys name).
    fn enc_key(
        &self,
        host_id: &str,
        host_trust_gen: u64,
        host_key: &str,
        enc_name: &str,
        retire_previous: bool,
    ) -> Action {
        let key = self.public(&format!("{enc_name}/enc"));
        let sig = sign_host_enc_key(
            &self.book.provider,
            &KeyId::new(format!("{host_key}/host_key")),
            ACCOUNT,
            &self.genesis,
            host_id,
            host_trust_gen,
            key.as_32().unwrap(),
        )
        .unwrap();
        host_enc_key(
            host_id,
            host_trust_gen,
            &key,
            &sig,
            retire_previous,
            ENTRY_T0,
        )
        .unwrap()
    }

    /// A body from `device` to host-b at generation 1, sealed to
    /// `enc_name`, the id of `id_label`, signed at the head of L + `head`.
    fn fields(&self, id_label: &str, device: &str, enc_name: &str, head: &[&str]) -> NativeFields {
        NativeFields {
            account_id: ACCOUNT.into(),
            genesis_hash: self.genesis,
            device_id: device.into(),
            recipient: HostRef {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            },
            enc_kid: enc_kid(&self.public(&format!("{enc_name}/enc"))).unwrap(),
            id: id(id_label),
            created_at: T0,
            expires_at: EXPIRES,
            signed_at_head: self.list(head).head(),
        }
    }

    /// Records an object and what makes it.
    fn record(&mut self, label: &str, note: &str, object: SignedObject, extra: Value) {
        let kind = match object.label() {
            SignLabel::NativeEnvelope => "native",
            SignLabel::Envelope => "envelope",
            other => panic!("{label}: {other:?}"),
        };
        let mut v = json!({
            "label": label,
            "note": note,
            "kind": kind,
            "object": object.to_json(),
            "jcs": object.jcs(),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        assert!(
            self.objects.insert(label.to_owned(), object).is_none(),
            "{label}"
        );
        self.object_vectors.push(v);
    }

    /// The seal's inputs and outputs.
    fn sealed(
        &self,
        info: &[u8],
        object: &SignedObject,
        plaintext: &[u8],
        to: &str,
        ikm_label: &str,
    ) -> Value {
        let part = object.sealed().unwrap();
        let mut v = json!({
            "to": to,
            "info_hex": hex(info),
            "sealed_hash": Hash32::of_enc(&[&part.enc, &part.ct]).to_hex(),
            "ikm_label": ikm_label,
            "ikmE_hex": hex(&ikm(ikm_label)),
        });
        if plaintext.len() > 4096 {
            v["plaintext_bytes"] = plaintext.len().into();
            v["plaintext_sha256"] = hex(&Sha256::digest(plaintext)).into();
        } else {
            v["plaintext"] = std::str::from_utf8(plaintext).unwrap().into();
        }
        v
    }

    /// `plain` sealed by the shared core's builder to `to`, signed by the
    /// sender's `auth_key`.
    fn seal(
        &mut self,
        label: &str,
        note: &str,
        fields: NativeFields,
        plain: NativePlain,
        to: &str,
    ) {
        let ikm_label = format!("native-envelope {label}");
        let signer = format!("{}/auth", fields.device_id);
        let object = seal_native_envelope_with_ikm(
            &self.book.provider,
            &KeyId::new(&signer),
            &fields,
            &plain,
            &self.public(&format!("{to}/enc")),
            &ikm(&ikm_label),
        )
        .unwrap_or_else(|e| panic!("{label}: {e}"));
        let sealed = self.sealed(
            &native_seal_info(&fields),
            &object,
            &plain.sealed_bytes(&fields).unwrap(),
            to,
            &ikm_label,
        );
        let extra = json!({"signed_with": signer, "built": true, "sealed": sealed});
        self.record(label, note, object, extra);
    }

    /// Raw `plaintext` (one no builder seals) under the same seal and
    /// signature.
    fn seal_raw(
        &mut self,
        label: &str,
        note: &str,
        fields: NativeFields,
        plaintext: &[u8],
        to: &str,
    ) {
        let ikm_label = format!("native-envelope {label}");
        let info = native_seal_info(&fields);
        let sealed = hpke::seal_with_ikm(
            self.public(&format!("{to}/enc")).as_32().unwrap(),
            &info,
            b"",
            plaintext,
            &ikm(&ikm_label),
        )
        .unwrap();
        let signer = format!("{}/auth", fields.device_id);
        let body = NativeBody {
            fields,
            sealed_hash: sealed.hash(),
        };
        let object = SignedObject::sign(&self.book.provider, &KeyId::new(&signer), body.to_value())
            .unwrap()
            .with_sealed(SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            });
        let details = self.sealed(&info, &object, plaintext, to, &ikm_label);
        let extra = json!({"signed_with": signer, "built": false, "sealed": details});
        self.record(label, note, object, extra);
    }

    /// `from`'s body with `edit` applied, re-signed by `by`, its sealed
    /// part kept.
    fn resign(
        &mut self,
        label: &str,
        note: &str,
        from: &str,
        by: &str,
        edit: impl FnOnce(&mut NativeFields),
    ) {
        let source = self.objects[from].clone();
        let mut body = NativeBody::from_object(&source).unwrap();
        edit(&mut body.fields);
        let signer = format!("{by}/auth");
        let object = SignedObject::sign(&self.book.provider, &KeyId::new(&signer), body.to_value())
            .unwrap()
            .with_sealed(source.sealed().unwrap().clone());
        let extra = json!({"signed_with": signer, "built": false, "sealed_from": from});
        self.record(label, note, object, extra);
    }

    /// `from`'s wire object with `edit` applied after signing.
    fn edit(&mut self, label: &str, note: &str, from: &str, edit: impl FnOnce(&mut Value)) {
        let mut wire = self.objects[from].to_json();
        edit(&mut wire);
        let object = SignedObject::from_strict(&strict(&wire)).unwrap();
        let extra = json!({"built": false, "edited_from": from});
        self.record(label, note, object, extra);
    }

    fn recipient(&self, me: Me) -> Recipient {
        let kid = |name: &str| enc_kid_bytes(&self.public(&format!("{name}/enc"))).unwrap();
        Recipient {
            host_id: me.host_id.into(),
            host_trust_gen: me.host_trust_gen,
            keys: me
                .keys
                .iter()
                .map(|name| (KeyId::new(format!("{name}/enc")), kid(name)))
                .collect(),
            generated: me.generated.iter().map(|name| kid(name)).collect(),
        }
    }

    /// A check: the verdict `expect` of `call` on `object`, on L + `chain`,
    /// by `me`, at `now`; checked against the shared core here.
    #[allow(clippy::too_many_arguments)]
    fn check_call(
        &mut self,
        label: &str,
        note: &str,
        call: &str,
        object: &str,
        chain: &[&str],
        me: Me,
        now: u64,
        expect: Value,
    ) {
        self.check_call_at(label, note, call, object, (chain, false), me, now, expect)
    }

    /// [`Gen::check_call`] on `chain.0`, its pending recoveries' waits
    /// ended when `chain.1` (`wait_ended` in the file).
    #[allow(clippy::too_many_arguments)]
    fn check_call_at(
        &mut self,
        label: &str,
        note: &str,
        call: &str,
        object: &str,
        chain: (&[&str], bool),
        me: Me,
        now: u64,
        expect: Value,
    ) {
        let (chain, wait_ended) = chain;
        let got = run_check(
            call,
            &self.objects[object],
            &self.list_at(chain, wait_ended),
            &self.recipient(me),
            &self.book.provider,
            now,
        )
        .0;
        assert_eq!(got, expect, "{label}");
        let mut case = json!({
            "label": label,
            "note": note,
            "object": object,
            "call": call,
            "chain": chain,
            "receiver": {
                "host_id": me.host_id,
                "host_trust_gen": me.host_trust_gen,
                "keys": me.keys,
                "generated": me.generated,
            },
            "now": now,
            "expect": expect,
        });
        if wait_ended {
            case["wait_ended"] = json!(true);
        }
        self.checks.push(case);
    }

    #[allow(clippy::too_many_arguments)]
    fn check(
        &mut self,
        label: &str,
        note: &str,
        object: &str,
        chain: &[&str],
        me: Me,
        now: u64,
        expect: Value,
    ) {
        self.check_call(
            label,
            note,
            "open_native_envelope",
            object,
            chain,
            me,
            now,
            expect,
        );
    }

    /// At B, by host-b at generation 1, at NOW.
    fn at_b(&mut self, label: &str, note: &str, object: &str, expect: Value) {
        self.check(label, note, object, &B, HOST_B, NOW, expect);
    }

    fn refused(&self, object: &str, reason: &str) -> Value {
        json!({"verdict": "refused", "reason": reason,
               "evidence": evidence_hash(&self.objects[object]).to_hex()})
    }

    fn authenticated(&self, object: &str, reason: &str) -> Value {
        let body = self.objects[object].body();
        json!({"verdict": "refused_authenticated", "object_id": body["id"], "reason": reason,
               "device_id": body["sender"]["device_id"]})
    }

    /// A refusal after a strict read of a task: what a closed record needs,
    /// its task and workflow ids and the body's `expires_at`.
    fn read(&self, object: &str, reason: &str) -> Value {
        let mut v = self.authenticated(object, reason);
        let sealed = self
            .object_vectors
            .iter()
            .find(|o| o["label"] == object)
            .unwrap()["sealed"]["plaintext"]
            .as_str()
            .unwrap();
        let task = &serde_json::from_str::<Value>(sealed).unwrap()["task"];
        v["closed"] = json!({"task_id": task["task_id"], "workflow_id": task["workflow_id"],
                             "expires_at": self.objects[object].body()["expires_at"]});
        v
    }

    fn standing(
        &mut self,
        label: &str,
        note: &str,
        chain: &[&str],
        device: &str,
        signed_seq: u64,
        expect: &str,
    ) {
        self.standing_at(label, note, (chain, false), device, signed_seq, expect);
    }

    /// [`Gen::standing`] on `chain.0`, its pending recoveries' waits ended
    /// when `chain.1`.
    fn standing_at(
        &mut self,
        label: &str,
        note: &str,
        chain: (&[&str], bool),
        device: &str,
        signed_seq: u64,
        expect: &str,
    ) {
        let (chain, wait_ended) = chain;
        let got = native_standing(&self.list_at(chain, wait_ended), device, signed_seq)
            .err()
            .unwrap_or("holds");
        assert_eq!(got, expect, "{label}");
        let mut case = json!({
            "label": label, "note": note, "chain": chain, "device_id": device,
            "signed_seq": signed_seq, "expect": expect,
        });
        if wait_ended {
            case["wait_ended"] = json!(true);
        }
        self.standings.push(case);
    }

    fn recipient_case(
        &mut self,
        label: &str,
        note: &str,
        chain: &[&str],
        host_id: &str,
        expect: Value,
    ) {
        let got = match native_recipient(&self.list(chain), host_id) {
            Ok(to) => {
                let name = key_name(self.book, &to.enc_key);
                json!({"host_id": to.host.host_id, "host_trust_gen": to.host.host_trust_gen,
                       "enc_kid": to.enc_kid, "key": name})
            }
            Err(reason) => json!({"reason": reason}),
        };
        assert_eq!(got, expect, "{label}");
        self.recipients.push(json!({
            "label": label, "note": note, "chain": chain, "host_id": host_id, "expect": expect,
        }));
    }

    fn claim(&mut self, label: &str, note: &str, first: &str, then: &str, expect: &str) {
        let by_label = |g: &Gen, l: &str| -> (Value, SignedObject) {
            let c = g.checks.iter().find(|c| c["label"] == l).unwrap();
            (
                c["expect"].clone(),
                g.objects[c["object"].as_str().unwrap()].clone(),
            )
        };
        let (a, ao) = by_label(self, first);
        let (b, bo) = by_label(self, then);
        assert_eq!(
            relation(claim_of(&a, &ao), claim_of(&b, &bo)),
            expect,
            "{label}"
        );
        self.claims.push(json!({
            "label": label, "note": note, "first": first, "then": then, "expect": expect,
        }));
    }
}

/// The r9-vectors-keys name of an encryption key.
fn key_name(book: &Book, key: &PublicKey) -> String {
    book.keys
        .as_object()
        .unwrap()
        .keys()
        .find(|name| {
            book.keys[name.as_str()].get("enc").is_some()
                && book
                    .provider
                    .public_key(&KeyId::new(format!("{name}/enc")))
                    .ok()
                    .as_ref()
                    == Some(key)
        })
        .unwrap()
        .clone()
}

/// A check's verdict through the shared core.
fn run_check(
    call: &str,
    object: &SignedObject,
    list: &Membership,
    me: &Recipient,
    provider: &dyn KeyProvider,
    now: u64,
) -> (Value, Option<Vec<u8>>) {
    match call {
        "open_native_envelope" => {
            verdict_json(open_native_envelope(object, list, me, provider, now))
        }
        "open_envelope" => (
            host_verdict_json(open_envelope(object, list, me, provider, now)),
            None,
        ),
        other => panic!("{other}"),
    }
}

/// A memory snapshot of `text`.
fn memory(snapshot_id: &str, text: &str) -> ContextSnapshot {
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: snapshot_id.into(),
        version: 1,
        digest: digest(text.as_bytes()),
        text: text.into(),
    }
}

/// The phone's task for host-b's session: `work_enqueue`'s fields.
fn task_plain(f: &NativeFields) -> NativePlain {
    let host = HostTarget {
        account_id: f.account_id.clone(),
        atem_device_id: f.recipient.host_id.clone(),
        host_trust_gen: f.recipient.host_trust_gen,
    };
    NativePlain::Task {
        task: WorkTask {
            task_id: task_id(),
            workflow_id: id("workflow"),
            target: Target::new(
                host.clone(),
                Aim::Session {
                    session_id: SESSION.into(),
                    process_gen: id("process"),
                },
            )
            .unwrap(),
            expires_at: f.expires_at,
            prompt: "Fix the failing test in tests/orders.rs".into(),
            context: vec![memory("ctx-1", "The orders API moved to /v2.")],
            attachments: vec![],
            mark: None,
        },
        host,
    }
}

fn with_task(
    plain: &NativePlain,
    change: impl FnOnce(&mut WorkTask, &mut HostTarget),
) -> NativePlain {
    let mut plain = plain.clone();
    if let NativePlain::Task { task, host, .. } = &mut plain {
        change(task, host);
    }
    plain
}

/// The task's own id: never an object's id (§1.6).
fn task_id() -> String {
    id("the task's id")
}

fn cancel() -> NativePlain {
    NativePlain::Cancel { task_id: task_id() }
}

fn open_by(device: &str) -> Value {
    json!({"verdict": "open", "sender": format!("member:{device}")})
}

fn pending(device: &str) -> Value {
    json!({"verdict": "pending", "device_id": device})
}

/// The phone's task with a memory snapshot whose text holds `quotes` quotes
/// (two bytes each in JSON) in 128 KiB, as `jcs`, whatever its size.
fn task_of(f: &NativeFields, quotes: usize) -> String {
    let text = format!("{}{}", "\"".repeat(quotes), "a".repeat(128 * 1024 - quotes));
    let plain = with_task(&task_plain(f), |task, _| {
        task.context = vec![memory("ctx-1", &text)]
    });
    let NativePlain::Task { host, task } = plain else {
        unreachable!()
    };
    jcs(&json!({"kind": "task", "host": host, "task": task})).unwrap()
}

/// The native-envelope vectors file, as `write_native_envelope_vectors`
/// writes it.
fn native_envelope_vectors() -> Value {
    let book = Book::load();
    let mut g = Gen::new(&book);
    let on_b =
        |more: &[&'static str]| -> Vec<&'static str> { B.iter().chain(more).copied().collect() };

    // The device list.
    let add_b = Action::AddHost {
        host: HostRecord {
            host_id: "host-b".into(),
            host_trust_gen: 1,
            host_key: g.public("host-b/host_key"),
            machine: None,
        },
    };
    g.entry(
        "N7_add_host_b",
        &[],
        "add_host host-b at generation 1 (its key host-b)",
        "dev-mac",
        add_b,
    );
    let enc_b = g.enc_key("host-b", 1, "host-b", "host-b-enc-1", false);
    g.entry(
        "N8_enc_b",
        &B[..1],
        "host_enc_key: host-b's key host-b-enc-1",
        "dev-mac",
        enc_b,
    );
    let desk = g.native_member("dev-desk", &[Role::Control, Role::View]);
    g.entry(
        "N9_add_desk",
        &B[..2],
        "add dev-desk, a native with an Ed25519 auth_key, roles control and view: list B, head 9",
        "dev-mac",
        Action::Add { member: desk },
    );
    g.entry(
        "N10_demote_phone",
        &B,
        "set_roles dev-phone [view]: it no longer holds control",
        "dev-mac",
        Action::SetRoles {
            device_id: "dev-phone".into(),
            change: RolesChange::Native([Role::View].into_iter().collect()),
        },
    );
    g.entry(
        "N11_promote_phone",
        &on_b(&["N10_demote_phone"]),
        "set_roles dev-phone [control, manage, view] again",
        "dev-mac",
        Action::SetRoles {
            device_id: "dev-phone".into(),
            change: RolesChange::Native(
                [Role::Control, Role::Manage, Role::View]
                    .into_iter()
                    .collect(),
            ),
        },
    );
    g.entry(
        "N10_remove_phone",
        &B,
        "remove dev-phone",
        "dev-mac",
        Action::Remove {
            device_id: "dev-phone".into(),
        },
    );
    let newmac = g.native_member("dev-newmac", &[Role::Control, Role::Manage, Role::View]);
    g.entry(
        "N10_recovery_newmac",
        &B,
        "recovery_add dev-newmac, signed by the genesis recovery key: pending (24 h on the host clock)",
        RECOVERY_SIGNER,
        Action::RecoveryAdd { member: newmac },
    );
    let target = g.entries["N10_recovery_newmac"].hash();
    g.entry(
        "N11_approve_newmac",
        &on_b(&["N10_recovery_newmac"]),
        "recovery_approve of N10_recovery_newmac by dev-mac: dev-newmac in effect from seq 11",
        "dev-mac",
        Action::RecoveryApprove { target },
    );
    g.entry(
        "N11_veto_newmac",
        &on_b(&["N10_recovery_newmac"]),
        "recovery_veto of N10_recovery_newmac by dev-mac: cancelled, never a member",
        "dev-mac",
        Action::RecoveryVeto { target },
    );
    let rotate = g.enc_key("host-b", 1, "host-b", "host-b-enc-2", false);
    g.entry(
        "N12_rotate_after_veto",
        &on_b(&["N10_recovery_newmac", "N11_veto_newmac"]),
        "host_enc_key: host-b rotates to host-b-enc-2 after the veto (a head beyond it)",
        "dev-mac",
        rotate.clone(),
    );
    g.entry(
        "N11_rotate_after_recovery",
        &on_b(&["N10_recovery_newmac"]),
        "host_enc_key: host-b rotates to host-b-enc-2 while dev-newmac's recovery_add waits (a head after it)",
        "dev-mac",
        rotate.clone(),
    );
    g.entry(
        "N10_rotate_b",
        &B,
        "host_enc_key: host-b rotates to host-b-enc-2 (the previous key opens for its 24 h window)",
        "dev-mac",
        rotate,
    );
    let retire = g.enc_key("host-b", 1, "host-b", "host-b-enc-2", true);
    g.entry(
        "N10_rotate_b_retire",
        &B,
        "host_enc_key: host-b rotates to host-b-enc-2 with retire_previous",
        "dev-mac",
        retire,
    );
    let reverify = Action::AddHost {
        host: HostRecord {
            host_id: "host-b".into(),
            host_trust_gen: 2,
            host_key: g.public("host-b-gen-2/host_key"),
            machine: None,
        },
    };
    g.entry(
        "N10_reverify_b",
        &B,
        "host-b verified again: add_host at generation 2 (its key host-b-gen-2): no host_enc_key yet",
        "dev-mac",
        reverify,
    );
    let enc_gen2 = g.enc_key("host-b", 2, "host-b-gen-2", "host-b-enc-2", false);
    g.entry(
        "N11_enc_b_gen_2",
        &on_b(&["N10_reverify_b"]),
        "host_enc_key: host-b's key host-b-enc-2 for generation 2",
        "dev-mac",
        enc_gen2,
    );
    g.entry(
        "N10_remove_host_b",
        &B,
        "remove_host host-b",
        "dev-mac",
        Action::RemoveHost {
            host_id: "host-b".into(),
        },
    );

    // Objects to host-b, sealed to host-b-enc-1, signed at B's head (but
    // where the point is another).
    let to_b = |g: &Gen, label: &str, device: &str| g.fields(label, device, "host-b-enc-1", &B);
    let f = to_b(&g, "task", "dev-phone");
    let task = task_plain(&f);
    g.seal(
        "task",
        "dev-phone's task (P-256): work_enqueue's fields",
        f,
        task.clone(),
        "host-b-enc-1",
    );
    let f = to_b(&g, "task_resealed", "dev-phone");
    let mut same = f.clone();
    same.id = id("task");
    g.seal(
        "task_resealed",
        "the same body as task (its id too), sealed again from another ephemeral: another sealed part under the same (device_id, id)",
        same,
        task.clone(),
        "host-b-enc-1",
    );
    let f = to_b(&g, "task_desk", "dev-desk");
    g.seal(
        "task_desk",
        "dev-desk's task (Ed25519)",
        f.clone(),
        task_plain(&f),
        "host-b-enc-1",
    );
    let f = to_b(&g, "cancel", "dev-phone");
    g.seal(
        "cancel",
        "a cancel of the task",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let f = to_b(&g, "interrupt", "dev-phone");
    g.seal(
        "interrupt",
        "an interrupt of the task: a plain stop",
        f,
        NativePlain::Interrupt {
            task_id: task_id(),
            rollback: None,
        },
        "host-b-enc-1",
    );
    let f = to_b(&g, "interrupt_rollback", "dev-phone");
    g.seal(
        "interrupt_rollback",
        "an interrupt with a rollback: stop, then a rollback task of the fresh id rollback.task_id to the same session (owner decision 2026-12-15)",
        f,
        NativePlain::Interrupt {
            task_id: task_id(),
            rollback: Some(NativeRollback {
                task_id: id("rollback"),
            }),
        },
        "host-b-enc-1",
    );
    let f = to_b(&g, "task_to_a_project", "dev-phone");
    let to_a_project = with_task(&task_plain(&f), |task, host| {
        task.target = Target::new(
            host.clone(),
            Aim::Project {
                project_id: id("project"),
                repo: Some("api".into()),
                session: None,
            },
        )
        .unwrap()
    });
    g.seal(
        "task_to_a_project",
        "a task to an address: a project of host-b's, narrowed to one repo",
        f,
        to_a_project,
        "host-b-enc-1",
    );
    for (label, note, bytes) in [
        (
            "task_max",
            "a task whose plaintext is 245,760 bytes, the bound (a 128 KiB snapshot whose quotes JSON escapes): the object fits a 512 KiB mailbox call, and its context is over a task's; no builder seals it",
            240 * 1024,
        ),
        (
            "task_over",
            "a task whose plaintext is a byte over the bound; no builder seals it",
            240 * 1024 + 1,
        ),
    ] {
        let f = to_b(&g, label, "dev-phone");
        let text = task_of(&f, bytes - task_of(&f, 0).len());
        assert_eq!(text.len(), bytes);
        g.seal_raw(label, note, f, text.as_bytes(), "host-b-enc-1");
    }
    let f = g.fields(
        "task_newmac",
        "dev-newmac",
        "host-b-enc-1",
        &on_b(&["N10_recovery_newmac"]),
    );
    g.seal(
        "task_newmac",
        "dev-newmac's task signed at the head of B + N10_recovery_newmac (seq 10, its recovery_add)",
        f.clone(),
        task_plain(&f),
        "host-b-enc-1",
    );
    let f = g.fields(
        "task_newmac_11",
        "dev-newmac",
        "host-b-enc-1",
        &on_b(&["N10_recovery_newmac", "N11_approve_newmac"]),
    );
    g.seal(
        "task_newmac_11",
        "dev-newmac's task signed at the head of B + N10_recovery_newmac + N11_approve_newmac (seq 11)",
        f.clone(),
        task_plain(&f),
        "host-b-enc-1",
    );
    let f = to_b(&g, "task_ipad", "dev-ipad");
    g.seal(
        "task_ipad",
        "dev-ipad's task (removed at L's seq 6)",
        f.clone(),
        task_plain(&f),
        "host-b-enc-1",
    );
    let f = to_b(&g, "cancel_service", "svc-discord");
    g.seal(
        "cancel_service",
        "a cancel from svc-discord, a service member",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let f = to_b(&g, "cancel_evil", "dev-evil");
    g.seal(
        "cancel_evil",
        "a cancel from dev-evil, a device no entry names",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let f = g.fields("cancel_desk_at_8", "dev-desk", "host-b-enc-1", &B8);
    g.seal(
        "cancel_desk_at_8",
        "a cancel from dev-desk signed at seq 8, before its add (seq 9)",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "wrong_hash", "dev-phone");
    f.signed_at_head.hash = g.entries["N8_enc_b"].hash();
    g.seal(
        "wrong_hash",
        "a cancel whose signed_at_head is seq 9 with the hash of the entry at seq 8",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "pin_mismatch", "dev-phone");
    f.account_id = "acct-other".into();
    g.seal(
        "pin_mismatch",
        "a cancel naming another account",
        f,
        cancel(),
        "host-b-enc-1",
    );
    let f = g.fields(
        "cancel_to_new_key",
        "dev-phone",
        "host-b-enc-2",
        &on_b(&["N10_rotate_b"]),
    );
    g.seal(
        "cancel_to_new_key",
        "a cancel sealed to host-b's new key host-b-enc-2, signed at the head of B + N10_rotate_b (seq 10)",
        f,
        cancel(),
        "host-b-enc-2",
    );
    let mut f = to_b(&g, "bad_times", "dev-phone");
    f.expires_at = f.created_at;
    g.seal_raw(
        "bad_times",
        "a cancel whose expires_at equals its created_at; no builder seals it",
        f,
        &plaintext_bytes(&cancel()),
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "lifetime_too_long", "dev-phone");
    f.expires_at = f.created_at + 86_400_001;
    g.seal_raw(
        "lifetime_too_long",
        "a cancel that expires 24 h and 1 ms after its created_at; no builder seals it",
        f,
        &plaintext_bytes(&cancel()),
        "host-b-enc-1",
    );

    // Plaintexts no builder seals.
    let the_task = task_id();
    let rollback = id("rollback");
    let v5 = "9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d";
    let raw: Vec<(&str, &str, String, &str)> = vec![
        (
            "plaintext_null",
            "a cancel holding a null member",
            format!(r#"{{"kind":"cancel","note":null,"task_id":"{the_task}"}}"#),
            "plaintext_null",
        ),
        (
            "plaintext_not_canonical",
            "a cancel whose members aren't in canonical order",
            format!(r#"{{"task_id":"{the_task}","kind":"cancel"}}"#),
            "plaintext_malformed",
        ),
        (
            "plaintext_unknown_field",
            "a cancel with a field no kind has",
            format!(r#"{{"kind":"cancel","note":"x","task_id":"{the_task}"}}"#),
            "plaintext_malformed",
        ),
        (
            "delete",
            "the design's delete kind, no longer a kind (owner decision 2026-12-15: interrupt in its place)",
            format!(r#"{{"kind":"delete","task_id":"{the_task}"}}"#),
            "plaintext_malformed",
        ),
        (
            "cancel_v5",
            "a cancel naming a UUID v5: a task's id is a UUID v4",
            format!(r#"{{"kind":"cancel","task_id":"{v5}"}}"#),
            "plaintext_malformed",
        ),
        (
            "rollback_no_id",
            "an interrupt whose rollback has no task_id",
            format!(r#"{{"kind":"interrupt","rollback":{{}},"task_id":"{the_task}"}}"#),
            "plaintext_malformed",
        ),
        (
            "rollback_v5",
            "an interrupt whose rollback's task_id isn't a UUID v4",
            format!(
                r#"{{"kind":"interrupt","rollback":{{"task_id":"{v5}"}},"task_id":"{the_task}"}}"#
            ),
            "plaintext_malformed",
        ),
        (
            "rollback_same_id",
            "an interrupt whose rollback's task_id is the interrupted task's",
            format!(
                r#"{{"kind":"interrupt","rollback":{{"task_id":"{the_task}"}},"task_id":"{the_task}"}}"#
            ),
            "plaintext_malformed",
        ),
        (
            "rollback_unknown_field",
            "an interrupt whose rollback has a field besides task_id",
            format!(
                r#"{{"kind":"interrupt","rollback":{{"note":"x","task_id":"{rollback}"}},"task_id":"{the_task}"}}"#
            ),
            "plaintext_malformed",
        ),
        (
            "cancel_pad",
            "a cancel carrying a pad: only a task takes one (a stop is never padded)",
            format!(r#"{{"kind":"cancel","pad":" ","task_id":"{the_task}"}}"#),
            "plaintext_malformed",
        ),
    ];
    for (label, note, text, _) in &raw {
        let f = to_b(&g, label, "dev-phone");
        let note = format!("{note}; no builder seals it");
        g.seal_raw(label, &note, f, text.as_bytes(), "host-b-enc-1");
    }
    let f = to_b(&g, "task", "dev-phone");
    let mismatched: Vec<(&str, &str, NativePlain, &str)> = vec![
        (
            "task_another_host",
            "a task whose host names host-a",
            with_task(&task_plain(&f), |_, host| {
                host.atem_device_id = "host-a".into()
            }),
            "plaintext_mismatch",
        ),
        (
            "task_another_expiry",
            "a task whose expires_at isn't the body's",
            with_task(&task_plain(&f), |task, _| task.expires_at = T0 + 60_000),
            "plaintext_mismatch",
        ),
        (
            "task_attachments",
            "a task carrying an attachment: none in this version",
            with_task(&task_plain(&f), |task, _| {
                task.attachments = vec![atem_client::session::attachments::Attachment {
                    attachment_id: id("screenshot"),
                    digest: digest(b"png"),
                    size: 68,
                    media_type: "image/png".into(),
                }]
            }),
            "attachments_not_allowed",
        ),
        (
            "task_mark",
            "a task carrying a mark, its screenshot no file of this version",
            with_task(&task_plain(&f), |task, _| {
                task.mark = Some(MarkTask {
                    mark_id: "mark_1".into(),
                    url: "http://localhost:3000/".into(),
                    title: "Orders".into(),
                    screenshot: atem_client::session::attachments::Attachment {
                        attachment_id: id("screenshot"),
                        digest: digest(b"png"),
                        size: 68,
                        media_type: "image/png".into(),
                    },
                    annotations: vec![],
                })
            }),
            "attachments_not_allowed",
        ),
        (
            "task_blank_prompt",
            "a task whose prompt is blank: not a WorkTask work_enqueue takes",
            with_task(&task_plain(&f), |task, _| task.prompt = "  ".into()),
            "invalid_task",
        ),
    ];
    for (label, note, plain, _) in &mismatched {
        let f = to_b(&g, label, "dev-phone");
        let text = plaintext_bytes(plain);
        let note = format!("{note}; no builder seals it");
        g.seal_raw(label, &note, f, &text, "host-b-enc-1");
    }
    // A task's ids out of their grammar, written as JSON: nothing builds it.
    let task_text = |edit: &dyn Fn(&mut Value)| {
        let NativePlain::Task { host, task } = task_plain(&f) else {
            unreachable!()
        };
        let mut task = serde_json::to_value(task).unwrap();
        edit(&mut task);
        jcs(&json!({"kind": "task", "host": host, "task": task})).unwrap()
    };
    for (label, note, text) in [
        (
            "task_id_not_uuid",
            "a task whose task_id is \"not-a-uuid\"; no builder seals it",
            task_text(&|t| t["task_id"] = json!("not-a-uuid")),
        ),
        (
            "workflow_id_not_uuid",
            "a task whose workflow_id is \"not-a-uuid\"; no builder seals it",
            task_text(&|t| t["workflow_id"] = json!("not-a-uuid")),
        ),
        (
            "task_far_expiry",
            "a task whose expires_at is 2^53 - 1, against the body's hour; no builder seals it",
            task_text(&|t| t["expires_at"] = json!(9_007_199_254_740_991u64)),
        ),
    ] {
        let f = to_b(&g, label, "dev-phone");
        g.seal_raw(label, note, f, text.as_bytes(), "host-b-enc-1");
    }
    let mut f = to_b(&g, "id_is_task_id", "dev-phone");
    f.id = task_id();
    let text = plaintext_bytes(&task_plain(&f));
    g.seal_raw(
        "id_is_task_id",
        "a task whose object id is its own task id; no builder seals it",
        f,
        &text,
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "id_is_workflow_id", "dev-phone");
    f.id = id("workflow");
    let text = plaintext_bytes(&task_plain(&f));
    g.seal_raw(
        "id_is_workflow_id",
        "a task whose object id is its own workflow id; no builder seals it",
        f,
        &text,
        "host-b-enc-1",
    );
    // The pad on the wire: spaces only, at most 4 KiB, read and dropped;
    // anything else in it, or one byte over, is malformed.
    let base = to_b(&g, "task", "dev-phone");
    let padded_text = |pad: &str| {
        let mut v: Value = serde_json::from_slice(&plaintext_bytes(&task_plain(&base))).unwrap();
        v["pad"] = json!(pad);
        jcs(&v).unwrap()
    };
    let f = to_b(&g, "task_pad_text", "dev-phone");
    g.seal_raw(
        "task_pad_text",
        "a task whose pad is text, not spaces (only spaces are a pad: no free-form field from a phone); no builder seals it",
        f.clone(),
        padded_text("not spaces").as_bytes(),
        "host-b-enc-1",
    );
    let f = to_b(&g, "task_pad_over", "dev-phone");
    g.seal_raw(
        "task_pad_over",
        "a task whose pad is 4,097 spaces, one over its bound; no builder seals it",
        f,
        padded_text(&" ".repeat(4097)).as_bytes(),
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "cancel_id_is_task_id", "dev-phone");
    f.id = task_id();
    g.seal_raw(
        "cancel_id_is_task_id",
        "a cancel whose object id is the task id it names; no builder seals it",
        f,
        &plaintext_bytes(&cancel()),
        "host-b-enc-1",
    );
    let mut f = to_b(&g, "id_is_rollback_id", "dev-phone");
    f.id = id("rollback");
    let interrupt = NativePlain::Interrupt {
        task_id: task_id(),
        rollback: Some(NativeRollback {
            task_id: id("rollback"),
        }),
    };
    g.seal_raw(
        "id_is_rollback_id",
        "an interrupt whose object id is its rollback's task id; no builder seals it",
        f,
        &plaintext_bytes(&interrupt),
        "host-b-enc-1",
    );
    let f = g.fields(
        "task_newmac_12",
        "dev-newmac",
        "host-b-enc-1",
        &on_b(&[
            "N10_recovery_newmac",
            "N11_veto_newmac",
            "N12_rotate_after_veto",
        ]),
    );
    g.seal_raw(
        "task_newmac_12",
        "dev-newmac's cancel signed at the head of B + N10_recovery_newmac + N11_veto_newmac + N12_rotate_after_veto (seq 12), after its recovery_add was vetoed (a stolen key, say); no builder of an honest phone seals it",
        f,
        &plaintext_bytes(&cancel()),
        "host-b-enc-1",
    );

    // A host's envelope, for the kinds' separation.
    let host_fields = MailFields {
        account_id: ACCOUNT.into(),
        genesis_hash: g.genesis,
        sender: HostRef {
            host_id: "host-a".into(),
            host_trust_gen: 1,
        },
        recipient: HostRef {
            host_id: "host-b".into(),
            host_trust_gen: 1,
        },
        enc_kid: enc_kid(&g.public("host-b-enc-1/enc")).unwrap(),
        id: id("host_cancel"),
        created_at: T0,
        expires_at: EXPIRES,
        signed_at_head: g.list(&B).head(),
        item: Some(MailItem {
            kind: Kind::Task,
            project_id: id("project"),
        }),
    };
    let ikm_label = "native-envelope host_cancel".to_owned();
    let host_cancel = seal_envelope_with_ikm(
        &book.provider,
        &KeyId::new("host-a/host_key"),
        &host_fields,
        &EnvelopePlain::Cancel { id: task_id() },
        &g.public("host-b-enc-1/enc"),
        &ikm(&ikm_label),
    )
    .unwrap();
    g.record(
        "host_cancel",
        "a host sender's atem-envelope (host-a to host-b): a cancel",
        host_cancel,
        json!({"signed_with": "host-a/host_key", "built": true}),
    );

    // Copies changed after signing, and re-signed ones.
    g.resign(
        "resigned",
        "dev-desk strips the phone's task and re-signs it as its own (sender dev-desk): its signature verifies, but the seal's info binds dev-phone. Its verdict claims (dev-desk, id), never dev-phone's",
        "task",
        "dev-desk",
        |f| f.device_id = "dev-desk".into(),
    );
    g.resign(
        "resigned_keeping_sender",
        "another device's signature over the phone's body as it is (sender dev-phone): a forgery",
        "task",
        "dev-desk",
        |_| {},
    );
    g.resign(
        "forged_by_evil",
        "dev-evil, never a member, signs the phone's body as it is",
        "task",
        "dev-evil",
        |_| {},
    );
    g.edit(
        "edited",
        "the task with created_at changed after signing",
        "task",
        |v| v["body"]["created_at"] = json!(T0 + 1),
    );
    g.edit(
        "body_unknown_field",
        "the task with a field added to its body",
        "task",
        |v| v["body"]["note"] = json!("x"),
    );
    g.edit(
        "tampered_ct",
        "the task with a byte of its ciphertext changed after signing",
        "task",
        |v| {
            let mut ct = b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = b64u(&ct).into();
        },
    );
    g.edit("bare", "the task without its sealed part", "task", |v| {
        let o = v.as_object_mut().unwrap();
        o.remove("enc");
        o.remove("ct");
    });
    g.edit(
        "host_relabelled",
        "a host's envelope with its body's type changed to atem-native-envelope",
        "host_cancel",
        |v| v["body"]["type"] = json!("atem-native-envelope"),
    );

    // The verdicts.
    for (label, object, device, note) in [
        (
            "task_opens",
            "task",
            "dev-phone",
            "checks 1 to 6 pass: a P-256 native's task",
        ),
        (
            "task_desk_opens",
            "task_desk",
            "dev-desk",
            "an Ed25519 native's task",
        ),
        ("cancel_opens", "cancel", "dev-phone", "a cancel"),
        (
            "interrupt_opens",
            "interrupt",
            "dev-phone",
            "an interrupt, a plain stop",
        ),
        (
            "interrupt_rollback_opens",
            "interrupt_rollback",
            "dev-phone",
            "an interrupt with a rollback",
        ),
        (
            "task_to_a_project_opens",
            "task_to_a_project",
            "dev-phone",
            "a task to an address",
        ),
        (
            "task_resealed_opens",
            "task_resealed",
            "dev-phone",
            "the same id sealed again opens on its own (the host's claim is what refuses it, see claims)",
        ),
        (
            "task_again",
            "task",
            "dev-phone",
            "the same copy again: the same verdict (the host's claim makes it a duplicate)",
        ),
    ] {
        g.at_b(label, note, object, open_by(device));
    }
    let e = g.authenticated("task_over", "plaintext_too_large");
    g.at_b(
        "task_over",
        "a plaintext a byte over the bound",
        "task_over",
        e,
    );
    // 1.
    let e = g.refused("host_cancel", "wrong_kind");
    g.at_b(
        "host_envelope_wrong_kind",
        "a host sender's atem-envelope given to open_native_envelope",
        "host_cancel",
        e,
    );
    let e = g.refused("task", "wrong_kind");
    g.check_call(
        "native_to_a_host_reader",
        "a native's object given to open_envelope (a host's reader): another kind",
        "open_envelope",
        "task",
        &B,
        HOST_B,
        NOW,
        e,
    );
    let e = g.refused("host_relabelled", "malformed");
    g.at_b(
        "host_relabelled",
        "a host's envelope relabelled as a native's: its body isn't one",
        "host_relabelled",
        e,
    );
    let e = g.refused("bare", "malformed");
    g.at_b("bare", "a native envelope carries enc and ct", "bare", e);
    let e = g.refused("body_unknown_field", "malformed");
    g.at_b(
        "body_unknown_field",
        "a body field no envelope has",
        "body_unknown_field",
        e,
    );
    let e = g.refused("pin_mismatch", "pin_mismatch");
    g.at_b("pin_mismatch", "another account", "pin_mismatch", e);
    // 2.
    let e = g.refused("task", "not_for_this_host");
    g.check(
        "another_host",
        "a copy handed to another host (host-a)",
        "task",
        &B,
        Me {
            host_id: "host-a",
            host_trust_gen: 1,
            keys: &[],
            generated: &[],
        },
        NOW,
        e,
    );
    let e = g.refused("task", "recipient_generation_not_current");
    g.check(
        "another_generation",
        "host-b verified again (generation 2): mail to its generation 1 never opens",
        "task",
        &on_b(&["N10_reverify_b", "N11_enc_b_gen_2"]),
        Me {
            host_id: "host-b",
            host_trust_gen: 2,
            keys: &["host-b-enc-2"],
            generated: &["host-b-enc-2"],
        },
        NOW,
        e,
    );
    g.check(
        "previous_key_opens",
        "a routine rotation: the previous key opens while the host lists it (its 24 h window)",
        "task",
        &on_b(&["N10_rotate_b"]),
        Me {
            keys: &["host-b-enc-2", "host-b-enc-1"],
            ..HOST_B
        },
        NOW,
        open_by("dev-phone"),
    );
    let e = g.refused("task", "enc_key_not_accepted");
    g.check(
        "previous_key_window_over",
        "the same once the window is over: the host lists the new key only",
        "task",
        &on_b(&["N10_rotate_b"]),
        Me {
            keys: &["host-b-enc-2"],
            ..HOST_B
        },
        NOW,
        e,
    );
    let e = g.refused("task", "enc_key_not_accepted");
    g.check(
        "retired_key",
        "a rotation with retire_previous: the old key opens nothing",
        "task",
        &on_b(&["N10_rotate_b_retire"]),
        Me {
            keys: &["host-b-enc-2"],
            ..HOST_B
        },
        NOW,
        e,
    );
    g.check(
        "new_key_opens",
        "sealed to the new key once the host has the rotation",
        "cancel_to_new_key",
        &on_b(&["N10_rotate_b"]),
        Me {
            keys: &["host-b-enc-2", "host-b-enc-1"],
            ..HOST_B
        },
        NOW,
        open_by("dev-phone"),
    );
    g.at_b(
        "new_key_head_ahead_pending",
        "sealed to a key host-b made but hasn't applied, signed beyond its head: it waits (verified first)",
        "cancel_to_new_key",
        pending("dev-phone"),
    );
    let e = g.refused("cancel_to_new_key", "enc_key_not_accepted");
    g.check(
        "never_generated_key_head_ahead",
        "the same by a receiver that never made that key: refused, no wait",
        "cancel_to_new_key",
        &B,
        Me {
            generated: &["host-b-enc-1"],
            ..HOST_B
        },
        NOW,
        e,
    );
    // 3, at a head the list holds.
    let e = g.refused("cancel_evil", "unknown_sender");
    g.at_b(
        "unknown_sender",
        "no member entry names dev-evil",
        "cancel_evil",
        e,
    );
    let e = g.refused("cancel_service", "not_a_native");
    g.at_b(
        "not_a_native",
        "svc-discord is a service",
        "cancel_service",
        e,
    );
    let e = g.refused("task_ipad", "removed_sender");
    g.at_b(
        "removed_sender",
        "dev-ipad was removed at seq 6",
        "task_ipad",
        e,
    );
    let e = g.refused("task", "removed_sender");
    g.check(
        "removed_after_signing",
        "the task that opens at B, once dev-phone is removed",
        "task",
        &on_b(&["N10_remove_phone"]),
        HOST_B,
        NOW,
        e,
    );
    let e = g.refused("task_newmac", "sender_not_active");
    g.check(
        "recovery_pending",
        "dev-newmac's recovery_add still pending: it holds nothing",
        "task_newmac",
        &on_b(&["N10_recovery_newmac"]),
        HOST_B,
        NOW,
        e,
    );
    let e = g.refused("task_newmac", "sender_not_active");
    g.check(
        "recovery_cancelled",
        "dev-newmac's recovery_add vetoed: never a member",
        "task_newmac",
        &on_b(&["N10_recovery_newmac", "N11_veto_newmac"]),
        HOST_B,
        NOW,
        e,
    );
    g.check(
        "recovery_approved_opens",
        "dev-newmac in effect: its task signed at its recovery_add's head opens (control is admission's: native_standing refuses it, see standings)",
        "task_newmac",
        &on_b(&["N10_recovery_newmac", "N11_approve_newmac"]),
        HOST_B,
        NOW,
        open_by("dev-newmac"),
    );
    let e = g.refused("cancel_desk_at_8", "signed_at_head_before_member");
    g.at_b(
        "signed_at_head_before_member",
        "dev-desk signed at seq 8, before its add at seq 9",
        "cancel_desk_at_8",
        e,
    );
    let e = g.refused("wrong_hash", "signed_at_head_wrong_hash");
    g.at_b(
        "signed_at_head_wrong_hash",
        "signed_at_head names a wrong hash",
        "wrong_hash",
        e,
    );
    g.check(
        "demoted_opens",
        "dev-phone demoted after signing: control is no check of the open (native_standing refuses it at admission)",
        "task",
        &on_b(&["N10_demote_phone"]),
        HOST_B,
        NOW,
        open_by("dev-phone"),
    );
    // Beyond the head (L + N7 + N8, head 8).
    let at_8 = |g: &mut Gen, label: &str, note: &str, object: &str, now: u64, expect: Value| {
        g.check(label, note, object, &B8, HOST_B, now, expect)
    };
    at_8(
        &mut g,
        "head_ahead_pending",
        "signed at seq 9, beyond the receiver's head 8: verified, then pending",
        "task",
        NOW,
        pending("dev-phone"),
    );
    at_8(
        &mut g,
        "unknown_head_ahead_pending",
        "dev-desk, unknown at head 8, signed beyond it: pending (its key can't be checked yet)",
        "task_desk",
        NOW,
        pending("dev-desk"),
    );
    at_8(
        &mut g,
        "never_a_member_head_ahead_pending",
        "dev-evil, unknown at head 8, signed beyond it: pending",
        "cancel_evil",
        NOW,
        pending("dev-evil"),
    );
    let e = g.refused("task_ipad", "removed_sender");
    at_8(
        &mut g,
        "removed_head_ahead",
        "a removed member signed beyond the head: settled at any head (ids never return)",
        "task_ipad",
        NOW,
        e,
    );
    let e = g.refused("task_ipad", "expired");
    at_8(
        &mut g,
        "removed_head_ahead_times_first",
        "the same at its expires_at: the body's times come first",
        "task_ipad",
        EXPIRES,
        e,
    );
    let e = g.refused("cancel_service", "not_a_native");
    at_8(
        &mut g,
        "not_a_native_head_ahead",
        "a service signed beyond the head: settled at any head (a member's kind never changes)",
        "cancel_service",
        NOW,
        e,
    );
    let e = g.refused("resigned_keeping_sender", "bad_signature");
    at_8(
        &mut g,
        "head_ahead_bad_signature",
        "beyond the head, from a device the list holds: verified before it waits",
        "resigned_keeping_sender",
        NOW,
        e,
    );
    let e = g.refused("tampered_ct", "sealed_hash_mismatch");
    at_8(
        &mut g,
        "head_ahead_tampered_ct",
        "beyond the head: a variant of a known sender's object is refused, never held",
        "tampered_ct",
        NOW,
        e,
    );
    let e = g.refused("cancel_evil", "enc_key_not_accepted");
    g.check(
        "head_ahead_never_generated_key",
        "an unknown sender beyond the head, sealed to a key the receiver never made: refused, no wait",
        "cancel_evil",
        &B8,
        Me {
            keys: &[],
            generated: &[],
            ..HOST_B
        },
        NOW,
        e,
    );
    // 4.
    let e = g.refused("resigned_keeping_sender", "bad_signature");
    g.at_b(
        "another_device",
        "another device's signature over the phone's body",
        "resigned_keeping_sender",
        e,
    );
    let e = g.refused("forged_by_evil", "bad_signature");
    g.at_b(
        "forged",
        "a non-member's signature over the phone's body",
        "forged_by_evil",
        e,
    );
    let e = g.refused("edited", "bad_signature");
    g.at_b("edited", "a body changed after signing", "edited", e);
    let e = g.refused("tampered_ct", "sealed_hash_mismatch");
    g.at_b(
        "tampered_ct",
        "a sealed part the signed sealed_hash doesn't name: not the sender's copy, claims nothing",
        "tampered_ct",
        e,
    );
    let e = g.refused("tampered_ct", "sealed_hash_mismatch");
    g.check(
        "tampered_ct_expired",
        "the same at its expires_at: intact before any authenticated verdict",
        "tampered_ct",
        &B,
        HOST_B,
        EXPIRES,
        e,
    );
    // 5.
    let e = g.authenticated("task", "expired");
    g.check(
        "expired",
        "the task at its expires_at (a replay after the host's claim is pruned)",
        "task",
        &B,
        HOST_B,
        EXPIRES,
        e,
    );
    let e = g.authenticated("task", "created_too_far_ahead");
    g.check(
        "created_too_far_ahead",
        "the task on a clock 60,001 ms behind its created_at",
        "task",
        &B,
        HOST_B,
        T0 - 60_001,
        e,
    );
    let e = g.authenticated("bad_times", "bad_times");
    g.at_b(
        "bad_times",
        "expires_at isn't after created_at",
        "bad_times",
        e,
    );
    let e = g.authenticated("lifetime_too_long", "lifetime_too_long");
    g.at_b(
        "lifetime_too_long",
        "more than 24 h between created_at and expires_at",
        "lifetime_too_long",
        e,
    );
    // 6.
    let e = g.authenticated("resigned", "open_failed");
    g.at_b(
        "open_failed",
        "a re-signed copy: dev-desk is authenticated, the seal doesn't open",
        "resigned",
        e,
    );
    for (label, _, _, reason) in &raw {
        let e = g.authenticated(label, reason);
        g.at_b(label, &format!("step 6: {reason}"), label, e);
    }
    for (label, _, _, reason) in &mismatched {
        // A plaintext that contradicts its body is handed back to no one
        // (security review M1).
        let (e, note) = if *reason == "plaintext_mismatch" {
            (
                g.authenticated(label, reason),
                format!("step 6: {reason}, no plaintext kept"),
            )
        } else {
            (
                g.read(label, reason),
                format!("step 6, after a strict read: {reason}, the plaintext read kept"),
            )
        };
        g.at_b(label, &note, label, e);
    }
    // Security review M1 and M2: ids out of their grammar read as no
    // plaintext; an object id that is a task id the plaintext names, or a
    // deadline that contradicts the body, keeps none.
    for (label, note, reason) in [
        (
            "task_id_not_uuid",
            "step 6: a task whose task_id isn't a UUID v4 is no task: no plaintext, no record",
            "plaintext_malformed",
        ),
        (
            "workflow_id_not_uuid",
            "step 6: a task whose workflow_id isn't a UUID v4 is no task",
            "plaintext_malformed",
        ),
        (
            "task_far_expiry",
            "step 6: a task whose expires_at is 2^53 - 1 against the body's hour: no plaintext kept",
            "plaintext_mismatch",
        ),
        (
            "id_is_task_id",
            "step 6: an object whose id is its task's own id (an object id is fresh, never a task id)",
            "plaintext_mismatch",
        ),
        (
            "cancel_id_is_task_id",
            "step 6: a cancel whose object id is the task id it names",
            "plaintext_mismatch",
        ),
        (
            "id_is_rollback_id",
            "step 6: an interrupt whose object id is its rollback's task id",
            "plaintext_mismatch",
        ),
        (
            "id_is_workflow_id",
            "step 6: a task whose object id is its own workflow id (review of row 2)",
            "plaintext_mismatch",
        ),
        (
            "task_pad_over",
            "step 6: a task's pad over 4,096 bytes",
            "plaintext_malformed",
        ),
    ] {
        let e = g.authenticated(label, reason);
        g.at_b(label, note, label, e);
    }
    let e = g.authenticated("task_pad_text", "plaintext_malformed");
    g.at_b(
        "task_pad_text",
        "step 6: a task's pad holding anything but spaces (U+0020)",
        "task_pad_text",
        e,
    );
    // Security review L3: a cancelled recovery_add is final, at any head.
    let e = g.refused("task_newmac_12", "sender_not_active");
    g.check(
        "recovery_cancelled_head_ahead",
        "dev-newmac's object signed beyond the head where its recovery_add was vetoed: settled, never pending",
        "task_newmac_12",
        &on_b(&["N10_recovery_newmac", "N11_veto_newmac"]),
        HOST_B,
        NOW,
        e,
    );
    let e = g.refused("task_newmac_12", "expired");
    g.check(
        "recovery_cancelled_head_ahead_times_first",
        "the same at its expires_at: the body's times come first",
        "task_newmac_12",
        &on_b(&["N10_recovery_newmac", "N11_veto_newmac"]),
        HOST_B,
        EXPIRES,
        e,
    );
    // Security review L2: a recovery in effect by its wait ending.
    let waited = on_b(&["N10_recovery_newmac", "N11_rotate_after_recovery"]);
    g.check_call_at(
        "recovery_wait_ended_opens",
        "dev-newmac's recovery_add in effect by its 24 h wait ending (at this list's head, seq 11): its task signed at the recovery_add's head (seq 10) opens (check 3 uses the entry that named it; native_standing refuses it, see standings)",
        "open_native_envelope",
        "task_newmac",
        (&waited, true),
        HOST_B,
        NOW,
        open_by("dev-newmac"),
    );

    // Claims (§1.9).
    g.claim(
        "duplicate",
        "the same copy again: a duplicate of its claim, with the first verdict",
        "task_opens",
        "task_again",
        "duplicate",
    );
    g.claim(
        "id_reused",
        "the same (device_id, id) with another sealed part: id_reused evidence",
        "task_opens",
        "task_resealed_opens",
        "id_reused",
    );
    g.claim(
        "resigned_claims_its_signer",
        "a re-signed copy claims (dev-desk, id), never the phone's",
        "open_failed",
        "task_opens",
        "distinct",
    );
    g.claim(
        "refused_claims_nothing",
        "a copy refused before it was shown to be the sender's claims nothing: the sender's own copy still opens",
        "tampered_ct",
        "task_opens",
        "no_claim",
    );
    g.claim(
        "authenticated_refusal_claims",
        "an expired copy, authenticated, claims (dev-phone, id) as the copy that opened",
        "expired",
        "task_again",
        "duplicate",
    );

    // native_standing.
    for (label, note, chain, device, seq, expect) in [
        (
            "holds_phone",
            "dev-phone holds control at B and since its head",
            B.to_vec(),
            "dev-phone",
            9,
            "holds",
        ),
        (
            "holds_desk",
            "dev-desk (Ed25519) holds control since seq 9",
            B.to_vec(),
            "dev-desk",
            9,
            "holds",
        ),
        (
            "holds_from_entry",
            "dev-phone from its add (seq 3)",
            B.to_vec(),
            "dev-phone",
            3,
            "holds",
        ),
        (
            "ahead",
            "a head beyond the list's: not judged",
            B.to_vec(),
            "dev-phone",
            10,
            "signed_at_head_ahead",
        ),
        (
            "unknown",
            "no member entry names dev-evil",
            B.to_vec(),
            "dev-evil",
            9,
            "unknown_sender",
        ),
        (
            "service",
            "svc-discord is a service",
            B.to_vec(),
            "svc-discord",
            9,
            "not_a_native",
        ),
        (
            "removed",
            "dev-ipad was removed",
            B.to_vec(),
            "dev-ipad",
            5,
            "removed_sender",
        ),
        (
            "removed_after",
            "dev-phone removed after signing",
            on_b(&["N10_remove_phone"]),
            "dev-phone",
            9,
            "removed_sender",
        ),
        (
            "recovery_pending",
            "dev-newmac's recovery_add pending",
            on_b(&["N10_recovery_newmac"]),
            "dev-newmac",
            10,
            "sender_not_active",
        ),
        (
            "recovery_cancelled",
            "dev-newmac's recovery_add vetoed",
            on_b(&["N10_recovery_newmac", "N11_veto_newmac"]),
            "dev-newmac",
            11,
            "sender_not_active",
        ),
        (
            "recovery_before_approval",
            "dev-newmac signed at its recovery_add (seq 10): it held nothing until the approval at seq 11 (Atem's reading)",
            on_b(&["N10_recovery_newmac", "N11_approve_newmac"]),
            "dev-newmac",
            10,
            "signed_at_head_before_member",
        ),
        (
            "recovery_approved",
            "dev-newmac signed at the approval's head",
            on_b(&["N10_recovery_newmac", "N11_approve_newmac"]),
            "dev-newmac",
            11,
            "holds",
        ),
        (
            "before_member",
            "dev-desk signed at seq 8, before its add",
            B.to_vec(),
            "dev-desk",
            8,
            "signed_at_head_before_member",
        ),
        (
            "demoted",
            "dev-phone without control at the head",
            on_b(&["N10_demote_phone"]),
            "dev-phone",
            9,
            "no_control",
        ),
        (
            "demoted_then_promoted",
            "signed before the demotion, control regained since: refused",
            on_b(&["N10_demote_phone", "N11_promote_phone"]),
            "dev-phone",
            9,
            "control_lapsed",
        ),
        (
            "signed_while_demoted",
            "signed at the demotion's head (seq 10), control regained at 11: refused",
            on_b(&["N10_demote_phone", "N11_promote_phone"]),
            "dev-phone",
            10,
            "control_lapsed",
        ),
        (
            "signed_after_promotion",
            "signed at the promotion's head (seq 11)",
            on_b(&["N10_demote_phone", "N11_promote_phone"]),
            "dev-phone",
            11,
            "holds",
        ),
    ] {
        g.standing(label, note, &chain, device, seq, expect);
    }
    // Security review L2: in effect by its wait ending, at this list's head
    // then (seq 11), a position local to each verifier.
    let waited = on_b(&["N10_recovery_newmac", "N11_rotate_after_recovery"]);
    g.standing_at(
        "recovery_wait_ended_before",
        "dev-newmac's recovery_add took effect by its wait ending at this list's head (seq 11): what it signed at seq 10 is refused, fail-closed (another verifier's wait may have ended earlier)",
        (&waited, true),
        "dev-newmac",
        10,
        "signed_at_head_before_member",
    );
    g.standing_at(
        "recovery_wait_ended",
        "signed at the head where this list ended the wait",
        (&waited, true),
        "dev-newmac",
        11,
        "holds",
    );

    // native_recipient.
    let kid = |name: &str| enc_kid(&book.public(&format!("{name}/enc"))).unwrap();
    let to = |generation: u64, name: &str| json!({"host_id": "host-b", "host_trust_gen": generation, "enc_kid": kid(name), "key": name});
    for (label, note, chain, host, expect) in [
        (
            "current_key",
            "host-b's key at B",
            B.to_vec(),
            "host-b",
            to(1, "host-b-enc-1"),
        ),
        (
            "rotated",
            "after a routine rotation: the new key, never the previous one",
            on_b(&["N10_rotate_b"]),
            "host-b",
            to(1, "host-b-enc-2"),
        ),
        (
            "reverified_no_key",
            "host-b verified again: no key for generation 2 yet",
            on_b(&["N10_reverify_b"]),
            "host-b",
            json!({"reason": "no_host_enc_key"}),
        ),
        (
            "reverified_key",
            "generation 2's key",
            on_b(&["N10_reverify_b", "N11_enc_b_gen_2"]),
            "host-b",
            to(2, "host-b-enc-2"),
        ),
        (
            "no_key",
            "host-a: the list holds no host_enc_key for it",
            B.to_vec(),
            "host-a",
            json!({"reason": "no_host_enc_key"}),
        ),
        (
            "removed_host",
            "host-b removed",
            on_b(&["N10_remove_host_b"]),
            "host-b",
            json!({"reason": "host_removed"}),
        ),
        (
            "unknown_host",
            "no add_host names host-evil",
            B.to_vec(),
            "host-evil",
            json!({"reason": "unknown_host"}),
        ),
    ] {
        g.recipient_case(label, note, &chain, host, expect);
    }

    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "r9",
        "note": NOTE,
        "account_id": ACCOUNT,
        "genesis_hash": g.genesis.to_hex(),
        "now": NOW,
        "entries": g.entry_vectors,
        "objects": g.object_vectors,
        "checks": g.checks,
        "claims": g.claims,
        "standings": g.standings,
        "recipients": g.recipients,
    })
}

/// Writes `r9-vectors-native-envelope` from `native_envelope_vectors`.
#[test]
#[ignore = "writes the native-envelope vectors"]
fn write_native_envelope_vectors() {
    let mut text = serde_json::to_string_pretty(&native_envelope_vectors()).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join(format!("{FILE}.json")), text).unwrap();
}

#[test]
fn native_envelope_file_is_what_the_generator_makes() {
    let file = load(FILE);
    assert_eq!(
        file.as_object().unwrap().keys().collect::<Vec<_>>(),
        [
            "account_id",
            "checks",
            "claims",
            "entries",
            "genesis_hash",
            "kind",
            "name",
            "note",
            "now",
            "objects",
            "recipients",
            "requires",
            "standings"
        ]
    );
    let made = native_envelope_vectors();
    for (field, value) in made.as_object().unwrap() {
        assert_eq!(
            file[field], *value,
            "{field}: as native_envelope_vectors makes it"
        );
    }
}

/// Every case of the file through the shared core, from the file alone.
#[test]
fn native_envelope_vectors_run_through_the_shared_core() {
    let file = load(FILE);
    let book = Book::load();
    let mut g = Gen::new(&book);
    assert_eq!(file["genesis_hash"], g.genesis.to_hex());

    // The entries: each the valid next entry on L + its chain.
    for v in file["entries"].as_array().unwrap() {
        let label = v["label"].as_str().unwrap();
        let entry = Entry::from_strict(&strict(&v["entry"])).unwrap();
        assert_eq!(entry.hash().to_hex(), v["entry_hash"], "{label}");
        let chain = labels(&v["chain"]);
        assert_eq!(g.list(&chain).check_next(&entry), Check::Valid, "{label}");
        g.entries.insert(label.to_owned(), entry);
    }

    // The objects: signature, seal, plaintext and bounds from their parts.
    let mut plaintexts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for v in file["objects"].as_array().unwrap() {
        let label = v["label"].as_str().unwrap();
        let wire = v["object"].to_string();
        assert!(
            wire.len() <= atem_client::host_mail::MAX_MAIL_OBJECT_BYTES,
            "{label}"
        );
        let object = SignedObject::from_strict(&strict(&v["object"])).unwrap();
        assert_eq!(object.jcs(), v["jcs"], "{label}");
        assert!(object.jcs().len() <= 4096, "{label}");
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            v["signing_input_hex"],
            "{label}"
        );
        if let Some(signer) = v.get("signed_with").and_then(Value::as_str) {
            object.verify(&book.public(signer)).unwrap();
        }
        if let Some(from) = v.get("edited_from").and_then(Value::as_str) {
            assert_eq!(object.sig(), g.objects[from].sig(), "{label}");
        }
        if let Some(from) = v.get("sealed_from").and_then(Value::as_str) {
            assert_eq!(object.sealed(), g.objects[from].sealed(), "{label}");
        }
        if let Some(sealed) = v.get("sealed") {
            let body = NativeBody::from_object(&object).unwrap();
            let info = native_seal_info(&body.fields);
            assert_eq!(hex(&info), sealed["info_hex"], "{label}");
            assert!(body.names(object.sealed().unwrap()), "{label}");
            assert_eq!(body.sealed_hash.to_hex(), sealed["sealed_hash"], "{label}");
            let to = sealed["to"].as_str().unwrap();
            assert_eq!(
                enc_kid(&book.public(&format!("{to}/enc"))).unwrap(),
                body.fields.enc_kid,
                "{label}"
            );
            // Opened through the verified type, with the sender's key.
            let signer = v["signed_with"].as_str().unwrap();
            let verified = VerifiedNative::verify(&object, &book.public(signer)).unwrap();
            let part = object.sealed().unwrap();
            let secret: [u8; 32] =
                support::unhex32(book.keys[to]["enc"]["secret_hex"].as_str().unwrap());
            let plain = hpke::open_with_secret(&secret, &part.enc, &part.ct, &info, b"").unwrap();
            match sealed.get("plaintext") {
                Some(text) => assert_eq!(&plain[..], text.as_str().unwrap().as_bytes(), "{label}"),
                None => {
                    assert_eq!(
                        plain.len() as u64,
                        sealed["plaintext_bytes"].as_u64().unwrap()
                    );
                    assert_eq!(hex(&Sha256::digest(&plain[..])), sealed["plaintext_sha256"]);
                }
            }
            let ikm_e = ikm(sealed["ikm_label"].as_str().unwrap());
            assert_eq!(hex(&ikm_e), sealed["ikmE_hex"]);
            let again = hpke::seal_with_ikm(
                book.public(&format!("{to}/enc")).as_32().unwrap(),
                &info,
                b"",
                &plain,
                &ikm_e,
            )
            .unwrap();
            assert_eq!(
                (again.enc.to_vec(), again.ct),
                (part.enc.clone(), part.ct.clone())
            );
            if v["built"] == true {
                let read = unseal_native_envelope(
                    &book.provider,
                    &KeyId::new(format!("{to}/enc")),
                    &verified,
                )
                .unwrap();
                let rebuilt = seal_native_envelope_with_ikm(
                    &book.provider,
                    &KeyId::new(signer),
                    &body.fields,
                    &read,
                    &book.public(&format!("{to}/enc")),
                    &ikm_e,
                )
                .unwrap();
                assert_eq!(
                    rebuilt, object,
                    "{label}: the builder makes it byte for byte"
                );
            }
            plaintexts.insert(label.to_owned(), plain.to_vec());
        }
        g.objects.insert(label.to_owned(), object);
    }

    // Every check, through the receiver's checks.
    let mut reasons = BTreeSet::new();
    let mut verdicts = BTreeSet::new();
    for c in file["checks"].as_array().unwrap() {
        let label = c["label"].as_str().unwrap();
        let r = &c["receiver"];
        let names = |k: &str| -> Vec<String> {
            r[k].as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect()
        };
        let kid = |name: &str| enc_kid_bytes(&book.public(&format!("{name}/enc"))).unwrap();
        let me = Recipient {
            host_id: r["host_id"].as_str().unwrap().into(),
            host_trust_gen: r["host_trust_gen"].as_u64().unwrap(),
            keys: names("keys")
                .iter()
                .map(|n| (KeyId::new(format!("{n}/enc")), kid(n)))
                .collect(),
            generated: names("generated").iter().map(|n| kid(n)).collect(),
        };
        let object_label = c["object"].as_str().unwrap();
        let (got, plain) = run_check(
            c["call"].as_str().unwrap(),
            &g.objects[object_label],
            &g.list_at(&labels(&c["chain"]), wait_ended(c)),
            &me,
            &book.provider,
            c["now"].as_u64().unwrap(),
        );
        assert_eq!(got, c["expect"], "{label}");
        if let Some(plain) = plain {
            assert_eq!(plain, unpadded(&plaintexts[object_label]), "{label}");
        }
        verdicts.insert(got["verdict"].as_str().unwrap().to_owned());
        if let Some(reason) = got.get("reason").and_then(Value::as_str) {
            reasons.insert(reason.to_owned());
        }
    }
    assert_eq!(
        verdicts,
        ["open", "pending", "refused", "refused_authenticated"]
            .map(String::from)
            .into()
    );
    for reason in native_reason::ALL {
        assert!(reasons.contains(reason), "no check refuses for {reason}");
    }

    // The claims, from the checks' verdicts and objects.
    let check_of = |l: &str| {
        file["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["label"] == l)
            .unwrap()
            .clone()
    };
    let mut relations = BTreeSet::new();
    for c in file["claims"].as_array().unwrap() {
        let (a, b) = (
            check_of(c["first"].as_str().unwrap()),
            check_of(c["then"].as_str().unwrap()),
        );
        let claim = |x: &Value| claim_of(&x["expect"], &g.objects[x["object"].as_str().unwrap()]);
        let got = relation(claim(&a), claim(&b));
        assert_eq!(got, c["expect"], "{}", c["label"]);
        relations.insert(got);
    }
    assert_eq!(
        relations,
        ["distinct", "duplicate", "id_reused", "no_claim"].into()
    );

    // native_standing and native_recipient.
    let mut standing = BTreeSet::new();
    for c in file["standings"].as_array().unwrap() {
        let got = native_standing(
            &g.list_at(&labels(&c["chain"]), wait_ended(c)),
            c["device_id"].as_str().unwrap(),
            c["signed_seq"].as_u64().unwrap(),
        )
        .err()
        .unwrap_or("holds");
        assert_eq!(got, c["expect"], "{}", c["label"]);
        standing.insert(got);
    }
    for reason in native_reason::STANDING {
        assert!(standing.contains(reason), "no standing case for {reason}");
    }
    let mut recipient = BTreeSet::new();
    for c in file["recipients"].as_array().unwrap() {
        let got = match native_recipient(
            &g.list(&labels(&c["chain"])),
            c["host_id"].as_str().unwrap(),
        ) {
            Ok(to) => json!({"host_id": to.host.host_id, "host_trust_gen": to.host.host_trust_gen,
                             "enc_kid": to.enc_kid, "key": key_name(&book, &to.enc_key)}),
            Err(reason) => {
                recipient.insert(reason);
                json!({"reason": reason})
            }
        };
        assert_eq!(got, c["expect"], "{}", c["label"]);
    }
    for reason in native_reason::RECIPIENT {
        assert!(recipient.contains(reason), "no recipient case for {reason}");
    }
}

/// Whether a case's list has its pending recoveries' waits ended.
fn wait_ended(case: &Value) -> bool {
    case.get("wait_ended") == Some(&json!(true))
}

fn labels(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}
