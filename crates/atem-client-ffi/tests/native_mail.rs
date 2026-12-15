//! A phone's native mail through the bindings (designs/offline-tasks.md §1
//! and §7.3; `r9-vectors-native-envelope`): the entries extend log L to
//! their hashes; `seal_native_envelope_with_ikm` reproduces every built
//! object byte for byte (a task's pad included); every check's verdict
//! through `open_native_envelope` (and a host's reader through
//! `open_envelope`), with the plaintext an open gives; the standings and
//! recipients through `native_mail_standing` and `native_mail_recipient`;
//! and the phone's builders, `native_mail_seal_task` and
//! `native_mail_seal_stop`: the recipient, the pin and the head from the
//! phone's own list, the id minted, a task padded over 4 KiB, signed under
//! `NativeMail` (R9.6 rule 3's routine class), opened by the host as it was
//! composed; and what they refuse before anything is signed. The claims
//! are the host's store's (the shared core's tests run them).
#![cfg(feature = "uniffi")]

#[path = "../../atem-client/tests/support/mod.rs"]
#[allow(unused_imports)]
mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atem_client::KeyProvider as _;
use atem_client::canonical::jcs;
use atem_client::host_mail::{NativePlain, NativeVerdict, Recipient};
use atem_client::keys::enc_kid_bytes;
use atem_client::membership::RECOVERY_WAIT_MS;
use atem_client::provider::KeyId;
use atem_client_ffi::AtemError;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::mailbox::{
    RelayMailboxToStation, mailbox_object_hash, relay_mailbox_decode_to_station, relay_mailbox_put,
};
use atem_client_ffi::native_mail::{
    NativeMailData, NativeMailObject, NativeRecipientInfo, NativeStopData, native_mail_recipient,
    native_mail_seal_stop, native_mail_seal_task, native_mail_standing,
};
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::types::{HostClock, PublicKeyData, SignRequest, SigningPurpose};
use serde_json::{Value, json};
use support::*;

const FILE: &str = "r9-vectors-native-envelope";
const L: [&str; 6] = ["E1", "E2", "E3", "E4", "E5", "E6"];
/// B: host-b with its key host-b-enc-1, dev-desk an Ed25519 native.
const B: [&str; 3] = ["N7_add_host_b", "N8_enc_b", "N9_add_desk"];
/// The phone's choice of the object's lifetime, as the vectors' builders'.
const HOUR: u64 = 3_600_000;

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn labels(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(s).collect()
}

fn clock(wall_ms: u64, mono_ms: u64) -> HostClock {
    HostClock {
        wall_ms,
        mono_ms,
        boot_id: "boot-1".into(),
    }
}

/// The vectors file and its entries and objects by label.
struct File {
    v: Value,
    now: u64,
    entries: BTreeMap<String, String>,
    objects: BTreeMap<String, Value>,
}

impl File {
    fn load() -> Self {
        let v = load(FILE);
        let entries = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (s(&e["label"]), e["entry"].to_string()))
            .collect();
        let objects = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| (s(&o["label"]), o.clone()))
            .collect();
        File {
            now: v["now"].as_u64().unwrap(),
            v,
            entries,
            objects,
        }
    }

    /// Log L, then `chain`, verified at the file's `now`; when
    /// `wait_ended`, the host clock 24 h and 1 ms later.
    fn list(&self, chain: &[String], wait_ended: bool) -> Arc<MembershipLog> {
        let membership = Vectors::load();
        let log = MembershipLog::verify(
            ACCOUNT.into(),
            genesis_hash().to_hex(),
            L.iter().map(|l| membership.wire(l).to_string()).collect(),
            clock(self.now, 1_000),
        )
        .unwrap();
        let carried = log
            .extend(
                chain.iter().map(|l| self.entries[l].clone()).collect(),
                clock(self.now, 1_000),
            )
            .unwrap();
        assert_eq!(carried.stop, None, "{chain:?}");
        if wait_ended {
            let wait = RECOVERY_WAIT_MS + 1;
            log.advance(clock(self.now + wait, 1_000 + wait)).unwrap();
        }
        log
    }

    fn b(&self) -> Arc<MembershipLog> {
        self.list(&B.map(String::from), false)
    }

    /// The bytes an object sealed.
    fn sealed(&self, label: &str) -> String {
        s(&self.objects[label]["sealed"]["plaintext"])
    }

    fn body(&self, label: &str) -> &Value {
        &self.objects[label]["object"]["body"]
    }
}

/// What a receiver reads from the bytes sealed: a task's `pad` dropped.
fn unpadded(sealed: &str) -> String {
    let mut v: Value = serde_json::from_str(sealed).unwrap();
    if v["kind"] == "task" {
        v.as_object_mut().unwrap().remove("pad");
    }
    jcs(&v).unwrap()
}

/// The test keys behind the app's provider: every request recorded, a
/// native's envelope signed with the device's `auth` key, the hosts'
/// encryption keys opening.
struct Phone {
    book: Book,
    requests: Mutex<Vec<SignRequest>>,
}

impl Phone {
    fn new() -> Arc<Self> {
        Arc::new(Phone {
            book: Book::load(),
            requests: Mutex::new(Vec::new()),
        })
    }

    fn requests(&self) -> Vec<SignRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn failed(e: impl std::fmt::Display) -> ProviderError {
    ProviderError::Failed {
        reason: e.to_string(),
    }
}

impl AppKeyProvider for Phone {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let key = self
            .book
            .provider
            .public_key(&KeyId::new(key_id))
            .map_err(failed)?;
        Ok((&key).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        let fields = atem_client::encoding::dec(&request.input).map_err(failed)?;
        let label = [
            atem_client::SignLabel::NativeEnvelope,
            atem_client::SignLabel::Envelope,
        ]
        .into_iter()
        .find(|l| l.as_str().as_bytes() == fields[0])
        .ok_or_else(|| failed("label"))?;
        let input = atem_client::SigningInput::new(label, fields[1]);
        self.book
            .provider
            .sign(&KeyId::new(request.key_id), &input)
            .map_err(failed)
    }

    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| failed("peer"))?;
        self.book
            .provider
            .x25519(&KeyId::new(key_id), &peer)
            .map(|k| k.to_vec())
            .map_err(failed)
    }

    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        self.book
            .provider
            .hpke_open(&KeyId::new(key_id), &enc, &ct, &info, &aad)
            .map(|p| p.to_vec())
            .map_err(|e| match e {
                atem_client::Error::OpenFailed => ProviderError::OpenFailed,
                other => failed(other),
            })
    }
}

#[test]
fn the_entries_extend_log_l_to_their_hashes() {
    let f = File::load();
    for e in f.v["entries"].as_array().unwrap() {
        let log = f.list(&labels(&e["chain"]), false);
        let carried = log
            .extend(vec![e["entry"].to_string()], clock(f.now, 1_000))
            .unwrap();
        assert_eq!(carried.stop, None, "{}", e["label"]);
        assert_eq!(log.head().hash, s(&e["entry_hash"]), "{}", e["label"]);
    }
}

/// Every built native object, from its body's fields, plaintext and ikmE,
/// byte for byte (a built task's plaintext carries its pad: the builder
/// reads it, drops it and pads again to the same bytes).
#[cfg(feature = "test-vectors")]
#[test]
fn the_builder_reproduces_every_built_object() {
    use atem_client_ffi::native_mail::{NativeFieldsData, seal_native_envelope_with_ikm};
    use atem_client_ffi::types::{KeyAlg, LogHead};
    let f = File::load();
    let phone = Phone::new();
    let mut built = 0;
    for o in f.objects.values() {
        if o["kind"] != "native" || o["built"] != true || o["sealed"].get("plaintext").is_none() {
            continue;
        }
        let body = &o["object"]["body"];
        let fields = NativeFieldsData {
            account_id: s(&body["account_id"]),
            genesis_hash: s(&body["genesis_hash"]),
            device_id: s(&body["sender"]["device_id"]),
            recipient: atem_client_ffi::mailbox::MailHostData {
                host_id: s(&body["recipient"]["host_id"]),
                host_trust_gen: body["recipient"]["host_trust_gen"].as_u64().unwrap(),
            },
            enc_kid: s(&body["recipient"]["enc_kid"]),
            id: s(&body["id"]),
            created_at: body["created_at"].as_u64().unwrap(),
            expires_at: body["expires_at"].as_u64().unwrap(),
            signed_at_head: LogHead {
                seq: body["signed_at_head"]["seq"].as_u64().unwrap(),
                hash: s(&body["signed_at_head"]["hash"]),
            },
        };
        let to = s(&o["sealed"]["to"]);
        let enc = phone.book.public(&format!("{to}/enc"));
        let got = seal_native_envelope_with_ikm(
            phone.clone(),
            s(&o["signed_with"]),
            fields,
            s(&o["sealed"]["plaintext"]),
            PublicKeyData {
                alg: KeyAlg::X25519,
                raw: enc.as_32().unwrap().to_vec(),
            },
            unhex32(&s(&o["sealed"]["ikmE_hex"])).to_vec(),
        )
        .unwrap();
        assert_eq!(got, jcs(&o["object"]).unwrap(), "{}", o["label"]);
        built += 1;
    }
    assert!(built >= 10, "{built} built");
    // Each request a NativeMail one, routine.
    assert!(phone.requests().iter().all(|r| {
        r.purpose == SigningPurpose::NativeMail
            && !r.fresh_confirmation
            && r.label == "atem-native-envelope-v1"
    }));
}

/// The receiver's verdict as a check's `expect` writes it.
#[cfg(feature = "host")]
fn verdict_json(v: atem_client_ffi::native_mail::NativeVerdictInfo) -> (Value, Option<String>) {
    use atem_client_ffi::native_mail::NativeVerdictInfo as V;
    match v {
        V::Open { plain_json, sender } => (
            json!({"verdict": "open", "sender": sender}),
            Some(plain_json),
        ),
        V::Pending { device_id } => (json!({"verdict": "pending", "device_id": device_id}), None),
        V::Refused { reason, evidence } => (
            json!({"verdict": "refused", "reason": reason, "evidence": evidence}),
            None,
        ),
        V::RefusedAuthenticated {
            object_id,
            reason,
            device_id,
            closed,
        } => {
            let mut v = json!({"verdict": "refused_authenticated", "object_id": object_id,
                               "reason": reason, "device_id": device_id});
            if let Some(c) = closed {
                v["closed"] = json!({"task_id": c.task_id, "workflow_id": c.workflow_id,
                                     "expires_at": c.expires_at});
            }
            (v, None)
        }
        V::Unavailable { code, detail } => panic!("unavailable: {code} {detail}"),
    }
}

/// Every check's verdict through the bindings' receiver (host role), the
/// plaintext an open gives the object's, a task's pad dropped.
#[cfg(feature = "host")]
#[test]
fn every_check_through_open_native_envelope() {
    use atem_client_ffi::host_mail::{
        EnvelopeVerdictInfo, MailKeyData, MailRecipientData, open_envelope,
    };
    use atem_client_ffi::native_mail::open_native_envelope;
    let f = File::load();
    let phone = Phone::new();
    let kid = |name: &str| {
        atem_client::encoding::hex(
            &enc_kid_bytes(&phone.book.public(&format!("{name}/enc"))).unwrap(),
        )
    };
    let mut n = 0;
    for c in f.v["checks"].as_array().unwrap() {
        let label = s(&c["label"]);
        let r = &c["receiver"];
        let me = MailRecipientData {
            host_id: s(&r["host_id"]),
            host_trust_gen: r["host_trust_gen"].as_u64().unwrap(),
            keys: labels(&r["keys"])
                .iter()
                .map(|name| MailKeyData {
                    key_id: format!("{name}/enc"),
                    enc_kid: kid(name),
                })
                .collect(),
            generated: labels(&r["generated"]).iter().map(|n| kid(n)).collect(),
        };
        let log = f.list(&labels(&c["chain"]), c["wait_ended"] == true);
        let object = f.objects[&s(&c["object"])]["object"].to_string();
        let now = c["now"].as_u64().unwrap();
        let got = match c["call"].as_str().unwrap() {
            "open_native_envelope" => {
                let (got, plain) = verdict_json(
                    open_native_envelope(object, log, me, phone.clone(), now).unwrap(),
                );
                if let Some(plain) = plain {
                    let sealed = &f.objects[&s(&c["object"])]["sealed"];
                    match sealed.get("plaintext") {
                        Some(text) => assert_eq!(plain, unpadded(&s(text)), "{label}"),
                        // Over 4 KiB (no task: a task this large carries no
                        // pad): its length and SHA-256.
                        None => assert_eq!(
                            (
                                json!(plain.len()),
                                json!(atem_client::encoding::Hash32::of(plain.as_bytes()).to_hex())
                            ),
                            (
                                sealed["plaintext_bytes"].clone(),
                                sealed["plaintext_sha256"].clone()
                            ),
                            "{label}"
                        ),
                    }
                }
                got
            }
            "open_envelope" => match open_envelope(object, log, me, phone.clone(), now).unwrap() {
                EnvelopeVerdictInfo::Refused { reason, evidence } => {
                    json!({"verdict": "refused", "reason": reason, "evidence": evidence})
                }
                other => panic!("{label}: a host's reader opened a native's object: {other:?}"),
            },
            other => panic!("no call {other}"),
        };
        assert_eq!(got, c["expect"], "{label}");
        n += 1;
    }
    assert!(n >= 70, "{n} checks");
}

#[test]
fn standings_and_recipients_through_the_bindings() {
    let f = File::load();
    let book = Book::load();
    for c in f.v["standings"].as_array().unwrap() {
        let log = f.list(&labels(&c["chain"]), c["wait_ended"] == true);
        let got = native_mail_standing(log, s(&c["device_id"]), c["signed_seq"].as_u64().unwrap())
            .unwrap_or_else(|| "holds".into());
        assert_eq!(got, s(&c["expect"]), "{}", c["label"]);
    }
    for c in f.v["recipients"].as_array().unwrap() {
        let log = f.list(&labels(&c["chain"]), false);
        let got = match native_mail_recipient(log, s(&c["host_id"])) {
            NativeRecipientInfo::Recipient { host, enc_kid } => {
                let key = s(&c["expect"]["key"]);
                let want = atem_client::encoding::hex(
                    &enc_kid_bytes(&book.public(&format!("{key}/enc"))).unwrap(),
                );
                assert_eq!(enc_kid, want, "{}", c["label"]);
                json!({"host_id": host.host_id, "host_trust_gen": host.host_trust_gen,
                       "enc_kid": enc_kid, "key": key})
            }
            NativeRecipientInfo::NoRecipient { reason } => json!({"reason": reason}),
        };
        assert_eq!(got, c["expect"], "{}", c["label"]);
    }
}

/// The phone's choices for an object like `label`'s: its device, host and
/// times.
fn mail_like(f: &File, label: &str) -> NativeMailData {
    let body = f.body(label);
    NativeMailData {
        device_id: s(&body["sender"]["device_id"]),
        host_id: s(&body["recipient"]["host_id"]),
        created_at: body["created_at"].as_u64().unwrap(),
        expires_at: body["expires_at"].as_u64().unwrap(),
    }
}

/// The stop an object's plaintext is.
fn stop_of(sealed: &str) -> NativeStopData {
    let v: Value = serde_json::from_str(sealed).unwrap();
    let task_id = s(&v["task_id"]);
    match v["kind"].as_str().unwrap() {
        "cancel" => NativeStopData::Cancel { task_id },
        "interrupt" => NativeStopData::Interrupt {
            task_id,
            rollback_task_id: v.get("rollback").map(|r| s(&r["task_id"])),
        },
        "complete" => NativeStopData::Complete {
            task_id,
            result_json: v["result"].to_string(),
        },
        other => panic!("no stop {other}"),
    }
}

/// Opened by host-b with its key host-b-enc-1, through the shared core.
fn host_b_opens(f: &File, phone: &Phone, object: &NativeMailObject) -> NativePlain {
    let object =
        atem_client::host_mail::parse_native_object(object.object_json.as_bytes()).unwrap();
    let key = phone.book.public("host-b-enc-1/enc");
    let me = Recipient {
        host_id: "host-b".into(),
        host_trust_gen: 1,
        keys: vec![(KeyId::new("host-b-enc-1/enc"), enc_kid_bytes(&key).unwrap())],
        generated: vec![enc_kid_bytes(&key).unwrap()],
    };
    let membership = Vectors::load();
    let mut entries = membership.entries(&L);
    for label in B {
        entries.push(
            atem_client::membership::Entry::from_strict(&strict(
                &serde_json::from_str::<Value>(&f.entries[label]).unwrap(),
            ))
            .unwrap(),
        );
    }
    let list = atem_client::membership::Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &entries,
        &support::Clock::at(f.now).now,
    )
    .unwrap()
    .membership;
    match atem_client::host_mail::open_native_envelope(
        &object,
        &list,
        &me,
        &phone.book.provider,
        f.now,
    ) {
        NativeVerdict::Open { plain, .. } => plain,
        other => panic!("{other:?}"),
    }
}

/// The phone's builders: what they seal, host-b opens as the phone composed
/// it, with the body's account, pin, head and recipient from the phone's
/// own list, the object's id minted (a fresh UUID v4, never the vector's), a
/// task over 4 KiB, a stop at most; each signature a routine `NativeMail`
/// request showing the body.
#[test]
fn the_phones_builders_seal_what_the_host_opens() {
    let f = File::load();
    let phone = Phone::new();
    let b = f.b();
    let check_body = |label: &str, object: &NativeMailObject| {
        let wire: Value = serde_json::from_str(&object.object_json).unwrap();
        let mut body = wire["body"].clone();
        let mut want = f.body(label).clone();
        assert_eq!(body["id"], json!(object.id));
        assert_ne!(body["id"], want["id"], "{label}: the id is minted");
        assert!(atem_client::session::wire::is_uuid_v4(&object.id));
        for v in [&mut body, &mut want] {
            let o = v.as_object_mut().unwrap();
            o.remove("id");
            o.remove("sealed_hash");
        }
        assert_eq!(
            body, want,
            "{label}: the list's account, pin, head and recipient"
        );
        object.object_json.len()
    };
    // A task: work_enqueue's task, route and revision.
    let sealed: Value = serde_json::from_str(&f.sealed("task")).unwrap();
    let task = phone_task(&phone, &b, mail_like(&f, "task"), &sealed);
    let size = check_body("task", &task);
    assert!(size > 4096, "a task over 4 KiB: {size}");
    assert_eq!(
        host_b_opens(&f, &phone, &task).to_bytes().unwrap().to_vec(),
        unpadded(&f.sealed("task")).into_bytes()
    );
    // Each stop, P-256 and Ed25519.
    for label in [
        "cancel",
        "interrupt",
        "interrupt_rollback",
        "complete",
        "task_desk",
    ] {
        let sealed = f.sealed(label);
        let object = if label == "task_desk" {
            let v: Value = serde_json::from_str(&sealed).unwrap();
            phone_task(&phone, &b, mail_like(&f, label), &v)
        } else {
            native_mail_seal_stop(
                phone.clone(),
                format!("{}/auth", s(&f.body(label)["sender"]["device_id"])),
                b.clone(),
                mail_like(&f, label),
                stop_of(&sealed),
            )
            .unwrap()
        };
        let size = check_body(label, &object);
        assert_eq!(size > 4096, label == "task_desk", "{label}: {size}");
        assert_eq!(
            host_b_opens(&f, &phone, &object)
                .to_bytes()
                .unwrap()
                .to_vec(),
            unpadded(&sealed).into_bytes(),
            "{label}"
        );
    }
    // Every signature: the routine NativeMail, its body shown.
    let requests = phone.requests();
    assert_eq!(requests.len(), 6);
    for r in &requests {
        assert_eq!(r.purpose, SigningPurpose::NativeMail);
        assert!(!r.fresh_confirmation);
        assert_eq!(r.label, "atem-native-envelope-v1");
        let body: Value = serde_json::from_str(r.body_json.as_deref().unwrap()).unwrap();
        assert_eq!(body["type"], "atem-native-envelope");
    }
}

fn phone_task(
    phone: &Arc<Phone>,
    log: &Arc<MembershipLog>,
    mail: NativeMailData,
    sealed: &Value,
) -> NativeMailObject {
    native_mail_seal_task(
        phone.clone(),
        format!("{}/auth", mail.device_id),
        log.clone(),
        mail,
        s(&sealed["route_id"]),
        sealed["route_revision"].as_u64().unwrap(),
        sealed["task"].to_string(),
    )
    .unwrap()
}

fn malformed(r: Result<NativeMailObject, AtemError>) -> String {
    match r {
        Err(AtemError::Invalid { code, detail }) => {
            assert_eq!(code, "malformed", "{detail}");
            detail
        }
        other => panic!("{other:?}"),
    }
}

/// What the phone's list says no host takes, and what no host would open,
/// is refused before anything is signed, naming why.
#[test]
fn the_phones_builders_refuse_what_no_host_takes() {
    let f = File::load();
    let phone = Phone::new();
    let b = f.b();
    let cancel = || stop_of(&f.sealed("cancel"));
    let stop = |mail: NativeMailData, key: &str, stop: NativeStopData| {
        native_mail_seal_stop(phone.clone(), key.into(), b.clone(), mail, stop)
    };
    let to = |host: &str| NativeMailData {
        host_id: host.into(),
        ..mail_like(&f, "cancel")
    };
    let from = |device: &str| NativeMailData {
        device_id: device.into(),
        ..mail_like(&f, "cancel")
    };
    for (mail, key, reason) in [
        (to("host-z"), "dev-phone/auth", "unknown_host"),
        (to("host-a"), "dev-phone/auth", "no_host_enc_key"),
        (from("dev-ipad"), "dev-ipad/auth", "removed_sender"),
        (from("svc-discord"), "svc-discord/auth", "not_a_native"),
        (from("dev-evil"), "dev-evil/auth", "unknown_sender"),
        (from("dev-phone"), "dev-desk/auth", "auth_key_mismatch"),
    ] {
        let detail = malformed(stop(mail, key, cancel()));
        assert!(detail.ends_with(reason), "{reason}: {detail}");
    }
    // Times no host takes.
    let backwards = NativeMailData {
        expires_at: mail_like(&f, "cancel").created_at,
        ..mail_like(&f, "cancel")
    };
    assert!(malformed(stop(backwards, "dev-phone/auth", cancel())).ends_with("times"));
    // A task whose deadline isn't the body's: the receiver's
    // `plaintext_mismatch`.
    let sealed: Value = serde_json::from_str(&f.sealed("task")).unwrap();
    let longer = NativeMailData {
        expires_at: mail_like(&f, "task").expires_at - HOUR / 2,
        ..mail_like(&f, "task")
    };
    let r = native_mail_seal_task(
        phone.clone(),
        "dev-phone/auth".into(),
        b.clone(),
        longer,
        s(&sealed["route_id"]),
        1,
        sealed["task"].to_string(),
    );
    assert!(malformed(r).ends_with("plaintext_mismatch"));
    // A task's JSON is read strictly: an unknown field is no task.
    let mut task = sealed["task"].clone();
    task["note"] = json!("x");
    let r = native_mail_seal_task(
        phone.clone(),
        "dev-phone/auth".into(),
        b.clone(),
        mail_like(&f, "task"),
        "direct".into(),
        1,
        task.to_string(),
    );
    assert!(r.is_err());
    // A rollback naming the task itself.
    let task_id = s(&serde_json::from_str::<Value>(&f.sealed("cancel")).unwrap()["task_id"]);
    let r = stop(
        mail_like(&f, "cancel"),
        "dev-phone/auth",
        NativeStopData::Interrupt {
            task_id: task_id.clone(),
            rollback_task_id: Some(task_id),
        },
    );
    assert!(r.is_err());
    // Nothing was signed.
    assert!(phone.requests().is_empty());
}

/// The phone's put: `relay_mailbox_put` frames the object (a fresh
/// `request_id` per put), and the Station's reader reads it back as a
/// native's put, its body field by field, its `object_hash` the object's.
#[test]
fn a_natives_put_through_the_bindings() {
    let f = File::load();
    let phone = Phone::new();
    let object = native_mail_seal_stop(
        phone.clone(),
        "dev-phone/auth".into(),
        f.b(),
        mail_like(&f, "cancel"),
        stop_of(&f.sealed("cancel")),
    )
    .unwrap();
    let request_id = "55aa5bab-e253-4b6c-a83f-c86e6b028aa1";
    let frame = relay_mailbox_put(request_id.into(), object.object_json.clone()).unwrap();
    let RelayMailboxToStation::NativeMailboxPut {
        request_id: read_id,
        object_json,
        object_hash,
        body,
    } = relay_mailbox_decode_to_station(frame).unwrap()
    else {
        panic!("a native's put")
    };
    assert_eq!(read_id, request_id);
    assert_eq!(object_json, object.object_json);
    assert_eq!(
        object_hash,
        mailbox_object_hash(object.object_json.clone()).unwrap()
    );
    let wire: Value = serde_json::from_str(&object.object_json).unwrap();
    let b = &wire["body"];
    assert_eq!(body.id, object.id);
    assert_eq!(body.device_id, "dev-phone");
    assert_eq!(
        (
            body.recipient.host_id.as_str(),
            body.recipient.host_trust_gen
        ),
        ("host-b", 1)
    );
    assert_eq!(json!(body.enc_kid), b["recipient"]["enc_kid"]);
    assert_eq!(json!(body.sealed_hash), b["sealed_hash"]);
    assert_eq!(json!(body.signed_at_head.seq), b["signed_at_head"]["seq"]);
    // A request id that isn't a lowercase UUID v4, and bytes that aren't a
    // mailbox object, make no frame.
    assert!(relay_mailbox_put("not-an-id".into(), object.object_json.clone()).is_err());
    assert!(relay_mailbox_put(request_id.into(), "{}".into()).is_err());
}
