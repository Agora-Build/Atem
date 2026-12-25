//! Runs every `designs/protocol/fixtures/r9-vectors-*.json` file
//! (`schema.md` "r9 fixtures", `kind: "vectors"`).
//!
//! Each file's runner checks every value this crate can reproduce today
//! (encodings, hashes, signatures, KDFs, HPKE, kit tags, key conversions)
//! and lists the rest as pending with the task that brings it. A runner must
//! account for every top-level field of its file: one it neither checks nor
//! lists fails the run, so nothing is skipped silently.
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use atem_client::backup::{BackupKey, KBackupEnvelope};
use atem_client::canonical::StrictValue;
use atem_client::canonical::{self, Numbers, jcs};
use atem_client::channel::record::{record_aad, record_nonce};
use atem_client::channel::responder::HostContext;
use atem_client::channel::transcript::{
    Schedule, channel_id, client_signing_input, th3 as th3_of, th4,
};
use atem_client::channel::wire::{self, clear_error};
use atem_client::channel::{
    ChannelError, ClearCode, ClientProof, Direction, Failure, HeadError, HeadRelation, HostAccept,
    Initiator, Principal, Responder,
};
use atem_client::control::{
    Applied as ControlApplied, ControlAbout, ControlAction, ControlBody, ControlCheck,
    ControlError, ControlFeed, ControlPrincipal, ControlRecord, ControlSigner, ControlState,
    FeedPos, HostAction, InconsistencyCode, MAX_RECORD_IDS, SnapshotConsistency, SnapshotInput,
    Standing, VerifiedSigner, build_control, check_snapshot_consistency, principal_key_of,
    verify_control,
};
use atem_client::domain::{SignLabel, SigningInput};
use atem_client::encoding::{Hash32, b64u, b64u_decode, enc, hex, u64_field};
use atem_client::host_mail::{
    EnvelopePlain, EnvelopeVerdict, ExpectedResult, HostRef, MailBody, MailFields, MailKind,
    Recipient as MailRecipient, ResultPlain, ResultVerdict, accept_result, evidence_hash,
    open_envelope, seal_envelope_with_ikm, seal_info, seal_result_with_ikm,
};
use atem_client::hpke;
use atem_client::keys::{Alg, PublicKey, ed25519_public_to_x25519, enc_kid};
use atem_client::kit::{self, RecoveryKit};
use atem_client::membership::{
    Action, Admission, Check, Entry, Head, HostNow, HostRecord, Invalid, Member, MemberKind,
    Membership, Project, RECOVERY_WAIT_MS, RecoveryState, Role, Stop, draft_on, sign_entry,
};
use atem_client::principal::{Authority, BrowserGrant, Need, Op, Refusal as PrincipalRefusal};
use atem_client::provider::sign;
use atem_client::push::{
    self, Accepted, AlertHint, AlertKey, AlertPlain, Hint, HintBook, HintPlain, HintState,
    Refusal as PushRefusal, RelayLedger, Seen, Stage, Verdict, Verifier,
};
use atem_client::restore::restore;
use atem_client::{Error, KeyId, KeyProvider, SignedObject, SoftwareKeys};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A strictly parsed copy of `value` (what a host or client gets from the wire).
fn strict(value: &Value) -> StrictValue {
    StrictValue::parse(value.to_string().as_bytes(), usize::MAX).unwrap()
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../designs/protocol/fixtures")
}

fn load(name: &str) -> Value {
    let bytes = std::fs::read(fixtures_dir().join(format!("{name}.json"))).unwrap();
    canonical::parse_strict(&bytes, usize::MAX, Numbers::IntegersOnly)
        .unwrap_or_else(|e| panic!("{name}: not strict JSON: {e:?}"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().unwrap()
}

fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is not a string in {v}"))
}

/// Book-keeping of one vectors file: what passed, what is pending and why,
/// and which top-level fields were accounted for.
struct Run {
    name: &'static str,
    file: Value,
    covered: BTreeSet<String>,
    passed: Vec<String>,
    pending: Vec<(String, &'static str)>,
}

impl Run {
    fn new(name: &'static str) -> Self {
        let file = load(name);
        assert_eq!(file["name"], name, "named after its file");
        assert_eq!(file["kind"], "vectors");
        assert_eq!(file["requires"], "r9");
        let covered = ["name", "kind", "requires", "note"]
            .map(String::from)
            .into_iter()
            .collect();
        Run {
            name,
            file,
            covered,
            passed: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn get(&mut self, field: &str) -> Value {
        assert!(
            self.file.get(field).is_some(),
            "{}: no field {field}",
            self.name
        );
        self.covered.insert(field.to_owned());
        self.file[field].clone()
    }

    fn pass(&mut self, what: impl Into<String>) {
        self.passed.push(what.into());
    }

    fn pending(&mut self, what: impl Into<String>, reason: &'static str) {
        self.pending.push((what.into(), reason));
    }

    fn finish(self) {
        let fields: BTreeSet<String> = self.file.as_object().unwrap().keys().cloned().collect();
        let missed: Vec<&String> = fields.difference(&self.covered).collect();
        assert!(
            missed.is_empty(),
            "{}: fields neither checked nor listed as pending: {missed:?}",
            self.name
        );
        assert!(!self.passed.is_empty(), "{}: nothing checked", self.name);
        eprintln!(
            "{}: {} passed, {} pending",
            self.name,
            self.passed.len(),
            self.pending.len()
        );
        for (what, why) in &self.pending {
            eprintln!("  PENDING {what}: {why}");
        }
    }
}

/// The test keys of `r9-vectors-keys`, loaded into a software provider.
struct Book {
    keys: Value,
    provider: SoftwareKeys,
}

impl Book {
    fn load() -> Self {
        let keys = load("r9-vectors-keys")["keys"].clone();
        let mut provider = SoftwareKeys::new();
        for (name, entry) in keys.as_object().unwrap() {
            for (part, key) in [
                ("auth", entry.get("auth")),
                ("enc", entry.get("enc")),
                ("host_key", entry.get("host_key")),
                ("", entry.get("secret_hex").map(|_| entry)),
            ] {
                let Some(key) = key else { continue };
                let secret = unhex32(s(key, "secret_hex"));
                let id = KeyId::new(format!("{name}/{part}"));
                match key.get("alg").and_then(Value::as_str) {
                    Some("p256") => provider.insert_p256(id, &secret).unwrap(),
                    Some("ed25519") => provider.insert_ed25519(id, &secret),
                    // Member `enc` keys carry no alg: they are X25519.
                    None if part == "enc" => provider.insert_x25519(id, &secret),
                    None => {} // account keys K
                    Some(other) => panic!("unknown alg {other}"),
                }
            }
        }
        for kit in ["recovery", "recovery-2"] {
            provider.insert_ed25519(
                KeyId::new(format!("{kit}/sign")),
                &unhex32(s(&keys[kit], "sign_seed_hex")),
            );
            provider.insert_x25519(
                KeyId::new(format!("{kit}/x25519")),
                &unhex32(s(&keys[kit], "x25519_secret_hex")),
            );
        }
        Book { keys, provider }
    }

    fn public(&self, id: &str) -> PublicKey {
        self.provider.public_key(&KeyId::new(id)).unwrap()
    }

    /// A device's `auth` key, a host's `host_key`, or a kit's recovery key.
    fn signer(&self, name: &str) -> KeyId {
        let entry = &self.keys[name];
        let id = if entry.get("auth").is_some() {
            format!("{name}/auth")
        } else if entry.get("host_key").is_some() {
            format!("{name}/host_key")
        } else if entry.get("sign_seed_hex").is_some() {
            format!("{name}/sign")
        } else {
            format!("{name}/")
        };
        KeyId::new(id)
    }

    fn signer_public(&self, name: &str) -> PublicKey {
        self.provider.public_key(&self.signer(name)).unwrap()
    }
}

/// Log L (E1–E6) as a verifier holds it.
fn log_l() -> Membership {
    let file = load("r9-vectors-membership-log");
    Context::new(&file["log"], &file["others"], genesis_hash()).chain(&[])
}

fn genesis_hash() -> Hash32 {
    Hash32::from_hex(s(&load("r9-vectors-membership-log"), "genesis_hash")).unwrap()
}

// ---------------------------------------------------------------- files

#[test]
fn every_vectors_file_has_a_runner() {
    let mut found: Vec<String> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("r9-vectors-") && n.ends_with(".json"))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "r9-vectors-browser-grant.json",
            "r9-vectors-channel-handshake.json",
            "r9-vectors-delegated-wire.json",
            "r9-vectors-encoding.json",
            "r9-vectors-held-tail.json", // tests/held_tail.rs
            "r9-vectors-host-envelope.json",
            "r9-vectors-host-route.json",
            "r9-vectors-host-work-control.json",
            "r9-vectors-keys.json",
            // Its runner is tests/mailbox_calls.rs.
            "r9-vectors-mailbox-calls.json",
            "r9-vectors-membership-log.json",
            "r9-vectors-native-envelope.json", // tests/native_envelope.rs
            "r9-vectors-pairing.json",
            "r9-vectors-push-hint.json",
            "r9-vectors-recovery.json",
            "r9-vectors-required-verifier.json", // tests/required_verifier.rs
            "r9-vectors-resigned-copy.json",     // tests/resigned_copy.rs
            "r9-vectors-signer-report.json",     // tests/signer_report.rs
            "r9-vectors-station-binding.json",   // tests/station_binding.rs
            "r9-vectors-station-calls.json",
            "r9-vectors-verifier-report.json", // tests/verifier_report.rs
        ],
        "a new vectors file needs a runner below"
    );
}

#[test]
fn encoding() {
    let mut run = Run::new("r9-vectors-encoding");
    let book = Book::load();

    for (i, case) in run.get("enc").as_array().unwrap().iter().enumerate() {
        let fields: Vec<Vec<u8>> = if let Some(utf8) = case.get("fields_utf8") {
            utf8.as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap().as_bytes().to_vec())
                .collect()
        } else {
            case["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    let n = f.as_str().unwrap();
                    let n: u64 = n
                        .strip_prefix("u64(")
                        .unwrap()
                        .strip_suffix(')')
                        .unwrap()
                        .parse()
                        .unwrap();
                    u64_field(n).to_vec()
                })
                .collect()
        };
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        assert_eq!(hex(&enc(&refs)), s(case, "hex"), "enc[{i}]");
        run.pass(format!("enc[{i}]"));
    }

    for (i, case) in run.get("jcs").as_array().unwrap().iter().enumerate() {
        let parsed = canonical::parse_payload(s(case, "input").as_bytes()).unwrap();
        assert_eq!(jcs(&parsed).unwrap(), s(case, "jcs"), "jcs[{i}]");
        run.pass(format!("jcs[{i}]"));
    }

    let p256 = run.get("p256_low_s");
    let key = book.signer_public(s(&p256, "key"));
    assert_eq!(key.alg(), Alg::P256);
    let message = unhex(s(&p256, "message_hex"));
    let low = unhex(s(&p256, "sig_low_s_hex"));
    let high = unhex(s(&p256, "sig_high_s_hex"));
    assert_eq!(p256["valid"], true);
    key.verify_raw(&message, &low).unwrap();
    assert_eq!(p256["high_s_valid"], false);
    assert_eq!(key.verify_raw(&message, &high), Err(Error::HighS));
    // The two are r‖s and r‖(n − s): the same r.
    assert_eq!(low[..32], high[..32]);
    run.pass("p256_low_s: low S verifies, high S refused");

    let ed = run.get("ed25519_strict");
    let key = book.signer_public(s(&ed, "key"));
    assert_eq!(key.alg(), Alg::Ed25519);
    assert_eq!(ed["valid"], true);
    key.verify_raw(&unhex(s(&ed, "message_hex")), &unhex(s(&ed, "sig_hex")))
        .unwrap();
    run.pass("ed25519_strict");
    run.finish();
}

#[test]
fn keys() {
    let mut run = Run::new("r9-vectors-keys");
    let book = Book::load();
    let keys = run.get("keys");
    // Labels of `secret = SHA-256(enc(["atem-r9-test-key", label]))`
    // (schema.md). Labels the fixtures name or that follow their pattern.
    let labels: BTreeMap<String, &str> = [
        ("dev-evil/auth", "dev-evil auth"),
        ("dev-evil/enc", "dev-evil enc"),
        ("dev-ipad/auth", "dev-ipad auth"),
        ("dev-ipad/enc", "dev-ipad enc"),
        ("dev-mac/auth", "dev-mac auth"),
        ("dev-mac/enc", "dev-mac enc"),
        ("dev-newmac/auth", "dev-newmac auth"),
        ("dev-newmac/enc", "dev-newmac enc"),
        ("dev-phone/auth", "dev-phone auth"),
        ("dev-phone/enc", "dev-phone enc"),
        // The verifier-report vectors' Ed25519 native.
        ("dev-desk/auth", "dev-desk auth"),
        ("dev-desk/enc", "dev-desk enc"),
        ("host-a/host_key", "host-a host_channel_key"),
        ("host-evil/host_key", "host-evil host_key"),
        ("svc-discord/auth", "svc-discord auth"),
        // The control vectors' second service (their own chain enrols it).
        ("svc-other/auth", "svc-other auth"),
        ("browser/", "browser key"),
        ("K-gen-3/", "K-gen-3"),
        ("K-evil/", "K-evil"),
        ("recovery-2/R", "recovery-kit-2"),
        ("recovery/R", "recovery kit R"),
        ("not-recovery/", "not the recovery key"),
    ]
    .into_iter()
    .map(|(id, label)| (id.to_owned(), label))
    // The keys the delegated-action vectors add.
    .chain(
        DELEGATED_KEYS
            .iter()
            .map(|&(name, part, label, _)| (format!("{name}/{part}"), label)),
    )
    .collect();
    let test_key = |label: &str| {
        hex(&Sha256::digest(enc(&[
            b"atem-r9-test-key",
            label.as_bytes(),
        ])))
    };

    for (name, entry) in keys.as_object().unwrap() {
        if name == "note" {
            continue;
        }
        if name == "recovery" || name == "recovery-2" {
            let r = unhex32(s(entry, "R_hex"));
            let seed = kit::sign_seed(&r);
            assert_eq!(hex(&*seed), s(entry, "sign_seed_hex"), "{name} sign_seed");
            let recovery_key = kit::recovery_key_of_seed(&seed);
            assert_eq!(hex(recovery_key.as_bytes()), s(entry, "sign_pub_hex"));
            let x_secret = kit::x25519_secret_of_seed(&seed);
            assert_eq!(hex(&*x_secret), s(entry, "x25519_secret_hex"));
            // The Montgomery form of the recovery key is the X25519 public
            // key of the derived secret.
            let x_pub = ed25519_public_to_x25519(&recovery_key).unwrap();
            assert_eq!(hex(&x_pub), s(entry, "x25519_pub_hex"));
            assert_eq!(hpke::public_of(&x_secret).unwrap(), x_pub);
            let tag = kit::kit_tag(&r, "acct-test-1", &genesis_hash());
            assert_eq!(hex(&tag), s(entry, "kit_tag_hex"), "{name} kit_tag");
            run.pass(format!(
                "{name}: sign_seed, recovery key, X25519 form, kit_tag"
            ));
            match labels.get(format!("{name}/R").as_str()) {
                Some(label) => {
                    assert_eq!(test_key(label), s(entry, "R_hex"));
                    assert!(
                        s(entry, "note").contains(&format!("\"{label}\"")),
                        "{name}: the label is published in its note"
                    );
                    run.pass(format!("{name}: R from its published test label"));
                }
                None => run.pending(
                    format!("{name}: R from its test label"),
                    "the fixtures don't name this label (schema.md); every value derived from R is checked",
                ),
            }
            continue;
        }
        let parts: Vec<(&str, &Value)> = ["auth", "enc", "host_key"]
            .into_iter()
            .filter_map(|p| entry.get(p).map(|k| (p, k)))
            .chain(entry.get("secret_hex").map(|_| ("", entry)))
            .collect();
        assert!(!parts.is_empty(), "{name} has no key");
        for (part, key) in parts {
            let id = format!("{name}/{part}");
            let secret = s(key, "secret_hex");
            if let Some(pub_hex) = key.get("pub_hex") {
                assert_eq!(
                    hex(book.public(&id).as_bytes()),
                    pub_hex.as_str().unwrap(),
                    "{id}"
                );
                if part == "enc" {
                    assert_eq!(
                        hpke::public_of(&unhex32(secret)).unwrap().to_vec(),
                        unhex(pub_hex.as_str().unwrap())
                    );
                }
                run.pass(format!("{id}: public key from secret"));
            } else {
                // An account key K: only its secret and kid.
                assert_eq!(s(key, "kid").len(), 8);
            }
            match labels.get(id.as_str()) {
                Some(label) => {
                    assert_eq!(test_key(label), secret, "{id} label {label}");
                    if let Some(note) = entry.get("note").and_then(Value::as_str)
                        && note.contains("label")
                    {
                        assert!(note.contains(&format!("\"{label}\"")), "{id}: {note}");
                    }
                    run.pass(format!("{id}: secret from label {label:?}"));
                }
                None => run.pending(
                    format!("{id}: secret from its test label"),
                    "the fixtures don't name this label (schema.md); its public key is checked",
                ),
            }
        }
    }
    run.finish();
}

/// What a membership-log vector's signature should do, by label.
enum SigExpect {
    /// Verifies with this key name, and re-signing the body reproduces it
    /// (RFC 6979 P-256 normalized to low S; Ed25519 is deterministic).
    Valid(&'static str),
    /// Verifies, but the vector was signed with a hedged nonce.
    ValidHedged(&'static str),
    /// Must not verify with this key.
    Bad(&'static str),
}

fn signer_of(label: &str, signer: &str) -> SigExpect {
    match (label, signer) {
        ("X8_badsig" | "U7_bad_signature", _) => SigExpect::Bad("dev-mac"),
        ("R7_wrong_key", _) => SigExpect::Bad("recovery"),
        ("E7_retry", _) => SigExpect::ValidHedged("dev-phone"),
        ("R8_newkit", "recovery") => SigExpect::Valid("recovery-2"),
        (_, "recovery") => SigExpect::Valid("recovery"),
        (_, "dev-mac") => SigExpect::Valid("dev-mac"),
        (_, "dev-phone") => SigExpect::Valid("dev-phone"),
        (_, "dev-ipad") => SigExpect::Valid("dev-ipad"),
        (_, "dev-newmac") => SigExpect::Valid("dev-newmac"),
        (_, "dev-desk") => SigExpect::Valid("dev-desk"),
        (_, "dev-evil") => SigExpect::Valid("dev-evil"),
        (_, "svc-discord") => SigExpect::Valid("svc-discord"),
        other => panic!("no signer for {other:?}"),
    }
}

/// Context-dependent refusals of the membership-log vectors: they need the
/// chain, the verifier's pending state or the action rules.
fn chain_reason(label: &str) -> Option<&'static str> {
    match label {
        "X7_ipad" => Some("invalid: signer not a manager at the head: signer_not_manager"),
        "X5_svc91d" => Some("invalid: service expiry over 90 days: service_expiry"),
        "R7_roles" => {
            Some("invalid: recovery_add roles not exactly control/manage/view: bad_roles")
        }
        "R7_remove" => {
            Some("invalid: the recovery signer may only recovery_add: recovery_signer_action")
        }
        "A8_ipad" | "V8_ipad" => Some("invalid: signer_not_manager"),
        "R8_oldkit" | "R8_oldkit_after_lost" => Some("invalid: recovery_key_retired"),
        "A8_k_self" => Some("invalid: self_approval"),
        "KB8_stale" => Some("invalid: blob_version_not_increasing"),
        _ => None,
    }
}

/// The membership-log vectors as entries, and chains built from them on a
/// verifier's clock.
struct Context {
    vectors: BTreeMap<String, Value>,
    genesis: Hash32,
    now: HostNow,
    lists: Lists,
}

/// Verified lists kept by their entries' hashes. A chain of more than
/// [`Lists::READ_ON_FROM`] entries that extends a kept one is read on from
/// it as a carriage, not from its genesis again: the 64-project vectors
/// chain up to 64 entries each.
#[derive(Default)]
struct Lists(std::cell::RefCell<BTreeMap<Vec<[u8; 32]>, Membership>>);

impl Lists {
    const READ_ON_FROM: usize = 16;

    fn verified(&self, genesis: &Hash32, entries: &[Entry], now: &HostNow) -> Membership {
        let key: Vec<[u8; 32]> = entries.iter().map(|e| e.hash().0).collect();
        let mut kept = self.0.borrow_mut();
        if let Some(list) = kept.get(&key) {
            return list.clone();
        }
        let from = (Self::READ_ON_FROM..key.len())
            .rev()
            .find(|n| kept.contains_key(&key[..*n]));
        let list = match from {
            Some(n) => {
                let rest: Vec<SignedObject> =
                    entries[n..].iter().map(|e| e.object().clone()).collect();
                let read = kept[&key[..n]].evaluate_objects(&rest, now);
                assert_eq!(read.stop, None);
                assert_eq!(read.appended, rest.len());
                read.next
            }
            None => {
                let verified =
                    Membership::verify_chain("acct-test-1", genesis, entries, now).unwrap();
                assert!(verified.deferred.is_none());
                verified.membership
            }
        };
        kept.insert(key, list.clone());
        list
    }
}

impl Context {
    fn new(log: &Value, others: &Value, genesis: Hash32) -> Self {
        let vectors = log
            .as_array()
            .unwrap()
            .iter()
            .chain(others.as_array().unwrap())
            .map(|v| (s(v, "label").to_owned(), v.clone()))
            .collect();
        Context {
            vectors,
            genesis,
            now: HostNow {
                wall_ms: 1_793_177_601_000,
                mono_ms: 1_000,
                boot_id: "boot-1".into(),
            },
            lists: Lists::default(),
        }
    }

    fn parse(&self, label: &str) -> Result<Entry, Invalid> {
        Entry::from_strict(&strict(&self.vectors[label]["entry"]))
    }

    fn entry(&self, label: &str) -> Entry {
        self.parse(label).unwrap_or_else(|e| panic!("{label}: {e}"))
    }

    /// The same context with a vector file's own `entries` (each `{label,
    /// entry, …}`) beside the membership log's, for its chains.
    fn with_entries(mut self, entries: &Value) -> Self {
        for e in entries.as_array().unwrap() {
            self.vectors.insert(s(e, "label").to_owned(), e.clone());
        }
        self
    }

    /// Log L (E1–E6) followed by `more`.
    fn chain(&self, more: &[&str]) -> Membership {
        let labels = ["E1", "E2", "E3", "E4", "E5", "E6"].iter().chain(more);
        let entries: Vec<Entry> = labels.map(|l| self.entry(l)).collect();
        self.lists.verified(&self.genesis, &entries, &self.now)
    }

    /// Checks `label` as the next entry after L + `more`.
    fn check(&self, more: &[&str], label: &str) -> Check {
        self.chain(more).check_next(&self.entry(label))
    }

    fn hash(&self, label: &str) -> Hash32 {
        self.entry(label).hash()
    }

    /// The vector's refusal in its context: the `membership_invalid` detail.
    fn refusal(&self, label: &str) -> String {
        let invalid = |check: Check| match check {
            Check::Invalid(reason) => reason.code().to_owned(),
            other => panic!("{label}: {other:?}"),
        };
        match label {
            "X5_svc91d" | "R7_roles" | "R7_remove" => {
                self.parse(label).unwrap_err().code().to_owned()
            }
            "X7_ipad" => invalid(self.check(&[], label)),
            "A8_ipad" | "V8_ipad" => invalid(self.check(&["R7"], label)),
            "R8_oldkit" => invalid(self.check(&["K7_current"], label)),
            "R8_oldkit_after_lost" => {
                // Valid while K7_lost is pending (the old kit is still
                // current); retired once the replacement takes effect.
                let mut m = self.chain(&["K7_lost"]);
                assert_eq!(m.check_next(&self.entry(label)), Check::Valid);
                let mut later = self.now.clone();
                later.wall_ms += RECOVERY_WAIT_MS;
                later.mono_ms += RECOVERY_WAIT_MS;
                m.advance(&later);
                invalid(m.check_next(&self.entry(label)))
            }
            "A8_k_self" => invalid(self.check(&["K7_lost"], label)),
            "KB8_stale" => invalid(self.check(&["KB7"], label)),
            other => panic!("no context for {other}"),
        }
    }
}

/// Every alternative in its context (§R9.2–§R9.5): validity, deferral,
/// pending recovery and kit replacement, and the conflict rule.
fn alternatives_in_context(run: &mut Run, ctx: &Context) {
    let state = |m: &Membership, label: &str| m.record(&ctx.hash(label)).unwrap().state();
    let conflict = |base: &[&str], label: &str| {
        let m = ctx.chain(base);
        let wire = &ctx.vectors[label]["entry"];
        let eval = m.evaluate(&[strict(wire)], &ctx.now);
        match eval.stop {
            Some(Stop::Conflict { outcome, .. }) => outcome,
            other => panic!("{label}: {other:?}"),
        }
    };

    // Plain successors and a bad signature.
    assert_eq!(ctx.check(&[], "E7"), Check::Valid);
    assert_eq!(ctx.hash("E7_retry"), ctx.hash("E7"));
    assert_eq!(
        ctx.check(&["E7"], "X8_badsig"),
        Check::Invalid(Invalid::BadSignature)
    );
    let before_e6 = Membership::verify_chain(
        "acct-test-1",
        &ctx.genesis,
        &["E1", "E2", "E3", "E4", "E5"].map(|l| ctx.entry(l)),
        &ctx.now,
    )
    .unwrap()
    .membership;
    assert_eq!(before_e6.check_next(&ctx.entry("S6_phone")), Check::Valid);
    run.pass("E7 on L, X8_badsig refused bad_signature, S6_phone valid on E5");

    // Conflicts at seq 6 against L (§R9.4).
    use atem_client::membership::{Conflict, EvidenceReason};
    assert_eq!(
        conflict(&[], "C6_ipad"),
        Conflict::Ignored(EvidenceReason::SignerRemoved)
    );
    assert_eq!(conflict(&[], "C6_mac"), Conflict::Freeze);
    assert_eq!(conflict(&[], "S6_phone"), Conflict::Freeze);
    assert_eq!(conflict(&[], "R6_conflict"), Conflict::Freeze);
    run.pass("C6_ipad ignored (signer removed); C6_mac, S6_phone, R6_conflict freeze");

    // Recovery entries and decisions.
    assert_eq!(ctx.check(&[], "R7"), Check::Valid);
    assert_eq!(
        ctx.check(&[], "R7_wrong_key"),
        Check::Invalid(Invalid::BadSignature)
    );
    assert_eq!(ctx.check(&[], "R7_backdated"), Check::Valid);
    let m = ctx.chain(&["R7"]);
    assert_eq!(state(&m, "R7"), RecoveryState::Pending);
    assert_eq!(
        m.check_next(&ctx.entry("N8")),
        Check::Deferred(ctx.hash("R7"))
    );
    assert_eq!(
        state(&ctx.chain(&["R7", "A8"]), "R7"),
        RecoveryState::Active
    );
    assert_eq!(
        state(&ctx.chain(&["R7", "V8"]), "R7"),
        RecoveryState::Cancelled
    );
    let mut later = ctx.now.clone();
    later.wall_ms += RECOVERY_WAIT_MS;
    later.mono_ms += RECOVERY_WAIT_MS;
    let mut waited = ctx.chain(&["R7"]);
    waited.advance(&later);
    assert_eq!(state(&waited, "R7"), RecoveryState::Active);
    assert_eq!(waited.check_next(&ctx.entry("N8")), Check::Valid);
    run.pass("R7 pending (R7_wrong_key refused); A8 activates, V8 cancels, 24 h activates; N8 deferred, then valid");

    // Kit replacement both ways.
    let current = ctx.chain(&["K7_current"]);
    assert_ne!(*current.recovery_key(), *ctx.chain(&[]).recovery_key());
    assert_eq!(
        ctx.parse("K7_current_no_kit_sig").unwrap_err(),
        Invalid::KitSigMissing
    );
    assert_eq!(current.check_next(&ctx.entry("R8_newkit")), Check::Valid);
    let lost = ctx.chain(&["K7_lost"]);
    assert_eq!(state(&lost, "K7_lost"), RecoveryState::Pending);
    let vetoed = ctx.chain(&["K7_lost", "V8_k"]);
    assert_eq!(state(&vetoed, "K7_lost"), RecoveryState::Cancelled);
    assert_eq!(vetoed.recovery_key(), ctx.chain(&[]).recovery_key());
    run.pass("K7_current in effect at once (R8_newkit valid); K7_lost pending, V8_k cancels it");

    // K backups.
    let kb = ctx.chain(&["KB7", "KB8"]);
    assert_eq!(kb.k_backup().unwrap().blob_version, 4);
    assert_eq!(ctx.check(&["KB7"], "KB8_badct"), Check::Valid);
    run.pass("KB7 then KB8 (version 3 → 4), KB8_badct valid on KB7");

    // The substitute chain: valid under its own genesis, never under E1's.
    let sub = ["SUB1", "SUB2", "SUB3"].map(|l| ctx.entry(l));
    let own = Membership::verify_chain("acct-test-1", &sub[0].hash(), &sub, &ctx.now).unwrap();
    assert_eq!(own.membership.head().seq, 3);
    assert_eq!(
        Membership::verify_chain("acct-test-1", &ctx.genesis, &sub, &ctx.now)
            .unwrap_err()
            .reason,
        Invalid::GenesisMismatch
    );
    run.pass("SUB1–SUB3 verify on their own genesis and are refused genesis_mismatch under E1");
}

#[test]
fn membership_log() {
    let mut run = Run::new("r9-vectors-membership-log");
    let book = Book::load();
    let account = run.get("account_id");
    let genesis = Hash32::from_hex(run.get("genesis_hash").as_str().unwrap()).unwrap();
    let log = run.get("log");
    let others = run.get("others");
    let head = run.get("head");
    let context = Context::new(&log, &others, genesis);

    let mut hashes: BTreeMap<String, Hash32> = BTreeMap::new();
    for vector in log
        .as_array()
        .unwrap()
        .iter()
        .chain(others.as_array().unwrap())
    {
        let label = s(vector, "label");
        let body = &vector["entry"]["body"];
        if label == "K7_current_no_kit_sig" {
            assert_eq!(s(vector, "reason"), "kit_sig_missing");
            assert_eq!(
                SignedObject::from_strict(&strict(&vector["entry"])),
                Err(Error::KitSigMissing)
            );
            assert_eq!(Error::KitSigMissing.code(), "kit_sig_missing");
            run.pass(format!("{label}: refused kit_sig_missing"));
            // Its body is K7_current's: the same entry, so the same hash.
            let body_jcs = jcs(body).unwrap();
            assert_eq!(body_jcs, s(vector, "jcs"));
            assert_eq!(
                hex(SigningInput::new(SignLabel::MembershipEntry, body_jcs.as_bytes()).as_bytes()),
                s(vector, "signing_input_hex")
            );
            let hash = Hash32::of_enc(&[b"atem-membership-hash-v1", body_jcs.as_bytes()]);
            assert_eq!(hash.to_hex(), s(vector, "entry_hash"));
            run.pass(format!("{label}: jcs, signing input, entry_hash"));
            continue;
        }
        let chained = vector.get("chain").is_some();
        if chained && let Err(error) = SignedObject::from_strict(&strict(&vector["entry"])) {
            // Refused by the signed-object parse itself (a set out of
            // order, an array no rule names, a body over the cap), before
            // the action is read: its values are checked from the body as
            // written. What a verifier makes of it (a refusal, or a hold at
            // an action it doesn't know) is `delegated_in_context`'s.
            assert!(
                matches!(error, Error::ArrayNotCanonical | Error::TooLarge),
                "{label}: {error}"
            );
            let body_jcs = jcs(body).unwrap();
            assert_eq!(body_jcs, s(vector, "jcs"), "{label}");
            let input = SigningInput::new(SignLabel::MembershipEntry, body_jcs.as_bytes());
            assert_eq!(hex(input.as_bytes()), s(vector, "signing_input_hex"));
            let hash = Hash32::of_enc(&[b"atem-membership-hash-v1", body_jcs.as_bytes()]);
            assert_eq!(hash.to_hex(), s(vector, "entry_hash"), "{label}");
            let sig = b64u_decode(s(&vector["entry"], "sig")).unwrap();
            let name = match signer_of(label, s(body, "signer")) {
                SigExpect::Valid(name) => {
                    book.signer_public(name).verify(&input, &sig).unwrap();
                    assert_eq!(
                        sign(&book.provider, &book.signer(name), &input).unwrap(),
                        sig,
                        "{label}: deterministic signature"
                    );
                    name
                }
                SigExpect::Bad(name) => {
                    assert_eq!(
                        book.signer_public(name).verify(&input, &sig),
                        Err(Error::BadSignature),
                        "{label}"
                    );
                    name
                }
                SigExpect::ValidHedged(_) => panic!("{label}: no hedged signature here"),
            };
            run.pass(format!(
                "{label}: refused {} by the signed-object parse; jcs, signing input, entry_hash, signature by {name}",
                error.code()
            ));
            continue;
        }
        let object = SignedObject::from_strict(&strict(&vector["entry"]))
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(object.body_type(), "atem-membership-entry");
        if let Some(expected) = vector.get("jcs") {
            assert_eq!(object.jcs(), expected.as_str().unwrap(), "{label} jcs");
        }
        if let Some(expected) = vector.get("signing_input_hex") {
            assert_eq!(
                hex(object.signing_input().as_bytes()),
                expected.as_str().unwrap(),
                "{label}"
            );
        }
        let hash = object.entry_hash().unwrap();
        assert_eq!(hash.to_hex(), s(vector, "entry_hash"), "{label} entry_hash");
        hashes.insert(label.to_owned(), hash);
        assert_eq!(object.to_json(), vector["entry"], "{label} round trip");
        run.pass(format!(
            "{label}: strict parse, arrays, jcs, signing input, entry_hash"
        ));

        match signer_of(label, s(body, "signer")) {
            SigExpect::Valid(name) => {
                let key = book.signer(name);
                object
                    .verify(&book.signer_public(name))
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                let again = SignedObject::sign(&book.provider, &key, body.clone()).unwrap();
                assert_eq!(
                    b64u(again.sig()),
                    b64u(object.sig()),
                    "{label}: deterministic signature"
                );
                run.pass(format!(
                    "{label}: signature by {name} verifies and is reproduced"
                ));
            }
            SigExpect::ValidHedged(name) => {
                object.verify(&book.signer_public(name)).unwrap();
                let again =
                    SignedObject::sign(&book.provider, &book.signer(name), body.clone()).unwrap();
                assert_ne!(again.sig(), object.sig());
                run.pass(format!("{label}: hedged signature by {name} verifies"));
            }
            SigExpect::Bad(name) => {
                assert_eq!(vector["valid"], false, "{label}");
                assert_eq!(
                    object.verify(&book.signer_public(name)),
                    Err(Error::BadSignature),
                    "{label}"
                );
                run.pass(format!("{label}: signature refused under {name}"));
            }
        }

        if let Some(kit_input) = vector.get("kit_signing_input_hex") {
            let input = object.cosign_input().unwrap();
            assert_eq!(hex(input.as_bytes()), kit_input.as_str().unwrap());
            let current = book.signer_public("recovery");
            object.verify_kit_sig(&current).unwrap();
            assert_eq!(
                object.verify_kit_sig(&book.signer_public("recovery-2")),
                Err(Error::BadSignature)
            );
            let mut again =
                SignedObject::sign(&book.provider, &book.signer("dev-phone"), body.clone())
                    .unwrap();
            again
                .cosign(&book.provider, &book.signer("recovery"))
                .unwrap();
            assert_eq!(again.kit_sig(), object.kit_sig());
            run.pass(format!("{label}: kit_sig by the current recovery key"));
        }

        if chained {
            // Its verdict in context is `delegated_in_context`'s.
        } else if let Some(reason) = chain_reason(label) {
            assert_eq!(vector["valid"], false, "{label}");
            if let Some(code) = vector.get("reason") {
                assert!(reason.ends_with(code.as_str().unwrap()), "{label}");
            }
            let detail = context.refusal(label);
            assert!(reason.ends_with(&detail), "{label}: {detail}");
            run.pass(format!("{label}: {reason} (in context)"));
        } else if vector.get("valid") == Some(&Value::Bool(false)) {
            assert!(
                matches!(signer_of(label, s(body, "signer")), SigExpect::Bad(_)),
                "{label}"
            );
        }
    }

    assert_eq!(hashes["E1"], genesis);
    assert_eq!(
        hashes["E7_retry"], hashes["E7"],
        "a re-signed body is the same entry"
    );
    assert_eq!(head["seq"], 6);
    assert_eq!(hashes["E6"].to_hex(), s(&head, "hash"));
    for vector in log.as_array().unwrap() {
        assert_eq!(vector["entry"]["body"]["account_id"], account);
        // The log's members hold the test keys of their device ids.
        if let Some(member) = vector["entry"]["body"].get("member") {
            let name = s(member, "device_id");
            assert_eq!(
                PublicKey::from_json(&member["auth_key"]).unwrap(),
                book.signer_public(name)
            );
            if let Some(enc_key) = member.get("enc_key") {
                assert_eq!(
                    PublicKey::from_json_as(enc_key, Alg::X25519).unwrap(),
                    book.public(&format!("{name}/enc"))
                );
            }
        }
        if let Some(host) = vector["entry"]["body"].get("host") {
            assert_eq!(
                PublicKey::from_json_as(&host["host_key"], Alg::Ed25519).unwrap(),
                book.signer_public(s(host, "host_id"))
            );
        }
    }
    run.pass("log L: genesis_hash, head, member and host keys, E7_retry = E7");
    let l = context.chain(&[]);
    assert_eq!(l.head().seq, 6);
    assert_eq!(l.head().hash.to_hex(), s(&head, "hash"));
    assert_eq!(l.members(), ["dev-mac", "dev-phone", "svc-discord"]);
    assert!(l.host("host-a").is_some());
    run.pass("log L E1–E6: chain verification (seq, prev_hash, signers in effect, action rules)");
    alternatives_in_context(&mut run, &context);
    let file = run.file.clone();
    delegated_in_context(&mut run, &context, &book, &file);
    assert_eq!(run.get("addresses"), Value::Array(address_vectors()));
    for case in address_vectors() {
        let taken: Vec<&str> = case["taken"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        let name = s(&case, "name");
        let address = atem_client::membership::address_from_name(name, taken);
        assert_eq!(address, s(&case, "address"), "{name:?}");
        assert!(atem_client::membership::project_address_ok(&address));
    }
    run.pass("addresses: the address made from a name beside the taken ones");
    run.finish();
}

/// Checks one `atem-k-backup-v2` vector; returns its envelope.
fn check_backup(
    run: &mut Run,
    name: &str,
    vector: &Value,
    kit: &RecoveryKit,
    other_kit: &RecoveryKit,
    book: &Book,
) -> KBackupEnvelope {
    let envelope = KBackupEnvelope::from_strict(&strict(&vector["wire"])).unwrap();
    assert_eq!(envelope.to_json(), vector["wire"], "{name} round trip");
    assert_eq!(
        envelope.backup_hash().to_hex(),
        s(vector, "backup_hash"),
        "{name}"
    );
    assert_eq!(envelope.recovery_key, kit.recovery_key());
    if let Some(info) = vector.get("info_hex") {
        assert_eq!(
            hex(&envelope.info().unwrap()),
            info.as_str().unwrap(),
            "{name} info"
        );
    }
    run.pass(format!("{name}: envelope, info, backup_hash"));

    let opens = vector
        .get("opens_with_kit_1")
        .is_none_or(|v| v.as_bool().unwrap());
    if !opens {
        assert_eq!(
            envelope.open_with_kit(kit).unwrap_err(),
            Error::BackupInvalid
        );
        run.pass(format!("{name}: refused backup_invalid"));
        return envelope;
    }
    let keys = envelope.open_with_kit(kit).unwrap();
    // The same through a key provider holding the kit's X25519 key.
    let kit_id = KeyId::new(if kit.recovery_key() == book.signer_public("recovery") {
        "recovery/x25519"
    } else {
        "recovery-2/x25519"
    });
    let through_provider = envelope.open(&book.provider, &kit_id).unwrap();
    assert_eq!(through_provider.len(), keys.len());
    let plain: Value = serde_json::json!({"keys": keys
        .iter()
        .map(|k| serde_json::json!({"k": b64u(&*k.k), "kid": k.kid}))
        .collect::<Vec<_>>()});
    assert_eq!(
        jcs(&plain).unwrap(),
        s(vector, "plain_jcs"),
        "{name} plaintext"
    );
    run.pass(format!(
        "{name}: opens with its kit, plaintext keys in order"
    ));

    if vector.get("opens_with_other_kit") == Some(&Value::Bool(false)) {
        assert_eq!(
            envelope.open_with_kit(other_kit).unwrap_err(),
            Error::BackupInvalid
        );
        let other_id = KeyId::new(if kit_id.0.starts_with("recovery-2") {
            "recovery/x25519"
        } else {
            "recovery-2/x25519"
        });
        assert_eq!(
            envelope.open(&book.provider, &other_id).unwrap_err(),
            Error::BackupInvalid
        );
        run.pass(format!("{name}: the other kit can't open it"));
    }

    let ikm = unhex32(s(vector, "ikmE_hex"));
    let copies: Vec<BackupKey> = keys
        .iter()
        .map(|k| BackupKey {
            kid: k.kid.clone(),
            k: Zeroizing::new(*k.k),
        })
        .collect();
    let resealed = KBackupEnvelope::seal_with_ikm(
        &envelope.account_id,
        envelope.genesis_hash,
        envelope.blob_version,
        &envelope.recovery_key,
        &copies,
        &ikm,
    )
    .unwrap();
    assert_eq!(resealed, envelope, "{name}: seal from ikmE");
    assert_eq!(resealed.jcs(), envelope.jcs());
    run.pass(format!("{name}: seal from ikmE reproduces enc and ct"));
    envelope
}

#[test]
fn recovery() {
    let mut run = Run::new("r9-vectors-recovery");
    let book = Book::load();
    let log = load("r9-vectors-membership-log");
    let entry = |label: &str| -> Value {
        log["log"]
            .as_array()
            .unwrap()
            .iter()
            .chain(log["others"].as_array().unwrap())
            .find(|v| v["label"] == label)
            .unwrap_or_else(|| panic!("no entry {label}"))
            .clone()
    };
    let genesis = genesis_hash();

    // Kit 1.
    let r = run.get("R_hex");
    assert_eq!(r, book.keys["recovery"]["R_hex"]);
    let r = unhex32(r.as_str().unwrap());
    let seed = kit::sign_seed(&r);
    assert_eq!(hex(&*seed), run.get("sign_seed_hex").as_str().unwrap());
    let recovery_key = PublicKey::from_json_as(&run.get("recovery_key"), Alg::Ed25519).unwrap();
    assert_eq!(kit::recovery_key_of_seed(&seed), recovery_key);
    assert_eq!(
        hex(&kit::kit_x25519_public(&recovery_key).unwrap()),
        run.get("recovery_key_x25519_pub_hex").as_str().unwrap()
    );
    assert_eq!(run.get("recovery_key_matches_genesis_E1"), true);
    assert_eq!(
        PublicKey::from_json(&entry("E1")["entry"]["body"]["recovery_key"]).unwrap(),
        recovery_key
    );
    run.pass("kit 1: R → sign_seed → recovery key (= E1's) → X25519 form");

    let check_kit = |run: &mut Run, name: &str, vector: &Value, r: &[u8; 32]| -> RecoveryKit {
        let account = s(vector, "account_id");
        let genesis = Hash32::from_hex(s(vector, "genesis_hash")).unwrap();
        assert_eq!(
            hex(&kit::tag_input(account, &genesis)),
            s(vector, "tag_input_hex")
        );
        assert_eq!(hex(&*kit::tag_key(r)), s(vector, "tag_key_hex"));
        let tag: [u8; 16] = unhex(s(vector, "kit_tag_hex")).try_into().unwrap();
        let kit = RecoveryKit::read(r, account, genesis, &tag).unwrap();
        assert_eq!(kit.kit_tag(), tag);
        // A kit altered without recomputing its tag is "damaged".
        assert_eq!(
            RecoveryKit::read(r, "acct-test-2", genesis, &tag).err(),
            Some(Error::KitTagMismatch)
        );
        assert_eq!(
            RecoveryKit::read(r, account, Hash32([0u8; 32]), &tag).err(),
            Some(Error::KitTagMismatch)
        );
        let mut flipped = tag;
        flipped[15] ^= 1;
        assert_eq!(
            RecoveryKit::read(r, account, genesis, &flipped).err(),
            Some(Error::KitTagMismatch)
        );
        run.pass(format!(
            "{name}: tag input, tag key, kit_tag; altered kits refused"
        ));
        kit
    };
    let kit_vector = run.get("kit");
    let kit1 = check_kit(&mut run, "kit", &kit_vector, &r);
    assert_eq!(kit1.genesis_hash(), genesis);

    // Kit 2.
    let kit_2 = run.get("kit_2");
    let r2 = unhex32(s(&kit_2, "R_hex"));
    assert_eq!(s(&kit_2, "R_hex"), s(&book.keys["recovery-2"], "R_hex"));
    let seed2 = kit::sign_seed(&r2);
    assert_eq!(hex(&*seed2), s(&kit_2, "sign_seed_hex"));
    let recovery_key_2 = PublicKey::from_json_as(&kit_2["recovery_key"], Alg::Ed25519).unwrap();
    assert_eq!(kit::recovery_key_of_seed(&seed2), recovery_key_2);
    assert_eq!(
        hex(&kit::kit_x25519_public(&recovery_key_2).unwrap()),
        s(&kit_2, "x25519_pub_hex")
    );
    assert_eq!(
        PublicKey::from_json(&entry("K7_current")["entry"]["body"]["recovery_key"]).unwrap(),
        recovery_key_2
    );
    run.pass("kit 2: R → sign_seed → recovery key (= K7_current's) → X25519 form");
    let kit2 = check_kit(&mut run, "kit_2.kit", &kit_2["kit"], &r2);
    assert_eq!(
        kit2.genesis_hash(),
        genesis,
        "kit 2 is bound to the same genesis"
    );

    // Backups, and the k_backup entries that name them.
    let names_backup = |label: &str, envelope: &KBackupEnvelope| {
        let record = &entry(label)["entry"]["body"]["k_backup"];
        assert_eq!(
            s(record, "backup_hash"),
            envelope.backup_hash().to_hex(),
            "{label}"
        );
        assert_eq!(record["blob_version"], envelope.blob_version);
        assert_eq!(record["kids"], Value::from(envelope.kids.clone()));
        assert_eq!(
            PublicKey::from_json(&record["recovery_key"]).unwrap(),
            envelope.recovery_key
        );
    };
    let v_env3 = run.get("k_backup");
    let env3 = check_backup(&mut run, "k_backup", &v_env3, &kit1, &kit2, &book);
    names_backup("KB7", &env3);
    let v_env4 = run.get("k_backup_rotated");
    let env4 = check_backup(&mut run, "k_backup_rotated", &v_env4, &kit1, &kit2, &book);
    names_backup("KB8", &env4);
    let k_gen_3 = env4.open_with_kit(&kit1).unwrap();
    assert_eq!(k_gen_3[0].kid, s(&book.keys["K-gen-3"], "kid"));
    assert_eq!(hex(&*k_gen_3[0].k), s(&book.keys["K-gen-3"], "secret_hex"));
    let v_bad = run.get("k_backup_bad_ct");
    let bad = check_backup(&mut run, "k_backup_bad_ct", &v_bad, &kit1, &kit2, &book);
    names_backup("KB8_badct", &bad);
    run.pass("KB7, KB8, KB8_badct name their envelopes (hash, version, kids, kit); K-gen-3 inside");
    let resealed = check_backup(
        &mut run,
        "kit_2.k_backup_resealed",
        &kit_2["k_backup_resealed"],
        &kit2,
        &kit1,
        &book,
    );
    assert_eq!(resealed.kids, env3.kids);

    // The recovery entry (R7).
    let vector = run.get("recovery_entry");
    let object = SignedObject::from_strict(&strict(&vector["entry"])).unwrap();
    assert_eq!(object.jcs(), s(&vector, "jcs"));
    assert_eq!(
        hex(object.signing_input().as_bytes()),
        s(&vector, "signing_input_hex")
    );
    assert_eq!(
        object.entry_hash().unwrap().to_hex(),
        s(&vector, "entry_hash")
    );
    assert_eq!(
        s(&vector, "entry_hash"),
        run.get("recovery_entry_hash").as_str().unwrap()
    );
    object.verify(&recovery_key).unwrap();
    assert_eq!(vector["entry"], entry(s(&vector, "label"))["entry"]);
    run.pass("recovery_entry R7: jcs, signing input, entry_hash, signed by the kit");

    // The substitute chain: valid on its own, refused by the anchor.
    let sub = run.get("substitute_chain");
    let labels: Vec<&str> = sub["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(labels, ["SUB1", "SUB2", "SUB3"]);
    let sub1 = SignedObject::from_strict(&strict(&entry("SUB1")["entry"])).unwrap();
    let sub_genesis = sub1.entry_hash().unwrap();
    assert_eq!(sub_genesis.to_hex(), s(&sub, "genesis_hash"));
    assert_eq!(
        PublicKey::from_json(&sub1.body()["recovery_key"]).unwrap(),
        recovery_key,
        "reuses kit 1's public key"
    );
    let refused = kit1.check_genesis(&sub_genesis, "acct-test-1").unwrap_err();
    assert_eq!(refused.code(), s(&sub, "refused"));
    kit1.check_genesis(&genesis, "acct-test-1").unwrap();
    assert_eq!(
        kit1.check_genesis(&genesis, "acct-test-2"),
        Err(Error::GenesisMismatch)
    );
    let sub_env = check_backup(
        &mut run,
        "substitute_chain.backup",
        &sub["backup"],
        &kit1,
        &kit2,
        &book,
    );
    names_backup("SUB3", &sub_env);
    let evil = sub_env.open_with_kit(&kit1).unwrap();
    assert_eq!(evil[0].kid, s(&book.keys["K-evil"], "kid"));
    assert_eq!(hex(&*evil[0].k), s(&book.keys["K-evil"], "secret_hex"));
    run.pass("substitute_chain: opens with kit 1 yet refused genesis_mismatch by the kit's anchor");

    // The restore flow over these vectors (§R9.5 "Restore"; the scenarios
    // r9-recovery-restore-* run it step by step).
    let entries = |labels: &[&str]| -> Vec<Entry> {
        labels
            .iter()
            .map(|l| Entry::from_strict(&strict(&entry(l)["entry"])).unwrap())
            .collect()
    };
    let full = entries(&["E1", "E2", "E3", "E4", "E5", "E6", "KB7", "KB8"]);
    let kb8 = full.last().unwrap();
    // Each host's head as restore gets it: an init/accept pair signed with
    // the host key (host-a's real key, or host-evil's for the substitute).
    let accept_by = |key: &str, entry: &Entry| {
        let mut pair = HostAccept {
            e_c: [1; 32],
            n_c: [2; 32],
            genesis_hash: entries(&["E1"])[0].hash(),
            host_id: "host-a".into(),
            host_trust_gen: 1,
            e_h: [3; 32],
            n_h: [4; 32],
            head: Head {
                seq: entry.seq,
                hash: entry.hash(),
            },
            sig: Vec::new(),
        };
        if key == "host-evil" {
            pair.genesis_hash = entries(&["SUB1"])[0].hash();
        }
        pair.sig = sign(&book.provider, &book.signer(key), &pair.signing_input()).unwrap();
        pair
    };
    let host_head = |entry: &Entry| accept_by("host-a", entry);
    let now = HostNow {
        wall_ms: 1_793_264_200_000,
        mono_ms: 1,
        boot_id: "b".into(),
    };
    let env4 = v_env4["wire"].to_string();
    let env3 = v_env3["wire"].to_string();
    let restored = restore(&kit1, &full, env4.as_bytes(), &[host_head(kb8)], &now).unwrap();
    assert_eq!(restored.keys.len(), 3);
    assert_eq!(restored.keys[0].kid, s(&book.keys["K-gen-3"], "kid"));
    let fail = |kit: &RecoveryKit, log: &[Entry], blob: &str, heads: &[HostAccept]| {
        restore(kit, log, blob.as_bytes(), heads, &now)
            .err()
            .unwrap()
            .code()
    };
    assert_eq!(fail(&kit1, &full, &env4, &[]), "no_host_reachable");
    assert_eq!(
        fail(&kit1, &full[..7], &env3, &[host_head(kb8)]),
        "log_behind_host"
    );
    assert_eq!(
        fail(&kit1, &full, &env3, &[host_head(kb8)]),
        "backup_hash_mismatch"
    );
    assert_eq!(
        fail(&kit2, &full, &env4, &[host_head(kb8)]),
        "kit_not_current"
    );
    let sub = entries(&["SUB1", "SUB2", "SUB3"]);
    let sub_blob = sub_env.jcs();
    assert_eq!(
        fail(&kit1, &sub, &sub_blob, &[accept_by("host-evil", &sub[2])]),
        "genesis_mismatch"
    );
    let member = Member {
        device_id: "dev-newmac".into(),
        auth_key: book.signer_public("dev-newmac"),
        kind: MemberKind::Native {
            enc_key: book.public("dev-newmac/enc"),
            roles: [Role::Control, Role::Manage, Role::View].into(),
        },
    };
    let published = restored.recovery_add(&kit1, member, 1).unwrap();
    assert_eq!((published.seq, published.prev_hash), (9, kb8.hash()));
    assert_eq!(restored.log.check_next(&published), Check::Valid);
    run.pass("restore flow: kit anchor, host-signed head, kit_not_current, backup_hash_mismatch, K opened, recovery_add published on the confirmed head");
    run.finish();
}

#[test]
fn channel_handshake() {
    let mut run = Run::new("r9-vectors-channel-handshake");
    let book = Book::load();
    let inputs = run.get("inputs");
    let init = run.get("init");
    let accept = run.get("accept");

    // Keys and ephemerals.
    let host_key = book.signer_public("host-a");
    assert_eq!(hex(host_key.as_bytes()), s(&inputs, "host_key_pub_hex"));
    assert_eq!(
        s(&inputs, "host_key_secret_hex"),
        s(&book.keys["host-a"]["host_key"], "secret_hex")
    );
    let client_key = book.signer_public("dev-phone");
    assert_eq!(
        hex(client_key.as_bytes()),
        s(&inputs, "client_auth_pub_hex")
    );
    assert_eq!(
        s(&inputs, "client_auth_secret_hex"),
        s(&book.keys["dev-phone"]["auth"], "secret_hex")
    );
    let mut eph = SoftwareKeys::new();
    for side in ["e_c", "e_h"] {
        eph.insert_x25519(
            KeyId::new(side),
            &unhex32(s(&inputs, &format!("{side}_secret_hex"))),
        );
        assert_eq!(
            hex(eph.public_key(&KeyId::new(side)).unwrap().as_bytes()),
            s(&inputs, &format!("{side}_hex"))
        );
    }
    assert_eq!(
        hex(&b64u_decode(s(&init, "e")).unwrap()),
        s(&inputs, "e_c_hex")
    );
    assert_eq!(
        hex(&b64u_decode(s(&init, "n")).unwrap()),
        s(&inputs, "n_c_hex")
    );
    assert_eq!(
        hex(&b64u_decode(s(&accept, "e")).unwrap()),
        s(&inputs, "e_h_hex")
    );
    assert_eq!(
        hex(&b64u_decode(s(&accept, "n")).unwrap()),
        s(&inputs, "n_h_hex")
    );
    run.pass("inputs: host and client keys, ephemerals, init/accept fields");

    // ss = X25519 both ways.
    let ss = run.get("ss_hex");
    let e_c = unhex32(s(&inputs, "e_c_hex"));
    let e_h = unhex32(s(&inputs, "e_h_hex"));
    assert_eq!(
        hex(&*eph.x25519(&KeyId::new("e_c"), &e_h).unwrap()),
        ss.as_str().unwrap()
    );
    assert_eq!(
        hex(&*eph.x25519(&KeyId::new("e_h"), &e_c).unwrap()),
        ss.as_str().unwrap()
    );
    run.pass("ss: X25519 from both sides");

    // sig_h and sig_c over their domain-separated inputs.
    let th2 = unhex(run.get("th2_hex").as_str().unwrap());
    let sig_h_input = SigningInput::new(SignLabel::ChannelHost, &th2);
    assert_eq!(
        hex(sig_h_input.as_bytes()),
        run.get("sig_h_input_hex").as_str().unwrap()
    );
    let sig_h = unhex(run.get("sig_h_hex").as_str().unwrap());
    assert_eq!(b64u(&sig_h), s(&accept, "sig"));
    host_key.verify(&sig_h_input, &sig_h).unwrap();
    assert_eq!(
        sign(&book.provider, &book.signer("host-a"), &sig_h_input).unwrap(),
        sig_h,
        "Ed25519 is deterministic"
    );
    run.pass("sig_h: input enc([atem-ch1-host-sig-v1, th2]), host key verifies, reproduced");
    let th3 = unhex(run.get("th3_hex").as_str().unwrap());
    let sig_c_input = SigningInput::new(SignLabel::ChannelClient, &th3);
    assert_eq!(
        hex(sig_c_input.as_bytes()),
        run.get("sig_c_input_hex").as_str().unwrap()
    );
    client_key
        .verify(&sig_c_input, &unhex(run.get("sig_c_hex").as_str().unwrap()))
        .unwrap();
    run.pass("sig_c: input enc([atem-ch1-client-sig-v1, th3]), dev-phone verifies");

    // th2 and sig_h from the init/accept messages, verified with host-a's
    // key from log L (HostAccept, §R9.7 steps 2–3).
    let ml = load("r9-vectors-membership-log");
    let ctx = Context::new(&ml["log"], &ml["others"], genesis_hash());
    let log_l = ctx.chain(&[]);
    let pair = HostAccept::from_messages(&strict(&init), &strict(&accept)).unwrap();
    assert_eq!(pair.th2().to_hex(), run.get("th2_hex").as_str().unwrap());
    let th2_input = run.get("th2_input_hex");
    assert_eq!(Hash32::of(&unhex(th2_input.as_str().unwrap())), pair.th2());
    assert_eq!(
        hex(pair.signing_input().as_bytes()),
        run.get("sig_h_input_hex").as_str().unwrap()
    );
    let verified = pair.verify(&log_l).unwrap();
    assert_eq!(verified.head(), log_l.head());
    run.pass("th2 from its transcript input, and sig_h verified with host-a's key from log L");

    // The whole handshake through both state machines with the vector's
    // ephemerals and nonces: every message and value byte for byte.
    let e_c_secret = unhex32(s(&inputs, "e_c_secret_hex"));
    let e_h_secret = unhex32(s(&inputs, "e_h_secret_hex"));
    let n_c = unhex32(s(&inputs, "n_c_hex"));
    let n_h = unhex32(s(&inputs, "n_h_hex"));
    let host_signer = book.signer("host-a");
    let host_ctx = HostContext {
        log: &log_l,
        host_id: "host-a",
        host_trust_gen: 1,
        provider: &book.provider,
        key: &host_signer,
    };
    let (client, init_frame) = Initiator::start_with(&log_l, "host-a", e_c_secret, n_c, 0).unwrap();
    assert_eq!(
        wire::parse_frame(&init_frame).unwrap(),
        wire::parse_frame(init.to_string().as_bytes()).unwrap()
    );
    run.pass("init: the initiator's frame (host-a at trust gen 1 from log L)");
    let (host, accept_frame) =
        Responder::on_init_with(&host_ctx, &init_frame, e_h_secret, n_h, 0).unwrap();
    assert_eq!(
        wire::parse_frame(&accept_frame).unwrap(),
        wire::parse_frame(accept.to_string().as_bytes()).unwrap()
    );
    run.pass("accept: the responder's frame (head E6, sig_h reproduced)");
    let accepted = client.on_frame(&accept_frame, &log_l, 1).unwrap();
    assert_eq!(accepted.th2(), pair.th2());
    assert_eq!(accepted.relation(), HeadRelation::Same);
    assert_eq!(accepted.host_head().head(), log_l.head());
    run.pass("the initiator verifies the accept against its log: same head");

    let schedule = Schedule::new(pair.th2(), &unhex32(ss.as_str().unwrap()));
    assert_eq!(hex(schedule.hs()), run.get("hs_hex").as_str().unwrap());
    assert_eq!(
        hex(&*schedule.finish_key()),
        run.get("k_finish_hex").as_str().unwrap()
    );
    assert_eq!(
        hex(&schedule.finish_aad()),
        run.get("finish_aad_hex").as_str().unwrap()
    );
    run.pass("hs = HKDF-Extract(th2, ss); k_fin; the finish AAD");

    let principal = Principal::Native {
        device_id: "dev-phone".into(),
    };
    assert_eq!(principal.jcs(), run.get("principal_jcs").as_str().unwrap());
    assert_eq!(
        hex(th3_of(&pair.th2(), &sig_h, &principal).as_bytes()),
        s(&run.file, "th3_hex")
    );
    let signed = accepted
        .sign(principal.clone(), &book.provider, &book.signer("dev-phone"))
        .unwrap();
    assert_eq!(hex(signed.th3().as_bytes()), s(&run.file, "th3_hex"));
    assert_eq!(
        hex(signed.sig_c()),
        s(&run.file, "sig_c_hex"),
        "RFC 6979, low S"
    );
    run.pass("principal_jcs; th3; sig_c reproduced by the initiator");

    let hello = run.get("hello_jcs");
    let hello = hello.as_str().unwrap().as_bytes();
    let hello_value: Value = serde_json::from_slice(hello).unwrap();
    assert_eq!(
        hello_value["data"]["proof"]["sig"].as_str().unwrap(),
        b64u(signed.sig_c())
    );
    assert_eq!(
        hello_value["data"]["proof"]["principal"],
        principal.to_json()
    );
    // The crate's own hello builder (Task 3 review Minor 5) reproduces the
    // vector's hello byte for byte around the sig_c it made.
    let carriage = atem_client::channel::Carriage {
        head: log_l.head(),
        entries: Vec::new(),
        more: false,
        fetch_to: None,
    };
    let hello_id = hello_value["data"]["id"].as_str().unwrap();
    assert_eq!(
        atem_client::session::r9::hello_bytes(
            hello_id,
            &principal,
            signed.sig_c(),
            &carriage,
            None
        ),
        hello
    );
    let (mut client_channel, finish_frame) =
        signed.finish_hello(hello_id, &carriage, None, 2).unwrap();
    let finish = run.get("finish");
    assert_eq!(
        wire::parse_frame(&finish_frame).unwrap(),
        wire::parse_frame(finish.to_string().as_bytes()).unwrap()
    );
    let wire::Frame::Finish { ct } = wire::parse_frame(&finish_frame).unwrap() else {
        unreachable!()
    };
    assert_eq!(hex(&ct), run.get("finish_ct_hex").as_str().unwrap());
    run.pass("finish: the crate's hello (hello_jcs) sealed under k_fin, byte for byte");

    let th4_value = th4(&signed_th3(&run), &unhex(s(&run.file, "sig_c_hex")), hello);
    assert_eq!(
        hex(th4_value.as_bytes()),
        run.get("th4_hex").as_str().unwrap()
    );
    assert_eq!(
        channel_id(&th4_value),
        run.get("channel_id").as_str().unwrap()
    );
    assert_eq!(client_channel.channel_id(), s(&run.file, "channel_id"));
    let (k_c2h, k_h2c) = schedule.record_keys(&th4_value);
    assert_eq!(hex(&*k_c2h), run.get("k_c2h_hex").as_str().unwrap());
    assert_eq!(hex(&*k_h2c), run.get("k_h2c_hex").as_str().unwrap());
    run.pass("th4, channel_id, k_c2h, k_h2c");

    let opened = host.on_finish(&finish_frame, 3).unwrap();
    assert_eq!(opened.hello(), hello);
    let keyed = opened.key(&ClientProof {
        principal: principal.clone(),
        sig_c: unhex(s(&run.file, "sig_c_hex")),
    });
    assert_eq!(keyed.channel_id(), s(&run.file, "channel_id"));
    let mut host_channel = keyed.admit(&client_key, u64::MAX).unwrap();
    run.pass("the responder opens the finish, derives th4 and admits sig_c with dev-phone's key");

    let records = run.get("records");
    let records = records.as_array().unwrap();
    for (i, record) in records.iter().enumerate() {
        let dir = match s(record, "dir") {
            "c2h" => Direction::C2h,
            "h2c" => Direction::H2c,
            other => panic!("dir {other}"),
        };
        let counter = record["counter"].as_u64().unwrap();
        assert_eq!(hex(&record_aad(dir)), s(record, "aad_hex"));
        assert_eq!(hex(&record_nonce(counter)), s(record, "nonce_hex"));
        let plain = s(record, "plain_jcs").as_bytes();
        let (sender, receiver) = match dir {
            Direction::C2h => (&mut client_channel, &mut host_channel),
            Direction::H2c => (&mut host_channel, &mut client_channel),
        };
        assert_eq!(sender.counters().0, counter, "record {i}");
        let frame = sender.seal(plain, 4).unwrap();
        let wire::Frame::Rec { ct } = wire::parse_frame(&frame).unwrap() else {
            unreachable!()
        };
        assert_eq!(hex(&ct), s(record, "ct_hex"), "record {i}");
        assert_eq!(&**receiver.open(&frame, 4).unwrap(), plain);
    }
    run.pass("records: welcome h2c 0, list c2h 0 and 1, sealed and opened byte for byte");

    let rec = |ct_hex: &str| wire::Frame::Rec { ct: unhex(ct_hex) }.to_bytes();
    // A fresh host channel at the vector's keys (the same ephemerals): what
    // a host that has seen n records does with each negative case.
    let sig_c_vector = unhex(s(&run.file, "sig_c_hex"));
    let fresh_pair = || {
        let (client, init_frame) =
            Initiator::start_with(&log_l, "host-a", e_c_secret, n_c, 0).unwrap();
        let (host, accept_frame) =
            Responder::on_init_with(&host_ctx, &init_frame, e_h_secret, n_h, 0).unwrap();
        let signed = client
            .on_frame(&accept_frame, &log_l, 0)
            .unwrap()
            .sign(principal.clone(), &book.provider, &book.signer("dev-phone"))
            .unwrap();
        let (client_channel, finish_frame) = signed.finish(hello, 0).unwrap();
        let host_channel = host
            .on_finish(&finish_frame, 0)
            .unwrap()
            .key(&ClientProof {
                principal: principal.clone(),
                sig_c: sig_c_vector.clone(),
            })
            .admit(&client_key, u64::MAX)
            .unwrap();
        (client_channel, host_channel, finish_frame)
    };
    for case in run.get("negative").as_array().unwrap() {
        let name = s(case, "case");
        match name {
            "zero_shared_secret" => {
                assert_eq!(case["refuse"], true);
                assert_eq!(s(case, "ss_hex"), hex(&[0u8; 32]));
                let peer = unhex32(s(case, "peer_e_hex"));
                for side in ["e_c", "e_h"] {
                    assert_eq!(
                        eph.x25519(&KeyId::new(side), &peer),
                        Err(Error::ZeroSharedSecret)
                    );
                }
                // The host, on an init with that ephemeral: clear
                // handshake_failed, before any key exists.
                let mut zero_init = init.clone();
                zero_init["e"] = Value::String(b64u(&peer));
                let refused = Responder::on_init_with(
                    &host_ctx,
                    zero_init.to_string().as_bytes(),
                    e_h_secret,
                    n_h,
                    0,
                )
                .err()
                .unwrap();
                assert_eq!(
                    refused.error,
                    ChannelError::HandshakeFailed(Failure::ZeroSharedSecret)
                );
                assert_eq!(
                    refused.reply.as_deref(),
                    Some(&clear_error(ClearCode::HandshakeFailed)[..])
                );
                // The client, on a correctly signed accept with it: refused,
                // nothing sent.
                let (client, init_frame) =
                    Initiator::start_with(&log_l, "host-a", e_c_secret, n_c, 0).unwrap();
                let wire::Frame::Init(sent) = wire::parse_frame(&init_frame).unwrap() else {
                    unreachable!()
                };
                let mut forged = wire::Accept {
                    e: peer,
                    n: n_h,
                    head: log_l.head(),
                    sig: Vec::new(),
                };
                forged.sig = sign(
                    &book.provider,
                    &host_signer,
                    &HostAccept::new(&sent, &forged).signing_input(),
                )
                .unwrap();
                assert_eq!(
                    client
                        .on_frame(&wire::Frame::Accept(forged).to_bytes(), &log_l, 0)
                        .err(),
                    Some(ChannelError::HandshakeFailed(Failure::ZeroSharedSecret))
                );
                run.pass(
                    "negative zero_shared_secret: refused before any HKDF, by both state machines",
                );
            }
            "tampered_head" => {
                assert_eq!(case["sig_h_valid"], false);
                let input = SigningInput::new(SignLabel::ChannelHost, &unhex(s(case, "th2_hex")));
                assert_eq!(host_key.verify(&input, &sig_h), Err(Error::BadSignature));
                let mut rewritten = accept.clone();
                rewritten["head"] = case["head"].clone();
                let forged =
                    HostAccept::from_messages(&strict(&init), &strict(&rewritten)).unwrap();
                assert_eq!(forged.th2().to_hex(), s(case, "th2_hex"));
                assert_eq!(forged.verify(&log_l), Err(HeadError::BadSignature));
                let (client, _) =
                    Initiator::start_with(&log_l, "host-a", e_c_secret, n_c, 0).unwrap();
                assert_eq!(
                    client
                        .on_frame(rewritten.to_string().as_bytes(), &log_l, 0)
                        .err(),
                    Some(ChannelError::HandshakeFailed(Failure::BadHostSignature))
                );
                run.pass("negative tampered_head: th2 from the rewritten head; sig_h refused by the initiator");
            }
            "replayed_finish" => {
                // The second channel's host values are public only: its th2,
                // sig_h and k_finish from the client's side of that channel.
                let e_h2 = unhex32(s(case, "e_h_hex"));
                let mut second = pair.clone();
                second.e_h = e_h2;
                second.n_h = unhex32(s(case, "n_h_hex"));
                assert_eq!(second.th2().to_hex(), s(case, "th2_hex"));
                host_key
                    .verify(&second.signing_input(), &unhex(s(case, "sig_h_hex")))
                    .unwrap();
                let ss2 = eph.x25519(&KeyId::new("e_c"), &e_h2).unwrap();
                let schedule2 = Schedule::new(second.th2(), &ss2);
                assert_eq!(hex(&*schedule2.finish_key()), s(case, "k_finish_hex"));
                assert_eq!(case["opens"], false);
                assert!(schedule2.open_finish(&ct).is_none());
                // And through the responder: a new channel (fresh e_h, n_h)
                // refuses the replayed finish in the clear.
                let (host2, _) = Responder::on_init(&host_ctx, &init_frame, 0).unwrap();
                let refused = host2.on_finish(&finish_frame, 0).err().unwrap();
                assert_eq!(
                    refused.error,
                    ChannelError::HandshakeFailed(Failure::FinishTag)
                );
                assert_eq!(
                    refused.reply.as_deref(),
                    Some(&clear_error(ClearCode::HandshakeFailed)[..])
                );
                run.pass("negative replayed_finish: th2, sig_h and k_finish of the second channel; the tag fails");
            }
            "tampered_finish" => {
                assert_eq!(case["opens"], false);
                let (host, _) =
                    Responder::on_init_with(&host_ctx, &init_frame, e_h_secret, n_h, 0).unwrap();
                let tampered = wire::Frame::Finish {
                    ct: unhex(s(case, "ct_hex")),
                }
                .to_bytes();
                let refused = host.on_finish(&tampered, 0).err().unwrap();
                assert_eq!(
                    refused.error,
                    ChannelError::HandshakeFailed(Failure::FinishTag)
                );
                assert_eq!(
                    refused.reply.as_deref(),
                    Some(&clear_error(ClearCode::HandshakeFailed)[..])
                );
                run.pass("negative tampered_finish: the responder refuses it in the clear");
            }
            "replayed_record" => {
                assert_eq!(case["opens"], false);
                assert_eq!(case["expected_counter"], 1);
                let (mut client, mut host, _) = fresh_pair();
                let first = client
                    .seal(s(&records[1], "plain_jcs").as_bytes(), 0)
                    .unwrap();
                host.open(&first, 0).unwrap();
                assert_eq!(
                    host.open(&rec(s(case, "ct_hex")), 0).err(),
                    Some(ChannelError::RecordRejected)
                );
                assert!(host.is_closed());
                run.pass(
                    "negative replayed_record: counter 0 again where 1 is due closes the channel",
                );
            }
            "direction_confusion" => {
                assert_eq!(case["opens"], false);
                let (mut client, _, _) = fresh_pair();
                assert_eq!(
                    client.open(&rec(s(case, "ct_hex")), 0).err(),
                    Some(ChannelError::RecordRejected)
                );
                assert!(client.is_closed());
                run.pass(
                    "negative direction_confusion: a c2h record at the h2c receiver closes it",
                );
            }
            other => panic!("unknown negative case {other}"),
        }
    }
    run.finish();
}

/// The vector's `th3` (what the host recomputes from the hello's proof).
fn signed_th3(run: &Run) -> Hash32 {
    Hash32::from_hex(s(&run.file, "th3_hex")).unwrap()
}

/// Writes `r9-vectors-channel-handshake` again from its own inputs (the
/// keys, ephemerals, nonces, ids and record plaintexts it holds) on log L
/// as `r9-vectors-membership-log` has it now: every value that depends on
/// L's head. `channel_handshake` checks the file.
#[test]
#[ignore = "writes the channel handshake vectors"]
fn write_channel_handshake_vectors() {
    let mut file = load("r9-vectors-channel-handshake");
    let book = Book::load();
    let inputs = file["inputs"].clone();
    let ml = load("r9-vectors-membership-log");
    let ctx = Context::new(&ml["log"], &ml["others"], genesis_hash());
    let log_l = ctx.chain(&[]);
    let old_head = s(&inputs["head"], "hash").to_owned();
    let head = log_l.head();
    file["inputs"]["head"] = head.to_json();

    let e_c_secret = unhex32(s(&inputs, "e_c_secret_hex"));
    let e_h_secret = unhex32(s(&inputs, "e_h_secret_hex"));
    let n_c = unhex32(s(&inputs, "n_c_hex"));
    let n_h = unhex32(s(&inputs, "n_h_hex"));
    let host_signer = book.signer("host-a");
    let host_ctx = HostContext {
        log: &log_l,
        host_id: "host-a",
        host_trust_gen: 1,
        provider: &book.provider,
        key: &host_signer,
    };
    let frame_json = |frame: &[u8]| -> Value { serde_json::from_slice(frame).unwrap() };
    let (client, init_frame) = Initiator::start_with(&log_l, "host-a", e_c_secret, n_c, 0).unwrap();
    assert_eq!(frame_json(&init_frame), file["init"], "init names no head");
    let (host, accept_frame) =
        Responder::on_init_with(&host_ctx, &init_frame, e_h_secret, n_h, 0).unwrap();
    let accept = frame_json(&accept_frame);
    file["accept"] = accept.clone();
    let pair = HostAccept::from_messages(&strict(&file["init"]), &strict(&accept)).unwrap();
    let th2 = pair.th2();
    // The transcript input ends with the head: its seq, then its hash.
    let th2_input = s(&file, "th2_input_hex").replace(&old_head, &head.hash.to_hex());
    assert_eq!(Hash32::of(&unhex(&th2_input)), th2);
    file["th2_input_hex"] = th2_input.into();
    file["th2_hex"] = th2.to_hex().into();
    let sig_h_input = SigningInput::new(SignLabel::ChannelHost, th2.as_bytes());
    let sig_h = sign(&book.provider, &host_signer, &sig_h_input).unwrap();
    assert_eq!(b64u(&sig_h), s(&accept, "sig"));
    file["sig_h_input_hex"] = hex(sig_h_input.as_bytes()).into();
    file["sig_h_hex"] = hex(&sig_h).into();

    let principal = Principal::Native {
        device_id: "dev-phone".into(),
    };
    let signed = client
        .on_frame(&accept_frame, &log_l, 1)
        .unwrap()
        .sign(principal.clone(), &book.provider, &book.signer("dev-phone"))
        .unwrap();
    let th3 = signed.th3();
    let sig_c = signed.sig_c().to_vec();
    file["th3_hex"] = hex(th3.as_bytes()).into();
    file["sig_c_hex"] = hex(&sig_c).into();
    file["sig_c_input_hex"] =
        hex(SigningInput::new(SignLabel::ChannelClient, th3.as_bytes()).as_bytes()).into();

    let carriage = atem_client::channel::Carriage {
        head,
        entries: Vec::new(),
        more: false,
        fetch_to: None,
    };
    let old_hello: Value = serde_json::from_str(s(&file, "hello_jcs")).unwrap();
    let hello_id = s(&old_hello["data"], "id").to_owned();
    let hello =
        atem_client::session::r9::hello_bytes(&hello_id, &principal, &sig_c, &carriage, None);
    file["hello_jcs"] = String::from_utf8(hello.clone()).unwrap().into();
    let (mut client_channel, finish_frame) =
        signed.finish_hello(&hello_id, &carriage, None, 2).unwrap();
    file["finish"] = frame_json(&finish_frame);
    let wire::Frame::Finish { ct } = wire::parse_frame(&finish_frame).unwrap() else {
        unreachable!()
    };
    file["finish_ct_hex"] = hex(&ct).into();

    let ss = unhex32(s(&file, "ss_hex"));
    let schedule = Schedule::new(th2, &ss);
    file["hs_hex"] = hex(schedule.hs()).into();
    file["k_finish_hex"] = hex(&*schedule.finish_key()).into();
    file["finish_aad_hex"] = hex(&schedule.finish_aad()).into();
    let th4_value = th4(&th3, &sig_c, &hello);
    file["th4_hex"] = hex(th4_value.as_bytes()).into();
    file["channel_id"] = channel_id(&th4_value).into();
    let (k_c2h, k_h2c) = schedule.record_keys(&th4_value);
    file["k_c2h_hex"] = hex(&*k_c2h).into();
    file["k_h2c_hex"] = hex(&*k_h2c).into();

    let client_key = book.signer_public("dev-phone");
    let mut host_channel = host
        .on_finish(&finish_frame, 3)
        .unwrap()
        .key(&ClientProof {
            principal: principal.clone(),
            sig_c: sig_c.clone(),
        })
        .admit(&client_key, u64::MAX)
        .unwrap();
    let mut first_c2h = None;
    for record in file["records"].as_array_mut().unwrap() {
        let sender = match s(record, "dir") {
            "c2h" => &mut client_channel,
            "h2c" => &mut host_channel,
            other => panic!("dir {other}"),
        };
        let frame = sender.seal(s(record, "plain_jcs").as_bytes(), 4).unwrap();
        let wire::Frame::Rec { ct } = wire::parse_frame(&frame).unwrap() else {
            unreachable!()
        };
        if s(record, "dir") == "c2h" && first_c2h.is_none() {
            first_c2h = Some(hex(&ct));
        }
        record["ct_hex"] = hex(&ct).into();
    }
    let first_c2h = first_c2h.unwrap();

    let e5 = Head {
        seq: 5,
        hash: ctx.hash("E5"),
    };
    let mut eph = SoftwareKeys::new();
    eph.insert_x25519(KeyId::new("e_c"), &e_c_secret);
    for case in file["negative"].as_array_mut().unwrap() {
        match s(case, "case") {
            "tampered_head" => {
                let mut rewritten = accept.clone();
                rewritten["head"] = e5.to_json();
                let forged = HostAccept::from_messages(
                    &strict(&frame_json(&init_frame)),
                    &strict(&rewritten),
                )
                .unwrap();
                case["head"] = e5.to_json();
                case["th2_hex"] = forged.th2().to_hex().into();
            }
            "tampered_finish" => {
                let mut tampered = ct.clone();
                tampered[0] ^= 0x80;
                case["ct_hex"] = hex(&tampered).into();
            }
            "replayed_finish" => {
                let e_h2 = unhex32(s(case, "e_h_hex"));
                let mut second = pair.clone();
                second.e_h = e_h2;
                second.n_h = unhex32(s(case, "n_h_hex"));
                case["th2_hex"] = second.th2().to_hex().into();
                let sig = sign(&book.provider, &host_signer, &second.signing_input()).unwrap();
                case["sig_h_hex"] = hex(&sig).into();
                let ss2 = eph.x25519(&KeyId::new("e_c"), &e_h2).unwrap();
                case["k_finish_hex"] = hex(&*Schedule::new(second.th2(), &ss2).finish_key()).into();
            }
            "replayed_record" | "direction_confusion" => {
                case["ct_hex"] = first_c2h.clone().into();
            }
            "zero_shared_secret" => {}
            other => panic!("unknown negative case {other}"),
        }
    }
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(
        fixtures_dir().join("r9-vectors-channel-handshake.json"),
        text,
    )
    .unwrap();
}

#[test]
fn browser_grant() {
    let mut run = Run::new("r9-vectors-browser-grant");
    let book = Book::load();
    let grant = run.get("grant");
    let object = SignedObject::from_strict(&strict(&grant)).unwrap();
    assert_eq!(object.label(), SignLabel::BrowserGrant);
    assert_eq!(
        hex(object.signing_input().as_bytes()),
        run.get("signing_input_hex").as_str().unwrap()
    );
    assert_eq!(
        object.grant_hash().unwrap().to_hex(),
        run.get("grant_hash_hex").as_str().unwrap()
    );
    let issuer = s(&object.body().clone(), "issuer").to_owned();
    object.verify(&book.signer_public(&issuer)).unwrap();
    let again =
        SignedObject::sign(&book.provider, &book.signer(&issuer), object.body().clone()).unwrap();
    assert_eq!(again.sig(), object.sig(), "RFC 6979, low S");
    run.pass("grant: signing input, grant_hash, issuer signature (reproduced)");

    let browser_secret = unhex32(run.get("browser_key_secret_hex").as_str().unwrap());
    let mut browser = SoftwareKeys::new();
    browser
        .insert_p256(KeyId::new("b"), &browser_secret)
        .unwrap();
    let browser_key = browser.public_key(&KeyId::new("b")).unwrap();
    assert_eq!(
        PublicKey::from_json(&object.body()["browser_key"]).unwrap(),
        browser_key
    );
    assert_eq!(browser_key, book.signer_public("browser"));
    let th3 = unhex(run.get("th3_hex").as_str().unwrap());
    browser_key
        .verify(
            &SigningInput::new(SignLabel::ChannelClient, &th3),
            &unhex(run.get("sig_c_hex").as_str().unwrap()),
        )
        .unwrap();
    run.pass("browser key from its secret; sig_c over enc([atem-ch1-client-sig-v1, th3]) verifies");
    assert_eq!(
        run.get("th2_hex"),
        load("r9-vectors-channel-handshake")["th2_hex"]
    );
    run.pass("th2 is the channel vector's");

    // The grant through §R9.6's checks at host-a (log L, generation 1):
    // a view-only browser on its target session, for the rest of its hour.
    let log = log_l();
    let grant = BrowserGrant::parse(object.clone()).unwrap();
    let now = grant.issued_at + 1_000;
    let authority = Authority::of_grant(&grant, &log, "host-a", 1, now, &|_| false).unwrap();
    assert_eq!(
        authority.name(),
        "browser:7b2d8c5a-0e3f-4a41-9c9d-3e4f5a6b7c8d"
    );
    assert_eq!(authority.key, browser_key);
    assert_eq!(authority.issuer.as_deref(), Some("dev-phone"));
    assert!(authority.allows(Need::Op(Op::View)));
    assert!(!authority.allows(Need::Lease));
    assert!(!authority.allows(Need::Control));
    assert!(authority.session_in_scope("host-a", "ses-aaaaaaaaaaaa", None));
    assert!(!authority.session_in_scope("host-a", "ses-bbbbbbbbbbbb", None));
    assert_eq!(authority.authorization_ms_left(now, 86_400_000), 3_599_000);
    assert_eq!(
        Authority::of_grant(&grant, &log, "host-a", 1, grant.expires_at, &|_| false),
        Err(PrincipalRefusal::Unauthorized("expired"))
    );
    assert_eq!(
        Authority::of_grant(&grant, &log, "host-a", 1, now, &|id| id == grant.grant_id),
        Err(PrincipalRefusal::Unauthorized("grant revoked"))
    );
    assert_eq!(
        Authority::of_grant(&grant, &log, "host-a", 2, now, &|_| false),
        Err(PrincipalRefusal::Unauthorized("invalid grant"))
    );
    run.pass("grant: a view-only browser on its session at host-a; expired, revoked, other generation refused");

    for case in run.get("invalid").as_array().unwrap() {
        let name = s(case, "case");
        let object = SignedObject::from_strict(&strict(&case["grant"])).unwrap();
        let signer = s(object.body(), "issuer").to_owned();
        object.verify(&book.signer_public(&signer)).unwrap();
        run.pass(format!(
            "invalid {name}: well-formed and signed by {signer}"
        ));
        let invalid = BrowserGrant::parse(object).unwrap();
        assert_eq!(
            Authority::of_grant(&invalid, &log, "host-a", 1, now, &|_| false),
            Err(PrincipalRefusal::Unauthorized("invalid grant")),
            "{name}"
        );
        run.pass(format!(
            "invalid {name}: refused, invalid grant ({})",
            s(case, "reason")
        ));
    }
    // th3 binds the principal and the grant hash (§R9.7 step 5).
    let principal = Principal::browser(&object).unwrap();
    assert_eq!(principal.jcs(), run.get("principal_jcs").as_str().unwrap());
    let channel = load("r9-vectors-channel-handshake");
    let th2 = Hash32::from_hex(s(&channel, "th2_hex")).unwrap();
    let browser_th3 = th3_of(&th2, &unhex(s(&channel, "sig_h_hex")), &principal);
    assert_eq!(hex(browser_th3.as_bytes()), s(&run.file, "th3_hex"));
    assert_eq!(
        hex(&sign(
            &browser,
            &KeyId::new("b"),
            &client_signing_input(&browser_th3)
        )
        .unwrap()),
        s(&run.file, "sig_c_hex"),
        "RFC 6979, low S"
    );
    run.pass("th3 with principal_jcs and grant_hash; sig_c reproduced");
    run.finish();
}

/// Writes `r9-vectors-browser-grant`'s values that follow the channel
/// vector's (`th2_hex`, and the browser's `th3_hex` and `sig_c_hex` over
/// it). `browser_grant` checks the file.
#[test]
#[ignore = "writes the browser grant vectors' channel values"]
fn write_browser_grant_vectors() {
    let mut file = load("r9-vectors-browser-grant");
    let channel = load("r9-vectors-channel-handshake");
    let object = SignedObject::from_strict(&strict(&file["grant"])).unwrap();
    let mut browser = SoftwareKeys::new();
    browser
        .insert_p256(
            KeyId::new("b"),
            &unhex32(s(&file, "browser_key_secret_hex")),
        )
        .unwrap();
    let th2 = Hash32::from_hex(s(&channel, "th2_hex")).unwrap();
    let principal = Principal::browser(&object).unwrap();
    let th3 = th3_of(&th2, &unhex(s(&channel, "sig_h_hex")), &principal);
    let sig_c = sign(&browser, &KeyId::new("b"), &client_signing_input(&th3)).unwrap();
    file["th2_hex"] = channel["th2_hex"].clone();
    file["th3_hex"] = hex(th3.as_bytes()).into();
    file["sig_c_hex"] = hex(&sig_c).into();
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join("r9-vectors-browser-grant.json"), text).unwrap();
}

#[test]
fn push_hint() {
    let mut run = Run::new("r9-vectors-push-hint");
    let book = Book::load();
    let host_key = book.signer_public("host-a");
    let secrets = run.get("recipient_secrets");

    let check_open = |run: &mut Run, name: String, hint: &Value, details: &Value| {
        let object = SignedObject::from_strict(&strict(hint)).unwrap();
        assert_eq!(object.label(), SignLabel::PushHint);
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            s(details, "signing_input_hex")
        );
        object.verify(&host_key).unwrap();
        assert_eq!(
            sign(
                &book.provider,
                &book.signer("host-a"),
                &object.signing_input()
            )
            .unwrap(),
            object.sig()
        );
        run.pass(format!(
            "{name}: signing input, host signature (reproduced)"
        ));

        let sealed = object.sealed().unwrap();
        assert_eq!(hex(&sealed.enc), s(details, "enc_hex"));
        assert_eq!(hex(&sealed.ct), s(details, "ct_hex"));
        let device = s(details, "device_id");
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        assert_eq!(kid, s(details, "enc_kid"));
        assert_eq!(kid, s(&object.body()["recipient"], "enc_kid"));
        let as_sealed = hpke::Sealed {
            enc: sealed.enc.clone().try_into().unwrap(),
            ct: sealed.ct.clone(),
        };
        assert_eq!(as_sealed.hash().to_hex(), s(details, "sealed_hash"));
        assert_eq!(as_sealed.hash().to_hex(), s(object.body(), "sealed_hash"));
        run.pass(format!("{name}: enc_kid, sealed_hash"));

        let info = unhex(s(details, "info_hex"));
        let secret = unhex32(s(&secrets, device));
        let plain = hpke::open_with_secret(&secret, &sealed.enc, &sealed.ct, &info, b"").unwrap();
        assert_eq!(
            std::str::from_utf8(&plain).unwrap(),
            s(details, "plain_jcs")
        );
        let through_provider = book
            .provider
            .hpke_open(
                &KeyId::new(format!("{device}/enc")),
                &sealed.enc,
                &sealed.ct,
                &info,
                b"",
            )
            .unwrap();
        assert_eq!(through_provider, plain);
        let resealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            b"",
            s(details, "plain_jcs").as_bytes(),
            &unhex32(s(details, "ikmE_hex")),
        )
        .unwrap();
        assert_eq!(resealed, as_sealed);
        run.pass(format!(
            "{name}: opens for {device}; seal from ikmE reproduces enc and ct"
        ));

        // The crate's own host side and recipient side.
        let log = log_l();
        let now = run.get("verifier_now").as_u64().unwrap();
        let verified = Hint::verify(&object, &log, now, Verifier::Client).unwrap();
        verified.check_sealed().unwrap();
        let HintState::Open { .. } = &verified.state() else {
            panic!("{name} is open")
        };
        assert_eq!(
            hex(&push::seal_info(
                verified.key(),
                verified.created_at(),
                verified.expires_at(),
                device,
                &kid
            )
            .unwrap()),
            s(details, "info_hex")
        );
        let opened = verified
            .open(&book.provider, &KeyId::new(format!("{device}/enc")), device)
            .unwrap();
        assert_eq!(
            serde_json::json!({"summary": opened.summary, "tool": opened.tool}).to_string(),
            s(details, "plain_jcs")
        );
        let other = if device == "dev-phone" {
            "dev-mac"
        } else {
            "dev-phone"
        };
        assert!(
            verified
                .open(&book.provider, &KeyId::new(format!("{other}/enc")), other)
                .is_err(),
            "another device can't open it"
        );
        let rebuilt = push::open_hint_with_ikm(
            &book.provider,
            &book.signer("host-a"),
            verified.key(),
            verified.created_at(),
            verified.expires_at(),
            device,
            &recipient,
            &HintPlain {
                tool: opened.tool.clone(),
                summary: opened.summary.clone(),
            },
            &unhex32(s(details, "ikmE_hex")),
        )
        .unwrap();
        assert_eq!(rebuilt, object, "the host's hint, byte for byte");
        assert_eq!(
            Hint::verify(&object, &log, now, Verifier::Relay).unwrap(),
            verified
        );
        run.pass(format!(
            "{name}: seal info from the hint's fields; verified by client and relay; opened by {device} only; rebuilt byte for byte"
        ));
    };

    let open = run.get("open");
    let open_details = run.get("open_details");
    for (i, (hint, details)) in open
        .as_array()
        .unwrap()
        .iter()
        .zip(open_details.as_array().unwrap())
        .enumerate()
    {
        check_open(&mut run, format!("open[{i}]"), hint, details);
    }
    for name in ["open_g75", "open_g75001"] {
        let hint = run.get(name);
        let details = run.get(&format!("{name}_details"));
        check_open(&mut run, name.to_owned(), &hint, &details);
        // The mobile stage at created_at + 60 s against the guard.
        let object = SignedObject::from_strict(&strict(&hint)).unwrap();
        let h = Hint::verify(
            &object,
            &log_l(),
            run.get("verifier_now").as_u64().unwrap(),
            Verifier::Relay,
        )
        .unwrap();
        let mobile = push::RecipientInfo {
            class: push::DeviceClass::Mobile,
            connected: false,
            immediate_mobile: false,
        };
        let (stage, due) = push::stages(h.created_at(), mobile)
            .into_iter()
            .find(|(st, _)| *st == Stage::Mobile)
            .unwrap();
        assert_eq!(due, h.created_at() + 60_000);
        let sent = push::send_now(stage, due, due, h.expires_at(), false, false);
        let later = push::send_now(
            stage,
            due,
            h.expires_at() - 15_001,
            h.expires_at(),
            false,
            false,
        );
        match name {
            "open_g75" => {
                assert_eq!(due, push::guard(h.expires_at()));
                assert!(!sent && !later, "on the guard: never sent");
            }
            _ => {
                assert_eq!(due + 1, push::guard(h.expires_at()));
                assert!(sent, "1 ms before the guard: sent");
            }
        }
        run.pass(format!("{name}: {}", s(&details, "note")));
    }

    let resolved = SignedObject::from_strict(&strict(&run.get("resolved"))).unwrap();
    resolved.verify(&host_key).unwrap();
    assert!(resolved.sealed().is_none());
    run.pass("resolved: host signature");
    let log = log_l();
    let now = run.get("verifier_now").as_u64().unwrap();
    let open0 = SignedObject::from_strict(&strict(&run.get("open")[0])).unwrap();
    let open0 = Hint::verify(&open0, &log, now, Verifier::Client).unwrap();
    let res = Hint::verify(&resolved, &log, now, Verifier::Client).unwrap();
    let HintState::Resolved {
        reason,
        resolved_at,
    } = &res.state()
    else {
        panic!("resolved")
    };
    assert_eq!(res.key(), open0.key(), "the same approval identity");
    assert_eq!(
        push::resolved_hint(
            &book.provider,
            &book.signer("host-a"),
            res.key(),
            res.created_at(),
            res.expires_at(),
            reason,
            *resolved_at
        )
        .unwrap(),
        resolved
    );
    // A resolved dominates its opens in either order.
    let mut book_a = HintBook::new();
    assert_eq!(book_a.offer(open0.clone()), Ok(Accepted::Accepted));
    assert_eq!(book_a.offer(res.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        book_a.offer(open0.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    let mut book_b = HintBook::new();
    assert_eq!(book_b.offer(res.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        book_b.offer(open0.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    run.pass("resolved: verified, rebuilt byte for byte, the open's identity; dominates the open in either order");

    let seen = SignedObject::from_strict(&strict(&run.get("seen"))).unwrap();
    assert_eq!(seen.label(), SignLabel::Seen);
    assert_eq!(
        hex(seen.signing_input().as_bytes()),
        run.get("seen_signing_input_hex").as_str().unwrap()
    );
    seen.verify(&host_key).unwrap();
    run.pass("seen: signing input, host signature");
    let seen_v = Seen::verify(&seen, &log).unwrap();
    assert_eq!(seen_v.key(), open0.key());
    assert!(seen_v.in_window(open0.created_at()));
    assert_eq!(
        push::seen(
            &book.provider,
            &book.signer("host-a"),
            seen_v.key(),
            seen_v.created_at(),
            seen_v.device_id(),
            seen_v.seen_at()
        )
        .unwrap(),
        seen
    );
    run.pass("seen: verified, the open's identity and window; rebuilt byte for byte");
    let other = run.get("seen_other_process_gen");
    let other_details = run.get("seen_other_process_gen_details");
    let other_object = SignedObject::from_strict(&strict(&other)).unwrap();
    assert_eq!(
        hex(other_object.signing_input().as_bytes()),
        s(&other_details, "signing_input_hex")
    );
    other_object.verify(&host_key).unwrap();
    run.pass("seen_other_process_gen: signing input, host signature");
    let other_v = Seen::verify(&other_object, &log).unwrap();
    assert_ne!(other_v.key(), open0.key());
    assert_ne!(other_v.identity(), seen_v.identity());
    let mut ledger = RelayLedger::new();
    for o in run.get("open").as_array().unwrap() {
        let o = SignedObject::from_strict(&strict(o)).unwrap();
        assert_eq!(ledger.receive_hint(&o, &log, now).0, Verdict::Accepted);
    }
    assert_eq!(
        ledger.receive_seen(&other_object, &log, now).0,
        Verdict::Pending
    );
    assert_eq!(ledger.receive_seen(&seen, &log, now).0, Verdict::Applied);
    run.pass("seen_other_process_gen: identity never matches open[0] (pending); seen applies");

    for (i, case) in run.get("invalid").as_array().unwrap().iter().enumerate() {
        let object = SignedObject::from_strict(&strict(&case["hint"])).unwrap();
        object.verify(&host_key).unwrap();
        run.pass(format!("invalid[{i}]: well-formed and host-signed"));
        // Every rule runs on the verifier's clock (verifier_now = the good
        // hint's created_at); the time rules and the duplicate check come
        // before the sealed part, so each is refused for its stated reason
        // whatever it carries (since ec54a5c they carry the sealed envelope
        // like any open hint; their sealed part is checked below).
        let client = Hint::verify(&object, &log, now, Verifier::Client);
        let relay = Hint::verify(&object, &log, now, Verifier::Relay);
        match i {
            0 => {
                assert_eq!(client, Err(PushRefusal::Skew));
                assert_eq!(relay, Err(PushRefusal::Skew));
            }
            1 | 2 => {
                assert_eq!(client, Err(PushRefusal::InvalidTimes));
                assert_eq!(relay, Err(PushRefusal::InvalidTimes));
            }
            3 => {
                let mut book = HintBook::new();
                assert_eq!(book.offer(open0.clone()), Ok(Accepted::Accepted));
                let dup = client.unwrap();
                assert_eq!(dup.check_sealed(), Ok(()), "a well-sealed envelope");
                assert_eq!(book.offer(dup), Err(PushRefusal::Duplicate));
                assert_eq!(book.opens(open0.key())[0], &open0, "the first stays");
            }
            _ => panic!("an unexpected invalid hint"),
        }
        run.pass(format!("invalid[{i}]: refused, {}", s(case, "reason")));
    }
    run.get("verifier_now");
    run.pass("verifier_now: every time rule above ran against it");
    check_outcome_unknown(&mut run, &book);
    // The unlock_requested entries (unlock custody, e2e-encryption.md
    // "Unlock custody (#234)"): their runner is tests/unlock_carrier.rs
    // (`the_push_hint_files_unlock_vectors`), beside the core's tests of
    // the hint and the ops.
    for field in [
        "unlock_cross_kind",
        "unlock_errors",
        "unlock_note",
        "unlock_ops",
        "unlock_requested",
        "unlock_requested_acks",
        "unlock_requested_details",
        "unlock_requested_invalid",
        "unlock_requested_invalid_acks",
        "unlock_requested_sequences",
        "unlock_same_answers",
    ] {
        run.get(field);
    }
    run.pass("unlock_*: run by tests/unlock_carrier.rs");
    // The task_status entries (designs/offline-tasks.md §4.4): their runner
    // is tests/task_hint.rs (`the_push_hint_files_task_vectors`).
    for field in [
        "task_status",
        "task_status_acks",
        "task_status_cross_kind",
        "task_status_details",
        "task_status_invalid",
        "task_status_invalid_acks",
        "task_status_invalid_facts",
        "task_status_note",
        "task_status_sequences",
    ] {
        run.get(field);
    }
    run.pass("task_status*: run by tests/task_hint.rs");
    // The key_needed entries (K rotation v2, e2e-encryption.md "K rotation
    // v2 (#234)"): their runner is tests/key_carrier.rs
    // (`the_push_hint_files_key_vectors`).
    for field in [
        "key_cross_kind",
        "key_needed",
        "key_needed_acks",
        "key_needed_details",
        "key_needed_invalid",
        "key_needed_invalid_acks",
        "key_needed_sequences",
        "key_note",
    ] {
        run.get(field);
    }
    run.pass("key_*: run by tests/key_carrier.rs");
    // The astation_message entries (designs/messages-and-tasks.md §4.3):
    // their runner is tests/astation_message_hint.rs
    // (`the_push_hint_files_astation_message_vectors`).
    for field in [
        "astation_message",
        "astation_message_acks",
        "astation_message_cross_kind",
        "astation_message_details",
        "astation_message_invalid",
        "astation_message_invalid_acks",
        "astation_message_invalid_facts",
        "astation_message_note",
        "astation_message_sequences",
    ] {
        run.get(field);
    }
    run.pass("astation_message*: run by tests/astation_message_hint.rs");
    // The cred_requested entries (designs/credentials.md "Requests"): their
    // runner is tests/cred_request_hint.rs
    // (`the_push_hint_files_cred_vectors`).
    for field in [
        "cred_cross_kind",
        "cred_note",
        "cred_requested",
        "cred_requested_acks",
        "cred_requested_details",
        "cred_requested_invalid",
        "cred_requested_invalid_acks",
        "cred_requested_sequences",
    ] {
        run.get(field);
    }
    run.pass("cred_*: run by tests/cred_request_hint.rs");
    run.finish();
}

/// The `outcome_unknown` hints of `r9-vectors-push-hint` (delegated host-work
/// design I.4.6, session-v1 R9.9): the same checks an open approval hint
/// gets (signing input, host signature, the sealed part from `ikmE`, the
/// seal `info` from the hint's fields, both verifiers, the recipient and no
/// other opening it, the host's bytes rebuilt), the ack entries, and the
/// refusals.
fn check_outcome_unknown(run: &mut Run, book: &Book) {
    let host_key = book.signer_public("host-a");
    let secrets = run.get("recipient_secrets");
    let now = run.get("verifier_now").as_u64().unwrap();
    run.get("outcome_unknown_note");
    let hints = run.get("outcome_unknown");
    let details = run.get("outcome_unknown_details");
    let acks = run.get("outcome_unknown_acks");
    let log = log_l();
    let hints = hints.as_array().unwrap();
    assert_eq!(hints.len(), 3);
    assert_eq!(details.as_array().unwrap().len(), hints.len());
    assert_eq!(acks.as_array().unwrap().len(), hints.len());
    let mut ledger = RelayLedger::new();
    let mut first: Vec<AlertHint> = Vec::new();
    for (i, ((hint, d), ack)) in hints
        .iter()
        .zip(details.as_array().unwrap())
        .zip(acks.as_array().unwrap())
        .enumerate()
    {
        let name = format!("outcome_unknown[{i}]");
        let object = SignedObject::from_strict(&strict(hint)).unwrap();
        assert_eq!(object.label(), SignLabel::PushHint);
        assert_eq!(object.body()["kind"], "outcome_unknown");
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            s(d, "signing_input_hex")
        );
        object.verify(&host_key).unwrap();
        assert_eq!(
            sign(
                &book.provider,
                &book.signer("host-a"),
                &object.signing_input()
            )
            .unwrap(),
            object.sig()
        );
        run.pass(format!(
            "{name}: signing input, host signature (reproduced)"
        ));

        let sealed = object.sealed().unwrap();
        assert_eq!(hex(&sealed.enc), s(d, "enc_hex"));
        assert_eq!(hex(&sealed.ct), s(d, "ct_hex"));
        let device = s(d, "device_id");
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        assert_eq!(kid, s(d, "enc_kid"));
        assert_eq!(kid, s(&object.body()["recipient"], "enc_kid"));
        let as_sealed = hpke::Sealed {
            enc: sealed.enc.clone().try_into().unwrap(),
            ct: sealed.ct.clone(),
        };
        assert_eq!(as_sealed.hash().to_hex(), s(d, "sealed_hash"));
        assert_eq!(as_sealed.hash().to_hex(), s(object.body(), "sealed_hash"));
        // The ephemeral is derived from a label anyone can recompute.
        assert_eq!(
            hex(&Sha256::digest(enc(&[
                b"atem-r9-test-ikm",
                s(d, "ikm_label").as_bytes()
            ]))),
            s(d, "ikmE_hex")
        );
        run.pass(format!("{name}: enc_kid, sealed_hash, ikmE from its label"));

        let info = unhex(s(d, "info_hex"));
        let secret = unhex32(s(&secrets, device));
        let plain = hpke::open_with_secret(&secret, &sealed.enc, &sealed.ct, &info, b"").unwrap();
        assert_eq!(std::str::from_utf8(&plain).unwrap(), s(d, "plain_jcs"));
        assert_eq!(jcs(&d["facts"]).unwrap(), s(d, "plain_jcs"));
        assert_eq!(
            book.provider
                .hpke_open(
                    &KeyId::new(format!("{device}/enc")),
                    &sealed.enc,
                    &sealed.ct,
                    &info,
                    b""
                )
                .unwrap(),
            plain
        );
        let resealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            b"",
            s(d, "plain_jcs").as_bytes(),
            &unhex32(s(d, "ikmE_hex")),
        )
        .unwrap();
        assert_eq!(resealed, as_sealed);
        run.pass(format!(
            "{name}: opens for {device}; seal from ikmE reproduces enc and ct"
        ));

        // The crate's own host side and recipient side.
        let verified = AlertHint::verify(&object, &log, now, Verifier::Client).unwrap();
        verified.check_sealed().unwrap();
        assert_eq!(
            hex(&push::alert_seal_info(
                verified.key(),
                verified.created_at(),
                verified.expires_at(),
                device,
                &kid
            )
            .unwrap()),
            s(d, "info_hex")
        );
        let facts = AlertPlain {
            task_id: s(&d["facts"], "task_id").into(),
            session_id: s(&d["facts"], "session_id").into(),
            sender: s(&d["facts"], "sender").into(),
            reason: s(&d["facts"], "reason").into(),
        };
        let key = |id: &str| KeyId::new(format!("{id}/enc"));
        assert_eq!(
            verified.open(&book.provider, &key(device), device).unwrap(),
            facts
        );
        let other = if device == "dev-phone" {
            "dev-mac"
        } else {
            "dev-phone"
        };
        assert!(
            verified.open(&book.provider, &key(other), other).is_err(),
            "another device can't open it"
        );
        assert!(
            verified.open(&book.provider, &key(other), device).is_err(),
            "another enc_key can't open it"
        );
        let rebuilt = push::alert_hint_with_ikm(
            &book.provider,
            &book.signer("host-a"),
            verified.key(),
            verified.created_at(),
            verified.expires_at(),
            device,
            &recipient,
            &facts,
            &unhex32(s(d, "ikmE_hex")),
        )
        .unwrap();
        assert_eq!(rebuilt, object, "the host's hint, byte for byte");
        assert_eq!(
            AlertHint::verify(&object, &log, now, Verifier::Relay).unwrap(),
            verified
        );
        // An approval verifier never takes it.
        assert!(matches!(
            Hint::verify(&object, &log, now, Verifier::Client),
            Err(PushRefusal::Malformed(_))
        ));
        run.pass(format!(
            "{name}: seal info from the hint's fields; verified by client and relay; opened by {device} only; rebuilt byte for byte; no approval verifier takes it"
        ));

        // Its ack entry, and what the relay does with it.
        let identity = verified.identity();
        assert_eq!(identity.to_ack(), *ack, "{name}: ack entry");
        assert_eq!(push::Identity::from_ack(ack).unwrap(), identity);
        assert_eq!(
            push::parse_push_ack(&push::push_ack(std::slice::from_ref(&identity))),
            std::slice::from_ref(&identity)
        );
        assert_eq!(
            ledger.receive_hint(&object, &log, now),
            (Verdict::Accepted, Some(identity.clone())),
            "{name}"
        );
        assert_eq!(
            ledger.receive_hint(&object, &log, now + 200_000),
            (Verdict::Idempotent, Some(identity)),
            "{name}: a late resend of the same bytes"
        );
        run.pass(format!(
            "{name}: ack entry; the relay accepts it, then idempotent"
        ));
        first.push(verified);
    }
    // One alert, two recipients: the hints share the alert's identity but
    // never each other's.
    assert_eq!(first[0].key(), first[1].key());
    assert_ne!(first[0].identity(), first[1].identity());
    assert_ne!(first[0].key(), first[2].key());
    run.pass("outcome_unknown: alert A has a hint per recipient, alert B its own identity");

    for (i, case) in run
        .get("outcome_unknown_invalid")
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = format!("outcome_unknown_invalid[{i}]");
        let object = SignedObject::from_strict(&strict(&case["hint"])).unwrap();
        object.verify(&host_key).unwrap();
        run.pass(format!("{name}: well-formed and host-signed"));
        let code = s(case, "code");
        let client = AlertHint::verify(&object, &log, now, Verifier::Client);
        let relay = AlertHint::verify(&object, &log, now, Verifier::Relay);
        match code {
            "malformed" | "binding" | "invalid_times" | "skew" => {
                for verdict in [&client, &relay] {
                    assert_eq!(
                        verdict.as_ref().err().map(PushRefusal::code),
                        Some(code),
                        "{name}"
                    );
                }
            }
            "duplicate" => {
                let mut book = HintBook::new();
                assert_eq!(book.offer_alert(first[0].clone()), Ok(Accepted::Accepted));
                let dup = client.unwrap();
                assert_eq!(dup.check_sealed(), Ok(()), "a well-sealed envelope");
                assert_eq!(dup.identity(), first[0].identity());
                assert_eq!(book.offer_alert(dup), Err(PushRefusal::Duplicate));
                let mut ledger = RelayLedger::new();
                ledger.receive_hint(
                    &SignedObject::from_strict(&strict(&hints[0])).unwrap(),
                    &log,
                    now,
                );
                assert_eq!(
                    ledger.receive_hint(&object, &log, now).0,
                    Verdict::Refused(PushRefusal::Duplicate)
                );
            }
            "bad_sealed" => {
                let swapped = client.unwrap();
                assert_eq!(swapped.check_sealed(), Err(PushRefusal::BadSealed));
                assert_eq!(
                    HintBook::new().offer_alert(swapped.clone()),
                    Err(PushRefusal::BadSealed)
                );
                assert!(
                    swapped
                        .open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
                        .is_err()
                );
                assert_eq!(
                    RelayLedger::new().receive_hint(&object, &log, now).0,
                    Verdict::Refused(PushRefusal::BadSealed)
                );
            }
            other => panic!("{name}: an unexpected code {other}"),
        }
        run.pass(format!("{name}: refused {code}, {}", s(case, "reason")));
    }
    // Hints whose sealed facts aren't a delegated task's: both verifiers
    // take them, the relay keeps them, the sealed part is the one named,
    // and the recipient refuses each at open. A host never builds one.
    let secrets = run.get("recipient_secrets");
    for (i, case) in run
        .get("outcome_unknown_invalid_facts")
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = format!("outcome_unknown_invalid_facts[{i}]");
        assert_eq!(s(case, "code"), "malformed");
        let object = SignedObject::from_strict(&strict(&case["hint"])).unwrap();
        object.verify(&host_key).unwrap();
        let client = AlertHint::verify(&object, &log, now, Verifier::Client).unwrap();
        assert_eq!(
            AlertHint::verify(&object, &log, now, Verifier::Relay).unwrap(),
            client
        );
        client.check_sealed().unwrap();
        assert_eq!(
            RelayLedger::new().receive_hint(&object, &log, now).0,
            Verdict::Accepted,
            "{name}: the relay never opens it"
        );
        let device = s(case, "device_id");
        let sealed = object.sealed().unwrap();
        let plain = hpke::open_with_secret(
            &unhex32(s(&secrets, device)),
            &sealed.enc,
            &sealed.ct,
            &unhex(s(case, "info_hex")),
            b"",
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&plain).unwrap(),
            jcs(&case["facts"]).unwrap(),
            "{name}: only the facts are wrong"
        );
        assert!(
            matches!(
                client.open(&book.provider, &KeyId::new(format!("{device}/enc")), device),
                Err(Error::Malformed(_))
            ),
            "{name}: refused at open"
        );
        let facts = AlertPlain {
            task_id: s(&case["facts"], "task_id").into(),
            session_id: s(&case["facts"], "session_id").into(),
            sender: s(&case["facts"], "sender").into(),
            reason: s(&case["facts"], "reason").into(),
        };
        assert!(
            push::alert_hint_with_ikm(
                &book.provider,
                &book.signer("host-a"),
                client.key(),
                client.created_at(),
                client.expires_at(),
                device,
                &book.public(&format!("{device}/enc")),
                &facts,
                &[7u8; 32],
            )
            .is_err(),
            "{name}: a host never builds it"
        );
        run.pass(format!(
            "{name}: verified, kept by the relay, refused at open: {}",
            s(case, "reason")
        ));
    }
    // The deferred blank-reason case (Astation's review of PR 2, #120
    // comment 6848326392: before phone hint support is accepted): a
    // delegated sender's UUID v4 task whose reason is blank, nothing but
    // White_Space, is refused at open like the others.
    use atem_client::session::alerts::{valid_reason, valid_sender, valid_task_id};
    use atem_client::session::framing::is_format;
    let blank = run
        .get("outcome_unknown_invalid_facts")
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| {
            let facts = &case["facts"];
            let reason = s(facts, "reason");
            // Refused by the blank rule alone: no control or format
            // character a reader might refuse it for instead.
            valid_task_id(s(facts, "task_id"))
                && valid_sender(s(facts, "sender"))
                && !reason.is_empty()
                && reason.trim().is_empty()
                && !reason.chars().any(|c| c.is_control() || is_format(c))
                && !valid_reason(reason)
        })
        .count();
    assert_eq!(
        blank, 1,
        "a delegated task's blank reason, with no control or format character"
    );
    run.pass("outcome_unknown_invalid_facts: a delegated task's blank reason among them");
    // The key type is the one the builder makes.
    let _: &AlertKey = first[0].key();
}

/// The independent checker writes out General_Category Cf (`CF_RANGES` in
/// `scripts/check-r9-vectors.py`) so its reason rule doesn't follow
/// Python's own Unicode version: it must be exactly the set the core's
/// `framing::is_format` gives (Unicode 18.0.0), and its Cc rule
/// `char::is_control`.
#[test]
fn checker_format_ranges_are_the_framing_modules() {
    use atem_client::session::framing::is_format;
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check-r9-vectors.py"),
    )
    .unwrap();
    let start = script
        .find("CF_RANGES = [")
        .expect("CF_RANGES in the checker");
    let end = start + script[start..].find("\n]").unwrap();
    let hex = |t: &str| u32::from_str_radix(t.trim().trim_start_matches("0x"), 16).unwrap();
    let theirs: Vec<(u32, u32)> = script[start..end]
        .split('(')
        .skip(1)
        .map(|pair| {
            let pair = pair.split(')').next().unwrap();
            let (a, b) = pair.split_once(',').unwrap();
            (hex(a), hex(b))
        })
        .collect();
    let mut ours: Vec<(u32, u32)> = Vec::new();
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        if is_format(c) {
            match ours.last_mut() {
                Some(r) if r.1 + 1 == cp => r.1 = cp,
                _ => ours.push((cp, cp)),
            }
        }
        let checker_cc = cp <= 0x1F || (0x7F..=0x9F).contains(&cp);
        assert_eq!(c.is_control(), checker_cc, "{cp:#x}");
    }
    assert_eq!(theirs, ours, "the checker's CF_RANGES");
}

/// The independent checker writes out White_Space (`WHITE_SPACE_RANGES` in
/// `scripts/check-r9-vectors.py`; Python's `str.isspace()` is another set,
/// which adds U+001C to U+001F) for its nonblank rules (an alert's reason,
/// a failed detail, a Station's text): it must be exactly the set the
/// core's `framing::is_white_space` gives (Unicode 18.0.0, the generated
/// `unicode_data::WHITE_SPACE`).
#[test]
fn checker_white_space_is_the_framing_modules() {
    use atem_client::session::framing::is_white_space;
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check-r9-vectors.py"),
    )
    .unwrap();
    let start = script
        .find("WHITE_SPACE_RANGES = [")
        .expect("WHITE_SPACE_RANGES in the checker");
    assert_eq!(
        script.matches("WHITE_SPACE_RANGES = [").count(),
        1,
        "one definition"
    );
    assert_eq!(
        script.matches("\nWHITE_SPACE = ").count(),
        1,
        "one WHITE_SPACE, from the ranges"
    );
    let end = start + script[start..].find("\n]").unwrap();
    let hex = |t: &str| u32::from_str_radix(t.trim().trim_start_matches("0x"), 16).unwrap();
    let theirs: Vec<(u32, u32)> = script[start..end]
        .split('(')
        .skip(1)
        .map(|pair| {
            let pair = pair.split(')').next().unwrap();
            let (a, b) = pair.split_once(',').unwrap();
            (hex(a), hex(b))
        })
        .collect();
    let mut ours: Vec<(u32, u32)> = Vec::new();
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        if is_white_space(c) {
            match ours.last_mut() {
                Some(r) if r.1 + 1 == cp => r.1 = cp,
                _ => ours.push((cp, cp)),
            }
        }
    }
    assert_eq!(theirs, ours, "the checker's WHITE_SPACE_RANGES");
}

/// The `outcome_unknown` entries of `r9-vectors-push-hint` (kept apart from
/// the file's other fields, whose bytes never move): hints for two alerts,
/// their `details`, ack entries and refused cases. Every value comes from the
/// crate's own builders with ephemerals derived from labels
/// (`ikmE = SHA-256(enc(["atem-r9-test-ikm", label]))`).
fn outcome_unknown_vectors(book: &Book) -> BTreeMap<&'static str, Value> {
    use serde_json::json;
    let log = log_l();
    let now = load("r9-vectors-push-hint")["verifier_now"]
        .as_u64()
        .unwrap();
    let host = book.signer("host-a");
    let ikm = |label: &str| -> [u8; 32] {
        Sha256::digest(enc(&[b"atem-r9-test-ikm", label.as_bytes()])).into()
    };
    let created_at = now + 1_000;
    // Alert A: the common case, a service's task; alert B: the bounds (a
    // host sender with a 128-byte id, a 256-byte reason). Only a delegated
    // sender's UUID v4 task raises an alert: the hints whose
    // sealed facts name another are `outcome_unknown_invalid_facts`.
    struct Alert {
        name: &'static str,
        alert_id: &'static str,
        created_at: u64,
        expires_at: u64,
        facts: Value,
    }
    let alerts = [
        Alert {
            name: "A",
            alert_id: "5e2a7c91-3b4d-4f68-a1c9-0d8e6f7a2b34",
            created_at,
            expires_at: created_at + 600_000,
            facts: json!({
                "task_id": "c4d9e8f7-1a2b-4c3d-8e5f-6a7b8c9d0e1f",
                "session_id": "ses-aaaaaaaaaaaa",
                "sender": "service:svc-discord",
                "reason": "agent exited",
            }),
        },
        Alert {
            name: "B",
            alert_id: "7b3c8d02-4e5f-4a79-b2da-1e9f708b3c45",
            created_at: created_at + 1_000,
            expires_at: created_at + 1_000 + 900_000,
            facts: json!({
                "task_id": "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0",
                "session_id": "ses-bbbbbbbbbbbb",
                "sender": format!("host:{}", "h".repeat(128)),
                "reason": format!("write interrupted: {}", "x".repeat(256 - 19)),
            }),
        },
    ];
    assert_eq!(alerts[1].facts["reason"].as_str().unwrap().len(), 256);
    let plain_of = |facts: &Value| AlertPlain {
        task_id: s(facts, "task_id").into(),
        session_id: s(facts, "session_id").into(),
        sender: s(facts, "sender").into(),
        reason: s(facts, "reason").into(),
    };
    let key_of = |a: &Alert| AlertKey::new(&log, "host-a", 1, a.alert_id);
    let build = |a: &Alert, device: &str, label: &str| {
        push::alert_hint_with_ikm(
            &book.provider,
            &host,
            &key_of(a),
            a.created_at,
            a.expires_at,
            device,
            &book.public(&format!("{device}/enc")),
            &plain_of(&a.facts),
            &ikm(label),
        )
        .unwrap()
    };
    let mut hints = Vec::new();
    let mut details = Vec::new();
    let mut acks = Vec::new();
    for (a, device) in [
        (&alerts[0], "dev-phone"),
        (&alerts[0], "dev-mac"),
        (&alerts[1], "dev-phone"),
    ] {
        let label = format!("alert-{}-{device}", a.name);
        let object = build(a, device, &label);
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        let sealed = object.sealed().unwrap();
        let sealed_hash = hpke::Sealed {
            enc: sealed.enc.clone().try_into().unwrap(),
            ct: sealed.ct.clone(),
        }
        .hash()
        .to_hex();
        let info =
            push::alert_seal_info(&key_of(a), a.created_at, a.expires_at, device, &kid).unwrap();
        hints.push(object.to_json());
        details.push(json!({
            "alert": a.name,
            "ct_hex": hex(&sealed.ct),
            "device_id": device,
            "enc_hex": hex(&sealed.enc),
            "enc_kid": kid,
            "facts": a.facts,
            "ikmE_hex": hex(&ikm(&label)),
            "ikm_label": label,
            "info_hex": hex(&info),
            "plain_jcs": jcs(&a.facts).unwrap(),
            "sealed_hash": sealed_hash,
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            push::Identity::Alert {
                key: key_of(a),
                device_id: device.into(),
            }
            .to_ack(),
        );
    }

    // The refused cases: re-signed bodies carrying the first hint's sealed
    // envelope (so only their stated reason refuses them), as the approval
    // file's `invalid` do.
    let first = SignedObject::from_strict(&strict(&hints[0])).unwrap();
    let envelope = first.sealed().unwrap().clone();
    let resigned = |edit: &dyn Fn(&mut Value)| {
        let mut body = first.body().clone();
        edit(&mut body);
        SignedObject::sign(&book.provider, &host, body)
            .unwrap()
            .with_sealed(envelope.clone())
            .to_json()
    };
    let mut invalid = Vec::new();
    let mut case = |hint: Value, code: &str, reason: &str| {
        invalid.push(json!({"code": code, "hint": hint, "reason": reason}));
    };
    case(
        resigned(&|b| b["task_id"] = json!(s(&alerts[0].facts, "task_id"))),
        "malformed",
        "the task id beside the identity: only the sealed part names the task, session, sender and reason",
    );
    case(
        resigned(&|b| b["kind"] = json!("expired")),
        "malformed",
        "kind `expired`: the one kind is `outcome_unknown`",
    );
    case(
        resigned(&|b| b["state"] = json!("open")),
        "malformed",
        "an approval's `state` beside the kind",
    );
    case(
        resigned(&|b| {
            b.as_object_mut().unwrap().remove("alert_id");
            b["approval_id"] = json!(alerts[0].alert_id);
        }),
        "malformed",
        "an approval's `approval_id` where the alert's `alert_id` belongs",
    );
    case(
        resigned(&|b| {
            b["recipient"]["enc_kid"] = json!(s(&b["recipient"], "enc_kid").to_uppercase())
        }),
        "malformed",
        "recipient.enc_kid in upper case",
    );
    case(
        resigned(&|b| b["host_trust_gen"] = json!(2)),
        "binding",
        "host_trust_gen 2: not the host's newest add_host generation",
    );
    case(
        resigned(&|b| b["expires_at"] = json!(alerts[0].created_at)),
        "invalid_times",
        "expires_at <= created_at",
    );
    case(
        resigned(&|b| b["expires_at"] = json!(alerts[0].created_at + 900_001)),
        "invalid_times",
        "a window of 900001 ms: over 15 minutes",
    );
    case(
        resigned(&|b| {
            b["created_at"] = json!(now + 600_000);
            b["expires_at"] = json!(now + 1_200_000);
        }),
        "skew",
        "created_at 600000 ms after the verifier's clock (verifier now = verifier_now): refused by a client (over 300 s) and by the relay (over 120 s)",
    );
    let again = build(&alerts[0], "dev-phone", "alert-A-dev-phone-again");
    assert_ne!(again, first);
    case(
        again.to_json(),
        "duplicate",
        "the identity of outcome_unknown[0] with other bytes (another ephemeral): the first stays",
    );
    let mut swapped = first.to_json();
    swapped["ct"] = hints[1]["ct"].clone();
    case(
        swapped,
        "bad_sealed",
        "outcome_unknown[0]'s body and signature with outcome_unknown[1]'s ct: not the sealed part sealed_hash names",
    );

    // Hints a host never builds: well signed and well sealed, but their
    // sealed facts aren't a delegated sender's UUID v4 task.
    // The relay can't tell (it never opens them); the recipient refuses each
    // at open (`malformed`). Sealed here from the raw facts, since the
    // crate's builder refuses them.
    let mut invalid_facts = Vec::new();
    for (alert_id, facts, why) in [
        (
            "8c4d9e13-5f60-4b8a-93eb-2f0a819c4d56",
            json!({
                "task_id": "6ba7b810-9dad-51d1-80b4-00c04fd430c8",
                "session_id": "ses-bbbbbbbbbbbb",
                "sender": "local",
                "reason": format!("write interrupted: {}", "x".repeat(256 - 19)),
            }),
            "a local selector's UUID v5 task, sender `local`: local tasks keep v1 (their unknown outcomes expire) and raise no alert",
        ),
        (
            "9d5eaf24-6071-4c9b-a4fc-3a1b920d5e67",
            json!({
                "task_id": "1e2f3a4b-5c6d-4e7f-8091-a2b3c4d5e6f7",
                "session_id": "ses-aaaaaaaaaaaa",
                "sender": "browser:grant-1",
                "reason": "agent exited",
            }),
            "a browser grant's task: browser grants keep v1 and raise no alert",
        ),
        (
            "bf70c146-8293-4ebd-962f-5c3db42f7089",
            json!({
                "task_id": "80160896-4fcd-5e6e-adac-98bac5497321",
                "session_id": "ses-aaaaaaaaaaaa",
                "sender": "service:svc-discord",
                "reason": "agent exited",
            }),
            "a UUID v5 task of a service: only a host sender's selector task (sender host:) has a UUID v5 id (host-work-v1 §11.5); a channel sender's is a UUID v4",
        ),
        (
            "ae6fb035-7182-4dac-b50d-4b2ca31e6f78",
            json!({
                "task_id": "c4d9e8f7-1a2b-4c3d-8e5f-6a7b8c9d0e1f",
                "session_id": "ses-aaaaaaaaaaaa",
                "sender": "service:svc-discord",
                "reason": " \u{a0}\u{3000}",
            }),
            "a delegated sender's task whose reason is blank (nothing but White_Space: a space, a no-break space and an ideographic space, none a control or format character, so only the blank rule refuses it): refused at open (Astation's review of PR 2, #120 comment 6848326392: the deferred blank-reason vector, before phone hint support is accepted)",
        ),
    ] {
        let device = "dev-phone";
        let template = Alert {
            name: "invalid",
            alert_id,
            created_at,
            expires_at: created_at + 600_000,
            facts: alerts[0].facts.clone(),
        };
        let valid = build(&template, device, "unused");
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        let info = push::alert_seal_info(
            &key_of(&template),
            template.created_at,
            template.expires_at,
            device,
            &kid,
        )
        .unwrap();
        let label = format!("alert-{alert_id}-{device}-facts");
        let sealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            b"",
            jcs(&facts).unwrap().as_bytes(),
            &ikm(&label),
        )
        .unwrap();
        let mut body = valid.body().clone();
        body["sealed_hash"] = json!(sealed.hash().to_hex());
        let hint = SignedObject::sign(&book.provider, &host, body)
            .unwrap()
            .with_sealed(atem_client::signed::SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct.clone(),
            });
        invalid_facts.push(json!({
            "code": "malformed",
            "device_id": device,
            "facts": facts,
            "hint": hint.to_json(),
            "ikm_label": label,
            "info_hex": hex(&info),
            "reason": why,
        }));
    }

    BTreeMap::from([
        ("outcome_unknown", Value::Array(hints)),
        ("outcome_unknown_acks", Value::Array(acks)),
        ("outcome_unknown_details", Value::Array(details)),
        ("outcome_unknown_invalid", Value::Array(invalid)),
        ("outcome_unknown_invalid_facts", Value::Array(invalid_facts)),
        (
            "outcome_unknown_note",
            json!(
                "Hints of kind outcome_unknown (delegated host-work I.4.6): the body's type is atem-push-hint and its label atem-push-hint-v1 like an approval hint's, told apart by `kind` (no `state`, no session_id, process_gen or approval_id; `alert_id` instead). The task, session, sender and reason are only in the sealed part, jcs of {reason, sender, session_id, task_id}. info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"outcome_unknown\", alert_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields; an approval's has 12). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). Entries 0 and 1 are one alert for two recipients; entry 2 is another alert at the bounds. Only a delegated sender's (member:, service: or host:) task raises an alert: a UUID v4, or a host sender's selector task's UUID v5 (host-work-v1 §11.5; Atem's reading, for Astation). outcome_unknown_acks are the push_ack entries, one per hint. Each outcome_unknown_invalid carries the first hint's sealed envelope (except bad_sealed's, which is the point) so only its code refuses it; the runner checks the code with both verifiers. Each outcome_unknown_invalid_facts is well signed and well sealed (both verifiers take it, and its sealed_hash names its sealed part), but its sealed facts aren't a delegated task's, or its reason is blank (nothing but White_Space; for Astation, amended for step 4: the deferred blank-reason case, Astation's review of PR 2): the recipient refuses it at open (malformed)."
            ),
        ),
    ])
}

/// Adds the `outcome_unknown` entries to `r9-vectors-push-hint`: text
/// insertion between `open_g75_details` and `recipient_secrets`, so every
/// other byte of the file stays (it isn't serde's own pretty form: the
/// refused hints keep `enc` before `ct`). A file that already has them is
/// rewritten from the old fields.
#[test]
#[ignore = "writes the outcome_unknown push hint vectors"]
fn write_outcome_unknown_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "  \"recipient_secrets\": {\n";
    if let Some(start) = text.find("  \"outcome_unknown\": [") {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let fields = outcome_unknown_vectors(&Book::load());
    let pretty = serde_json::to_string_pretty(&serde_json::Map::from_iter(
        fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())),
    ))
    .unwrap();
    let lines: Vec<&str> = pretty.lines().collect();
    let mut block = lines[1..lines.len() - 1].join("\n");
    block.push_str(",\n");
    let at = text.find(anchor).unwrap();
    text.insert_str(at, &block);
    // Valid JSON, the new fields as built, the old ones untouched.
    let parsed: Value = serde_json::from_str(&text).unwrap();
    for (key, value) in &fields {
        assert_eq!(parsed[key], *value, "{key}");
    }
    std::fs::write(path, text).unwrap();
}

/// `r9-vectors-pairing`: every valid `verifyCommit` gives its
/// `host_trust_gen`, every invalid one is refused.
#[test]
fn pairing() {
    use atem_client::ceremony::verify_commit_host_trust_gen;
    let file = load("r9-vectors-pairing");
    let mut checked = 0;
    for case in file["verify_commit"]["valid"].as_array().unwrap() {
        let raw = case["raw"].as_str().unwrap();
        assert_eq!(
            verify_commit_host_trust_gen(raw.as_bytes()),
            Ok(case["host_trust_gen"].as_u64().unwrap()),
            "{}",
            case["case"]
        );
        checked += 1;
    }
    for case in file["verify_commit"]["invalid"].as_array().unwrap() {
        let raw = case["raw"].as_str().unwrap();
        assert!(
            verify_commit_host_trust_gen(raw.as_bytes()).is_err(),
            "{} was accepted",
            case["case"]
        );
        checked += 1;
    }
    assert_eq!(checked, 12);
}

#[test]
fn host_route() {
    use atem_client::host_route::{
        HostChallenge, HostRouteBody, verify_host_route, verify_host_route_message,
    };
    let mut run = Run::new("r9-vectors-host-route");
    let book = Book::load();
    let file = load("r9-vectors-membership-log");
    let ctx = Context::new(&file["log"], &file["others"], genesis_hash());
    let extra: BTreeMap<String, Entry> = run
        .get("entries")
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let entry = Entry::from_strict(&strict(&v["entry"])).unwrap();
            assert_eq!(entry.hash().to_hex(), s(v, "entry_hash"));
            (s(v, "label").to_owned(), entry)
        })
        .collect();
    let chain = |more: &Value| -> Membership {
        let mut log = ctx.chain(&[]);
        for label in more.as_array().unwrap() {
            let entry = &extra[label.as_str().unwrap()];
            assert_eq!(log.check_next(entry), Check::Valid);
            let entries: Vec<Entry> = log
                .entries()
                .iter()
                .cloned()
                .chain([entry.clone()])
                .collect();
            log = Membership::verify_chain("acct-test-1", &genesis_hash(), &entries, &ctx.now)
                .unwrap()
                .membership;
        }
        log
    };
    run.pass("entries: H7_* chain on L (dev-mac), entry_hash");

    let challenge = run.get("challenge");
    let parsed = HostChallenge::parse(challenge["message"].to_string().as_bytes()).unwrap();
    assert_eq!(hex(&parsed.nonce), s(&challenge, "nonce_hex"));
    assert_eq!(parsed.room, s(&challenge, "room"));
    assert_eq!(parsed.to_json(), challenge["message"]);
    let nonce = parsed.nonce;
    let room = s(&challenge, "room").to_owned();
    let atem_id = s(&challenge, "atem_id").to_owned();
    run.pass("challenge: parsed exactly, rebuilt");

    for case in run.get("valid").as_array().unwrap() {
        let label = s(case, "label");
        let log = chain(&case["chain"]);
        let message = case["message"].to_string();
        let route = verify_host_route_message(&log, message.as_bytes(), &nonce, &room, &atem_id)
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(route.host_id, s(&case["expect"], "host_id"), "{label}");
        assert_eq!(route.head.to_json(), case["expect"]["head"], "{label}");
        let proof = case["message"]["proof"].to_string();
        assert_eq!(
            verify_host_route(&log, proof.as_bytes(), &nonce, &room, &atem_id),
            Ok(route)
        );
        let object = SignedObject::from_strict(&strict(&case["message"]["proof"])).unwrap();
        assert_eq!(object.label(), SignLabel::HostRoute);
        assert_eq!(object.jcs(), s(case, "jcs"));
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            s(case, "signing_input_hex")
        );
        // Ed25519 is deterministic: the host's own builder reproduces it.
        let host = s(&case["expect"], "host_id");
        let key = log.host(host).unwrap().host_key.clone();
        let signer = ["host-a", "host-evil"]
            .into_iter()
            .find(|k| book.signer_public(k) == key)
            .unwrap();
        let body = HostRouteBody {
            head: Head::from_json(&object.body()["head"]).unwrap(),
            ..HostRouteBody::at(&log, host, &atem_id, &parsed)
        };
        let resigned =
            atem_client::host_route::sign_host_route(&book.provider, &book.signer(signer), &body)
                .unwrap();
        assert_eq!(resigned, object, "{label}");
        run.pass(format!(
            "{label}: verifies; signing input and signature reproduced"
        ));
    }

    for case in run.get("invalid").as_array().unwrap() {
        let label = s(case, "label");
        let log = chain(&case["chain"]);
        let message = case["message"].to_string();
        let refusal = verify_host_route_message(&log, message.as_bytes(), &nonce, &room, &atem_id)
            .expect_err(label);
        assert_eq!(refusal.code(), s(case, "code"), "{label}: {refusal}");
        run.pass(format!("{label}: refused {}", s(case, "code")));
    }
    for case in run.get("invalid_text").as_array().unwrap() {
        let label = s(case, "label");
        let refusal = verify_host_route_message(
            &ctx.chain(&[]),
            s(case, "text").as_bytes(),
            &nonce,
            &room,
            &atem_id,
        )
        .expect_err(label);
        assert_eq!(refusal.code(), s(case, "code"), "{label}");
        run.pass(format!("{label}: refused {}", s(case, "code")));
    }
    // A removed host's proof (designs/projects.md §10): the same proof
    // through `verify_removed_host_route`, which names the host, the trust
    // generation of the key that signed and the entry that removed it, and
    // gives no route.
    let removed = run.get("removed");
    for case in removed["valid"].as_array().unwrap() {
        use atem_client::host_route::{RemovedHostRoute, verify_removed_host_route};
        let label = s(case, "label");
        let log = chain(&case["chain"]);
        let proof = case["message"]["proof"].to_string();
        let route = verify_removed_host_route(&log, proof.as_bytes(), &nonce, &room, &atem_id)
            .unwrap_or_else(|e| panic!("removed {label}: {e}"));
        assert_eq!(
            route,
            RemovedHostRoute {
                host_id: s(&case["expect"], "host_id").to_owned(),
                host_trust_gen: case["expect"]["host_trust_gen"].as_u64().unwrap(),
                removed_at_seq: case["expect"]["removed_at_seq"].as_u64().unwrap(),
            },
            "removed {label}"
        );
        // The entry it names is the `remove_host` of that host, and the
        // relay's verifier gives the same proof no route.
        let entry = log.entry(route.removed_at_seq).unwrap();
        assert_eq!(
            entry.action,
            Action::RemoveHost {
                host_id: route.host_id.clone()
            },
            "removed {label}"
        );
        assert_eq!(
            verify_host_route(&log, proof.as_bytes(), &nonce, &room, &atem_id)
                .map_err(|e| e.code()),
            Err("unknown_host"),
            "removed {label}"
        );
        run.pass(format!(
            "removed {label}: its host, trust generation and removing entry; no route"
        ));
    }
    for case in removed["invalid"].as_array().unwrap() {
        use atem_client::host_route::verify_removed_host_route;
        let label = s(case, "label");
        let log = chain(&case["chain"]);
        let proof = case["message"]["proof"].to_string();
        let refusal = verify_removed_host_route(&log, proof.as_bytes(), &nonce, &room, &atem_id)
            .expect_err(label);
        assert_eq!(
            refusal.code(),
            s(case, "code"),
            "removed {label}: {refusal}"
        );
        run.pass(format!("removed {label}: refused {}", s(case, "code")));
    }
    // The section, and the entries it adds, are what the builder makes.
    let (made_entries, made_section) = removed_host_route_vectors(&book, &run.file);
    assert_eq!(removed, made_section, "the removed section");
    for made in &made_entries {
        let held = run.file["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == made["label"]);
        assert_eq!(held, Some(made), "{}", made["label"]);
    }
    run.pass("removed: the section and its entries as the builder makes them");

    let replies = run.get("relay_replies");
    for case in replies["valid"].as_array().unwrap() {
        use atem_client::host_route::RelayReply;
        let label = s(case, "label");
        let reply = RelayReply::parse(case["message"].to_string().as_bytes())
            .expect(label)
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(reply.to_json(), case["message"], "{label}");
        match &reply {
            RelayReply::Ok { host_id, head } => {
                assert_eq!(host_id, s(&case["expect"], "host_id"));
                assert_eq!(head.to_json(), case["expect"]["head"]);
            }
            RelayReply::Refused { code } => {
                assert_eq!(code, s(&case["expect"], "code"));
                assert!(case["expect"].get("text").is_none(), "{label}");
            }
            RelayReply::Suspended { text } => {
                assert_eq!(s(&case["expect"], "code"), "service_suspended", "{label}");
                assert_eq!(text, s(&case["expect"], "text"), "{label}");
                // The Station's builder makes the same bytes.
                assert_eq!(RelayReply::suspended(text).unwrap(), reply, "{label}");
            }
        }
        run.pass(format!("relay reply {label}: parsed, rebuilt"));
    }
    for case in replies["invalid"].as_array().unwrap() {
        let label = s(case, "label");
        let parsed = atem_client::host_route::RelayReply::parse(s(case, "text").as_bytes());
        assert!(
            matches!(parsed, Some(Err(ref e)) if e.code() == "malformed"),
            "{label}: {parsed:?}"
        );
        run.pass(format!("relay reply {label}: refused"));
    }
    // The Station's notice on an open link (III.5; Atem's proposal, #120
    // 7207832274, agreed with Astation, #120 7212501350 and 7213560895).
    let notices = run.get("service_suspended");
    for case in notices["valid"].as_array().unwrap() {
        use atem_client::station_notice::ServiceSuspended;
        let label = s(case, "label");
        let bytes = match case.get("text") {
            Some(text) => text.as_str().unwrap().to_owned(),
            None => case["message"].to_string(),
        };
        let notice = ServiceSuspended::parse(bytes.as_bytes())
            .unwrap_or_else(|e| panic!("service_suspended {label}: {e:?}"));
        assert_eq!(notice.text(), s(&case["expect"], "text"), "{label}");
        if let Some(message) = case.get("message") {
            assert_eq!(notice.to_json(), *message, "{label}");
        }
        assert_eq!(
            ServiceSuspended::new(notice.text()).unwrap(),
            notice,
            "{label}"
        );
        run.pass(format!("service_suspended {label}: parsed, rebuilt"));
    }
    for case in notices["invalid"].as_array().unwrap() {
        let label = s(case, "label");
        let parsed =
            atem_client::station_notice::ServiceSuspended::parse(s(case, "text").as_bytes());
        assert_eq!(
            parsed.as_ref().map_err(|e| e.code()),
            Err(s(case, "code")),
            "service_suspended {label}: {parsed:?}"
        );
        run.pass(format!(
            "service_suspended {label}: refused {}",
            s(case, "code")
        ));
    }
    // A host's announcement of what its connection supports, after a
    // verified route proof (#120 7428460136).
    let announcements = run.get("host_features");
    for case in announcements["valid"].as_array().unwrap() {
        use atem_client::host_features::HostFeatures;
        let label = s(case, "label");
        let bytes = match case.get("text") {
            Some(text) => text.as_str().unwrap().to_owned(),
            None => case["message"].to_string(),
        };
        let parsed = HostFeatures::parse(bytes.as_bytes())
            .unwrap_or_else(|e| panic!("host_features {label}: {e:?}"));
        let known: Vec<Value> = parsed.known().into_iter().map(Value::from).collect();
        assert_eq!(Value::Array(known), case["expect"]["features"], "{label}");
        assert_eq!(
            parsed.lists_senders(),
            case["expect"]["lists_senders"].as_bool().unwrap(),
            "{label}"
        );
        if let Some(message) = case.get("message") {
            let rebuilt: Value = serde_json::from_str(&parsed.to_json()).unwrap();
            assert_eq!(rebuilt, *message, "{label}");
        }
        run.pass(format!("host_features {label}: parsed, rebuilt"));
    }
    for case in announcements["invalid"].as_array().unwrap() {
        let label = s(case, "label");
        let parsed = atem_client::host_features::HostFeatures::parse(s(case, "text").as_bytes());
        assert_eq!(
            parsed.as_ref().map_err(|e| e.code()),
            Err(s(case, "code")),
            "host_features {label}: {parsed:?}"
        );
        run.pass(format!(
            "host_features {label}: refused {}",
            s(case, "code")
        ));
    }
    run.finish();
}

/// `r9-vectors-host-route`'s own form: Python's `json.dumps(indent=2,
/// sort_keys=True, ensure_ascii=True)` and a newline, the form #211's
/// hand-written `relay_replies` and `service_suspended` sections were
/// written in: serde's sorted pretty form with every character from U+007F
/// up written `\uXXXX` (lowercase hex; a surrogate pair beyond the BMP).
fn host_route_form(value: &Value) -> String {
    let mut out = String::new();
    for c in serde_json::to_string_pretty(value).unwrap().chars() {
        if (c as u32) < 0x7f {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out + "\n"
}

/// The file is exactly its own form, so a writer that rewrites it moves
/// nothing it didn't make (review N6).
#[test]
fn host_route_file_is_its_own_form() {
    let text = std::fs::read_to_string(fixtures_dir().join("r9-vectors-host-route.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(host_route_form(&file), text);
}

/// The entries `r9-vectors-host-route`'s removed-host cases add to the
/// file's own: host-a removed after its rekey, and host-a added again
/// after its removal.
const REMOVED_ROUTE_ENTRIES: [&str; 2] = ["H8_remove_rekeyed_host_a", "H8_readd_host_a"];

/// `r9-vectors-host-route`'s removed-host part (`designs/projects.md` §10;
/// `verify_removed_host_route`): the two entries it adds (dev-mac's, on the
/// file's `H7_*` entries) and its `removed` section, made from the file's
/// own cases (their messages verbatim) and two proofs host-a signs here.
/// `write_removed_host_route_vectors` writes them; `host_route` checks the
/// file holds exactly these.
fn removed_host_route_vectors(book: &Book, file: &Value) -> (Vec<Value>, Value) {
    use atem_client::host_route::{
        HostChallenge, HostRouteBody, host_route_message, sign_host_route,
    };
    use serde_json::json;
    let mlog = load("r9-vectors-membership-log");
    let own: Vec<Value> = file["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| !REMOVED_ROUTE_ENTRIES.contains(&s(e, "label")))
        .cloned()
        .collect();
    let ctx = Context::new(&mlog["log"], &mlog["others"], genesis_hash())
        .with_entries(&Value::Array(own));
    let entry_vector = |label: &str, note: &str, on: &str, action: Action| -> (Value, Entry) {
        let body = ctx
            .chain(&[on])
            .draft("dev-mac", 1_792_400_008_000, &action);
        let entry = sign_entry(&book.provider, &book.signer("dev-mac"), body).unwrap();
        let vector = json!({
            "label": label,
            "note": note,
            "entry": entry.object().to_json(),
            "entry_hash": entry.hash().to_hex(),
        });
        (vector, entry)
    };
    let (remove_rekeyed, remove_rekeyed_entry) = entry_vector(
        REMOVED_ROUTE_ENTRIES[0],
        "remove_host host-a on H7_rekey_host_a, by dev-mac: host-a removed at its host_trust_gen 2",
        "H7_rekey_host_a",
        Action::RemoveHost {
            host_id: "host-a".into(),
        },
    );
    let (readd, _) = entry_vector(
        REMOVED_ROUTE_ENTRIES[1],
        "add_host host-a again (host-evil's key), host_trust_gen 2, on H7_remove_host, by dev-mac: a current host again",
        "H7_remove_host",
        Action::AddHost {
            host: HostRecord {
                host_id: "host-a".into(),
                host_trust_gen: 2,
                host_key: book.signer_public("host-evil"),
                machine: None,
            },
        },
    );

    let message = |section: &str, label: &str| -> Value {
        file[section]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| s(c, "label") == label)
            .unwrap_or_else(|| panic!("{section} {label}"))["message"]
            .clone()
    };
    // host-a's own proofs on L + H7_remove_host, at a head it names.
    let challenge = HostChallenge::parse(file["challenge"]["message"].to_string().as_bytes())
        .expect("the file's challenge");
    let removed = ctx.chain(&["H7_remove_host"]);
    let signed_at = |head: Head| -> Value {
        let body = HostRouteBody {
            head,
            ..HostRouteBody::at(
                &removed,
                "host-a",
                s(&file["challenge"], "atem_id"),
                &challenge,
            )
        };
        let proof = sign_host_route(&book.provider, &book.signer("host-a"), &body).unwrap();
        host_route_message(&proof)
    };
    let expect = |host_trust_gen: u64, removed_at_seq: u64| json!({"host_id": "host-a", "host_trust_gen": host_trust_gen, "removed_at_seq": removed_at_seq});
    let rekeyed_removed = json!(["H7_rekey_host_a", REMOVED_ROUTE_ENTRIES[0]]);
    let valid = json!([
        {
            "label": "at_head_before_the_removal",
            "note": "the at_head proof (head E6) on L + H7_remove_host: host-a, removed at seq 7, signed with the key of its add_host (host_trust_gen 1)",
            "chain": ["H7_remove_host"],
            "message": message("valid", "at_head"),
            "expect": expect(1, 7),
        },
        {
            "label": "at_ancestor",
            "note": "the at_ancestor proof (head E2) on L + H7_remove_host",
            "chain": ["H7_remove_host"],
            "message": message("valid", "at_ancestor"),
            "expect": expect(1, 7),
        },
        {
            "label": "at_the_removal",
            "note": "host-a's proof at head H7_remove_host itself: the head rule is verify_host_route's (the verifier's head or an ancestor), whatever the host's standing at it",
            "chain": ["H7_remove_host"],
            "message": signed_at(removed.head()),
            "expect": expect(1, 7),
        },
        {
            "label": "rekeyed_then_removed",
            "note": "the after_rekey proof (new key, head H7_rekey_host_a) on L + H7_rekey_host_a + H8_remove_rekeyed_host_a: removed at seq 8, at the host_trust_gen of its newest add_host",
            "chain": rekeyed_removed,
            "message": message("valid", "after_rekey"),
            "expect": expect(2, 8),
        },
    ]);
    let refused = |label: &str, reason: &str, chain: Value, message: Value, code: &str| json!({"label": label, "reason": reason, "chain": chain, "message": message, "code": code});
    let on_removed = || json!(["H7_remove_host"]);
    let invalid = Value::Array(vec![
        refused(
            "extra_body_field",
            "a body field beyond the body's (signed), on L + H7_remove_host",
            on_removed(),
            message("invalid", "extra_body_field"),
            "malformed",
        ),
        refused(
            "short_nonce",
            "nonce of 31 bytes (signed), on L + H7_remove_host",
            on_removed(),
            message("invalid", "short_nonce"),
            "malformed",
        ),
        refused(
            "wrong_account",
            "account_id not the log's (signed by host-a), on L + H7_remove_host",
            on_removed(),
            message("invalid", "wrong_account"),
            "wrong_account",
        ),
        refused(
            "wrong_genesis",
            "genesis_hash of the substitute chain SUB1 (signed by host-a), on L + H7_remove_host",
            on_removed(),
            message("invalid", "wrong_genesis"),
            "wrong_account",
        ),
        refused(
            "current_host",
            "the at_head proof on L: host-a is a current host, no removed one",
            json!([]),
            message("valid", "at_head"),
            "unknown_host",
        ),
        refused(
            "current_host_after_rekey",
            "the after_rekey proof on L + H7_rekey_host_a: host-a is current at host_trust_gen 2",
            json!(["H7_rekey_host_a"]),
            message("valid", "after_rekey"),
            "unknown_host",
        ),
        refused(
            "readded_host",
            "the at_head proof (the key of the removed generation) on L + H7_remove_host + H8_readd_host_a: host-a is a current host again",
            json!(["H7_remove_host", REMOVED_ROUTE_ENTRIES[1]]),
            message("valid", "at_head"),
            "unknown_host",
        ),
        refused(
            "never_a_host",
            "host-evil was never a host (signed by its own key), on L + H7_remove_host",
            on_removed(),
            message("invalid", "unknown_host"),
            "unknown_host",
        ),
        refused(
            "another_hosts_key",
            "host-a's body signed by host-evil's key, on L + H7_remove_host",
            on_removed(),
            message("invalid", "another_hosts_key"),
            "bad_signature",
        ),
        refused(
            "tampered",
            "atem_id changed after signing, on L + H7_remove_host",
            on_removed(),
            message("invalid", "tampered"),
            "bad_signature",
        ),
        refused(
            "old_key_of_a_rekeyed_host",
            "the at_head proof (host_trust_gen 1's key) on L + H7_rekey_host_a + H8_remove_rekeyed_host_a: only the key of the newest add_host before the removal counts",
            rekeyed_removed.clone(),
            message("valid", "at_head"),
            "bad_signature",
        ),
        refused(
            "stale_log",
            "host-a's proof at head H8_remove_rekeyed_host_a (seq 8), beyond the verifier's head (7)",
            on_removed(),
            signed_at(Head {
                seq: 8,
                hash: remove_rekeyed_entry.hash(),
            }),
            "stale_log",
        ),
        refused(
            "fork",
            "head C6_mac: seq 6 but not E6, on L + H7_remove_host",
            on_removed(),
            message("invalid", "fork"),
            "fork",
        ),
        refused(
            "nonce_mismatch",
            "another nonce than the challenge's (an old one), on L + H7_remove_host",
            on_removed(),
            message("invalid", "nonce_mismatch"),
            "nonce_mismatch",
        ),
        refused(
            "room_mismatch",
            "another room than the challenge's, on L + H7_remove_host",
            on_removed(),
            message("invalid", "room_mismatch"),
            "room_mismatch",
        ),
        refused(
            "atem_id_mismatch",
            "another atem_id than the relay's, on L + H7_remove_host",
            on_removed(),
            message("invalid", "atem_id_mismatch"),
            "atem_id_mismatch",
        ),
    ]);
    let section = json!({
        "note": "A removed host's proof (designs/projects.md section 10; verify_removed_host_route): the same proof, challenge and atem_id, verified against log L followed by `chain`. Every check of the route proof in its order with its codes, except the host: host_id must be a host the list removed and hasn't added again (unknown_host for a current host and for one never added), and the signature must be by the key of its newest add_host before the removal (bad_signature). `expect`: the host, that add_host's host_trust_gen and the seq of the remove_host that removed it. It gives no route: the relay's verifier refuses every valid case unknown_host.",
        "valid": valid,
        "invalid": invalid,
    });
    (vec![remove_rekeyed, readd], section)
}

/// Writes the removed-host part into `r9-vectors-host-route` (run after a
/// change to it): the two entries after the file's own, replacing earlier
/// copies, and the `removed` section; everything else as it is, in the
/// file's own form.
#[test]
#[ignore = "writes the removed-host route vectors"]
fn write_removed_host_route_vectors() {
    let path = fixtures_dir().join("r9-vectors-host-route.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let (made, section) = removed_host_route_vectors(&Book::load(), &file);
    let entries = file["entries"].as_array_mut().unwrap();
    entries.retain(|e| !REMOVED_ROUTE_ENTRIES.contains(&s(e, "label")));
    entries.extend(made);
    file["removed"] = section;
    std::fs::write(path, host_route_form(&file)).unwrap();
}

// ------------------------------------- the device list of v0.20.0: chained vectors

// The entries designs/projects.md adds to the device list, and the host
// encryption key (delegated host-work II.4.1), as `others` of
// `r9-vectors-membership-log`: every one chains on log L and the entries its
// `chain` names. A valid one carries `expect`, the state a verifier derives
// after it, or `valid: true` alone; a refused one `valid: false` and its
// `reason`; one the verifier holds at carries `hold`, the `unknown_action`
// it reports (designs/projects.md §8). They are made by
// `write_delegated_vectors` (ignored; run it to regenerate) from the test
// keys it adds to `r9-vectors-keys`, and `membership_log` checks each of them
// against the verifier and against what `delegated_vectors` makes now.

/// `signed_at` of the chained vectors: this plus `seq` seconds.
const DELEGATED_T0: u64 = 1_793_620_800_000;

/// The projects of the vectors (UUID v4, lowercase).
const PROJECT_A: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
const PROJECT_B: &str = "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2";
const PROJECT_C: &str = "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15";

/// The id of the `n`th filler project of the 64-project vectors.
fn filler_id(n: usize) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

/// The label of the `n`th filler (1 to 64): `F7` … `F70`, its `seq`.
fn filler_label(n: usize) -> String {
    format!("F{}", n + 6)
}

/// The SHA-256 of `text`: a repos document's digest in the vectors.
fn repos_hash(text: &str) -> Hash32 {
    Hash32(Sha256::digest(text.as_bytes()).into())
}

/// The test keys the delegated-action vectors add to `r9-vectors-keys`:
/// `(name, part, label, note)`, secret = SHA-256(enc(["atem-r9-test-key",
/// label])). `enc` parts are X25519, `host_key` parts Ed25519.
const DELEGATED_KEYS: [(&str, &str, &str, &str); 9] = [
    (
        "host-a-enc-1",
        "enc",
        "host-a host_enc_key 1",
        "host-a's first host encryption key (label \"host-a host_enc_key 1\"), installed by host_enc_key entries (delegated host-work II.4.1)",
    ),
    (
        "host-a-enc-2",
        "enc",
        "host-a host_enc_key 2",
        "host-a's second host encryption key (label \"host-a host_enc_key 2\")",
    ),
    (
        "host-a-enc-3",
        "enc",
        "host-a host_enc_key 3",
        "host-a's third host encryption key (label \"host-a host_enc_key 3\")",
    ),
    (
        "host-a-gen-2",
        "host_key",
        "host-a host_channel_key gen 2",
        "host-a's host_channel_key at host_trust_gen 2, after a re-verification (label \"host-a host_channel_key gen 2\")",
    ),
    (
        "host-a-gen-3",
        "host_key",
        "host-a host_channel_key gen 3",
        "host-a's host_channel_key at host_trust_gen 3, added again after its remove_host (label \"host-a host_channel_key gen 3\")",
    ),
    (
        "host-b",
        "host_key",
        "host-b host_channel_key",
        "the second host of the project vectors, host_trust_gen 1 (label \"host-b host_channel_key\")",
    ),
    (
        "host-b-enc-1",
        "enc",
        "host-b host_enc_key 1",
        "host-b's host encryption key (label \"host-b host_enc_key 1\")",
    ),
    (
        "host-b-enc-2",
        "enc",
        "host-b host_enc_key 2",
        "host-b's second host encryption key (label \"host-b host_enc_key 2\"): the host-envelope vectors' rotation of host-b",
    ),
    (
        "host-b-gen-2",
        "host_key",
        "host-b host_channel_key gen 2",
        "host-b's host_channel_key at host_trust_gen 2, added again after its remove_host (label \"host-b host_channel_key gen 2\")",
    ),
];

/// SHA-256(enc(["atem-r9-test-key", label])) (`schema.md`).
fn test_key_secret(label: &str) -> [u8; 32] {
    Sha256::digest(enc(&[b"atem-r9-test-key", label.as_bytes()])).into()
}

/// The `r9-vectors-keys` name of `host_id`'s host key at a generation:
/// generation 1 under the host's own name.
fn host_key_name(host_id: &str, host_trust_gen: u64) -> String {
    if host_trust_gen == 1 {
        host_id.to_owned()
    } else {
        format!("{host_id}-gen-{host_trust_gen}")
    }
}

/// The `keys` entries of `DELEGATED_KEYS`, as `r9-vectors-keys` holds them.
fn delegated_key_entries() -> Vec<(&'static str, Value)> {
    DELEGATED_KEYS
        .iter()
        .map(|&(name, part, label, note)| {
            let secret = test_key_secret(label);
            let key = if part == "enc" {
                serde_json::json!({
                    "pub_hex": hex(&hpke::public_of(&secret).unwrap()),
                    "secret_hex": hex(&secret),
                })
            } else {
                let mut provider = SoftwareKeys::new();
                provider.insert_ed25519(KeyId::new("k"), &secret);
                let public = provider.public_key(&KeyId::new("k")).unwrap();
                serde_json::json!({
                    "alg": "ed25519",
                    "pub_hex": hex(public.as_bytes()),
                    "secret_hex": hex(&secret),
                })
            };
            (name, serde_json::json!({ part: key, "note": note }))
        })
        .collect()
}

/// A project as `expect` states it.
fn project_json(project: &Project) -> Value {
    let mut v = serde_json::json!({
        "name": project.name,
        "address": project.address,
        "hosts": project.hosts,
        "messaging": project.messaging,
    });
    if let Some(hash) = &project.repos_hash {
        v["repos_hash"] = hash.to_hex().into();
    }
    v
}

/// What a verifier derives after a vector: the current hosts and their
/// generation, the live projects by id (each as it stands: without the
/// hosts removed since), the ids a `project_remove` ended, the pairs of
/// hosts that may message each other with the projects that grant it, and
/// the host encryption keys (hosts without keys are left out).
fn expect(
    hosts: Value,
    projects: &[&Project],
    removed: &[&str],
    messaging: &[(&str, &str, &[&str])],
    host_enc_keys: Value,
) -> Value {
    let projects: serde_json::Map<String, Value> = projects
        .iter()
        .map(|p| (p.id.clone(), project_json(p)))
        .collect();
    let messaging: Vec<Value> = messaging
        .iter()
        .map(|(a, b, ids)| serde_json::json!({"hosts": [a, b], "projects": ids}))
        .collect();
    serde_json::json!({
        "hosts": hosts,
        "projects": projects,
        "removed_projects": removed,
        "messaging": messaging,
        "host_enc_keys": host_enc_keys,
    })
}

/// `expect` with the hosts' machine proofs (present only where a host has
/// one).
fn expect_machines(hosts: Value, machines: Value) -> Value {
    let mut v = expect(hosts, &[], &[], &[], serde_json::json!({}));
    v["machines"] = machines;
    v
}

/// What a vector says of its entry on L + `chain`.
enum Out<'a> {
    /// Valid, with the state a verifier derives after it.
    Expect(Value),
    /// Valid; the state isn't written out.
    Valid,
    /// Refused with this `membership_invalid` detail.
    Refused(&'a str),
    /// The verifier holds at it: `unknown_action` with the entry's `seq` and
    /// this action.
    Hold(&'a str),
}

/// Builds the chained vectors on log L with the test keys.
struct Delegated<'a> {
    book: &'a Book,
    genesis: Hash32,
    now: HostNow,
    entries: BTreeMap<String, Entry>,
    vectors: Vec<Value>,
    lists: Lists,
}

impl<'a> Delegated<'a> {
    fn new(book: &'a Book, file: &Value) -> Self {
        // Log L, and the vectors of the file made elsewhere (a chain may
        // name one, as R7).
        let made_elsewhere = file["others"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v.get("chain").is_none());
        let entries = file["log"]
            .as_array()
            .unwrap()
            .iter()
            .chain(made_elsewhere)
            .filter_map(|v| {
                let entry = Entry::from_strict(&strict(&v["entry"])).ok()?;
                Some((s(v, "label").to_owned(), entry))
            })
            .collect();
        Delegated {
            book,
            genesis: Hash32::from_hex(s(file, "genesis_hash")).unwrap(),
            now: HostNow {
                wall_ms: 1_793_177_601_000,
                mono_ms: 1_000,
                boot_id: "boot-1".into(),
            },
            entries,
            vectors: Vec::new(),
            lists: Lists::default(),
        }
    }

    /// Log L followed by `chain`.
    fn chain(&self, chain: &[&str]) -> Membership {
        let entries: Vec<Entry> = ["E1", "E2", "E3", "E4", "E5", "E6"]
            .iter()
            .chain(chain)
            .map(|l| self.entries[*l].clone())
            .collect();
        self.lists.verified(&self.genesis, &entries, &self.now)
    }

    fn host_key(&self, host_id: &str, host_trust_gen: u64) -> PublicKey {
        self.book.public(&format!(
            "{}/host_key",
            host_key_name(host_id, host_trust_gen)
        ))
    }

    fn enc_key(&self, name: &str) -> PublicKey {
        self.book.public(&format!("{name}/enc"))
    }

    fn add_host(&self, host_id: &str, host_trust_gen: u64) -> Action {
        Action::AddHost {
            host: HostRecord {
                host_id: host_id.into(),
                host_trust_gen,
                host_key: self.host_key(host_id, host_trust_gen),
                machine: None,
            },
        }
    }

    /// The host's `enc_sig` (its key at `host_trust_gen`) over its binding
    /// of the key `enc_name`.
    fn enc_sig(&self, host_id: &str, host_trust_gen: u64, enc_name: &str) -> Vec<u8> {
        use atem_client::membership::sign_host_enc_key;
        let signer = KeyId::new(format!(
            "{}/host_key",
            host_key_name(host_id, host_trust_gen)
        ));
        sign_host_enc_key(
            &self.book.provider,
            &signer,
            "acct-test-1",
            &self.genesis,
            host_id,
            host_trust_gen,
            self.enc_key(enc_name).as_32().unwrap(),
        )
        .unwrap()
    }

    /// A `host_enc_key` of `enc_name`, the host vouching with `enc_sig`.
    fn enc_entry(
        &self,
        host_id: &str,
        host_trust_gen: u64,
        enc_name: &str,
        enc_sig: &[u8],
        retire_previous: bool,
    ) -> Action {
        atem_client::membership::host_enc_key(
            host_id,
            host_trust_gen,
            &self.enc_key(enc_name),
            enc_sig,
            retire_previous,
            DELEGATED_T0,
        )
        .unwrap()
    }

    /// The `expect` key info of `enc_name` set at `seq`.
    fn key_info(&self, enc_name: &str, seq: u64, host_trust_gen: u64) -> Value {
        let key = self.enc_key(enc_name);
        serde_json::json!({
            "enc_kid": enc_kid(&key).unwrap(),
            "pub": b64u(key.as_bytes()),
            "seq": seq,
            "host_trust_gen": host_trust_gen,
        })
    }

    /// A previous key in `expect`.
    fn previous(
        &self,
        enc_name: &str,
        seq: u64,
        host_trust_gen: u64,
        retired: bool,
        replaced_at_seq: u64,
    ) -> Value {
        let mut v = self.key_info(enc_name, seq, host_trust_gen);
        v["retired"] = retired.into();
        v["replaced_at_seq"] = replaced_at_seq.into();
        v
    }

    /// Signs `action` by dev-mac as the next entry after L + `chain`
    /// (`edit` changes the drafted body first), and records the vector with
    /// what `out` says of it.
    fn push(
        &mut self,
        label: &str,
        chain: &[&str],
        note: &str,
        action: &Action,
        edit: impl FnOnce(&mut Value),
        out: Out,
    ) {
        self.push_signed("dev-mac", label, chain, note, action, edit, false, out);
    }

    /// `push`, drafted for and signed by `signer` (a member's `auth` key,
    /// or `recovery`, the kit's key).
    #[allow(clippy::too_many_arguments)]
    fn push_by(
        &mut self,
        signer: &str,
        label: &str,
        chain: &[&str],
        note: &str,
        action: &Action,
        edit: impl FnOnce(&mut Value),
        out: Out,
    ) {
        self.push_signed(signer, label, chain, note, action, edit, false, out);
    }

    /// `push_by`; with `flip_sig`, the last byte of the signature flipped.
    /// A body the signed-object parse refuses (a set out of order, an array
    /// no rule names) is signed over its `jcs` as it stands, so the vector
    /// shows exactly what a verifier makes of it.
    #[allow(clippy::too_many_arguments)]
    fn push_signed(
        &mut self,
        signer: &str,
        label: &str,
        chain: &[&str],
        note: &str,
        action: &Action,
        edit: impl FnOnce(&mut Value),
        flip_sig: bool,
        out: Out,
    ) {
        let m = self.chain(chain);
        let seq = m.head().seq + 1;
        let mut body = m.draft(signer, DELEGATED_T0 + seq * 1000, action);
        edit(&mut body);
        let key = self.book.signer(signer);
        let (mut wire, text, input, hash, object) =
            match SignedObject::sign(&self.book.provider, &key, body.clone()) {
                Ok(object) => (
                    object.to_json(),
                    object.jcs().to_owned(),
                    object.signing_input(),
                    object.entry_hash().unwrap(),
                    Some(object),
                ),
                Err(Error::ArrayNotCanonical | Error::TooLarge) => {
                    let text = jcs(&body).unwrap();
                    let input = SigningInput::new(SignLabel::MembershipEntry, text.as_bytes());
                    let sig = sign(&self.book.provider, &key, &input).unwrap();
                    let hash = Hash32::of_enc(&[b"atem-membership-hash-v1", text.as_bytes()]);
                    let wire = serde_json::json!({"body": body, "sig": b64u(&sig)});
                    (wire, text, input, hash, None)
                }
                Err(e) => panic!("{label}: {e}"),
            };
        let object = if flip_sig {
            let mut sig = b64u_decode(wire["sig"].as_str().unwrap()).unwrap();
            *sig.last_mut().unwrap() ^= 1;
            wire["sig"] = b64u(&sig).into();
            None
        } else {
            object
        };
        let mut v = serde_json::json!({
            "label": label,
            "note": note,
            "chain": chain,
            "entry": wire,
            "jcs": text,
            "signing_input_hex": hex(input.as_bytes()),
            "entry_hash": hash.to_hex(),
        });
        if let Some(input) = self.binding_input(&body) {
            v["enc_sig_input_hex"] = hex(input.as_bytes()).into();
        }
        match out {
            Out::Expect(expect) => v["expect"] = expect,
            Out::Valid => v["valid"] = true.into(),
            Out::Refused(reason) => {
                v["valid"] = false.into();
                v["reason"] = reason.into();
            }
            Out::Hold(action) => {
                v["hold"] = serde_json::json!({"seq": body["seq"], "action": action});
            }
        }
        if let Some(Ok(entry)) = object.map(Entry::parse) {
            self.entries.insert(label.to_owned(), entry);
        }
        self.vectors.push(v);
    }

    /// The host's `enc_sig` signing input of a `host_enc_key` body, from
    /// its fields as written: only when the binding's own fields parse (a
    /// generation of at least 1, an X25519 key, a 64-byte `enc_sig`).
    fn binding_input(&self, body: &Value) -> Option<SigningInput> {
        if body["action"] != "host_enc_key" {
            return None;
        }
        let host_trust_gen = body["host_trust_gen"].as_u64().filter(|g| *g >= 1)?;
        let enc_key = PublicKey::from_json_as(&body["enc_key"], Alg::X25519).ok()?;
        let enc_sig = b64u_decode(body["enc_sig"].as_str()?).ok()?;
        (enc_sig.len() == 64).then(|| {
            atem_client::membership::host_enc_sig_input(
                "acct-test-1",
                &self.genesis,
                body["host_id"].as_str().unwrap(),
                host_trust_gen,
                enc_key.as_32().unwrap(),
            )
        })
    }
}

/// The file's `addresses`: the address an app gives a project named `name`
/// beside the live projects' addresses `taken`, each written out by hand.
fn address_vectors() -> Vec<Value> {
    let x = |n: usize| "x".repeat(n);
    let taken_to_9: Vec<String> = std::iter::once(x(32))
        .chain((2..=9).map(|n| format!("{}-{n}", x(30))))
        .collect();
    let cases: Vec<(String, Vec<String>, String)> = vec![
        ("Truck and Genie".into(), vec![], "Truck-and-Genie".into()),
        (
            "Truck and Genie".into(),
            vec!["truck-and-genie".into()],
            "Truck-and-Genie-2".into(),
        ),
        (
            "truck  and  genie".into(),
            vec!["Truck-and-Genie-2".into(), "truck-and-genie".into()],
            "truck-and-genie-3".into(),
        ),
        ("  --Atem!!  ".into(), vec![], "Atem".into()),
        ("a/b".into(), vec![], "a-b".into()),
        ("2 fast".into(), vec![], "2-fast".into()),
        ("Café Zürich".into(), vec![], "Caf-Z-rich".into()),
        ("Atem 2".into(), vec!["atem-2".into()], "Atem-2-2".into()),
        ("Astation".into(), vec![], "Astation-2".into()),
        (
            "astation".into(),
            vec!["ASTATION-2".into()],
            "astation-3".into(),
        ),
        ("卡车".into(), vec![], "project".into()),
        ("".into(), vec![], "project".into()),
        ("卡车 🚚".into(), vec!["Project".into()], "project-2".into()),
        (x(300), vec![], x(32)),
        (x(300), vec![x(32)], format!("{}-2", x(30))),
        (x(300), taken_to_9, format!("{}-10", x(29))),
        (format!("{} y", x(31)), vec![], x(31)),
        (
            format!("{} y", x(29)),
            vec![format!("{}-y", x(29))],
            format!("{}-2", x(29)),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, taken, address)| serde_json::json!({"name": name, "taken": taken, "address": address}))
        .collect()
}

/// The chained vectors, in file order. Each `expect` is written out by hand
/// here; `membership_log` compares it with the verifier.
fn delegated_vectors(book: &Book, file: &Value) -> Vec<Value> {
    use atem_client::membership::{Machine, RolesChange, Scope, project_remove, project_set};
    let mut g = Delegated::new(book, file);
    let no_edit = |_: &mut Value| {};
    let none = serde_json::json!({});
    let a1 = serde_json::json!({"host-a": 1});
    let ab = serde_json::json!({"host-a": 1, "host-b": 1});
    let project = |id: &str,
                   name: &str,
                   address: &str,
                   hosts: &[&str],
                   messaging: bool,
                   repos: Option<Hash32>| Project {
        id: id.into(),
        name: name.into(),
        address: address.into(),
        hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
        messaging,
        repos_hash: repos,
    };
    let set = |project: &Project| project_set(project.clone(), DELEGATED_T0).unwrap();
    let remove_project = |id: &str| project_remove(id, DELEGATED_T0).unwrap();
    let remove = |host_id: &str| Action::RemoveHost {
        host_id: host_id.into(),
    };
    let both = ["host-a", "host-b"];
    // The project of most vectors, as P8_set signs it.
    let atem = project(
        PROJECT_A,
        "Atem",
        "atem",
        &both,
        true,
        Some(repos_hash("repos document A")),
    );

    // ---- projects (designs/projects.md §2, §6, §10)
    let p7 = ["P7_add_host_b"];
    let p8 = ["P7_add_host_b", "P8_set"];
    let p9_rb = ["P7_add_host_b", "P8_set", "P9_remove_host_b"];
    let p10 = ["P7_add_host_b", "P8_set", "P9_replace", "P10_remove"];
    g.push(
        "P7_add_host_b",
        &[],
        "add_host host-b (host_trust_gen 1, key \"host-b host_channel_key\") on E6, signed by dev-mac: a second host for the project vectors; no project yet",
        &g.add_host("host-b", 1),
        no_edit,
        Out::Expect(expect(ab.clone(), &[], &[], &[], none.clone())),
    );
    g.push(
        "P8_set",
        &p7,
        "project_set on P7_add_host_b: project 3f0c9a52… \"Atem\", address atem, hosts host-a and host-b, messaging true, repos_hash the SHA-256 of the ASCII text \"repos document A\": live; host-a and host-b may message each other under it",
        &set(&atem),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&atem], &[], &[("host-a", "host-b", &[PROJECT_A])], none.clone())),
    );
    let replaced = project(PROJECT_A, "Atem two", "Atem-2", &["host-a"], false, None);
    g.push(
        "P9_replace",
        &p8,
        "project_set of the live id on P8_set: name \"Atem two\", address Atem-2, hosts host-a only, messaging false, no repos_hash: the project's whole new state (a rename included); host-b is out of the project, nobody may message",
        &set(&replaced),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&replaced], &[], &[], none.clone())),
    );
    g.push(
        "P10_remove",
        &["P7_add_host_b", "P8_set", "P9_replace"],
        "project_remove of 3f0c9a52… on P9_replace: no project is live; the id is a removed project's",
        &remove_project(PROJECT_A),
        no_edit,
        Out::Expect(expect(ab.clone(), &[], &[PROJECT_A], &[], none.clone())),
    );
    g.push(
        "P11_remove_again",
        &p10,
        "project_remove of 3f0c9a52… on P10_remove: invalid (the id names no live project): not_a_project",
        &remove_project(PROJECT_A),
        no_edit,
        Out::Refused("not_a_project"),
    );
    g.push(
        "P11_set_removed",
        &p10,
        "project_set of 3f0c9a52… on P10_remove, which removed it: invalid (a removed id is never set again): project_removed",
        &set(&atem),
        no_edit,
        Out::Refused("project_removed"),
    );
    let docs_freed = project(PROJECT_B, "Docs", "ATEM-2", &both, true, None);
    g.push(
        "P11_address_free",
        &p10,
        "project_set of 8b1d4c7e… \"Docs\" on P10_remove with the address ATEM-2, which the removed project had as Atem-2: valid (an address is free again once its project is removed)",
        &set(&docs_freed),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&docs_freed], &[PROJECT_A], &[("host-a", "host-b", &[PROJECT_B])], none.clone())),
    );
    g.push(
        "P7_not_a_host",
        &[],
        "project_set listing host-a and host-b on E6, where host-b was never added: invalid (every listed host is a current host): not_a_host",
        &set(&atem),
        no_edit,
        Out::Refused("not_a_host"),
    );
    g.push(
        "P7_remove_unknown",
        &[],
        "project_remove of 3f0c9a52… on E6, where no project_set ever set it: invalid: not_a_project",
        &remove_project(PROJECT_A),
        no_edit,
        Out::Refused("not_a_project"),
    );
    let quiet = project(
        PROJECT_A,
        "Atem",
        "atem",
        &both,
        false,
        Some(repos_hash("repos document A")),
    );
    g.push(
        "P9_messaging_off",
        &p8,
        "project_set of the live id on P8_set with messaging false, everything else as P8_set (its own address kept): valid; host-a and host-b are both in the project and may not message each other",
        &set(&quiet),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&quiet], &[], &[], none.clone())),
    );
    let docs = project(PROJECT_B, "Docs", "docs", &both, true, None);
    g.push(
        "P9_second",
        &p8,
        "project_set of a second project 8b1d4c7e… \"Docs\", address docs, hosts host-a and host-b, messaging true, on P8_set: two live projects; the two hosts may message each other under both",
        &set(&docs),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&atem, &docs], &[], &[("host-a", "host-b", &[PROJECT_A, PROJECT_B])], none.clone())),
    );
    let empty = project(PROJECT_B, "Docs", "docs", &[], true, None);
    g.push(
        "P9_no_hosts",
        &p8,
        "project_set of 8b1d4c7e… with no hosts on P8_set: valid (0 to 64 hosts)",
        &set(&empty),
        no_edit,
        Out::Expect(expect(
            ab.clone(),
            &[&atem, &empty],
            &[],
            &[("host-a", "host-b", &[PROJECT_A])],
            none.clone(),
        )),
    );
    g.push(
        "P9_address_taken",
        &p8,
        "project_set of 8b1d4c7e… with the address ATEM on P8_set, where the live project 3f0c9a52… has atem: invalid (unique among live projects, ignoring ASCII case): address_taken",
        &set(&project(PROJECT_B, "Docs", "ATEM", &both, true, None)),
        no_edit,
        Out::Refused("address_taken"),
    );
    let only_a = Project {
        hosts: vec!["host-a".into()],
        ..atem.clone()
    };
    g.push(
        "P9_remove_host_b",
        &p8,
        "remove_host host-b on P8_set: host-b is out of every live project at once, with no entry signed for it; the project stays live with host-a",
        &remove("host-b"),
        no_edit,
        Out::Expect(expect(a1.clone(), &[&only_a], &[], &[], none.clone())),
    );
    g.push(
        "P10_readd_host_b",
        &p9_rb,
        "add_host host-b again (host_trust_gen 2, key \"host-b host_channel_key gen 2\") on P9_remove_host_b: current again, and in no project until a project_set lists it",
        &g.add_host("host-b", 2),
        no_edit,
        Out::Expect(expect(serde_json::json!({"host-a": 1, "host-b": 2}), &[&only_a], &[], &[], none.clone())),
    );
    g.push(
        "P11_set_again",
        &["P7_add_host_b", "P8_set", "P9_remove_host_b", "P10_readd_host_b"],
        "project_set of 3f0c9a52… listing host-a and host-b again on P10_readd_host_b: host-b is back in the project",
        &set(&atem),
        no_edit,
        Out::Expect(expect(
            serde_json::json!({"host-a": 1, "host-b": 2}),
            &[&atem],
            &[],
            &[("host-a", "host-b", &[PROJECT_A])],
            none.clone(),
        )),
    );
    let hostless = Project {
        hosts: Vec::new(),
        ..atem.clone()
    };
    g.push(
        "P10_remove_host_a",
        &p9_rb,
        "remove_host host-a on P9_remove_host_b: the project is left with no hosts and stays live",
        &remove("host-a"),
        no_edit,
        Out::Expect(expect(none.clone(), &[&hostless], &[], &[], none.clone())),
    );
    g.push(
        "P11_remove_emptied",
        &[
            "P7_add_host_b",
            "P8_set",
            "P9_remove_host_b",
            "P10_remove_host_a",
        ],
        "project_remove of the project with no hosts, on P10_remove_host_a: valid",
        &remove_project(PROJECT_A),
        no_edit,
        Out::Expect(expect(none.clone(), &[], &[PROJECT_A], &[], none.clone())),
    );
    g.push(
        "P9_reverify_a",
        &p8,
        "add_host host-a at host_trust_gen 2 (it paired again; key \"host-a host_channel_key gen 2\") on P8_set: a current host at a higher generation changes no project",
        &g.add_host("host-a", 2),
        no_edit,
        Out::Expect(expect(
            serde_json::json!({"host-a": 2, "host-b": 1}),
            &[&atem],
            &[],
            &[("host-a", "host-b", &[PROJECT_A])],
            none.clone(),
        )),
    );
    g.push(
        "P10_set_removed_host",
        &p9_rb,
        "project_set listing host-a and host-b on P9_remove_host_b, which removed host-b: invalid (host-b was added but isn't current): not_a_host",
        &set(&atem),
        no_edit,
        Out::Refused("not_a_host"),
    );

    // ---- the order of the refusals (designs/projects.md §2): each vector
    // breaks two rules next to each other and names the earlier one
    g.push_by(
        "svc-discord",
        "P9_bad_before_signer",
        &p8,
        "project_set of 8b1d4c7e… with the address astation, signed by svc-discord (a service member): bad_project comes first, when the entry is read, before R9.2's own checks (signer_not_manager): bad_project",
        &set(&docs),
        |body: &mut Value| body["project"]["address"] = "astation".into(),
        Out::Refused("bad_project"),
    );
    g.push_by(
        "svc-discord",
        "P11_signer_before_removed",
        &p10,
        "project_set of the removed 3f0c9a52… on P10_remove signed by svc-discord: R9.2's own checks come before the chain's project rules (project_removed): signer_not_manager",
        &set(&atem),
        no_edit,
        Out::Refused("signer_not_manager"),
    );
    g.push(
        "P11_removed_before_not_a_host",
        &p10,
        "project_set of the removed 3f0c9a52… on P10_remove listing host-c, never added: project_removed comes before not_a_host: project_removed",
        &set(&project(PROJECT_A, "Atem", "atem", &["host-a", "host-c"], true, None)),
        no_edit,
        Out::Refused("project_removed"),
    );
    g.push(
        "P9_not_a_host_before_address",
        &p8,
        "project_set of 8b1d4c7e… on P8_set listing host-c, never added, with the taken address atem: not_a_host comes before address_taken: not_a_host",
        &set(&project(PROJECT_B, "Docs", "atem", &["host-a", "host-c"], true, None)),
        no_edit,
        Out::Refused("not_a_host"),
    );

    // ---- 64 live projects
    let filler = |n: usize| {
        project(
            &filler_id(n),
            &format!("Filler {n}"),
            &format!("f-{n}"),
            &[],
            false,
            None,
        )
    };
    let fillers: Vec<String> = (1..=64).map(filler_label).collect();
    for n in 1..=64 {
        let chain: Vec<&str> = fillers[..n - 1].iter().map(String::as_str).collect();
        let note = match n {
            1 => "project_set of the first of 64 filler projects (00000000-0000-4000-8000-000000000001, \"Filler 1\", address f-1, no hosts, messaging false) on E6: F7 to F70 are one chain, each the same with its own number, giving 64 live projects".to_owned(),
            n => format!("project_set of filler project {n} on {}", fillers[n - 2]),
        };
        g.push(
            &fillers[n - 1],
            &chain,
            &note,
            &set(&filler(n)),
            no_edit,
            Out::Valid,
        );
    }
    let full: Vec<&str> = fillers.iter().map(String::as_str).collect();
    g.push(
        "F71_too_many",
        &full,
        "project_set of a 65th project (8b1d4c7e…) on F70, where 64 projects are live: invalid (at most 64 live projects after it): too_many_projects",
        &set(&project(PROJECT_B, "Docs", "docs", &[], true, None)),
        no_edit,
        Out::Refused("too_many_projects"),
    );
    g.push(
        "F71_address_before_too_many",
        &full,
        "project_set of a 65th project on F70 with the taken address F-64: address_taken comes before too_many_projects: address_taken",
        &set(&project(PROJECT_B, "Docs", "F-64", &[], true, None)),
        no_edit,
        Out::Refused("address_taken"),
    );
    g.push(
        "F71_replace_at_64",
        &full,
        "project_set of the live filler project 64 on F70 with a new name: valid (a replacement adds no project)",
        &set(&project(&filler_id(64), "Filler 64 renamed", "f-64", &[], false, None)),
        no_edit,
        Out::Valid,
    );
    g.push(
        "F71_remove_at_64",
        &full,
        "project_remove of filler project 1 on F70: 63 live projects",
        &remove_project(&filler_id(1)),
        no_edit,
        Out::Valid,
    );
    let mut freed = full.clone();
    freed.push("F71_remove_at_64");
    g.push(
        "F72_set_after_remove",
        &freed,
        "project_set of 8b1d4c7e… on F71_remove_at_64 with the address F-1 the removed project had: valid (64 live projects again)",
        &set(&project(PROJECT_B, "Docs", "F-1", &[], true, None)),
        no_edit,
        Out::Valid,
    );

    // ---- the fields of `project` (designs/projects.md §2's table), each on
    // P7_add_host_b at seq 8: P8_set's body with one thing changed
    let field =
        |name: &'static str, value: Value| move |body: &mut Value| body["project"][name] = value;
    let without = |name: &'static str| {
        move |body: &mut Value| {
            body["project"].as_object_mut().unwrap().remove(name);
        }
    };
    let bad: Vec<(&str, &str, Box<dyn FnOnce(&mut Value)>)> = vec![
        (
            "P8_id_uppercase",
            "an id in uppercase",
            Box::new(field("id", PROJECT_A.to_uppercase().into())),
        ),
        (
            "P8_id_not_v4",
            "an id that is a UUID of version 1",
            Box::new(field("id", "3f0c9a52-7d1e-1b8a-9c46-2e5d8f71a0b3".into())),
        ),
        ("P8_id_missing", "no id", Box::new(without("id"))),
        (
            "P8_name_empty",
            "an empty name",
            Box::new(field("name", "".into())),
        ),
        (
            "P8_name_257_bytes",
            "a name of 257 bytes",
            Box::new(field("name", "n".repeat(257).into())),
        ),
        (
            "P8_name_c0",
            "a name holding U+001F",
            Box::new(field("name", "At\u{1f}em".into())),
        ),
        (
            "P8_name_del",
            "a name holding U+007F",
            Box::new(field("name", "At\u{7f}em".into())),
        ),
        (
            "P8_name_c1",
            "a name holding U+009F",
            Box::new(field("name", "At\u{9f}em".into())),
        ),
        (
            "P8_name_number",
            "a name that is a number",
            Box::new(field("name", 7.into())),
        ),
        (
            "P8_address_empty",
            "an empty address",
            Box::new(field("address", "".into())),
        ),
        (
            "P8_address_33",
            "an address of 33 characters",
            Box::new(field("address", "a".repeat(33).into())),
        ),
        (
            "P8_address_underscore",
            "an address holding _",
            Box::new(field("address", "atem_1".into())),
        ),
        (
            "P8_address_not_ascii",
            "an address holding é",
            Box::new(field("address", "atém".into())),
        ),
        (
            "P8_address_astation",
            "the reserved address astation",
            Box::new(field("address", "astation".into())),
        ),
        (
            "P8_address_astation_case",
            "the reserved address in another case, AStation",
            Box::new(field("address", "AStation".into())),
        ),
        (
            "P8_hosts_65",
            "65 hosts (h-01 to h-65)",
            Box::new(field(
                "hosts",
                (1..=65)
                    .map(|n| format!("h-{n:02}"))
                    .collect::<Vec<_>>()
                    .into(),
            )),
        ),
        (
            "P8_hosts_bad_id",
            "a host id holding a space",
            Box::new(field("hosts", serde_json::json!(["host a"]))),
        ),
        ("P8_hosts_missing", "no hosts", Box::new(without("hosts"))),
        (
            "P8_messaging_missing",
            "no messaging",
            Box::new(without("messaging")),
        ),
        (
            "P8_messaging_string",
            "messaging as the string \"true\"",
            Box::new(field("messaging", "true".into())),
        ),
        (
            "P8_repos_hash_uppercase",
            "a repos_hash in uppercase hex",
            Box::new(field(
                "repos_hash",
                repos_hash("repos document A")
                    .to_hex()
                    .to_uppercase()
                    .into(),
            )),
        ),
        (
            "P8_repos_hash_63",
            "a repos_hash of 63 characters",
            Box::new(field(
                "repos_hash",
                repos_hash("repos document A").to_hex()[..63].into(),
            )),
        ),
        (
            "P8_repos_hash_empty",
            "an empty repos_hash",
            Box::new(field("repos_hash", "".into())),
        ),
        (
            "P8_project_string",
            "project as a string",
            Box::new(|body: &mut Value| body["project"] = "atem".into()),
        ),
    ];
    for (label, what, edit) in bad {
        g.push(
            label,
            &p7,
            &format!("P8_set's project_set with {what}: invalid: bad_project"),
            &set(&atem),
            edit,
            Out::Refused("bad_project"),
        );
    }
    g.push(
        "P8_hosts_unsorted",
        &p7,
        "P8_set's project_set whose hosts are [host-b, host-a]: invalid (a set is sorted by bytes): array_not_canonical",
        &set(&atem),
        field("hosts", serde_json::json!(["host-b", "host-a"])),
        Out::Refused("array_not_canonical"),
    );
    g.push(
        "P8_hosts_duplicate",
        &p7,
        "P8_set's project_set whose hosts are [host-a, host-a]: invalid (each host once): array_not_canonical",
        &set(&atem),
        field("hosts", serde_json::json!(["host-a", "host-a"])),
        Out::Refused("array_not_canonical"),
    );
    g.push(
        "P8_unknown_field",
        &p7,
        "P8_set's project_set with a seventh field in project (archived): invalid (project holds exactly its fields): unknown_field",
        &set(&atem),
        field("archived", serde_json::json!(true)),
        Out::Refused("unknown_field"),
    );
    g.push(
        "P8_hosts_64_unknown",
        &p7,
        "P8_set's project_set listing 64 hosts (h-01 to h-64), none added: the field rule holds (at most 64), so the chain's rule answers: not_a_host",
        &set(&atem),
        field("hosts", (1..=64).map(|n| format!("h-{n:02}")).collect::<Vec<_>>().into()),
        Out::Refused("not_a_host"),
    );
    let wide = project(
        PROJECT_A,
        &"\u{1f69a}".repeat(64),
        &format!("A{}z", "-".repeat(30)),
        &both,
        true,
        None,
    );
    g.push(
        "P8_bounds",
        &p7,
        "project_set at the bounds on P7_add_host_b: a name of 256 bytes (64 times U+1F69A), an address of 32 characters (A, 30 hyphens, z): valid",
        &set(&wide),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&wide], &[], &[("host-a", "host-b", &[PROJECT_A])], none.clone())),
    );
    let nbsp = project(PROJECT_A, "At\u{a0}em", "atem", &both, true, None);
    g.push(
        "P8_name_nbsp",
        &p7,
        "project_set whose name holds U+00A0, the first character past the C1 controls: valid (the verifier checks nothing more of a name)",
        &set(&nbsp),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&nbsp], &[], &[("host-a", "host-b", &[PROJECT_A])], none.clone())),
    );
    g.push(
        "P9_remove_bad_id",
        &p8,
        "project_remove on P8_set whose project_id is the live id in uppercase: invalid: bad_project",
        &remove_project(PROJECT_A),
        |body: &mut Value| body["project_id"] = PROJECT_A.to_uppercase().into(),
        Out::Refused("bad_project"),
    );
    g.push(
        "P9_remove_with_project",
        &p8,
        "project_remove on P8_set carrying a project object beside project_id: invalid: unknown_field",
        &remove_project(PROJECT_A),
        |body: &mut Value| body["project"] = serde_json::json!({"id": PROJECT_A}),
        Out::Refused("unknown_field"),
    );
    g.push_by(
        "svc-discord",
        "P9_set_by_service",
        &p8,
        "project_set of 8b1d4c7e… on P8_set signed by svc-discord, a service member in effect: invalid (a native manager signs a project entry): signer_not_manager",
        &set(&docs),
        no_edit,
        Out::Refused("signer_not_manager"),
    );
    g.push_by(
        "recovery",
        "P9_set_by_recovery",
        &p8,
        "project_set of 8b1d4c7e… on P8_set signed by the recovery key (kit 1): invalid (the recovery key signs recovery_add only): recovery_signer_action",
        &set(&docs),
        no_edit,
        Out::Refused("recovery_signer_action"),
    );
    g.push_by(
        "dev-phone",
        "P9_set_by_phone",
        &p8,
        "project_set of 8b1d4c7e… on P8_set signed by dev-phone, another native manager: valid (any native member holding manage, in effect, signs a project entry)",
        &set(&docs),
        no_edit,
        Out::Expect(expect(ab.clone(), &[&atem, &docs], &[], &[("host-a", "host-b", &[PROJECT_A, PROJECT_B])], none.clone())),
    );

    // ---- add_host's machine (designs/projects.md §1): its form only
    let machine_key = book.public("dev-newmac/auth");
    let fingerprint = repos_hash("machine fingerprint of host-b");
    let host_b_key = g.host_key("host-b", 1);
    let host_b_with = |machine: Machine| Action::AddHost {
        host: HostRecord {
            host_id: "host-b".into(),
            host_trust_gen: 1,
            host_key: host_b_key.clone(),
            machine: Some(machine),
        },
    };
    let b_enclave = host_b_with(Machine::SecureEnclave {
        key: machine_key.clone(),
    });
    let b_tpm = host_b_with(Machine::Tpm2 {
        key: machine_key.clone(),
    });
    let b_fingerprint = host_b_with(Machine::Fingerprint { value: fingerprint });
    let key_json = machine_key.to_json();
    g.push(
        "H7_machine_secure_enclave",
        &[],
        "add_host host-b on E6 whose host carries machine {kind secure_enclave, key}: a P-256 key encoded as a member's auth_key (here the test key dev-newmac/auth; the verifier checks the form only)",
        &b_enclave,
        no_edit,
        Out::Expect(expect_machines(ab.clone(), serde_json::json!({"host-b": {"kind": "secure_enclave", "key": key_json}}))),
    );
    g.push(
        "H7_machine_tpm2",
        &[],
        "add_host host-b on E6 with machine {kind tpm2, key}",
        &b_tpm,
        no_edit,
        Out::Expect(expect_machines(
            ab.clone(),
            serde_json::json!({"host-b": {"kind": "tpm2", "key": key_json}}),
        )),
    );
    g.push(
        "H7_machine_fingerprint",
        &[],
        "add_host host-b on E6 with machine {kind fingerprint, value}: 64 lowercase hex characters (here the SHA-256 of the ASCII text \"machine fingerprint of host-b\")",
        &b_fingerprint,
        no_edit,
        Out::Expect(expect_machines(ab.clone(), serde_json::json!({"host-b": {"kind": "fingerprint", "value": fingerprint.to_hex()}}))),
    );
    let host_a_key = g.host_key("host-a", 1).to_json();
    let machine = |name: &'static str, value: Value| {
        move |body: &mut Value| body["host"]["machine"][name] = value
    };
    let bad_machine: Vec<(&str, &Action, &str, Box<dyn FnOnce(&mut Value)>, &str)> = vec![
        (
            "H7_machine_unknown_kind",
            &b_enclave,
            "a kind the verifier doesn't know (yubikey)",
            Box::new(machine("kind", "yubikey".into())),
            "malformed",
        ),
        (
            "H7_machine_no_kind",
            &b_enclave,
            "no kind",
            Box::new(|body: &mut Value| {
                body["host"]["machine"]
                    .as_object_mut()
                    .unwrap()
                    .remove("kind");
            }),
            "malformed",
        ),
        (
            "H7_machine_ed25519_key",
            &b_enclave,
            "kind secure_enclave and an Ed25519 key (host-a's host_key)",
            Box::new(machine("key", host_a_key)),
            "wrong_alg",
        ),
        (
            "H7_machine_no_key",
            &b_tpm,
            "kind tpm2 and no key",
            Box::new(|body: &mut Value| {
                body["host"]["machine"]
                    .as_object_mut()
                    .unwrap()
                    .remove("key");
            }),
            "malformed",
        ),
        (
            "H7_machine_key_and_value",
            &b_enclave,
            "kind secure_enclave with a value beside its key",
            Box::new(machine("value", fingerprint.to_hex().into())),
            "unknown_field",
        ),
        (
            "H7_machine_fingerprint_key",
            &b_fingerprint,
            "kind fingerprint with a key beside its value",
            Box::new(machine("key", key_json.clone())),
            "unknown_field",
        ),
        (
            "H7_machine_fingerprint_uppercase",
            &b_fingerprint,
            "kind fingerprint whose value is uppercase hex",
            Box::new(machine("value", fingerprint.to_hex().to_uppercase().into())),
            "malformed",
        ),
        (
            "H7_machine_fingerprint_63",
            &b_fingerprint,
            "kind fingerprint whose value has 63 characters",
            Box::new(machine("value", fingerprint.to_hex()[..63].into())),
            "malformed",
        ),
        (
            "H7_machine_string",
            &b_enclave,
            "machine as a string",
            Box::new(|body: &mut Value| body["host"]["machine"] = "secure_enclave".into()),
            "malformed",
        ),
    ];
    for (label, action, what, edit, reason) in bad_machine {
        g.push(
            label,
            &[],
            &format!("add_host host-b on E6 whose machine has {what}: invalid (exactly the members of its kind): {reason}"),
            action,
            edit,
            Out::Refused(reason),
        );
    }

    // ---- a service scope's projects (designs/projects.md §7): project ids,
    // a sorted set, their form only
    let Action::Add { member: svc } = g.entries["E5"].action.clone() else {
        panic!("E5 adds svc-discord")
    };
    let MemberKind::Service {
        scope: svc_scope, ..
    } = svc.kind
    else {
        panic!("svc-discord is a service")
    };
    let scoped = |projects: &[&str]| Action::SetRoles {
        device_id: "svc-discord".into(),
        change: RolesChange::Service {
            scope: Scope {
                projects: Some(projects.iter().map(|p| (*p).to_owned()).collect()),
                ..svc_scope.clone()
            },
            expires_at: DELEGATED_T0 + 30 * 86_400_000,
        },
    };
    let projects = |value: Value| move |body: &mut Value| body["scope"]["projects"] = value;
    g.push(
        "SV7_projects",
        &[],
        "set_roles of svc-discord on E6 whose scope lists the projects 3f0c9a52… and 8b1d4c7e…, neither live: valid (the verifier checks the ids' form only; an id that names no live project reaches no session)",
        &scoped(&[PROJECT_A, PROJECT_B]),
        no_edit,
        Out::Valid,
    );
    g.push(
        "SV7_sessions",
        &[],
        "set_roles of svc-discord on E6 whose scope lists the session ses-aaaaaaaaaaaa: valid (the service reaches that session alone; the scenario r9-service-scope-and-expiry pins it)",
        &Action::SetRoles {
            device_id: "svc-discord".into(),
            change: RolesChange::Service {
                scope: Scope {
                    sessions: Some(vec!["ses-aaaaaaaaaaaa".into()]),
                    ..svc_scope.clone()
                },
                expires_at: DELEGATED_T0 + 30 * 86_400_000,
            },
        },
        no_edit,
        Out::Valid,
    );
    let sixty_four: Vec<String> = (1..=64).map(filler_id).collect();
    g.push(
        "SV7_projects_64",
        &[],
        "set_roles of svc-discord on E6 whose scope lists 64 project ids: valid (1 to 64)",
        &scoped(&sixty_four.iter().map(String::as_str).collect::<Vec<_>>()),
        no_edit,
        Out::Valid,
    );
    let sixty_five: Vec<String> = (1..=65).map(filler_id).collect();
    let bad_scope: Vec<(&str, &str, Value, &str)> = vec![
        (
            "SV7_projects_unsorted",
            "lists its projects out of order",
            serde_json::json!([PROJECT_B, PROJECT_A]),
            "array_not_canonical",
        ),
        (
            "SV7_projects_duplicate",
            "lists a project twice",
            serde_json::json!([PROJECT_A, PROJECT_A]),
            "array_not_canonical",
        ),
        (
            "SV7_projects_empty",
            "has an empty projects",
            serde_json::json!([]),
            "bad_scope",
        ),
        (
            "SV7_projects_65",
            "lists 65 project ids",
            sixty_five.into(),
            "bad_scope",
        ),
        (
            "SV7_project_keyed_hash",
            "lists a keyed hash (h1.b982533d.…) for a project",
            serde_json::json!([format!("h1.b982533d.{}", "ab".repeat(32))]),
            "bad_scope",
        ),
        (
            "SV7_project_uppercase",
            "lists a project id in uppercase",
            serde_json::json!([PROJECT_A.to_uppercase()]),
            "bad_scope",
        ),
        (
            "SV7_project_address",
            "lists a project by its address",
            serde_json::json!(["atem"]),
            "bad_scope",
        ),
    ];
    for (label, what, value, reason) in bad_scope {
        g.push(
            label,
            &[],
            &format!("set_roles of svc-discord on E6 whose scope {what}: invalid: {reason}"),
            &scoped(&[PROJECT_A]),
            projects(value),
            Out::Refused(reason),
        );
    }

    // ---- the hold at an unknown action (designs/projects.md §8). Each is
    // a project_remove's body with the action `project_archive`, which no
    // verifier knows, and fields no rule names; the first three hold (an
    // array out of order among their fields: a held entry's other fields
    // aren't read), and every other breaks one condition and gets the
    // verdict it had before: R9.2's reader refuses it, `malformed` at its
    // action when nothing before the action refuses it.
    let archive = |body: &mut Value| {
        body["action"] = "project_archive".into();
        body["labels"] = serde_json::json!(["b", "a", "a"]);
        body["until"] = serde_json::json!({"at": 1});
    };
    let plain = |body: &mut Value| {
        body["action"] = "project_archive".into();
        body["until"] = serde_json::json!({"at": 1});
    };
    let plain_and = |more: Box<dyn FnOnce(&mut Value)>| {
        move |body: &mut Value| {
            plain(body);
            more(body);
        }
    };
    let unknown = remove_project(PROJECT_A);
    g.push(
        "U7_hold",
        &[],
        "an entry on E6 signed by dev-mac whose action is project_archive, with a project_id, an array out of order (labels) and an object (until): the verifier reads none of them and holds: unknown_action {seq 7, action project_archive}",
        &unknown,
        archive,
        Out::Hold("project_archive"),
    );
    g.push_by(
        "dev-phone",
        "U7_hold_by_phone",
        &[],
        "the same on E6 signed by dev-phone, another native manager in effect: holds",
        &unknown,
        archive,
        Out::Hold("project_archive"),
    );
    g.push(
        "U9_hold",
        &p8,
        "the same on P8_set: the verifier commits the entries before it (the project of P8_set is live) and holds at seq 9",
        &unknown,
        archive,
        Out::Hold("project_archive"),
    );
    let not_held: Vec<(&str, &str, &str, Box<dyn FnOnce(&mut Value)>)> = vec![
        (
            "U7_action_not_well_formed",
            "dev-mac",
            "whose action is Project-Archive, not well formed (1 to 32 of [a-z0-9_], the first a letter)",
            Box::new(|body: &mut Value| body["action"] = "Project-Archive".into()),
        ),
        (
            "U7_wrong_account",
            "dev-mac",
            "naming another account (acct-other)",
            Box::new(|body: &mut Value| body["account_id"] = "acct-other".into()),
        ),
        (
            "U7_wrong_genesis",
            "dev-mac",
            "naming another genesis (the SHA-256 of the ASCII text \"another genesis\")",
            Box::new(|body: &mut Value| {
                body["genesis_hash"] = repos_hash("another genesis").to_hex().into()
            }),
        ),
        (
            "U7_wrong_seq",
            "dev-mac",
            "at seq 8, not one past the head",
            Box::new(|body: &mut Value| body["seq"] = 8.into()),
        ),
        (
            "U7_wrong_prev_hash",
            "dev-mac",
            "whose prev_hash is the genesis hash, not the head's",
            Box::new(|body: &mut Value| body["prev_hash"] = body["genesis_hash"].clone()),
        ),
        (
            "U7_no_signed_at",
            "dev-mac",
            "without signed_at, one of R9.2's common fields",
            Box::new(|body: &mut Value| {
                body.as_object_mut().unwrap().remove("signed_at");
            }),
        ),
        (
            "U7_by_service",
            "svc-discord",
            "signed by svc-discord, a service member",
            Box::new(|_: &mut Value| {}),
        ),
        (
            "U7_by_removed",
            "dev-ipad",
            "signed by dev-ipad, removed at E6",
            Box::new(|_: &mut Value| {}),
        ),
        (
            "U7_by_recovery",
            "recovery",
            "signed by the recovery key",
            Box::new(|_: &mut Value| {}),
        ),
    ];
    for (label, signer, what, edit) in not_held {
        g.push_by(
            signer,
            label,
            &[],
            &format!("an unknown-action entry on E6 (project_archive, with a project_id and an object, until) {what}: no hold; the verdict it had before: malformed"),
            &unknown,
            plain_and(edit),
            Out::Refused("malformed"),
        );
    }
    g.push_by(
        "svc-discord",
        "U7_by_service_array",
        &[],
        "U7_hold's own body (its array out of order) signed by svc-discord: no hold, so R9.2's reader reads it and refuses the array before the action: array_not_canonical",
        &unknown,
        archive,
        Out::Refused("array_not_canonical"),
    );
    g.push_signed(
        "dev-mac",
        "U7_bad_signature",
        &[],
        "the unknown-action entry signed by dev-mac with the last byte of its signature flipped: no hold (the signature must verify): malformed",
        &unknown,
        plain,
        true,
        Out::Refused("malformed"),
    );
    g.push_by(
        "dev-newmac",
        "U8_by_pending_member",
        &["R7"],
        "the unknown-action entry on R7 signed by dev-newmac, R7's subject, pending and not in effect: no hold: malformed",
        &unknown,
        plain,
        Out::Refused("malformed"),
    );
    let viewer = Member {
        device_id: "dev-desk".into(),
        auth_key: book.signer_public("dev-desk"),
        kind: MemberKind::Native {
            enc_key: book.public("dev-desk/enc"),
            roles: [Role::View].into_iter().collect(),
        },
    };
    g.push(
        "U7_add_viewer",
        &[],
        "add dev-desk on E6 as a native member with the role view only (no manage): for U8_by_viewer",
        &Action::Add { member: viewer },
        no_edit,
        Out::Valid,
    );
    g.push_by(
        "dev-desk",
        "U8_by_viewer",
        &["U7_add_viewer"],
        "the unknown-action entry on U7_add_viewer signed by dev-desk, a native member in effect that doesn't hold manage: no hold: malformed",
        &unknown,
        plain,
        Out::Refused("malformed"),
    );
    g.push(
        "U7_too_large",
        &[],
        "the unknown-action entry with a field that takes its body over 4,096 bytes: no hold (the size cap): too_large",
        &unknown,
        plain_and(Box::new(|body: &mut Value| body["padding"] = "p".repeat(4096).into())),
        Out::Refused("too_large"),
    );

    // ---- the host encryption key (delegated host-work II.4.1)
    let ek7 = ["EK7_set"];
    let ek8_rv = ["EK7_set", "EK8_reverify_a"];
    let sig_a1_1 = g.enc_sig("host-a", 1, "host-a-enc-1");
    let sig_a1_2 = g.enc_sig("host-a", 1, "host-a-enc-2");
    let sig_a1_3 = g.enc_sig("host-a", 1, "host-a-enc-3");
    let keys_of = |current: Value, previous: Option<Value>| {
        let mut keys = serde_json::json!({"current": current});
        if let Some(previous) = previous {
            keys["previous"] = previous;
        }
        serde_json::json!({"host-a": keys})
    };
    g.push(
        "EK7_set",
        &[],
        "host_enc_key host-a (host_trust_gen 1) on E6: enc_key \"host-a host_enc_key 1\", enc_sig by host-a's host_key over enc_sig_input_hex, no retire_previous: host-a's current key",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        no_edit,
        Out::Expect(expect(a1.clone(), &[], &[], &[], keys_of(g.key_info("host-a-enc-1", 7, 1), None))),
    );
    g.push(
        "EK8_rotate",
        &ek7,
        "a routine rotation on EK7_set: \"host-a host_enc_key 2\" current; host_enc_key 1 kept as the previous key, not retired (the host still opens mail with it for 24 h on its own clock)",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_2, false),
        no_edit,
        Out::Expect(expect(
            a1.clone(),
            &[],
            &[],
            &[],
            keys_of(
                g.key_info("host-a-enc-2", 8, 1),
                Some(g.previous("host-a-enc-1", 7, 1, false, 8)),
            ),
        )),
    );
    g.push(
        "EK9_rotate_retire",
        &["EK7_set", "EK8_rotate"],
        "a rotation with retire_previous: true on EK8_rotate (a suspected compromise): host_enc_key 3 current, host_enc_key 2 the previous key and retired at once; host_enc_key 1 is no longer kept (one previous key only)",
        &g.enc_entry("host-a", 1, "host-a-enc-3", &sig_a1_3, true),
        no_edit,
        Out::Expect(expect(
            a1.clone(),
            &[],
            &[],
            &[],
            keys_of(
                g.key_info("host-a-enc-3", 9, 1),
                Some(g.previous("host-a-enc-2", 8, 1, true, 9)),
            ),
        )),
    );
    g.push(
        "EK7_retire_first",
        &[],
        "host_enc_key host-a with retire_previous: true and no previous key, on E6: valid; host_enc_key 1 current, nothing to retire",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, true),
        no_edit,
        Out::Expect(expect(a1.clone(), &[], &[], &[], keys_of(g.key_info("host-a-enc-1", 7, 1), None))),
    );
    g.push(
        "EK8_same_key",
        &ek7,
        "host-a's current key (host_enc_key 1) set again with retire_previous: true on EK7_set: invalid (a key set for the host since its newest add_host never comes back; here the previous key would be the live one, same kid, and retired): enc_key_reused",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, true),
        no_edit,
        Out::Refused("enc_key_reused"),
    );
    g.push(
        "EK8_bad_enc_sig",
        &ek7,
        "host_enc_key 2 on EK7_set carrying the enc_sig of host_enc_key 1's binding: invalid (enc_sig doesn't verify over enc_sig_input_hex with host-a's host_key): bad_enc_sig",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_1, false),
        no_edit,
        Out::Refused("bad_enc_sig"),
    );
    g.push(
        "EK8_retire_false",
        &ek7,
        "host_enc_key 2 on EK7_set with retire_previous: false: invalid (the field is present only as true; false is omitted, one form per meaning): malformed",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_2, false),
        |body: &mut Value| body["retire_previous"] = false.into(),
        Out::Refused("malformed"),
    );
    g.push(
        "EK8_reverify_a",
        &ek7,
        "add_host host-a at host_trust_gen 2 (atem pair verify, key \"host-a host_channel_key gen 2\") on EK7_set: voids host-a's encryption keys until an entry for generation 2",
        &g.add_host("host-a", 2),
        no_edit,
        Out::Expect(expect(serde_json::json!({"host-a": 2}), &[], &[], &[], none.clone())),
    );
    g.push(
        "EK9_stale_gen",
        &ek8_rv,
        "host_enc_key for host_trust_gen 1 (host_enc_key 2, enc_sig by the generation-1 key) on EK8_reverify_a: invalid (not the newest add_host's generation): host_trust_gen_not_current",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_2, false),
        no_edit,
        Out::Refused("host_trust_gen_not_current"),
    );
    let sig_a2_3 = g.enc_sig("host-a", 2, "host-a-enc-3");
    g.push(
        "EK9_set_gen_2",
        &ek8_rv,
        "host_enc_key for host_trust_gen 2 on EK8_reverify_a: enc_key \"host-a host_enc_key 3\", enc_sig by the generation-2 key; current, with no previous key (none carries over a newer add_host)",
        &g.enc_entry("host-a", 2, "host-a-enc-3", &sig_a2_3, false),
        no_edit,
        Out::Expect(expect(
            serde_json::json!({"host-a": 2}),
            &[],
            &[],
            &[],
            keys_of(g.key_info("host-a-enc-3", 9, 2), None),
        )),
    );
    let sig_b1 = g.enc_sig("host-b", 1, "host-b-enc-1");
    g.push(
        "EK7_not_a_host",
        &[],
        "host_enc_key host-b on E6, where host-b was never added (enc_sig by \"host-b host_channel_key\"): invalid: not_a_host",
        &g.enc_entry("host-b", 1, "host-b-enc-1", &sig_b1, false),
        no_edit,
        Out::Refused("not_a_host"),
    );

    // ---- removal: keys voided, and "current" (no later remove_host)
    // rather than "ever added"
    let ek8_rm = ["EK7_set", "EK8_remove_host_a"];
    g.push(
        "EK8_remove_host_a",
        &ek7,
        "remove_host host-a on EK7_set: host-a is no longer current and its encryption keys are voided (no current or previous key)",
        &remove("host-a"),
        no_edit,
        Out::Expect(expect(none.clone(), &[], &[], &[], none.clone())),
    );
    g.push(
        "EK9_removed_host",
        &ek8_rm,
        "host_enc_key host-a (host_trust_gen 1, host_enc_key 2, enc_sig by host-a's generation-1 key, which verifies) on EK8_remove_host_a: invalid (host-a was added but is removed, not current): not_a_host",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_2, false),
        no_edit,
        Out::Refused("not_a_host"),
    );
    g.push(
        "EK9_readd_a",
        &ek8_rm,
        "add_host host-a again at host_trust_gen 2 (key \"host-a host_channel_key gen 2\") on EK8_remove_host_a: current again, and no encryption key carried over",
        &g.add_host("host-a", 2),
        no_edit,
        Out::Expect(expect(
            serde_json::json!({"host-a": 2}),
            &[],
            &[],
            &[],
            none.clone(),
        )),
    );
    let sig_a2_1 = g.enc_sig("host-a", 2, "host-a-enc-1");
    g.push(
        "EK10_set_after_readd",
        &["EK7_set", "EK8_remove_host_a", "EK9_readd_a"],
        "host_enc_key for host_trust_gen 2 on EK9_readd_a with \"host-a host_enc_key 1\", the key the removal voided: a new key here (not the current one, none is), current with no previous key",
        &g.enc_entry("host-a", 2, "host-a-enc-1", &sig_a2_1, false),
        no_edit,
        Out::Expect(expect(
            serde_json::json!({"host-a": 2}),
            &[],
            &[],
            &[],
            keys_of(g.key_info("host-a-enc-1", 10, 2), None),
        )),
    );

    // ---- a key set in a generation never comes back (`enc_key_reused`)
    let ek9_rr = ["EK7_set", "EK8_rotate", "EK9_rotate_retire"];
    g.push(
        "EK9_previous_again",
        &["EK7_set", "EK8_rotate"],
        "host_enc_key 1 on EK8_rotate, where it is host-a's previous key (not retired), set again with its own enc_sig (EK7_set's): invalid (a key set for the host since its newest add_host never comes back): enc_key_reused",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        no_edit,
        Out::Refused("enc_key_reused"),
    );
    g.push(
        "EK10_retired_again",
        &ek9_rr,
        "host_enc_key 2 on EK9_rotate_retire, which retired it (retire_previous), set again with its own enc_sig (EK8_rotate's): invalid (a retired key stays retired): enc_key_reused",
        &g.enc_entry("host-a", 1, "host-a-enc-2", &sig_a1_2, false),
        no_edit,
        Out::Refused("enc_key_reused"),
    );
    g.push(
        "EK10_dropped_again",
        &ek9_rr,
        "host_enc_key 1 on EK9_rotate_retire, no longer kept (one previous key only), set again with its own enc_sig (EK7_set's): invalid: enc_key_reused",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        no_edit,
        Out::Refused("enc_key_reused"),
    );
    g.push(
        "EK7_gen_zero",
        &[],
        "host_enc_key host-a on E6 with host_trust_gen 0 (EK7_set's key and enc_sig otherwise): invalid (a generation is at least 1): malformed",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        |body: &mut Value| body["host_trust_gen"] = 0.into(),
        Out::Refused("malformed"),
    );
    let short = b64u(&sig_a1_1[..63]);
    g.push(
        "EK7_short_enc_sig",
        &[],
        "host_enc_key host-a on E6 whose enc_sig is 63 bytes (EK7_set's without its last byte): invalid (exactly 64 bytes): malformed",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        move |body: &mut Value| body["enc_sig"] = short.into(),
        Out::Refused("malformed"),
    );
    let long = b64u(&[&sig_a1_1[..], &[0]].concat());
    g.push(
        "EK7_long_enc_sig",
        &[],
        "host_enc_key host-a on E6 whose enc_sig is 65 bytes (EK7_set's and a zero byte): invalid (exactly 64 bytes): malformed",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        move |body: &mut Value| body["enc_sig"] = long.into(),
        Out::Refused("malformed"),
    );
    let host_a_key = g.host_key("host-a", 1).to_json();
    g.push(
        "EK7_ed25519_enc_key",
        &[],
        "host_enc_key host-a on E6 whose enc_key is host-a's own Ed25519 host_key (alg ed25519): invalid (an encryption key is x25519 only): wrong_alg",
        &g.enc_entry("host-a", 1, "host-a-enc-1", &sig_a1_1, false),
        move |body: &mut Value| body["enc_key"] = host_a_key,
        Out::Refused("wrong_alg"),
    );
    g.vectors
}

/// The labels of a vector's `chain`.
fn chain_labels(vector: &Value) -> Vec<&str> {
    vector["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect()
}

/// The state `expect` describes, read from a verifier (the two hosts and
/// the three projects the vectors use).
fn derived_state(m: &Membership) -> Value {
    use atem_client::membership::Machine;
    let mut hosts = serde_json::Map::new();
    let mut keys = serde_json::Map::new();
    let mut machines = serde_json::Map::new();
    for host_id in ["host-a", "host-b"] {
        if let Some(record) = m.host(host_id) {
            hosts.insert(host_id.into(), record.host_trust_gen.into());
            let machine = match &record.machine {
                Some(machine @ (Machine::SecureEnclave { key } | Machine::Tpm2 { key })) => {
                    Some(serde_json::json!({"kind": machine.kind(), "key": key.to_json()}))
                }
                Some(machine @ Machine::Fingerprint { value }) => {
                    Some(serde_json::json!({"kind": machine.kind(), "value": value.to_hex()}))
                }
                None => None,
            };
            if let Some(machine) = machine {
                machines.insert(host_id.into(), machine);
            }
        }
        if let Some(k) = m.host_enc_key(host_id) {
            let info = |key: &atem_client::membership::EncKey| {
                assert_eq!(hex(&key.kid), enc_kid(&key.key).unwrap());
                serde_json::json!({
                    "enc_kid": hex(&key.kid),
                    "pub": b64u(key.key.as_bytes()),
                    "seq": key.seq,
                    "host_trust_gen": key.host_trust_gen,
                })
            };
            let mut v = serde_json::json!({"current": info(&k.current)});
            if let Some(p) = &k.previous {
                let mut previous = info(&p.key);
                previous["retired"] = p.retired.into();
                previous["replaced_at_seq"] = p.replaced_at_seq.into();
                v["previous"] = previous;
            }
            keys.insert(host_id.into(), v);
        }
    }
    let projects: Vec<&Project> = m.projects().collect();
    let removed: Vec<&str> = [PROJECT_A, PROJECT_B, PROJECT_C]
        .into_iter()
        .filter(|id| m.project_removed(id))
        .collect();
    let granted: Vec<&str> = m
        .messaging_projects("host-a", "host-b")
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    let pair = [("host-a", "host-b", granted.as_slice())];
    let messaging: &[(&str, &str, &[&str])] = if granted.is_empty() { &[] } else { &pair };
    let mut state = expect(
        Value::Object(hosts),
        &projects,
        &removed,
        messaging,
        Value::Object(keys),
    );
    if !machines.is_empty() {
        state["machines"] = Value::Object(machines);
    }
    state
}

/// The chained vectors in context: each as the generator makes it, every
/// valid one valid on its chain (with the stated `expect`), every refused
/// one refused for its `reason`, every held one held with its
/// `unknown_action`, every `enc_sig`, and the conflict rule (§R9.4) judging
/// these actions against `C[..seq-1]`.
fn delegated_in_context(run: &mut Run, ctx: &Context, book: &Book, file: &Value) {
    use atem_client::membership::{
        Conflict, Effect, EvidenceReason, RolesChange, UnknownAction, host_enc_sig_input,
        verify_host_enc_sig,
    };
    let generated = delegated_vectors(book, file);
    let in_file: Vec<&Value> = file["others"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v.get("chain").is_some())
        .collect();
    assert_eq!(in_file.len(), generated.len(), "the chained vectors");
    for (vector, made) in in_file.iter().zip(&generated) {
        let label = s(vector, "label");
        assert_eq!(*vector, made, "{label}: as delegated_vectors makes it");
        let chain = chain_labels(vector);
        let before = ctx.chain(&chain);
        let wire = strict(&vector["entry"]);
        let eval = before.evaluate(std::slice::from_ref(&wire), &ctx.now);
        if let Some(hold) = vector.get("hold") {
            assert_eq!(vector.get("valid"), None, "{label}");
            assert_eq!(vector.get("expect"), None, "{label}");
            let unknown = UnknownAction {
                seq: hold["seq"].as_u64().unwrap(),
                action: s(hold, "action").to_owned(),
            };
            assert_eq!(unknown.seq, before.head().seq + 1, "{label}");
            // The verifier doesn't know the action: the entry doesn't read.
            assert!(ctx.parse(label).is_err(), "{label}");
            // A carriage stops at it, committing nothing from it on.
            assert_eq!(
                eval.stop,
                Some(Stop::UnknownAction {
                    index: 0,
                    unknown: unknown.clone()
                }),
                "{label}"
            );
            assert_eq!(eval.next.head(), before.head(), "{label}");
            assert!(eval.next.frozen().is_none(), "{label}: nothing is frozen");
            assert_eq!(
                eval.admission("dev-mac", false, &ctx.now),
                Admission::UnknownAction(unknown.clone()),
                "{label}"
            );
            // A stored list read back: the entries before it, and the hold.
            let mut stored: Vec<StrictValue> = ["E1", "E2", "E3", "E4", "E5", "E6"]
                .iter()
                .chain(&chain)
                .map(|l| strict(&ctx.vectors[*l]["entry"]))
                .collect();
            let index = stored.len();
            stored.push(wire.clone());
            let read =
                Membership::verify_chain_values("acct-test-1", &ctx.genesis, &stored, &ctx.now)
                    .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_eq!(read.membership.head(), before.head(), "{label}");
            assert_eq!(read.unknown_action, Some((index, unknown)), "{label}");
            run.pass(format!(
                "{label}: unknown_action on L + {chain:?}, nothing committed from it on"
            ));
        } else if vector.get("valid") == Some(&Value::Bool(false)) {
            assert_eq!(vector.get("expect"), None, "{label}");
            let reason = s(vector, "reason");
            let detail = match ctx.parse(label) {
                Err(e) => e.code().to_owned(),
                Ok(entry) => match before.check_next(&entry) {
                    Check::Invalid(e) => e.code().to_owned(),
                    other => panic!("{label}: {other:?}"),
                },
            };
            assert_eq!(detail, reason, "{label}");
            assert!(
                s(vector, "note").ends_with(reason),
                "{label}: its note names the reason"
            );
            // The same from a carriage: refused whole, and no hold.
            match &eval.stop {
                Some(Stop::Invalid {
                    index: 0,
                    reason: got,
                }) => {
                    assert_eq!(got.code(), reason, "{label}")
                }
                other => panic!("{label}: {other:?}"),
            }
            assert_eq!(eval.next.head(), before.head(), "{label}");
            run.pass(format!("{label}: refused {reason} on L + {chain:?}"));
        } else {
            assert_eq!(ctx.check(&chain, label), Check::Valid, "{label}");
            assert_eq!(eval.stop, None, "{label}");
            let mut after = chain.clone();
            after.push(label);
            let m = ctx.chain(&after);
            assert_eq!(eval.next.head(), m.head(), "{label}");
            let Some(expected) = vector.get("expect") else {
                assert_eq!(vector["valid"], true, "{label}");
                run.pass(format!("{label}: valid on L + {chain:?}"));
                continue;
            };
            assert_eq!(vector.get("valid"), None, "{label}");
            assert_eq!(derived_state(&m), *expected, "{label}: expect");
            // Messaging is mutual, and never with oneself.
            let granted = !expected["messaging"].as_array().unwrap().is_empty();
            assert_eq!(m.may_message("host-a", "host-b"), granted, "{label}");
            assert_eq!(m.may_message("host-b", "host-a"), granted, "{label}");
            assert!(!m.may_message("host-a", "host-a"), "{label}");
            // A host's projects are the live ones that list it.
            for host in ["host-a", "host-b"] {
                let want: Vec<&str> = expected["projects"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(_, p)| p["hosts"].as_array().unwrap().iter().any(|h| h == host))
                    .map(|(id, _)| id.as_str())
                    .collect();
                let got: Vec<&str> = m
                    .host_projects(host)
                    .iter()
                    .map(|p| p.id.as_str())
                    .collect();
                assert_eq!(got, want, "{label}: projects of {host}");
            }
            // By address, ignoring ASCII case.
            for (id, p) in expected["projects"].as_object().unwrap() {
                let address = s(p, "address");
                for spelling in [address.to_ascii_lowercase(), address.to_ascii_uppercase()] {
                    assert_eq!(
                        m.project_by_address(&spelling).map(|p| p.id.as_str()),
                        Some(id.as_str()),
                        "{label}"
                    );
                }
            }
            // The same state "as of" this entry, read from a longer list.
            let seq = m.head().seq;
            let mut prefixes = m.prefixes();
            let as_of = prefixes.as_of(seq).unwrap();
            let live: Vec<&Project> = as_of.projects().collect();
            assert_eq!(
                live,
                m.projects().collect::<Vec<_>>(),
                "{label}: as of {seq}"
            );
            assert_eq!(as_of.may_message("host-a", "host-b"), granted, "{label}");
            run.pass(format!("{label}: valid on L + {chain:?}, expect matches"));
        }
        // The host's enc_sig: its input from the body, and the signature by
        // the host key of the generation it names (bad only where refused so).
        if let Some(input_hex) = vector.get("enc_sig_input_hex") {
            let body = &vector["entry"]["body"];
            let host_id = s(body, "host_id");
            let host_trust_gen = body["host_trust_gen"].as_u64().unwrap();
            let enc_pub = PublicKey::from_json_as(&body["enc_key"], Alg::X25519).unwrap();
            let input = host_enc_sig_input(
                "acct-test-1",
                &ctx.genesis,
                host_id,
                host_trust_gen,
                enc_pub.as_32().unwrap(),
            );
            assert_eq!(
                hex(input.as_bytes()),
                input_hex.as_str().unwrap(),
                "{label}"
            );
            let host_key = book.signer_public(&host_key_name(host_id, host_trust_gen));
            let sig = b64u_decode(s(body, "enc_sig")).unwrap();
            let verified = verify_host_enc_sig(
                &host_key,
                "acct-test-1",
                &ctx.genesis,
                host_id,
                host_trust_gen,
                enc_pub.as_32().unwrap(),
                &sig,
            );
            if vector.get("reason") == Some(&Value::from("bad_enc_sig")) {
                assert_eq!(verified, Err(Error::BadSignature), "{label}");
            } else {
                verified.unwrap_or_else(|e| panic!("{label}: {e}"));
            }
            run.pass(format!("{label}: enc_sig input and signature"));
        } else if vector["entry"]["body"]["action"] == "host_enc_key" {
            // No binding input: the binding's own fields don't parse (a
            // generation of 0, a key that isn't X25519, an enc_sig that
            // isn't 64 bytes), and the entry is refused at parse for it.
            let reason = vector.get("reason").and_then(Value::as_str);
            assert!(matches!(reason, Some("malformed" | "wrong_alg")), "{label}");
            assert!(ctx.parse(label).is_err(), "{label}");
            run.pass(format!("{label}: no binding input, refused at parse"));
        }
    }

    // The effects of a commit name what a host acts on.
    let effects = |chain: &[&str], label: &str| {
        let eval = ctx
            .chain(chain)
            .evaluate(&[strict(&ctx.vectors[label]["entry"])], &ctx.now);
        assert_eq!(eval.stop, None, "{label}");
        eval.effects
    };
    let p8 = ["P7_add_host_b", "P8_set"];
    let p9 = ["P7_add_host_b", "P8_set", "P9_replace"];
    assert!(
        effects(&["P7_add_host_b"], "P8_set").contains(&Effect::ProjectSet {
            project_id: PROJECT_A.into()
        })
    );
    assert!(
        effects(&p9, "P10_remove").contains(&Effect::ProjectRemoved {
            project_id: PROJECT_A.into()
        })
    );
    assert!(
        effects(&p8, "P9_remove_host_b").contains(&Effect::HostRemoved {
            host_id: "host-b".into()
        })
    );
    assert!(
        effects(&["EK7_set", "EK8_rotate"], "EK9_rotate_retire").contains(&Effect::HostEncKeySet {
            host_id: "host-a".into(),
            retire_previous: true,
        })
    );
    run.pass("effects: ProjectSet/Removed name the project id, HostRemoved, HostEncKeySet");

    // The projects of a list as of each of its entries: a host out of a
    // project at one entry is in it at the entries before, and back only
    // from the project_set that lists it again.
    let m = ctx.chain(&[
        "P7_add_host_b",
        "P8_set",
        "P9_remove_host_b",
        "P10_readd_host_b",
        "P11_set_again",
    ]);
    let mut prefixes = m.prefixes();
    for (seq, may) in [(7, false), (8, true), (9, false), (10, false), (11, true)] {
        let as_of = prefixes.as_of(seq).unwrap();
        assert_eq!(as_of.may_message("host-a", "host-b"), may, "as of {seq}");
    }
    for seq in 1..=11 {
        let label = match seq {
            1..=6 => format!("E{seq}"),
            7 => "P7_add_host_b".to_owned(),
            8 => "P8_set".to_owned(),
            9 => "P9_remove_host_b".to_owned(),
            10 => "P10_readd_host_b".to_owned(),
            _ => "P11_set_again".to_owned(),
        };
        assert_eq!(m.entry_hash_at(seq), Some(ctx.hash(&label)), "{label}");
    }
    assert_eq!(m.entry_hash_at(12), None);
    run.pass("the projects as of each entry; entry_hash_at names each entry");

    // 64 live projects: the count, and the address a removal frees.
    let full: Vec<String> = (1..=64).map(filler_label).collect();
    let mut full: Vec<&str> = full.iter().map(String::as_str).collect();
    let m = ctx.chain(&full);
    assert_eq!(m.projects().count(), 64);
    full.push("F71_remove_at_64");
    let m = ctx.chain(&full);
    assert_eq!(m.projects().count(), 63);
    assert!(m.project_removed(&filler_id(1)));
    assert!(m.project_by_address("f-1").is_none());
    full.push("F72_set_after_remove");
    let m = ctx.chain(&full);
    assert_eq!(m.projects().count(), 64);
    assert_eq!(
        m.project_by_address("f-1").map(|p| p.id.as_str()),
        Some(PROJECT_B)
    );
    // The list these chains were read on to is the one a read from the
    // genesis gives.
    let entries: Vec<Entry> = ["E1", "E2", "E3", "E4", "E5", "E6"]
        .iter()
        .chain(&full)
        .map(|l| ctx.entry(l))
        .collect();
    let from_genesis =
        Membership::verify_chain("acct-test-1", &ctx.genesis, &entries, &ctx.now).unwrap();
    assert_eq!(m, from_genesis.membership);
    run.pass("64 live projects: a removal frees a place and its address");

    // A service scope's projects are read as written (their form only).
    let Action::SetRoles {
        change: RolesChange::Service { scope, .. },
        ..
    } = ctx.entry("SV7_projects").action
    else {
        panic!("SV7_projects sets svc-discord's scope")
    };
    assert_eq!(
        scope.projects.as_deref(),
        Some(&[PROJECT_A.to_owned(), PROJECT_B.to_owned()][..])
    );
    let m = ctx.chain(&["SV7_projects"]);
    let svc = &m.member("svc-discord").unwrap().member;
    assert!(matches!(&svc.kind, MemberKind::Service { scope: held, .. } if *held == scope));
    assert!(m.project(PROJECT_A).is_none());
    run.pass("SV7_projects: the scope's project ids as signed, none of them live");

    // A removal voids the keys and a re-add carries none over; "current"
    // means no later remove_host, not "ever added" (`EK9_removed_host`,
    // `P10_set_removed_host` name hosts an add_host added).
    let keyed = ctx.chain(&["EK7_set"]);
    assert_eq!(keyed.host_enc_key("host-a").map(|k| k.current.seq), Some(7));
    let removed = ctx.chain(&["EK7_set", "EK8_remove_host_a"]);
    assert_eq!(removed.host("host-a"), None);
    assert_eq!(removed.host_enc_key("host-a"), None);
    let readded = ctx.chain(&["EK7_set", "EK8_remove_host_a", "EK9_readd_a"]);
    assert_eq!(readded.host_enc_key("host-a"), None);
    for (base, label, host) in [
        (
            &["EK7_set", "EK8_remove_host_a"][..],
            "EK9_removed_host",
            "host-a",
        ),
        (
            &["P7_add_host_b", "P8_set", "P9_remove_host_b"][..],
            "P10_set_removed_host",
            "host-b",
        ),
    ] {
        let m = ctx.chain(base);
        assert_eq!(m.host(host), None, "{label}: {host} isn't current");
        assert_eq!(
            m.check_next(&ctx.entry(label)),
            Check::Invalid(Invalid::NotAHost),
            "{label}"
        );
    }
    run.pass("remove_host voids keys, a re-add carries none; not_a_host for removed (added) hosts");

    // §R9.4 with these actions: an alternative at `seq` is judged against
    // C[..seq-1], replayed with the projects and keys.
    let conflict = |base: &[&str], label: &str| {
        let m = ctx.chain(base);
        let eval = m.evaluate(&[strict(&ctx.vectors[label]["entry"])], &ctx.now);
        match eval.stop {
            Some(Stop::Conflict { outcome, .. }) => outcome,
            other => panic!("{label}: {other:?}"),
        }
    };
    let invalid = Conflict::Ignored(EvidenceReason::Invalid);
    // Against P9_replace at seq 9: a removal on another branch is valid at
    // seq 9 (freeze); a project_set that takes a live address is invalid
    // there (ignored).
    assert_eq!(conflict(&p9, "P9_remove_host_b"), Conflict::Freeze);
    assert_eq!(conflict(&p9, "P9_address_taken"), invalid);
    // Keys the same way: setting EK7_set's key again, or a binding that
    // doesn't verify, is invalid at seq 8 (ignored).
    assert_eq!(
        conflict(&["EK7_set", "EK8_rotate"], "EK8_same_key"),
        invalid
    );
    assert_eq!(
        conflict(&["EK7_set", "EK8_rotate"], "EK8_bad_enc_sig"),
        invalid
    );
    // An unknown action holds only as the next entry: at a `seq` the list
    // already has, it is an entry that doesn't read (R9.2 to R9.4,
    // unchanged; U7_hold's array is what the reader refuses first).
    let behind = ctx
        .chain(&["P7_add_host_b"])
        .evaluate(&[strict(&ctx.vectors["U7_hold"]["entry"])], &ctx.now);
    assert!(
        matches!(&behind.stop, Some(Stop::Invalid { reason, .. }) if reason.code() == "array_not_canonical"),
        "{:?}",
        behind.stop
    );
    run.pass("conflicts (§R9.4): project and key entries judged against C[..seq-1]; an unknown action behind the head doesn't hold");
}

/// Writes the chained vectors' keys into `r9-vectors-keys` (between host-a
/// and host-evil, existing bytes unchanged) and the vectors into
/// `r9-vectors-membership-log` (the `others` that carry `chain`, replaced
/// whole).
#[test]
#[ignore = "writes the chained device-list vectors and their keys"]
fn write_delegated_vectors() {
    // The keys file: text insertion, so nothing else in it moves.
    let path = fixtures_dir().join("r9-vectors-keys.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "    \"host-evil\": {\n";
    let first = format!("    \"{}\": {{\n", DELEGATED_KEYS[0].0);
    if let Some(start) = text.find(&first) {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let mut block = String::new();
    for (name, entry) in delegated_key_entries() {
        let pretty = serde_json::to_string_pretty(&serde_json::json!({ name: entry })).unwrap();
        let lines: Vec<&str> = pretty.lines().collect();
        for line in &lines[1..lines.len() - 1] {
            block.push_str("  ");
            block.push_str(line);
            block.push('\n');
        }
        // Every entry is followed by another (host-evil at the end).
        block.pop();
        block.push_str(",\n");
    }
    let at = text.find(anchor).unwrap();
    text.insert_str(at, &block);
    let parsed: Value = serde_json::from_str(&text).unwrap();
    for (name, entry) in delegated_key_entries() {
        assert_eq!(parsed["keys"][name], entry);
    }
    std::fs::write(&path, text).unwrap();

    // The membership-log file: its own pretty form, so a round trip keeps
    // every existing byte.
    let book = Book::load();
    let path = fixtures_dir().join("r9-vectors-membership-log.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let generated = delegated_vectors(&book, &file);
    let others = file["others"].as_array_mut().unwrap();
    others.retain(|v| v.get("chain").is_none());
    others.extend(generated);
    file["addresses"] = Value::Array(address_vectors());
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

// ----------------------------------------- control records (I.5.3 to I.5.5)

/// A Station's control feed: its origin and `feed_id` (I.5.2).
type Feed = (&'static str, &'static str);
/// The Station `station-dev`'s feed.
const FEED_A: Feed = (
    "https://station-dev.agora.build",
    "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
);
/// The same Station's feed after a reset: a new `feed_id` (I.5.2).
const FEED_A2: Feed = (
    "https://station-dev.agora.build",
    "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
);
/// Another Station's feed.
const FEED_B: Feed = (
    "https://station-b.example.com",
    "1d2c3b4a-5f6e-4d7c-b8a9-0f1e2d3c4b5a",
);
/// Control records are issued after every entry of the chains they name.
const CONTROL_T0: u64 = 1_793_620_900_000;
/// Auth's client id of the integration whose service key is svc-discord's.
const CONTROL_INTEGRATION: &str = "i-01jc5zq9x8w7v6t5s4r3q2p1n0";
const SVC: &str = "service:svc-discord";
/// dev-newmac's `recovery_add`, still waiting; then approved by dev-mac.
const R7: &[&str] = &["R7"];
const R7_A8: &[&str] = &["R7", "A8"];
/// svc-discord removed (by dev-phone).
const E7_REMOVED: &[&str] = &["E7"];
/// svc-other enrolled at seq 7 (the control vectors' own entry, by
/// dev-mac): a second service.
const SO7: &[&str] = &["SO7_add_svc_other"];
const SVC_OTHER: &str = "service:svc-other";

/// The record `n`'s id: a UUID v4.
fn control_rid(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

/// When the record `n` is issued: in the order of `n`.
fn control_issued(n: u64) -> u64 {
    CONTROL_T0 + n * 1000
}

/// What `verify_control` says of a record against L + a chain.
enum ControlVerdict {
    /// Signed by an allowed key: the verified signer (`service:<id>` or
    /// `member:<id>`) and, for a service's own key, the `seq` of the entry
    /// that enrolled it.
    Valid(&'static str, Option<u64>),
    Pending(&'static str),
    Refused(&'static str),
}

fn verdict_json(chain: &[&str], verdict: ControlVerdict) -> Value {
    match verdict {
        ControlVerdict::Valid(signer, key_seq) => {
            let mut v = serde_json::json!({"chain": chain, "verdict": "valid", "signer": signer});
            if let Some(seq) = key_seq {
                v["key_seq"] = seq.into();
            }
            v
        }
        ControlVerdict::Pending(reason) => {
            serde_json::json!({"chain": chain, "verdict": "pending", "reason": reason})
        }
        ControlVerdict::Refused(reason) => {
            serde_json::json!({"chain": chain, "verdict": "refused", "reason": reason})
        }
    }
}

/// One application's expected result (`ControlState::apply`).
fn applied(result: &str, effects: &[(&str, &str)], actions: Vec<Value>, evidence: bool) -> Value {
    let effects: Vec<Value> = effects
        .iter()
        .map(|(effect, result)| serde_json::json!({"effect": effect, "result": result}))
        .collect();
    serde_json::json!({
        "result": result,
        "effects": effects,
        "actions": actions,
        "evidence": evidence,
    })
}

/// A host action as the vectors write it: `{"type", …}`.
fn act(kind: &str, principal: &str) -> Value {
    serde_json::json!({"type": kind, "principal": principal})
}

fn act_cover(feed: Feed) -> Value {
    serde_json::json!({"type": "cover", "principal": SVC, "origin": feed.0, "feed_id": feed.1})
}

fn act_interrupt(principal: &str, revocation: &str) -> Value {
    serde_json::json!({"type": "interrupt", "principal": principal, "revocation": revocation})
}

/// One step of a sequence: the record (by label), the device list the
/// transaction holds (L + `chain`), where it was read (`None`: at no
/// position), and the result.
fn control_step(record: &str, chain: &[&str], pos: Option<(Feed, u64)>, expect: Value) -> Value {
    let mut v = serde_json::json!({
        "record": record,
        "chain": chain,
        "expect": expect,
    });
    if let Some((feed, feed_seq)) = pos {
        v["pos"] = serde_json::json!({"origin": feed.0, "feed_id": feed.1, "feed_seq": feed_seq});
    }
    v
}

/// Builds the control-record vectors on log L with the test keys.
struct ControlGen<'a> {
    book: &'a Book,
    ctx: Context,
    records: Vec<Value>,
    /// The file's own chain entries (`{label, note, on, entry,
    /// entry_hash}`).
    entries: Vec<Value>,
}

impl<'a> ControlGen<'a> {
    fn new(book: &'a Book) -> Self {
        let mlog = load("r9-vectors-membership-log");
        let mut ctx = Context::new(&mlog["log"], &mlog["others"], genesis_hash());
        // svc-other: E5's service grant for another device and key, added
        // by dev-mac on E6.
        let Action::Add { member } = ctx.entry("E5").action else {
            panic!("E5 adds svc-discord")
        };
        let member = Member {
            device_id: "svc-other".into(),
            auth_key: book.signer_public("svc-other"),
            ..member
        };
        let body = ctx
            .chain(&[])
            .draft("dev-mac", 1_792_400_006_500, &Action::Add { member });
        let entry = sign_entry(&book.provider, &book.signer("dev-mac"), body).unwrap();
        let entries = vec![serde_json::json!({
            "label": "SO7_add_svc_other",
            "note": "add svc-other, a second service (E5's grant for its own device and key, label \"svc-other auth\"), on E6, by dev-mac: two principals' coverage",
            "on": [],
            "entry": entry.object().to_json(),
            "entry_hash": entry.object().entry_hash().unwrap().to_hex(),
        })];
        ctx = ctx.with_entries(&Value::Array(entries.clone()));
        ControlGen {
            book,
            ctx,
            records: Vec::new(),
            entries,
        }
    }

    /// The `r9Svc` of a member's `auth` test key.
    fn r9_svc(&self, name: &str) -> Hash32 {
        principal_key_of(&self.book.signer_public(name)).unwrap()
    }

    /// The record `n` about svc-discord in `feed`, its signer the service
    /// itself or `member:<device_id>`.
    fn svc(
        &self,
        n: u64,
        signer: &str,
        action: ControlAction,
        feed: Feed,
        by: &str,
    ) -> ControlBody {
        ControlBody {
            account_id: "acct-test-1".into(),
            genesis_hash: genesis_hash(),
            feed: ControlFeed {
                origin: feed.0.into(),
                feed_id: feed.1.into(),
            },
            principal: ControlPrincipal::service("svc-discord").unwrap(),
            principal_key: self.r9_svc("svc-discord"),
            signer: match signer.strip_prefix("member:") {
                Some(id) => ControlSigner::Member(id.into()),
                None => ControlSigner::Principal,
            },
            action,
            record_id: control_rid(n),
            issued_at: control_issued(n),
            about: ControlAbout {
                integration_id: CONTROL_INTEGRATION.into(),
                by: by.into(),
            },
        }
    }

    /// The record `n` about svc-other in `feed`, signed with its own key.
    fn svc_other(&self, n: u64, action: ControlAction, feed: Feed) -> ControlBody {
        let mut body = self.svc(n, SVC, action, feed, "station");
        body.principal = ControlPrincipal::service("svc-other").unwrap();
        body.principal_key = self.r9_svc("svc-other");
        body.signer = ControlSigner::Principal;
        body
    }

    /// `body` signed with the test key `signed_with`, and its verdicts.
    fn push(
        &mut self,
        label: &str,
        note: &str,
        signed_with: &str,
        body: &ControlBody,
        checks: Vec<(&[&str], ControlVerdict)>,
    ) {
        let object = build_control(&self.book.provider, &self.book.signer(signed_with), body)
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        let checks = checks
            .into_iter()
            .map(|(chain, verdict)| verdict_json(chain, verdict))
            .collect();
        self.push_object(label, note, signed_with, &object, Ok(checks));
    }

    /// A body the record's parse refuses for `code`, signed as it stands
    /// (the signed-object layer takes it).
    fn push_refused(
        &mut self,
        label: &str,
        note: &str,
        signed_with: &str,
        body: Value,
        code: &str,
    ) {
        let object =
            SignedObject::sign(&self.book.provider, &self.book.signer(signed_with), body).unwrap();
        self.push_object(label, note, signed_with, &object, Err(code));
    }

    fn push_object(
        &mut self,
        label: &str,
        note: &str,
        signed_with: &str,
        object: &SignedObject,
        outcome: Result<Vec<Value>, &str>,
    ) {
        let mut v = serde_json::json!({
            "label": label,
            "note": note,
            "signed_with": signed_with,
            "record": object.to_json(),
            "jcs": object.jcs(),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        });
        // A service record's principal_key beside its key's r9Svc.
        if object.body()["principal"] == SVC {
            v["r9_svc"] = self.r9_svc("svc-discord").to_hex().into();
        } else if object.body()["principal"] == SVC_OTHER {
            v["r9_svc"] = self.r9_svc("svc-other").to_hex().into();
        }
        match outcome {
            Ok(checks) => v["checks"] = Value::Array(checks),
            Err(code) => v["parse_error"] = code.into(),
        }
        self.records.push(v);
    }

    /// The wire record `label`.
    fn record(&self, label: &str) -> ControlRecord {
        let v = self
            .records
            .iter()
            .find(|v| v["label"] == label)
            .unwrap_or_else(|| panic!("no record {label}"));
        ControlRecord::parse(v["record"].to_string().as_bytes()).unwrap()
    }

    /// A sequence: its steps applied to a new state of L, and the state
    /// they leave (`ControlState::to_json`, the form a host persists).
    fn sequence(&self, label: &str, note: &str, steps: Vec<Value>) -> Value {
        self.sequence_on(label, note, None, steps)
    }

    /// A sequence from `initial` (a new state of L when `None`), each step
    /// with `standing`: its record principal's after the step
    /// (`ControlState::standing`). `initial` is written with `fill`, the
    /// record whose body, under other record ids, its records of
    /// svc-discord that aren't the file's are.
    fn sequence_on(
        &self,
        label: &str,
        note: &str,
        initial: Option<(&ControlState, &str)>,
        mut steps: Vec<Value>,
    ) -> Value {
        let mut state = initial.map_or_else(
            || ControlState::new(&self.ctx.chain(&[])),
            |(initial, _)| initial.clone(),
        );
        for step in &mut steps {
            let chain = chain_labels(step);
            let rec = self.record(s(step, "record"));
            state = state
                .apply(&rec, &self.ctx.chain(&chain), feed_pos(step))
                .next;
            step["standing"] = standing_json(&state.standing(&rec.principal().name()));
        }
        // Each step's `why`, from the hand-written list: exactly the steps
        // pending, refused or kept as evidence have one.
        for (i, step) in steps.iter_mut().enumerate() {
            let why = CONTROL_WHY
                .iter()
                .find(|(q, n, _)| *q == label && *n == i + 1)
                .map(|(_, _, why)| *why);
            let expect = &step["expect"];
            let explains =
                matches!(s(expect, "result"), "pending" | "refused") || expect["evidence"] == true;
            assert_eq!(why.is_some(), explains, "{label} step {}: why", i + 1);
            if let Some(why) = why {
                step["expect"]["why"] = why.into();
                // Each effect not in force says why too (O5).
                for e in step["expect"]["effects"].as_array_mut().unwrap() {
                    if matches!(e["result"].as_str(), Some("pending" | "refused")) {
                        e["why"] = why.into();
                    }
                }
            }
        }
        let mut v = serde_json::json!({"label": label, "note": note, "steps": steps, "state": state.to_json()});
        if let Some((initial, fill)) = initial {
            v["initial"] = initial.to_json();
            v["fill"] = fill.into();
        }
        v
    }

    /// A state of L after the file's records `first` (each read at its
    /// position, every one counting), then `count` copies of the record
    /// `fill`'s body under the record ids `control_rid(0x1000 + i)`, signed
    /// by `signed_with` and read at no position, each counting: the start
    /// of an eviction sequence, svc-discord's records full.
    fn filled(
        &self,
        first: &[(&str, Option<(Feed, u64)>)],
        fill: &str,
        signed_with: &str,
        count: u64,
    ) -> ControlState {
        let l = self.ctx.chain(&[]);
        let counts = |state: &ControlState, rec: &ControlRecord, pos: Option<FeedPos>| {
            let t = state.apply(rec, &l, pos);
            assert!(
                matches!(
                    t.applied.record_result,
                    ApplicationResult::Applied | ApplicationResult::Duplicate
                ),
                "{} counts",
                rec.record_id()
            );
            t.next
        };
        let mut state = ControlState::new(&l);
        for (label, pos) in first {
            let pos = pos.map(|(feed, feed_seq)| FeedPos {
                origin: feed.0.into(),
                feed_id: feed.1.into(),
                feed_seq,
            });
            state = counts(&state, &self.record(label), pos);
        }
        let template = self.record(fill).body().clone();
        for i in 0..count {
            let mut body = template.clone();
            body.record_id = control_rid(0x1000 + i);
            let object =
                build_control(&self.book.provider, &self.book.signer(signed_with), &body).unwrap();
            state = counts(&state, &ControlRecord::from_signed(object).unwrap(), None);
        }
        let ids = state.part(SVC).unwrap()["records"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(ids, MAX_RECORD_IDS, "svc-discord's records full");
        state
    }
}

/// One case of the snapshot checker (`check_snapshot_consistency`, Astation
/// #114, items 2 and 6): station-dev's replacement feed `A2` checked against
/// what the restored Station retained, on L + `chain`.
struct SnapshotCase<'a> {
    label: &'a str,
    note: &'a str,
    chain: &'a [&'a str],
    retained: &'a [&'a str],
    snapshot: &'a [&'a str],
    marks: &'a [(&'a str, u64)],
    covered: &'a [&'a str],
    /// The services the Station provisioned at its origin and hasn't
    /// handed over (`coverage_dropped`'s input; empty: no such check).
    provisioned: &'a [&'a str],
    expect: Value,
}

impl ControlGen<'_> {
    /// A snapshot case as the vectors write it: its inputs (records by
    /// label), the hand-written `expect`, and `in_force`: the stops each
    /// host state has in force (`stops_in_force`).
    fn snapshot_case(&self, case: SnapshotCase) -> Value {
        let marks: serde_json::Map<String, Value> = case
            .marks
            .iter()
            .map(|(p, mark)| ((*p).to_owned(), Value::from(*mark)))
            .collect();
        let records = |labels: &[&str]| -> Vec<ControlRecord> {
            labels.iter().map(|l| self.record(l)).collect()
        };
        let in_force = stops_in_force(
            &self.ctx.chain(case.chain),
            &records(case.retained),
            &records(case.snapshot),
            FEED_A.0,
            FEED_A2.1,
        );
        serde_json::json!({
            "label": case.label,
            "note": case.note,
            "chain": case.chain,
            "origin": FEED_A.0,
            "candidate_feed_id": FEED_A2.1,
            "retained": case.retained,
            "snapshot": case.snapshot,
            "marks": marks,
            "covered": case.covered,
            "provisioned": case.provisioned,
            "expect": case.expect,
            "in_force": in_force,
        })
    }

    /// An inconsistency as the vectors write it, the record by label;
    /// `more` its other fields (`reason`, `effect`).
    fn inconsistent(
        &self,
        index: usize,
        code: &str,
        record: Option<&str>,
        principal: &str,
        more: &[(&str, Value)],
    ) -> Value {
        let mut v = serde_json::json!({"consistent": false, "index": index, "code": code, "principal": principal});
        if let Some(label) = record {
            v["record_id"] = self.record(label).record_id().into();
        }
        for (key, value) in more {
            v[*key] = value.clone();
        }
        v
    }
}

/// `records` applied in order to a fresh state of `list`, at its head, as
/// a host applies them, each at its
/// position or at none; a record left pending is applied once more after
/// the rest (a host applies its pending records again after a revocation).
fn applied_all(list: &Membership, records: &[(&ControlRecord, Option<FeedPos>)]) -> ControlState {
    let mut state = ControlState::new(list);
    let mut waiting = Vec::new();
    for (rec, pos) in records {
        let t = state.apply(rec, list, pos.clone());
        if t.applied.record_result == ApplicationResult::Pending {
            waiting.push((rec, pos));
        }
        state = t.next;
    }
    for (rec, pos) in waiting {
        state = state.apply(rec, list, pos.clone()).next;
    }
    state
}

/// The stops in force (`revoked` and `interrupted` of each principal's
/// standing, only those with one) after the retained records (at no
/// position: a stop applies from any feed or none), after the snapshot
/// alone on a fresh state (a host that never read the old feed; each
/// record at its position in the candidate feed, from 1), and after the
/// retained records then the snapshot (a host that read the old feed).
fn stops_in_force(
    list: &Membership,
    retained: &[ControlRecord],
    snapshot: &[ControlRecord],
    origin: &str,
    candidate: &str,
) -> Value {
    let stops = |state: &ControlState| -> Value {
        let mut out = serde_json::Map::new();
        for p in state.principals() {
            let standing = state.standing(&p);
            if standing.revoked.is_none() && !standing.interrupted {
                continue;
            }
            let mut v = serde_json::json!({"interrupted": standing.interrupted});
            if let Some(by) = standing.revoked {
                v["revoked"] = by.into();
            }
            out.insert(p, v);
        }
        Value::Object(out)
    };
    let old: Vec<_> = retained.iter().map(|rec| (rec, None)).collect();
    let new: Vec<_> = snapshot
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let pos = FeedPos {
                origin: origin.into(),
                feed_id: candidate.into(),
                feed_seq: i as u64 + 1,
            };
            (rec, Some(pos))
        })
        .collect();
    let both: Vec<_> = old.iter().chain(&new).cloned().collect();
    serde_json::json!({
        "retained": stops(&applied_all(list, &old)),
        "snapshot": stops(&applied_all(list, &new)),
        "snapshot_over_retained": stops(&applied_all(list, &both)),
    })
}

/// The checker's answer as the vectors write it.
fn consistency_json(answer: &SnapshotConsistency) -> Value {
    let SnapshotConsistency::Inconsistent(i) = answer else {
        return serde_json::json!({"consistent": true});
    };
    let mut v = serde_json::json!({"consistent": false, "index": i.index, "code": i.code.code()});
    if let Some(id) = &i.record_id {
        v["record_id"] = id.as_str().into();
    }
    v["principal"] = i.principal.as_str().into();
    if let Some(r) = &i.reason {
        v["reason"] = r.as_str().into();
    }
    if let Some(e) = i.effect {
        v["effect"] = e.code().into();
    }
    v
}

/// Why each step of a control sequence is pending or refused, or kept as
/// evidence (`Applied::why`, host-work-v1 §11.1), by sequence and step
/// (from 1): written out by hand, as `expect` is. A step not listed has
/// none; the generator checks the list against each step's `expect`.
const CONTROL_WHY: &[(&str, usize, &str)] = &[
    ("Q1_service_on_one_feed", 10, "after_revoke"),
    ("Q2_removed_manager_then_resigned", 1, "removed_manager"),
    ("Q2_removed_manager_then_resigned", 3, "removed_manager"),
    ("Q3_pending_signer", 1, "signer_unknown"),
    ("Q3_pending_signer", 2, "signer_unknown"),
    ("Q4_cover_from_another_station", 3, "not_newer"),
    ("Q4_cover_from_another_station", 4, "order"),
    ("Q4_cover_from_another_station", 7, "order"),
    ("Q5_feed_reset", 5, "order"),
    ("Q6_feed_reset_on_a_new_host", 4, "order"),
    ("Q8_refused_and_kept_as_evidence", 2, "collision"),
    ("Q8_refused_and_kept_as_evidence", 3, "bad_signature"),
    ("Q8_refused_and_kept_as_evidence", 4, "wrong_account"),
    ("Q8_refused_and_kept_as_evidence", 5, "key_mismatch"),
    ("Q8_refused_and_kept_as_evidence", 6, "signer_not_allowed"),
    ("Q8_refused_and_kept_as_evidence", 7, "not_a_service"),
    ("Q8_refused_and_kept_as_evidence", 8, "principal_unknown"),
    (
        "Q10_hold_from_a_station_that_lost_the_takeover",
        2,
        "not_newer",
    ),
    ("Q10_hold_from_a_station_that_lost_the_takeover", 4, "order"),
    (
        "Q10_hold_from_a_station_that_lost_the_takeover",
        5,
        "not_after_hold",
    ),
    ("Q11_reset_cover_not_newer", 4, "order"),
    ("Q11_reset_cover_not_newer", 5, "not_after_hold"),
    ("Q12_service_interrupt_waits", 1, "not_revoked"),
    ("Q13_out_of_order_in_one_feed", 5, "order"),
    ("Q14_hold_with_no_coverage", 2, "order"),
    ("Q15_old_cover_replayed_after_a_move", 5, "order"),
    ("Q16_issued_at_tie", 2, "not_newer"),
    ("Q18_colliding_record_ids", 4, "collision"),
    ("Q18_colliding_record_ids", 5, "collision"),
    ("Q18_colliding_record_ids", 6, "collision"),
    ("Q18_colliding_record_ids", 7, "collision"),
    ("Q18_colliding_record_ids", 8, "collision"),
    (
        "Q19_evicted_records_replayed_are_refused",
        3,
        "possible_replay",
    ),
    (
        "Q19_evicted_records_replayed_are_refused",
        6,
        "possible_replay",
    ),
    ("Q20_evicted_revoke_still_duplicate", 5, "after_revoke"),
    ("Q21_release_issued_before_a_newer_hold", 3, "order"),
    (
        "Q21_release_issued_before_a_newer_hold",
        6,
        "not_after_hold",
    ),
    (
        "Q21_release_issued_before_a_newer_hold",
        7,
        "not_after_hold",
    ),
    ("Q22_release_at_the_holds_time", 3, "not_after_hold"),
    ("Q23_newer_hold_while_held", 4, "not_after_hold"),
    (
        "Q24_holds_from_another_feed_no_position_or_a_colliding_id",
        5,
        "not_after_hold",
    ),
    (
        "Q24_holds_from_another_feed_no_position_or_a_colliding_id",
        7,
        "not_after_hold",
    ),
    (
        "Q24_holds_from_another_feed_no_position_or_a_colliding_id",
        8,
        "collision",
    ),
    (
        "Q24_holds_from_another_feed_no_position_or_a_colliding_id",
        9,
        "not_after_hold",
    ),
    (
        "Q25_hold_time_kept_across_restart_and_eviction",
        1,
        "not_after_hold",
    ),
    (
        "Q25_hold_time_kept_across_restart_and_eviction",
        3,
        "not_after_hold",
    ),
    (
        "Q26_hold_time_kept_across_reset_and_coverage_change",
        4,
        "not_after_hold",
    ),
    (
        "Q26_hold_time_kept_across_reset_and_coverage_change",
        6,
        "not_after_hold",
    ),
    ("Q27_no_release_after_a_revoke", 4, "after_revoke"),
    ("Q27_no_release_after_a_revoke", 5, "after_revoke"),
    (
        "Q32_removed_manager_original_in_a_replacement_feed",
        2,
        "removed_manager",
    ),
    (
        "Q33_snapshot_cover_at_the_floor_is_a_possible_replay",
        3,
        "possible_replay",
    ),
];

/// What a principal has in force as the vectors write it
/// (`ControlState::standing`): `held`, `interrupted` (sorted), and
/// `revoked`, `coverage` `{origin, feed_id}` when there are.
fn standing_json(standing: &Standing) -> Value {
    let mut v = serde_json::json!({"held": standing.held, "interrupted": standing.interrupted});
    if let Some(by) = &standing.revoked {
        v["revoked"] = by.as_str().into();
    }
    if let Some(c) = &standing.coverage {
        v["coverage"] = serde_json::json!({"origin": c.origin, "feed_id": c.feed_id});
    }
    v
}

/// A step's feed position.
fn feed_pos(step: &Value) -> Option<FeedPos> {
    step.get("pos").map(|pos| FeedPos {
        origin: s(pos, "origin").into(),
        feed_id: s(pos, "feed_id").into(),
        feed_seq: pos["feed_seq"].as_u64().unwrap(),
    })
}

/// The control-record vectors (`r9-vectors-host-work-control`). Every
/// verdict and every step's result is written out by hand here;
/// `host_work_control` compares them with the verifier and the state.
fn control_vectors(book: &Book) -> Value {
    use ControlAction as C;
    use ControlVerdict::{Pending, Refused, Valid};
    let mut g = ControlGen::new(book);
    let l: &[&str] = &[];
    let own_ = || Valid(SVC, Some(5));
    let mac = || Valid("member:dev-mac", None);
    let revoke = |interrupt_running| C::Revoke { interrupt_running };
    let interrupt = C::InterruptRunning;

    // ---- svc-discord's own key (Ed25519, E5), on station-dev's feed
    let body = g.svc(1, SVC, C::Cover, FEED_A, "station");
    g.push(
        "S1_cover",
        "station-dev covers svc-discord (signed with the integration's service key)",
        "svc-discord",
        &body,
        vec![(l, own_()), (E7_REMOVED, own_()), (SO7, own_())],
    );
    let body = g.svc(2, SVC, C::Hold, FEED_A, "owner");
    g.push(
        "S2_hold",
        "a pause",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(3, SVC, C::Release, FEED_A, "owner");
    g.push(
        "S3_release",
        "a resume",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(4, SVC, revoke(false), FEED_A, "owner");
    g.push(
        "S4_revoke",
        "the revocation; still valid after svc-discord's removal (E7): the principal's own key from the history signs every action",
        "svc-discord",
        &body,
        vec![(l, own_()), (E7_REMOVED, own_())],
    );
    let body = g.svc(5, SVC, revoke(true), FEED_A, "owner");
    g.push(
        "S5_revoke_interrupt",
        "a revoke that adds interrupt_running: true",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(6, SVC, interrupt, FEED_A, "owner");
    g.push(
        "S6_interrupt",
        "a later interrupt_running",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(7, SVC, C::Hold, FEED_A, "agora_build");
    g.push(
        "S7_hold_after_revoke",
        "a pause issued after the revoke",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(8, SVC, revoke(false), FEED_A, "future_reason");
    g.push(
        "S8_revoke_unknown_by",
        "about.by names a reason no host knows yet: display only, the record applies",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );

    // ---- another Station's feed, and station-dev's feed after a reset
    let mut body = g.svc(9, SVC, C::Cover, FEED_B, "station");
    body.issued_at = control_issued(1) - 60_000;
    g.push(
        "B1_cover_stale",
        "station-b's cover, issued a minute before S1_cover",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(10, SVC, C::Release, FEED_B, "owner");
    g.push(
        "B2_release",
        "station-b's release, read before its cover",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(11, SVC, C::Cover, FEED_B, "station");
    g.push(
        "B3_cover",
        "station-b's cover, newer than S1_cover: the integration moved",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(12, SVC, C::Hold, FEED_B, "owner");
    g.push(
        "B4_hold",
        "station-b's pause",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(13, SVC, C::Release, FEED_B, "owner");
    g.push(
        "B5_release",
        "station-b's resume",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(14, SVC, C::Cover, FEED_A2, "station");
    g.push(
        "A2_cover",
        "station-dev's reset snapshot: its cover signed anew (newer) on the new feed",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(15, SVC, C::Hold, FEED_A2, "owner");
    g.push(
        "A2_hold",
        "the snapshot's pause, signed anew after its cover",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(16, SVC, C::Release, FEED_A2, "owner");
    g.push(
        "A2_release",
        "a resume on the new feed",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );

    // ---- native managers (P-256): revoke and interrupt_running only
    let body = g.svc(20, "member:dev-mac", revoke(false), FEED_A, "owner");
    g.push(
        "M1_revoke",
        "a native manager's revoke of svc-discord (Astation)",
        "dev-mac",
        &body,
        vec![(l, mac()), (SO7, mac())],
    );
    let body = g.svc(21, "member:dev-mac", interrupt, FEED_A, "owner");
    g.push(
        "M2_interrupt",
        "a native manager's interrupt_running",
        "dev-mac",
        &body,
        vec![(l, mac()), (E7_REMOVED, mac())],
    );
    let mut body = g.svc(22, "member:dev-ipad", revoke(true), FEED_A, "owner");
    body.issued_at = 1_792_400_004_500;
    g.push(
        "M3_revoke_by_removed_manager",
        "signed by dev-ipad while it was a manager, before E6 removed it; the host receives it after E6: refused and kept as evidence",
        "dev-ipad",
        &body,
        vec![(l, Refused("removed_manager"))],
    );
    let mut body = g.svc(23, "member:dev-mac", revoke(true), FEED_A, "owner");
    body.issued_at = 1_792_400_004_500;
    g.push(
        "M4_revoke_resigned",
        "M3's stop signed again by dev-mac, a current manager: the same body, a new record_id",
        "dev-mac",
        &body,
        vec![(l, mac())],
    );
    let body = g.svc(24, "member:dev-newmac", revoke(false), FEED_A, "owner");
    g.push(
        "M5_revoke_by_pending_member",
        "signed by dev-newmac: not in L, then the subject of a recovery_add still waiting (R7), then a manager once A8 approves it",
        "dev-newmac",
        &body,
        vec![
            (l, Pending("signer_unknown")),
            (R7, Pending("signer_unknown")),
            (R7_A8, Valid("member:dev-newmac", None)),
        ],
    );
    let body = g.svc(25, "member:dev-mac", C::Hold, FEED_A, "owner");
    g.push(
        "M6_hold_by_manager",
        "a native manager never signs cover, hold or release",
        "dev-mac",
        &body,
        vec![(l, Refused("signer_not_allowed"))],
    );

    // ---- refused or pending by verification
    let mut body = g.svc(40, SVC, C::Cover, FEED_A, "station");
    body.account_id = "acct-other".into();
    g.push(
        "V1_wrong_account",
        "another account_id",
        "svc-discord",
        &body,
        vec![(l, Refused("wrong_account"))],
    );
    let body = g.svc(41, SVC, C::Cover, FEED_A, "station");
    let mut object = build_control(&book.provider, &book.signer("svc-discord"), &body).unwrap();
    let mut wire = object.to_json();
    let mut sig = b64u_decode(s(&wire, "sig")).unwrap();
    sig[0] ^= 1;
    wire["sig"] = b64u(&sig).into();
    object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
    g.push_object(
        "V2_bad_signature",
        "svc-discord's signature with its first byte flipped",
        "svc-discord",
        &object,
        Ok(vec![verdict_json(l, Refused("bad_signature"))]),
    );
    let mut body = g.svc(42, SVC, C::Release, FEED_A, "owner");
    body.principal_key = g.r9_svc("dev-mac");
    g.push(
        "V3_key_mismatch",
        "principal_key names dev-mac's key, not svc-discord's (r9_svc beside it is svc-discord's)",
        "svc-discord",
        &body,
        vec![(l, Refused("key_mismatch"))],
    );
    let mut body = g.svc(43, "member:dev-mac", revoke(false), FEED_A, "owner");
    body.principal = ControlPrincipal::service("dev-phone").unwrap();
    body.principal_key = g.r9_svc("dev-phone");
    g.push(
        "V4_not_a_service",
        "service:dev-phone names a native member",
        "dev-mac",
        &body,
        vec![(l, Refused("not_a_service"))],
    );
    let mut body = g.svc(44, "member:dev-mac", revoke(false), FEED_A, "owner");
    body.principal = ControlPrincipal::service("svc-new").unwrap();
    body.principal_key = Hash32::of(b"svc-new");
    g.push(
        "V5_principal_unknown",
        "service:svc-new isn't in the list yet (its principal_key names a key the list doesn't hold)",
        "dev-mac",
        &body,
        vec![(l, Pending("principal_unknown"))],
    );
    let mut body = g.svc(1, SVC, C::Cover, FEED_A, "owner");
    body.issued_at = control_issued(45);
    g.push(
        "V6_conflicting_id",
        "S1_cover's record_id with another body: valid by itself; a host that counted S1_cover refuses it and keeps it as evidence",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );

    // ---- refused by the record's parse (kept as evidence in a feed)
    let svc_base = || g.svc(51, SVC, C::Cover, FEED_A, "station").to_json();
    let mut v = g
        .svc(50, "member:dev-mac", interrupt.clone(), FEED_A, "owner")
        .to_json();
    v["principal"] = "host:host-a".into();
    let host_principal = v;
    let mut v = svc_base();
    v["record_id"] = control_rid(53).into();
    v.as_object_mut().unwrap().remove("origin");
    v.as_object_mut().unwrap().remove("feed_id");
    let no_feed = v;
    let mut v = svc_base();
    v["record_id"] = control_rid(54).into();
    v["note"] = "x".into();
    let extra = v;
    let mut v = svc_base();
    v["record_id"] = control_rid(55).into();
    v["about"]["by"] = "Owner".into();
    let by = v;
    let mut v = svc_base();
    v["record_id"] = control_rid(56).into();
    v["about"].as_object_mut().unwrap().remove("integration_id");
    let no_integration = v;
    let mut v = g.svc(57, SVC, C::Hold, FEED_A, "owner").to_json();
    v["interrupt_running"] = false.into();
    let hold_interrupt = v;
    for (label, note, signed_with, body, code) in [
        (
            "P1_host_principal",
            "a record about host:host-a: a control record is about a service",
            "dev-mac",
            host_principal,
            "malformed",
        ),
        (
            "P3_no_feed",
            "a record without origin and feed_id: every record names its feed",
            "svc-discord",
            no_feed,
            "malformed",
        ),
        (
            "P4_unknown_field",
            "a field the body doesn't have",
            "svc-discord",
            extra,
            "unknown_field",
        ),
        (
            "P5_by_not_a_label",
            "about.by outside [a-z_]",
            "svc-discord",
            by,
            "malformed",
        ),
        (
            "P6_no_integration_id",
            "a service's record without about.integration_id",
            "svc-discord",
            no_integration,
            "malformed",
        ),
        (
            "P7_hold_interrupt_running",
            "interrupt_running beside an action other than revoke",
            "svc-discord",
            hold_interrupt,
            "field_not_allowed",
        ),
    ] {
        g.push_refused(label, note, signed_with, body, code);
    }

    // ---- a stop always wins, record ids per principal, an issued_at tie
    let mut body = g.svc(60, SVC, C::Cover, FEED_A2, "station");
    body.issued_at = control_issued(1) - 1000;
    g.push(
        "A2_cover_not_newer",
        "station-dev's reset snapshot cover, signed with a clock behind S1_cover's: not newer, so the coverage stays on the old feed",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(61, SVC, C::Hold, FEED_A, "owner");
    g.push(
        "S9_hold",
        "a pause applied out of feed order (say it waited)",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(62, SVC, C::Release, FEED_A, "owner");
    g.push(
        "S10_release",
        "a resume at a position before the feed's last hold or release",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(63, SVC, C::Release, FEED_A, "owner");
    g.push(
        "S11_release",
        "a resume after the feed's last hold or release",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let tie = control_issued(66);
    let mut body = g.svc(64, SVC, C::Cover, FEED_A, "station");
    body.issued_at = tie;
    g.push(
        "T1_cover_tie_lower_id",
        "station-dev's cover issued at the same time as T2_cover_tie, with a lower record_id",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(65, SVC, C::Cover, FEED_B, "station");
    body.issued_at = tie;
    g.push(
        "T2_cover_tie",
        "station-b's cover",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(66, SVC, C::Cover, FEED_A, "station");
    g.push(
        "T3_cover_tie_higher_id",
        "station-dev's cover issued at the same time as T2_cover_tie, with a higher record_id: newer",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(67, SVC, C::Cover, FEED_B, "station");
    body.record_id = control_rid(113);
    g.push(
        "X1_cover_under_so2_id",
        "svc-discord's own cover under the record_id of SO2_revoke (svc-other's): a record of another principal never blocks it",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(68, SVC, C::Hold, FEED_A, "owner");
    body.record_id = control_rid(3);
    g.push(
        "X2_hold_under_s3_id",
        "a pause under S3_release's record_id: a stop, it applies, and the reused id is evidence",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(69, SVC, C::Release, FEED_A, "owner");
    body.record_id = control_rid(2);
    g.push(
        "X3_release_under_s2_id",
        "a resume under S2_hold's record_id: refused, and the reused id is evidence",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(70, SVC, revoke(true), FEED_A, "owner");
    body.record_id = control_rid(1);
    g.push(
        "X4_revoke_under_s1_id",
        "a revoke with interrupt_running under S1_cover's record_id: a stop, it applies, and the reused id is evidence",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );

    // ---- records issued after the evicted floor (decision 19, ruling T4a)
    for (n, label, action, note) in [
        (
            80,
            "F1_hold",
            C::Hold,
            "a pause issued after every record the bound evicted: it applies",
        ),
        (
            81,
            "F2_hold",
            C::Hold,
            "another pause issued after them, while one is in force: a duplicate",
        ),
        (
            82,
            "F3_release",
            C::Release,
            "a resume issued after them: it applies",
        ),
    ] {
        let body = g.svc(n, SVC, action, FEED_A, "owner");
        g.push(label, note, "svc-discord", &body, vec![(l, own_())]);
    }

    // ---- releases by the time they were signed (O1, Astation's review of
    // PR 2): a release lifts only holds issued before it
    for (n, label, feed, issued_at, note) in [
        (
            90,
            "W1_release_withheld",
            FEED_A,
            control_issued(61) - 500,
            "a resume issued half a second before S9_hold: a carrier that withheld it serves it after that hold",
        ),
        (
            91,
            "W2_release_refused_before",
            FEED_A,
            control_issued(61) - 250,
            "a resume issued a quarter second before S9_hold, refused once (out of feed order) and served again after it",
        ),
        (
            92,
            "W3_release_newer",
            FEED_A,
            control_issued(92),
            "a resume issued after every hold of the file: it lifts them",
        ),
        (
            93,
            "W4_release_tie",
            FEED_A,
            control_issued(2),
            "a resume issued in the same millisecond as S2_hold",
        ),
        (
            94,
            "W5_release_after_tie",
            FEED_A,
            control_issued(2) + 1,
            "a resume issued one millisecond after S2_hold",
        ),
        (
            95,
            "W6_release_before_b4",
            FEED_A,
            control_issued(12) - 500,
            "a resume issued half a second before B4_hold",
        ),
        (
            96,
            "W7_release_before_x2",
            FEED_A,
            control_issued(68) - 500,
            "a resume issued half a second before X2_hold_under_s3_id",
        ),
        (
            97,
            "W8_b_release_newer",
            FEED_B,
            control_issued(97),
            "station-b's resume issued after every hold of the file",
        ),
    ] {
        let mut body = g.svc(n, SVC, C::Release, feed, "owner");
        body.issued_at = issued_at;
        g.push(label, note, "svc-discord", &body, vec![(l, own_())]);
    }

    // ---- a replacement feed after a Station's rollback (Astation #114,
    // item 2): a current manager's stop is carried as it is, naming the
    // old feed; a removed manager's is signed again
    let body = g.svc(100, "member:dev-mac", revoke(true), FEED_A, "owner");
    g.push(
        "M7_revoke_interrupt",
        "a current manager's revoke with interrupt_running, naming station-dev's feed before its reset (A): carried unchanged into the replacement feed A2",
        "dev-mac",
        &body,
        vec![(l, mac())],
    );
    let mut body = g.svc(101, "member:dev-mac", revoke(true), FEED_A2, "owner");
    body.issued_at = 1_792_400_004_500;
    g.push(
        "M8_revoke_resigned_a2",
        "M3's stop signed again by dev-mac, a current manager, for the replacement feed: the same body but its feed, a new record_id",
        "dev-mac",
        &body,
        vec![(l, mac())],
    );
    let body = g.svc(102, "member:dev-mac", revoke(false), FEED_B, "owner");
    g.push(
        "M9_revoke_other_station",
        "a current manager's revoke naming station-b's feed: a stop every host applies, but no record of station-dev's",
        "dev-mac",
        &body,
        vec![(l, mac())],
    );
    let mut body = g.svc(103, SVC, C::Cover, FEED_A2, "station");
    body.issued_at = control_issued(3);
    g.push(
        "A2_cover_at_floor",
        "station-dev's snapshot cover issued at S3_release's time: at the evicted floor of a host that evicted S3_release",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(104, SVC, revoke(false), FEED_A, "owner");
    g.push(
        "S12_revoke_signed_anew_for_the_old_feed",
        "svc-discord's own revoke signed anew (a new record_id), but naming the old feed A",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(105, SVC, revoke(false), FEED_A2, "owner");
    body.issued_at = control_issued(13);
    g.push(
        "A2_revoke_at_mark",
        "svc-discord's own revoke signed anew for the replacement feed A2, issued at the snapshot vectors' mark for svc-discord (control_issued(13))",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let mut body = g.svc(106, SVC, revoke(false), FEED_A, "owner");
    body.record_id = control_rid(4);
    g.push(
        "S13_revoke_under_s4_id",
        "svc-discord's own revoke under S4_revoke's record_id with another body (issued later): not S4 carried as it is",
        "svc-discord",
        &body,
        vec![(l, own_())],
    );
    let body = g.svc(107, SVC, revoke(false), FEED_A, "owner");
    let mut object = build_control(&book.provider, &book.signer("svc-discord"), &body).unwrap();
    let mut wire = object.to_json();
    let mut sig = b64u_decode(s(&wire, "sig")).unwrap();
    sig[0] ^= 1;
    wire["sig"] = b64u(&sig).into();
    object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
    g.push_object(
        "V7_revoke_bad_signature",
        "a revoke of svc-discord whose signature doesn't verify (its first byte flipped): a forgery, never a stop to sign again",
        "svc-discord",
        &object,
        Ok(vec![verdict_json(l, Refused("bad_signature"))]),
    );
    let mut body = g.svc(108, SVC, revoke(false), FEED_A, "owner");
    body.account_id = "acct-other".into();
    g.push(
        "V8_revoke_wrong_account",
        "a revoke under another account_id",
        "svc-discord",
        &body,
        vec![(l, Refused("wrong_account"))],
    );
    let mut body = g.svc(109, "member:dev-ipad", interrupt, FEED_A, "owner");
    body.issued_at = 1_792_400_004_500;
    g.push(
        "M10_interrupt_by_removed_manager",
        "an interrupt_running of svc-discord signed by dev-ipad while it was a manager, before E6 removed it: refused removed_manager",
        "dev-ipad",
        &body,
        vec![(l, Refused("removed_manager"))],
    );
    let body = g.svc(110, "member:dev-mac", interrupt, FEED_A2, "owner");
    g.push(
        "M11_interrupt_resigned_a2",
        "M10's interrupt signed again by dev-mac, a current manager, for the replacement feed A2",
        "dev-mac",
        &body,
        vec![(l, mac())],
    );
    let mut body = g.svc(111, "member:dev-mac", revoke(false), FEED_A2, "owner");
    body.principal_key = g.r9_svc("dev-evil");
    g.push(
        "M12_revoke_another_key",
        "dev-mac's revoke of svc-discord naming another key (dev-evil's r9_svc): a principal has one key in the device list's history, so a stop of another key never verifies (key_mismatch)",
        "dev-mac",
        &body,
        vec![(l, Refused("key_mismatch"))],
    );
    // ---- svc-other, a second service (enrolled by SO7_add_svc_other)
    let other_own = || Valid(SVC_OTHER, Some(7));
    let body = g.svc_other(112, C::Cover, FEED_A);
    g.push(
        "SO1_cover",
        "station-dev covers svc-other (signed with its own service key) on the old feed",
        "svc-other",
        &body,
        vec![(l, Pending("principal_unknown")), (SO7, other_own())],
    );
    let body = g.svc_other(113, revoke(false), FEED_A);
    g.push(
        "SO2_revoke",
        "svc-other's own revoke on the old feed (retained, carried unchanged)",
        "svc-other",
        &body,
        vec![(l, Pending("principal_unknown")), (SO7, other_own())],
    );
    let body = g.svc_other(114, C::Cover, FEED_A2);
    g.push(
        "SO3_cover_a2",
        "svc-other's cover signed anew for the replacement feed A2, above its mark",
        "svc-other",
        &body,
        vec![(SO7, other_own())],
    );

    // ---- sequences: one host's control state, step by step
    let a = |n| Some((FEED_A, n));
    let b = |n| Some((FEED_B, n));
    let a2 = |n| Some((FEED_A2, n));
    let none: Vec<Value> = Vec::new();
    let step = |record, pos, expect| control_step(record, &[], pos, expect);
    let sequences = vec![
        g.sequence(
            "Q1_service_on_one_feed",
            "cover, hold, release, then the revocation from the Station and from a native manager, its interrupt added later, and a pause after it",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S2_hold", a(2), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("S3_release", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("S4_revoke", a(4), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false)),
                step("M1_revoke", a(5), applied("duplicate", &[("revocation", "duplicate")], none.clone(), false)),
                step(
                    "S5_revoke_interrupt",
                    a(6),
                    applied(
                        "applied",
                        &[("revocation", "duplicate"), ("interrupt", "applied")],
                        vec![act_interrupt(SVC, &control_rid(4))],
                        false,
                    ),
                ),
                step("M2_interrupt", a(7), applied("duplicate", &[("interrupt", "duplicate")], none.clone(), false)),
                step("S6_interrupt", a(8), applied("duplicate", &[("interrupt", "duplicate")], none.clone(), false)),
                step("S7_hold_after_revoke", a(9), applied("refused", &[("hold", "refused")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q2_removed_manager_then_resigned",
            "a stop signed by a manager removed before the host received it is refused (evidence); its re-signed copy applies",
            vec![
                step(
                    "M3_revoke_by_removed_manager",
                    a(1),
                    applied("refused", &[("revocation", "refused"), ("interrupt", "refused")], none.clone(), true),
                ),
                step(
                    "M4_revoke_resigned",
                    a(2),
                    applied(
                        "applied",
                        &[("revocation", "applied"), ("interrupt", "applied")],
                        vec![act("revoke", SVC), act_interrupt(SVC, &control_rid(23))],
                        false,
                    ),
                ),
                step(
                    "M3_revoke_by_removed_manager",
                    a(1),
                    applied("refused", &[("revocation", "refused"), ("interrupt", "refused")], none.clone(), true),
                ),
            ],
        ),
        g.sequence(
            "Q3_pending_signer",
            "a record whose native signer the list doesn't hold yet waits, and applies once its recovery took effect",
            vec![
                control_step("M5_revoke_by_pending_member", &[], a(1), applied("pending", &[("revocation", "pending")], none.clone(), false)),
                control_step("M5_revoke_by_pending_member", R7, a(1), applied("pending", &[("revocation", "pending")], none.clone(), false)),
                control_step(
                    "M5_revoke_by_pending_member",
                    R7_A8,
                    a(1),
                    applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false),
                ),
            ],
        ),
        g.sequence(
            "Q4_cover_from_another_station",
            "covers are ordered by (issued_at, record_id): a stale cover from another Station neither takes coverage nor releases; a newer one takes coverage and the hold persists until the new feed releases",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("B1_cover_stale", b(1), applied("refused", &[("cover", "refused")], none.clone(), false)),
                step("B2_release", b(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("B3_cover", b(3), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false)),
                step("B4_hold", b(4), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("S3_release", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("B5_release", b(5), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q5_feed_reset",
            "a reset's newer cover (a duplicate) moves the ordering to the new feed; the old feed's release no longer applies",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("A2_cover", a2(1), applied("duplicate", &[("cover", "duplicate")], vec![act_cover(FEED_A2)], false)),
                step("A2_hold", a2(2), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("S3_release", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("A2_release", a2(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q6_feed_reset_on_a_new_host",
            "a host that never saw the old feed applies the snapshot: no stop is lost; the old feed's older cover is a duplicate that moves nothing back",
            vec![
                step("A2_cover", a2(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A2)], false)),
                step("A2_hold", a2(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S1_cover", a(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                step("S3_release", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q8_refused_and_kept_as_evidence",
            "verification refusals and a reused record_id are evidence; a pending record is not",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("V6_conflicting_id", a(2), applied("refused", &[("cover", "refused")], none.clone(), true)),
                step("V2_bad_signature", a(3), applied("refused", &[("cover", "refused")], none.clone(), true)),
                step("V1_wrong_account", a(4), applied("refused", &[("cover", "refused")], none.clone(), true)),
                step("V3_key_mismatch", a(5), applied("refused", &[("release", "refused")], none.clone(), true)),
                step("M6_hold_by_manager", a(6), applied("refused", &[("hold", "refused")], none.clone(), true)),
                step("V4_not_a_service", a(7), applied("refused", &[("revocation", "refused")], none.clone(), true)),
                step("V5_principal_unknown", a(8), applied("pending", &[("revocation", "pending")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q9_unknown_by_applies",
            "an about.by no host knows applies: about decides nothing",
            vec![step("S8_revoke_unknown_by", a(1), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false))],
        ),
        g.sequence(
            "Q10_hold_from_a_station_that_lost_the_takeover",
            "a stop always wins: the hold of a Station whose cover wasn't newer applies; its release is refused; the covering feed's release issued before that hold leaves it (amended for O1), the covering feed's release issued after it lifts it, and the hold replayed is a duplicate",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("B1_cover_stale", b(1), applied("refused", &[("cover", "refused")], none.clone(), false)),
                step("B4_hold", b(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("B5_release", b(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S3_release", a(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("B4_hold", b(2), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q11_reset_cover_not_newer",
            "a reset whose snapshot cover isn't newer leaves the coverage on the old feed: the new feed's hold applies, its release is refused, the old feed's release issued before that hold leaves it (amended for O1), and the old feed's release issued after it lifts it",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("A2_cover_not_newer", a2(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                step("A2_hold", a2(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("A2_release", a2(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S3_release", a(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q12_service_interrupt_waits",
            "a service's interrupt_running waits for the service's revocation on this host, then applies once",
            vec![
                step("S6_interrupt", a(1), applied("pending", &[("interrupt", "pending")], none.clone(), false)),
                step("S4_revoke", a(2), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false)),
                step(
                    "S6_interrupt",
                    a(1),
                    applied("applied", &[("interrupt", "applied")], vec![act_interrupt(SVC, &control_rid(4))], false),
                ),
                step("S6_interrupt", a(1), applied("duplicate", &[("interrupt", "duplicate")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q13_out_of_order_in_one_feed",
            "within the covering feed a hold applied out of feed order still applies; a release must come after the feed's last hold or release",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S3_release", a(5), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("S9_hold", a(3), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S10_release", a(4), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S11_release", a(6), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q14_hold_with_no_coverage",
            "a hold applies with no coverage at all; a release needs the covering feed, after its cover",
            vec![
                step("B4_hold", b(1), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("B2_release", b(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("B3_cover", b(3), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false)),
                step("B5_release", b(4), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q15_old_cover_replayed_after_a_move",
            "the old Station's cover replayed after the coverage moved is a duplicate that moves nothing back: the old feed's hold still applies, its release doesn't",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("B3_cover", b(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false)),
                step("S1_cover", a(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S3_release", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("B5_release", b(2), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q16_issued_at_tie",
            "covers issued at the same time are ordered by record_id: the lower one doesn't take coverage, the higher one does",
            vec![
                step("T2_cover_tie", b(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false)),
                step("T1_cover_tie_lower_id", a(1), applied("refused", &[("cover", "refused")], none.clone(), false)),
                step("T3_cover_tie_higher_id", a(2), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
            ],
        ),
        g.sequence(
            "Q17_record_ids_per_principal",
            "a record of one principal under another principal's record_id blocks nothing: idempotency is by principal and record_id",
            vec![
                control_step(
                    "X1_cover_under_so2_id",
                    SO7,
                    b(1),
                    applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false),
                ),
                control_step(
                    "SO2_revoke",
                    SO7,
                    a(1),
                    applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC_OTHER)], false),
                ),
                control_step("X1_cover_under_so2_id", SO7, b(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                control_step("SO2_revoke", SO7, a(1), applied("duplicate", &[("revocation", "duplicate")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q18_colliding_record_ids",
            "another body under a record_id the same principal's record counted with is evidence, and the first body keeps the id: a stop (hold, revoke) still applies, a release or cover is refused",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S3_release", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("X2_hold_under_s3_id", a(4), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], true)),
                step("X3_release_under_s2_id", a(5), applied("refused", &[("release", "refused")], none.clone(), true)),
                step("V6_conflicting_id", a(6), applied("refused", &[("cover", "refused")], none.clone(), true)),
                step(
                    "X4_revoke_under_s1_id",
                    a(7),
                    applied(
                        "applied",
                        &[("revocation", "applied"), ("interrupt", "applied")],
                        vec![act("revoke", SVC), act_interrupt(SVC, &control_rid(1))],
                        true,
                    ),
                ),
                step(
                    "X4_revoke_under_s1_id",
                    a(7),
                    applied("duplicate", &[("revocation", "duplicate"), ("interrupt", "duplicate")], none.clone(), true),
                ),
                step("S1_cover", a(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
            ],
        ),
        g.sequence_on(
            "Q19_evicted_records_replayed_are_refused",
            "a principal keeps at most 256 counted record ids, oldest first, never evicting the coverage's cover, and its evicted floor is the newest issued_at evicted (decision 19, rulings T4a and T4d, agreed with Astation on 2026-11-13, #120 comment 6848326392): from svc-discord covered, held, released and full (S1_cover, S2_hold, S3_release, then 253 copies of S3_release), F1_hold holds and evicts S2_hold, F2_hold evicts S3_release; S3_release re-served at a fresh position of the covering feed is a possible replay, refused and kept as evidence, so the hold stays (feed_seq isn't signed: a carrier that controls positions could otherwise lift it); F3_release, issued after the floor, lifts it; S2_hold replayed holds again, since the floor guards only covers and releases (a stop always wins, and a hold grants nothing); B1_cover_stale, issued before the floor, is refused as a possible replay",
            Some((
                &g.filled(
                    &[("S1_cover", a(1)), ("S2_hold", a(2)), ("S3_release", a(3))],
                    "S3_release",
                    "svc-discord",
                    253,
                ),
                "S3_release",
            )),
            vec![
                step("F1_hold", a(4), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("F2_hold", a(5), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("S3_release", a(6), applied("refused", &[("release", "refused")], none.clone(), true)),
                step("F3_release", a(7), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("S2_hold", a(8), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("B1_cover_stale", b(1), applied("refused", &[("cover", "refused")], none.clone(), true)),
            ],
        ),
        g.sequence_on(
            "Q20_evicted_revoke_still_duplicate",
            "the record that revoked a principal is never evicted; another revoke evicted and replayed is verified again and is still a duplicate, since no evicted floor applies to a revoke or an interrupt (a replay of one is a duplicate, a new one a stop): from svc-discord revoked and full (S4_revoke, M1_revoke, then 254 copies of S4_revoke), S5_revoke_interrupt adds the interrupt and evicts M1_revoke, which comes back a duplicate, as S4_revoke (pinned) and a later interrupt do; a hold issued before the floor is ignored by rule 7 (refused, no evidence), not taken for a replay",
            Some((
                &g.filled(&[("S4_revoke", a(4)), ("M1_revoke", a(5))], "S4_revoke", "svc-discord", 254),
                "S4_revoke",
            )),
            vec![
                step(
                    "S5_revoke_interrupt",
                    a(6),
                    applied(
                        "applied",
                        &[("revocation", "duplicate"), ("interrupt", "applied")],
                        vec![act_interrupt(SVC, &control_rid(4))],
                        false,
                    ),
                ),
                step("M1_revoke", a(7), applied("duplicate", &[("revocation", "duplicate")], none.clone(), false)),
                step("S4_revoke", a(4), applied("duplicate", &[("revocation", "duplicate")], none.clone(), false)),
                step("M2_interrupt", a(8), applied("duplicate", &[("interrupt", "duplicate")], none.clone(), false)),
                step("S7_hold_after_revoke", a(9), applied("refused", &[("hold", "refused")], none.clone(), false)),
            ],
        ),
        // O1 (Astation's review of PR 2, #120 comment 6848326392): a
        // release lifts only holds issued before it.
        g.sequence(
            "Q21_release_issued_before_a_newer_hold",
            "a release lifts a hold only when issued strictly after every hold verified for the principal (O1): a release a carrier withheld, and one refused before (out of feed order), each served in feed order after a newer hold, are refused and leave the hold; neither takes a position in the feed's order; a release issued after the hold lifts it",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("W2_release_refused_before", a(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S3_release", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("S9_hold", a(4), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("W1_release_withheld", a(5), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W2_release_refused_before", a(6), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(7), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q22_release_at_the_holds_time",
            "the tie rule is conservative: a release issued in the same millisecond as the hold leaves it; one issued a millisecond later lifts it",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("W4_release_tie", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W5_release_after_tie", a(4), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q23_newer_hold_while_held",
            "a newer hold while held is a duplicate, yet its time is kept: a release issued after the hold in force but before the newer one leaves the principal held",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S9_hold", a(3), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("S3_release", a(4), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(5), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q24_holds_from_another_feed_no_position_or_a_colliding_id",
            "every verified hold's time counts, wherever it was read: station-b's hold (a feed that doesn't cover), a hold read at no position and a hold under a counted record id (evidence, applied as a stop); a release of the covering feed issued before each is refused, one issued after them all lifts the hold",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S3_release", a(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
                step("B4_hold", b(1), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("W6_release_before_b4", a(4), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S9_hold", None, applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("W1_release_withheld", a(4), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("X2_hold_under_s3_id", a(5), applied("duplicate", &[("hold", "duplicate")], none.clone(), true)),
                step("W7_release_before_x2", a(6), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(6), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence_on(
            "Q25_hold_time_kept_across_restart_and_eviction",
            "the hold's time is part of the stored state (hold_issued_at) and no restart or eviction erases it: from svc-discord covered, held and full (S1_cover, S2_hold, then 254 copies of S9_hold), read as a host reads its stored state, S3_release is refused (issued before the copies' hold); F1_hold evicts S2_hold, so the evicted floor is S2_hold's time, below W1_release_withheld's: the floor can't stop that release, the hold's time does; W3_release_newer lifts the hold",
            Some((
                &g.filled(&[("S1_cover", a(1)), ("S2_hold", a(2))], "S9_hold", "svc-discord", 254),
                "S9_hold",
            )),
            vec![
                step("S3_release", a(3), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("F1_hold", a(4), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("W1_release_withheld", a(5), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W3_release_newer", a(5), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q26_hold_time_kept_across_reset_and_coverage_change",
            "no reset or coverage change erases the hold's time: after a reset (A2_cover moves the order to the new feed) the new feed's release issued before the hold is refused; after another Station takes the coverage over, its release issued before the hold is refused too; its release issued after the hold lifts it",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S9_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("A2_cover", a2(1), applied("duplicate", &[("cover", "duplicate")], vec![act_cover(FEED_A2)], false)),
                step("A2_release", a2(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("T2_cover_tie", b(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_B)], false)),
                step("B5_release", b(2), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("W8_b_release_newer", b(3), applied("applied", &[("release", "applied")], vec![act("release", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q27_no_release_after_a_revoke",
            "a revoke stays final: no release, however new, lifts the hold, and the hold stays in force",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("S2_hold", a(2), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("S4_revoke", a(3), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false)),
                step("W3_release_newer", a(4), applied("refused", &[("release", "refused")], none.clone(), false)),
                step("S3_release", a(5), applied("refused", &[("release", "refused")], none.clone(), false)),
            ],
        ),
        // A replacement feed after a Station's rollback (Astation #114,
        // item 2, agreed 2026-11-22): a current manager's original stop is
        // carried as it is, naming the old feed.
        g.sequence(
            "Q28_old_feed_native_revoke_in_a_replacement_feed",
            "a host that applied M1_revoke from station-dev's feed A reads the replacement feed A2: its snapshot cover, then M1_revoke carried unchanged (it names A, read at a position of A2): a duplicate",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step("M1_revoke", a(2), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false)),
                step("A2_cover", a2(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                step("M1_revoke", a2(2), applied("duplicate", &[("revocation", "duplicate")], none.clone(), false)),
            ],
        ),
        g.sequence(
            "Q29_old_feed_native_revoke_on_a_new_host",
            "a host that never read feed A reads the replacement feed A2: M1_revoke, which names A, applies",
            vec![
                step("A2_cover", a2(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A2)], false)),
                step("M1_revoke", a2(2), applied("applied", &[("revocation", "applied")], vec![act("revoke", SVC)], false)),
            ],
        ),
        g.sequence(
            "Q30_old_feed_native_revoke_interrupt_in_a_replacement_feed",
            "a host that applied M7_revoke_interrupt from feed A reads the replacement feed A2, where it is carried unchanged: a duplicate for each effect",
            vec![
                step("S1_cover", a(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A)], false)),
                step(
                    "M7_revoke_interrupt",
                    a(2),
                    applied(
                        "applied",
                        &[("revocation", "applied"), ("interrupt", "applied")],
                        vec![act("revoke", SVC), act_interrupt(SVC, &control_rid(100))],
                        false,
                    ),
                ),
                step("A2_cover", a2(1), applied("duplicate", &[("cover", "duplicate")], none.clone(), false)),
                step(
                    "M7_revoke_interrupt",
                    a2(2),
                    applied("duplicate", &[("revocation", "duplicate"), ("interrupt", "duplicate")], none.clone(), false),
                ),
            ],
        ),
        g.sequence(
            "Q31_old_feed_native_revoke_interrupt_on_a_new_host",
            "a host that never read feed A reads the replacement feed A2: M7_revoke_interrupt, which names A, applies each effect",
            vec![
                step("A2_cover", a2(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A2)], false)),
                step(
                    "M7_revoke_interrupt",
                    a2(2),
                    applied(
                        "applied",
                        &[("revocation", "applied"), ("interrupt", "applied")],
                        vec![act("revoke", SVC), act_interrupt(SVC, &control_rid(100))],
                        false,
                    ),
                ),
            ],
        ),
        g.sequence(
            "Q32_removed_manager_original_in_a_replacement_feed",
            "a removed manager's original carried into the replacement feed is refused (removed_manager, evidence); a current manager's copy signed again for it, a new record_id, applies",
            vec![
                step("A2_cover", a2(1), applied("applied", &[("cover", "applied")], vec![act_cover(FEED_A2)], false)),
                step(
                    "M3_revoke_by_removed_manager",
                    a2(2),
                    applied("refused", &[("revocation", "refused"), ("interrupt", "refused")], none.clone(), true),
                ),
                step(
                    "M8_revoke_resigned_a2",
                    a2(3),
                    applied(
                        "applied",
                        &[("revocation", "applied"), ("interrupt", "applied")],
                        vec![act("revoke", SVC), act_interrupt(SVC, &control_rid(101))],
                        false,
                    ),
                ),
            ],
        ),
        g.sequence_on(
            "Q33_snapshot_cover_at_the_floor_is_a_possible_replay",
            "a replacement feed's cover issued no later than a host's evicted floor is refused as a possible replay and kept as evidence, and the coverage stays on the old feed: from svc-discord covered, held, released and full (as Q19), F1_hold holds and evicts S2_hold, F2_hold evicts S3_release, so the floor is S3_release's time, which A2_cover_at_floor was issued at",
            Some((
                &g.filled(
                    &[("S1_cover", a(1)), ("S2_hold", a(2)), ("S3_release", a(3))],
                    "S3_release",
                    "svc-discord",
                    253,
                ),
                "S3_release",
            )),
            vec![
                step("F1_hold", a(4), applied("applied", &[("hold", "applied")], vec![act("hold", SVC)], false)),
                step("F2_hold", a(5), applied("duplicate", &[("hold", "duplicate")], none.clone(), false)),
                step("A2_cover_at_floor", a2(1), applied("refused", &[("cover", "refused")], none.clone(), true)),
            ],
        ),
    ];

    // ---- the snapshot checker (Astation #114, items 2 and 6): station-dev's
    // replacement feed A2, checked against what the restored Station
    // retained of feed A; svc-discord's mark is the last time the old
    // deployment signed for it, as the Station knows it (U_p)
    let mark = control_issued(13);
    let svc_mark: &[(&str, u64)] = &[(SVC, mark)];
    let covered: &[&str] = &[SVC];
    let consistent = || serde_json::json!({"consistent": true});
    let case = |label: &'static str,
                note: &'static str,
                retained: &'static [&'static str],
                snapshot: &'static [&'static str],
                expect: Value| SnapshotCase {
        label,
        note,
        chain: l,
        retained,
        snapshot,
        marks: svc_mark,
        covered,
        provisioned: &[],
        expect,
    };
    let snapshots = vec![
        g.snapshot_case(case(
            "N1_retained_native_revoke",
            "a current manager's original revoke carried unchanged: it names the old feed A, which a native-signed stop may (#114 item 2)",
            &["S1_cover", "M1_revoke"],
            &["A2_cover", "M1_revoke"],
            consistent(),
        )),
        g.snapshot_case(case(
            "N2_retained_native_revoke_interrupt",
            "the same with interrupt_running: the revocation and its interrupt kept",
            &["S1_cover", "M7_revoke_interrupt"],
            &["A2_cover", "M7_revoke_interrupt"],
            consistent(),
        )),
        g.snapshot_case(case(
            "N3_removed_manager_signed_again",
            "a removed manager's retained original, not valid at the head, signed again by a current manager for A2: the copy puts each of its effects in force",
            &["S1_cover", "M3_revoke_by_removed_manager"],
            &["A2_cover", "M8_revoke_resigned_a2"],
            consistent(),
        )),
        g.snapshot_case(case(
            "N4_holds_not_compared",
            "a hold retained but not in the snapshot: holds and releases aren't compared, the Portal's current state decides them",
            &["S1_cover", "S2_hold"],
            &["A2_cover"],
            consistent(),
        )),
        g.snapshot_case(case(
            "N6_interrupt_before_its_revoke",
            "the snapshot's interrupt_running read before its revoke waits, and applies once the revoke has, as a host applies its pending records again after a revocation: nothing retained is lost",
            &["S1_cover", "M1_revoke", "M2_interrupt"],
            &["A2_cover", "M2_interrupt", "M1_revoke"],
            consistent(),
        )),
        g.snapshot_case(case(
            "I1_invalid_record",
            "a removed manager's original carried as it is isn't valid at the head",
            &["S1_cover", "M3_revoke_by_removed_manager"],
            &["A2_cover", "M3_revoke_by_removed_manager"],
            g.inconsistent(1, "invalid_record", Some("M3_revoke_by_removed_manager"), SVC, &[("reason", "removed_manager".into())]),
        )),
        g.snapshot_case(case(
            "I2_wrong_origin",
            "a current manager's revoke naming another Station's feed: no record of station-dev's snapshot",
            &["S1_cover"],
            &["A2_cover", "M9_revoke_other_station"],
            g.inconsistent(1, "wrong_origin", Some("M9_revoke_other_station"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I3_new_revoke_naming_the_old_feed",
            "the Station's own revoke signed anew (a new record_id), naming the old feed: a record newly signed with the service's key names the candidate feed",
            &["S1_cover", "S4_revoke"],
            &["A2_cover", "S12_revoke_signed_anew_for_the_old_feed"],
            g.inconsistent(1, "not_candidate_feed", Some("S12_revoke_signed_anew_for_the_old_feed"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I4_cover_not_first",
            "the hold before the cover",
            &["S1_cover", "S2_hold"],
            &["A2_hold", "A2_cover"],
            g.inconsistent(0, "cover_not_first", Some("A2_hold"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I5_covered_without_a_cover",
            "a principal the snapshot covers, with no cover in it (found once the whole snapshot is read: index is its length)",
            &["S1_cover"],
            &[],
            g.inconsistent(0, "cover_not_first", None, SVC, &[]),
        )),
        g.snapshot_case(SnapshotCase {
            marks: &[(SVC, control_issued(14))],
            ..case(
                "I6_not_above_mark",
                "the snapshot's cover issued at the principal's mark, not after it",
                &["S1_cover"],
                &["A2_cover"],
                g.inconsistent(0, "not_above_mark", Some("A2_cover"), SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            marks: &[],
            ..case(
                "I7_no_mark",
                "a record the service's key signs for a principal with no mark given: no time is known to be after the old deployment's",
                &["S1_cover"],
                &["A2_cover"],
                g.inconsistent(0, "not_above_mark", Some("A2_cover"), SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "I8_uncovered_cover",
                "a cover for a principal outside the covered set",
                &["S1_cover"],
                &["A2_cover"],
                g.inconsistent(0, "uncovered_cover", Some("A2_cover"), SVC, &[]),
            )
        }),
        g.snapshot_case(case(
            "I9_revocation_lost",
            "a revocation in force from the retained records, in force nowhere after the snapshot alone (a host that never read the old feed); record_id names the retained revoke",
            &["S1_cover", "M7_revoke_interrupt"],
            &["A2_cover"],
            g.inconsistent(1, "stop_lost", Some("M7_revoke_interrupt"), SVC, &[("effect", "revocation".into())]),
        )),
        g.snapshot_case(case(
            "I10_interrupt_lost",
            "the revocation kept by another revoke, its interrupt lost",
            &["S1_cover", "M7_revoke_interrupt"],
            &["A2_cover", "M1_revoke"],
            g.inconsistent(2, "stop_lost", Some("M7_revoke_interrupt"), SVC, &[("effect", "interrupt".into())]),
        )),
        // A retained stop carried unchanged (its signed object, body and
        // sig, a retained record's) needs neither the candidate feed nor the
        // mark, whoever signed it; a cover, hold or release is always signed
        // anew (Atem's reading of §11.1 "Resets").
        g.snapshot_case(case(
            "N7_station_stops_carried_unchanged",
            "the Station's own revoke, and its revoke with interrupt_running, carried unchanged from the old feed and issued below the mark: retained stops carried as they are need neither the candidate feed nor the mark",
            &["S1_cover", "S4_revoke", "S5_revoke_interrupt"],
            &["A2_cover", "S4_revoke", "S5_revoke_interrupt"],
            consistent(),
        )),
        g.snapshot_case(case(
            "I12_new_revoke_at_the_mark",
            "the Station's own revoke signed anew for the candidate feed, issued at the mark: a newly signed record of the service's key is issued after it",
            &["S1_cover", "S4_revoke"],
            &["A2_cover", "A2_revoke_at_mark"],
            g.inconsistent(1, "not_above_mark", Some("A2_revoke_at_mark"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I13_cover_carried_unchanged",
            "a retained cover carried as it is: a cover is always signed anew",
            &["S1_cover"],
            &["S1_cover"],
            g.inconsistent(0, "not_signed_anew", Some("S1_cover"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I14_hold_carried_unchanged",
            "a retained hold carried as it is: a hold or release is always signed anew",
            &["S1_cover", "S2_hold"],
            &["A2_cover", "S2_hold"],
            g.inconsistent(1, "not_signed_anew", Some("S2_hold"), SVC, &[]),
        )),
        // Every retained stop's effects; a retained record that doesn't verify
        // (but a removed manager's stop) is invalid_retained.
        g.snapshot_case(case(
            "I15_removed_manager_stop_dropped",
            "a removed manager's retained revoke, dropped: it isn't valid at the head, so a current manager signs it again (I.5.4); its revocation in force nowhere after the snapshot",
            &["S1_cover", "M3_revoke_by_removed_manager"],
            &["A2_cover"],
            g.inconsistent(1, "stop_not_resigned", Some("M3_revoke_by_removed_manager"), SVC, &[("reason", "removed_manager".into()), ("effect", "revocation".into())]),
        )),
        g.snapshot_case(case(
            "I16_pending_retained_stop",
            "a retained revoke whose signer the list doesn't hold at the head (pending, signer_unknown): the retained input doesn't verify at this head, so nothing can be compared (index: its position in retained); verify at a head that includes its signer, never a request to sign it again",
            &["S1_cover", "M5_revoke_by_pending_member"],
            &["A2_cover"],
            g.inconsistent(1, "invalid_retained", Some("M5_revoke_by_pending_member"), SVC, &[("reason", "signer_unknown".into())]),
        )),
        g.snapshot_case(case(
            "I22_forged_retained_revoke",
            "a retained revoke whose signature doesn't verify: invalid_retained, before any check of the snapshot's records (its hold first would be cover_not_first); drop it from what is passed as retained, never sign it again",
            &["S1_cover", "V7_revoke_bad_signature"],
            &["A2_hold", "A2_cover"],
            g.inconsistent(1, "invalid_retained", Some("V7_revoke_bad_signature"), SVC, &[("reason", "bad_signature".into())]),
        )),
        g.snapshot_case(case(
            "I23_wrong_account_retained_revoke",
            "a retained revoke of another account: invalid_retained",
            &["S1_cover", "V8_revoke_wrong_account"],
            &["A2_cover"],
            g.inconsistent(1, "invalid_retained", Some("V8_revoke_wrong_account"), SVC, &[("reason", "wrong_account".into())]),
        )),
        g.snapshot_case(case(
            "I24_forged_retained_cover",
            "a retained cover whose signature doesn't verify: every retained record is checked, not only its stops",
            &["S1_cover", "V2_bad_signature"],
            &["A2_cover"],
            g.inconsistent(1, "invalid_retained", Some("V2_bad_signature"), SVC, &[("reason", "bad_signature".into())]),
        )),
        g.snapshot_case(case(
            "I25_removed_manager_interrupt_lost",
            "a removed manager's retained revoke with interrupt_running, its revocation kept by a current manager's revoke but its interrupt dropped",
            &["S1_cover", "M3_revoke_by_removed_manager"],
            &["A2_cover", "M1_revoke"],
            g.inconsistent(2, "stop_not_resigned", Some("M3_revoke_by_removed_manager"), SVC, &[("reason", "removed_manager".into()), ("effect", "interrupt".into())]),
        )),
        // A retained service interrupt_running not yet due (no retained or
        // snapshot revoke of its principal) waits on a host that read the
        // old feed; the snapshot carries an interrupt_running of that
        // principal so a new host holds it pending too.
        g.snapshot_case(case(
            "I26_pending_interrupt_dropped",
            "a current manager's retained interrupt_running of a principal nothing revokes, dropped: a host that read the old feed holds it pending and interrupts at a later revoke, a new host never",
            &["S1_cover", "M2_interrupt"],
            &["A2_cover"],
            g.inconsistent(1, "stop_lost", Some("M2_interrupt"), SVC, &[("effect", "interrupt".into())]),
        )),
        g.snapshot_case(case(
            "N8_pending_interrupt_carried",
            "the same interrupt_running carried unchanged: a new host holds it pending too",
            &["S1_cover", "M2_interrupt"],
            &["A2_cover", "M2_interrupt"],
            consistent(),
        )),
        g.snapshot_case(case(
            "I27_removed_manager_pending_interrupt_dropped",
            "a removed manager's retained interrupt_running of a principal nothing revokes, dropped",
            &["S1_cover", "M10_interrupt_by_removed_manager"],
            &["A2_cover"],
            g.inconsistent(1, "stop_not_resigned", Some("M10_interrupt_by_removed_manager"), SVC, &[("reason", "removed_manager".into()), ("effect", "interrupt".into())]),
        )),
        g.snapshot_case(case(
            "N9_removed_manager_pending_interrupt_signed_again",
            "the same, signed again by a current manager for A2: a new host holds it pending",
            &["S1_cover", "M10_interrupt_by_removed_manager"],
            &["A2_cover", "M11_interrupt_resigned_a2"],
            consistent(),
        )),
        g.snapshot_case(case(
            "I17_retained_interrupt_dropped",
            "a retained interrupt_running whose revocation the snapshot puts in force through another revoke, dropped: a host that read the old feed applies it once revoked, a new host never",
            &["S1_cover", "M2_interrupt"],
            &["A2_cover", "M1_revoke"],
            g.inconsistent(2, "stop_lost", Some("M2_interrupt"), SVC, &[("effect", "interrupt".into())]),
        )),
        g.snapshot_case(case(
            "I18_revoke_under_a_retained_id",
            "the Station's own revoke under S4_revoke's record_id with another body: not S4 carried as it is, so it names the candidate feed",
            &["S1_cover", "S4_revoke"],
            &["A2_cover", "S13_revoke_under_s4_id"],
            g.inconsistent(1, "not_candidate_feed", Some("S13_revoke_under_s4_id"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I19_native_stop_before_the_cover",
            "a covered principal's first record is a current manager's revoke, not its cover",
            &["S1_cover", "M1_revoke"],
            &["M1_revoke", "A2_cover"],
            g.inconsistent(0, "cover_not_first", Some("M1_revoke"), SVC, &[]),
        )),
        g.snapshot_case(case(
            "I20_cover_retained_naming_the_candidate_feed",
            "a retained cover carried as it is, though it names the candidate feed and is issued after the mark: a cover is always signed anew",
            &["A2_cover"],
            &["A2_cover"],
            g.inconsistent(0, "not_signed_anew", Some("A2_cover"), SVC, &[]),
        )),
        g.snapshot_case(SnapshotCase {
            marks: &[],
            covered: &[],
            ..case(
                "I21_uncovered_cover_with_no_mark",
                "a cover for a principal outside the covered set, with no mark given: uncovered_cover, checked before the mark",
                &[],
                &["A2_cover"],
                g.inconsistent(0, "uncovered_cover", Some("A2_cover"), SVC, &[]),
            )
        }),
        // When a stopped service stops needing a cover (Atem's reading,
        // agreed with Astation, Astation #114 comments 7208700195 and
        // 7209301522): a service the snapshot itself revokes (a revoke
        // valid at the head it carries), or one the device list removed at
        // the head, isn't currently covered. Its retained stops are carried
        // and it gets no cover, hold or release; covering it anyway is
        // harmless (rule 7). A held or revoked-only-in-the-Portal service
        // nothing in the snapshot stops is still covered (I5's row).
        // `covered` is the caller's input; `provisioned` (the P cases
        // below) lets the checker find one dropped from it.
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D1_revoked_outside_covered",
                "a service the Station revoked (its own revoke with interrupt_running, after a Portal revoke), outside covered: the snapshot carries that retained revoke unchanged and no cover, hold or release (its retained hold isn't compared)",
                &["S1_cover", "S2_hold", "S5_revoke_interrupt"],
                &["S5_revoke_interrupt"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D2_revoked_by_a_manager_outside_covered",
                "a service a current manager revoked with interrupt_running, outside covered: that native revoke carried unchanged, naming the old feed, and no cover",
                &["S1_cover", "M7_revoke_interrupt"],
                &["M7_revoke_interrupt"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D3_revoked_before_any_cover",
                "a service a current manager revoked before any Station covered it: its revoke carried, never covered",
                &["M1_revoke"],
                &["M1_revoke"],
                consistent(),
            )
        }),
        g.snapshot_case(case(
            "D4_revoked_and_covered_anyway",
            "D1's revoked service kept in covered, its cover signed anew first: harmless after a revoke (rule 7), allowed, never required",
            &["S1_cover", "S2_hold", "S5_revoke_interrupt"],
            &["A2_cover", "S5_revoke_interrupt"],
            consistent(),
        )),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D5_revoked_with_a_hold_and_no_cover",
                "D1's revoked service outside covered with a hold signed anew: a hold or release needs its principal's cover before it, so a stopped service gets none",
                &["S1_cover", "S2_hold", "S5_revoke_interrupt"],
                &["S5_revoke_interrupt", "A2_hold"],
                g.inconsistent(1, "cover_not_first", Some("A2_hold"), SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D6_held_unrevoked_outside_covered",
                "a held service nothing revokes or removed is still covered: left out of covered with its hold signed anew, the hold has no cover before it",
                &["S1_cover", "S2_hold"],
                &["A2_hold"],
                g.inconsistent(0, "cover_not_first", Some("A2_hold"), SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            chain: E7_REMOVED,
            covered: &[],
            ..case(
                "D7_removed_unrevoked_outside_covered",
                "a service the device list removed (E7), never revoked, outside covered: no cover, and its retained stops still carried (a current manager's interrupt_running, which a new host holds pending as one that read the old feed does)",
                &["S1_cover", "M2_interrupt"],
                &["M2_interrupt"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            ..case(
                "D8_manager_copy_outside_covered",
                "a removed manager's retained revoke, its current manager's copy (the same body, a new record_id, naming the original's old feed) in the snapshot, the principal outside covered: the copy keeps each of its effects and the snapshot needs no cover",
                &["S1_cover", "M3_revoke_by_removed_manager"],
                &["M4_revoke_resigned"],
                consistent(),
            )
        }),
        // `provisioned` and `coverage_dropped` (agreed with Astation, and
        // requested, Astation #114 comment 7208700195): a service the
        // Station provisioned at its origin and hasn't handed over stops
        // needing a cover only at a revoke of it the snapshot carries
        // (valid at the head, the same principal), or its removal at the
        // head. Its position, after a covered principal's missing cover and
        // before the retained stops' effects, is Atem's choice.
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P1_provisioned_stopped_by_a_carried_copy",
                "D8 with svc-discord provisioned: the current manager's copy of the removed manager's revoke, carried, ends its coverage (no coverage_dropped)",
                &["S1_cover", "M3_revoke_by_removed_manager"],
                &["M4_revoke_resigned"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P2_provisioned_stopped_by_a_candidate_feed_copy",
                "the same with the copy signed for the candidate feed (M8's form)",
                &["S1_cover", "M3_revoke_by_removed_manager"],
                &["M8_revoke_resigned_a2"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P3_provisioned_revoked_but_its_interrupt_dropped",
                "svc-discord provisioned and revoked (a current manager's revoke carried), its retained interrupt_running in force dropped: coverage ends with the carried revoke, the existing refusal fires (stop_lost, the interrupt)",
                &["S1_cover", "M1_revoke", "M2_interrupt"],
                &["M1_revoke"],
                g.inconsistent(1, "stop_lost", Some("M2_interrupt"), SVC, &[("effect", "interrupt".into())]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC, "service:svc-other"],
            ..case(
                "P4_unenrolled_principal",
                "svc-discord and svc-other provisioned, svc-other not in the list at the head (on L), svc-discord's revoke carried: a provisioned service the list doesn't hold is neither covered nor removed, and nothing in the snapshot can stop it, so coverage_dropped (fail closed; Atem's reading, for Astation's agreement: leave a service out of provisioned until its add is in the list)",
                &["S1_cover", "M1_revoke"],
                &["M1_revoke"],
                g.inconsistent(1, "coverage_dropped", None, "service:svc-other", &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P5_another_key_of_the_principal",
                "svc-discord provisioned, the snapshot's revoke naming another key of it: a principal has one key in the device list's history, so a stop of another key never verifies at the head, and it is refused before coverage is judged",
                &["S1_cover"],
                &["M12_revoke_another_key"],
                g.inconsistent(0, "invalid_record", Some("M12_revoke_another_key"), SVC, &[("reason", "key_mismatch".into())]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P6_portal_only_revoke",
                "svc-discord provisioned, revoked only in the Portal: no revoke the snapshot can carry, so it is still covered, and leaving it out of covered is coverage_dropped",
                &["S1_cover"],
                &[],
                g.inconsistent(0, "coverage_dropped", None, SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &[],
            ..case(
                "P7_portal_only_revoke_nothing_provisioned",
                "P6 with nothing provisioned: no coverage_dropped check, today's verdict (consistent)",
                &["S1_cover"],
                &[],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            chain: E7_REMOVED,
            covered: &[],
            provisioned: &[SVC],
            ..case(
                "P8_provisioned_removed_at_the_head",
                "D7 with svc-discord provisioned: removed from the device list at the head (E7), it needs no cover and no revoke (no coverage_dropped)",
                &["S1_cover", "M2_interrupt"],
                &["M2_interrupt"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            provisioned: &[SVC],
            ..case(
                "P9_provisioned_and_covered",
                "N1 with svc-discord provisioned and covered, its cover first: a covered principal needs nothing more",
                &["S1_cover", "M1_revoke"],
                &["A2_cover", "M1_revoke"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            provisioned: &[SVC, "service:svc-other"],
            ..case(
                "P10_missing_cover_first",
                "svc-discord covered with no cover and svc-other provisioned but not covered: a covered principal's missing cover is reported first, then coverage_dropped",
                &["S1_cover"],
                &[],
                g.inconsistent(0, "cover_not_first", None, SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            covered: &[],
            provisioned: &["service:svc-other"],
            ..case(
                "P11_dropped_before_a_lost_stop",
                "svc-other provisioned (not in the list on L, P4's reading) and not covered, svc-discord's retained revoke with interrupt_running dropped: coverage_dropped comes before the retained stops' effects",
                &["S1_cover", "M7_revoke_interrupt"],
                &[],
                g.inconsistent(0, "coverage_dropped", None, "service:svc-other", &[]),
            )
        }),
        // Two enrolled services (svc-other added by SO7_add_svc_other): a
        // stop of one never clears its neighbour's coverage.
        g.snapshot_case(SnapshotCase {
            chain: SO7,
            covered: &[],
            provisioned: &[SVC, SVC_OTHER],
            ..case(
                "P12_two_principals_one_revoked",
                "svc-discord and svc-other provisioned and enrolled (SO7), only svc-discord's revoke carried: svc-other's coverage isn't cleared",
                &["S1_cover", "SO1_cover", "M1_revoke"],
                &["M1_revoke"],
                g.inconsistent(1, "coverage_dropped", None, SVC_OTHER, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            chain: SO7,
            covered: &[],
            provisioned: &[SVC, SVC_OTHER],
            ..case(
                "P13_two_principals_the_other_revoked",
                "the same, only svc-other's own revoke carried unchanged: svc-discord's coverage isn't cleared",
                &["S1_cover", "SO1_cover", "SO2_revoke"],
                &["SO2_revoke"],
                g.inconsistent(1, "coverage_dropped", None, SVC, &[]),
            )
        }),
        g.snapshot_case(SnapshotCase {
            chain: SO7,
            covered: &[],
            provisioned: &[SVC, SVC_OTHER],
            ..case(
                "P14_two_principals_both_revoked",
                "both revokes carried: each one's coverage ends with its own revoke",
                &["S1_cover", "SO1_cover", "M1_revoke", "SO2_revoke"],
                &["M1_revoke", "SO2_revoke"],
                consistent(),
            )
        }),
        g.snapshot_case(SnapshotCase {
            chain: SO7,
            marks: &[(SVC, mark), (SVC_OTHER, mark)],
            covered: &[SVC_OTHER],
            provisioned: &[SVC, SVC_OTHER],
            ..case(
                "P15_one_covered_the_other_revoked",
                "svc-other covered, its cover signed anew first for A2 above its mark, and svc-discord revoked: each provisioned service covered or stopped",
                &["S1_cover", "SO1_cover", "M1_revoke"],
                &["SO3_cover_a2", "M1_revoke"],
                consistent(),
            )
        }),
    ];

    let svc_key = book.signer_public("svc-discord");
    serde_json::json!({
        "name": "r9-vectors-host-work-control",
        "kind": "vectors",
        "requires": "r9",
        "note": "Control records (host-work-v1 §11.1; a host's control feeds read them). Wire {\"body\":{…},\"sig\"}; signing input enc([\"atem-host-work-control-v1\", jcs(body)]) (R9.1). The device list is r9-vectors-membership-log's log L followed by `chain` (labels of its others, or of this file's own `entries`: SO7_add_svc_other, dev-mac's add of svc-other, a second service, on E6); signers' keys are r9-vectors-keys' (`signed_with`). A service record's principal_key is the r9_svc of the principal's auth_key (SHA-256 of its raw bytes, decision 8), written beside it. `checks`: verify_control's verdict on each chain (valid with the verified signer and, for the principal's own key, the seq that enrolled it; pending or refused with its reason); `parse_error`: the record's parse refuses it (in a feed, refused per record and kept as evidence). `sequences`: ControlState::apply on one host, step by step (the record, the list of the transaction, its feed position, or none) with the record's result, each effect's result, the host's actions and whether the record is kept as evidence; each step applies to the state the step before it left; `state` is ControlState::to_json after the last step (v2: one part per principal, `principals`; each part names its device list, account_id and genesis_hash, and its `records` are the [record_id, digest, issued_at] triples that counted, oldest first; `order` holds one feed per Station origin). A step's position is {origin, feed_id, feed_seq}: a record counts as read at its own feed's position only when origin and feed_id are its body's. Record ids are UUID v4 numbered by record (the X* records, V6_conflicting_id and S13_revoke_under_s4_id reuse another record's id on purpose). Atem's proposals, for Astation's and Auth/Portal's agreement: covers are ordered by (issued_at, record_id); a hold applies from any feed, a release only from the covering feed after its cover and after that feed's last hold or release; record ids are per principal, and another body under an id the same principal's record counted with is evidence (a stop still applies, a cover or release is refused). Each step's `standing` is ControlState::standing of its record's principal after it (held, interrupted, and revoked and coverage {origin, feed_id} when there are). Its `expect.why` is Applied::why's code (host-work-v1 §11.1: the verifier's pending or refusal reason, or list_frozen, not_revoked, order, after_revoke, collision, not_newer, possible_replay, not_after_hold), present exactly when the record is pending or refused or kept as evidence. A sequence with `initial` starts from that state (ControlState::to_json) instead of a new one: its records of svc-discord that aren't the file's are the record `fill`'s body under those record ids (each signed by svc-discord's key and counted, at no position), so svc-discord's records start full. A principal keeps at most 256 counted record ids (MAX_RECORD_IDS): the next evicts the oldest, never the revocation's record nor the coverage's cover, and raises the part's `evicted_floor` to the newest issued_at evicted; a cover or release of a principal not revoked, under an id not counted and issued no later than the floor, is refused as a possible replay and kept as evidence; a hold, revoke or interrupt never is (decision 19, rulings T4a and T4d, agreed with Astation on 2026-11-13, #120 comment 6848326392). A service's part keeps `hold_issued_at`, the newest issued_at of every hold verified while it wasn't revoked (one that held or found it held, read out of order, from another feed, at no position or under a counted id), never lowered or cleared; a release taken in feed order while held lifts the hold only when issued strictly after it, else it is refused with why not_after_hold (no evidence) and takes no position in the feed's order (O1, requested in Astation's review of PR 2, #120 comment 6848326392; for Astation's sign-off). Each effect pending or refused in `expect` carries the step's why (O5, for Astation's sign-off). `snapshots` (Astation #114, items 2 and 6, agreed 2026-11-22): check_snapshot_consistency on station-dev's replacement feed (`candidate_feed_id`, stations.A2) against what the restored Station retained, on L + `chain`: `retained` (record labels, in its feed's order), `snapshot` (in publication order), `origin`, `marks` (each service principal's mark, ms: a record its own key signs is issued after it) `covered` (the services the Station currently covers at the cut, the caller's input: the D cases are Atem's reading of when that ends, agreed with Astation (Astation #114 comments 7208700195 and 7209301522): a service the snapshot itself revokes, by a revoke valid at the head it carries, or one the device list removed at the head, isn't covered, and the snapshot carries its retained stops and no cover, hold or release, covering it anyway being harmless; every other service the Station provisioned there, held or not, revoked in the Portal or not, is) and `provisioned` (the services the Station provisioned at its origin and hasn't handed over, the caller's input, requested by Astation, Astation #114 comment 7208700195; empty: no coverage_dropped check; the P cases; a provisioned service the list doesn't hold at the head is neither covered nor removed, so coverage_dropped fires for it, fail closed: leave a service out of provisioned until its add is in the list, Atem's reading, for Astation's agreement); `expect` is {consistent: true} or the first inconsistency {consistent: false, index, code, principal, record_id?, reason?, effect?}: first invalid_retained (a retained record that doesn't verify at the head, but a removed manager's stop: reason verify_control's code, index its position in retained), then record by record, invalid_record (reason: verify_control's code), wrong_origin, not_signed_anew (a cover, hold or release whose signed object is a retained record's), not_candidate_feed, cover_not_first, uncovered_cover, not_above_mark; then, at index the snapshot's length, cover_not_first for a covered principal with no cover, coverage_dropped for a provisioned principal (in sorted order) that is neither in covered, nor revoked by a revoke of that principal the snapshot carries (valid at the head, as every snapshot record is by then), nor removed from the device list at the head (a Portal-only revoke, an expiry, an absent key or a missing reservation never clears coverage; its place in the order is Atem's choice), and each effect of each retained revoke or interrupt_running, in the retained order, that the snapshot alone doesn't keep on a fresh state (a revocation or a due interrupt in force; an interrupt not yet due, of a principal nothing revokes, an interrupt_running of that principal in the snapshot, which a new host holds pending): stop_lost when that retained stop is valid at the head, stop_not_resigned (reason removed_manager) when a removed manager signed it, with record_id that stop, effect `revocation` or `interrupt`. A retained revoke or interrupt_running carried unchanged (its signed object, body and sig, a retained record's) may name any feed of the origin and needs no mark, whoever signed it (Atem's reading of host-work-v1 §11.1 \"Resets\": a current manager's, agreed with Astation, #114 comment 7082464868, item 2; the service's own key's, agreed with Astation (Astation #114 comment 7089435073)); a cover, hold or release is always signed anew, and a record newly signed with the service's own key names the candidate feed and is issued after the mark. Consistency with what is retained only, never the completeness of a history or a clock. `in_force`: the stops each host state has in force (each principal's `revoked` and `interrupted`, only those with one) after the retained records (at no position), after the snapshot alone on a fresh state (a host that never read the old feed) and after the snapshot over the retained state (a host that did), at the list's head, a pending record applied once more after the rest.",
        "account_id": "acct-test-1",
        "genesis_hash": genesis_hash().to_hex(),
        "entries": g.entries,
        "stations": {
            "A": {"origin": FEED_A.0, "feed_id": FEED_A.1},
            "A2": {"origin": FEED_A2.0, "feed_id": FEED_A2.1},
            "B": {"origin": FEED_B.0, "feed_id": FEED_B.1},
        },
        "services": {
            "svc-discord": {
                "auth_key": svc_key.to_json(),
                "r9_svc": g.r9_svc("svc-discord").to_hex(),
                "seq": 5,
            },
        },
        "records": g.records,
        "sequences": sequences,
        "snapshots": snapshots,
    })
}

/// A step's result as the vectors write it.
fn applied_of(a: &ControlApplied) -> Value {
    let actions: Vec<Value> = a
        .actions
        .iter()
        .map(|action| match action {
            HostAction::Revoke(p) => act("revoke", p),
            HostAction::Hold(p) => act("hold", p),
            HostAction::Release(p) => act("release", p),
            HostAction::Interrupt {
                principal,
                revocation,
            } => act_interrupt(principal, revocation),
            HostAction::Cover {
                principal,
                origin,
                feed_id,
            } => serde_json::json!({"type": "cover", "principal": principal, "origin": origin, "feed_id": feed_id}),
        })
        .collect();
    let effects: Vec<(&str, &str)> = a
        .effects
        .iter()
        .map(|e| (e.effect.code(), e.result.code()))
        .collect();
    let mut v = applied(a.record_result.code(), &effects, actions, a.evidence);
    if let Some(why) = a.why {
        v["why"] = why.code().into();
    }
    for (i, e) in a.effects.iter().enumerate() {
        if let Some(why) = &e.why {
            v["effects"][i]["why"] = why.code().into();
        }
    }
    v
}

/// A verdict as the vectors write it.
fn verdict_of(chain: &[&str], check: &ControlCheck, rec: &ControlRecord) -> Value {
    let verdict = match check {
        ControlCheck::Valid(valid) => match &valid.signer {
            VerifiedSigner::Principal { key_seq } => {
                ControlVerdict::Valid(leak(rec.principal().name()), Some(*key_seq))
            }
            VerifiedSigner::Manager { device_id } => {
                ControlVerdict::Valid(leak(format!("member:{device_id}")), None)
            }
        },
        ControlCheck::Pending(reason) => ControlVerdict::Pending(reason.code()),
        ControlCheck::Refused(reason) => ControlVerdict::Refused(reason.code()),
    };
    verdict_json(chain, verdict)
}

/// A name for the life of the test (a verdict's signer).
fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// The control-record vectors: as `control_vectors` makes them, every
/// record's parse, encodings and `r9Svc`, every verdict on its chains
/// (`verify_control`), and every sequence step by step (`ControlState`),
/// its state persisted and read back.
#[test]
fn host_work_control() {
    let mut run = Run::new("r9-vectors-host-work-control");
    let book = Book::load();
    let made = control_vectors(&book);
    let mlog = load("r9-vectors-membership-log");
    let ctx = Context::new(&mlog["log"], &mlog["others"], genesis_hash())
        .with_entries(&run.file["entries"]);
    for field in [
        "account_id",
        "genesis_hash",
        "entries",
        "stations",
        "services",
    ] {
        assert_eq!(run.get(field), made[field], "{field}");
    }
    assert_eq!(made["note"], run.file["note"]);
    assert_eq!(run.file["genesis_hash"], genesis_hash().to_hex());
    let svc_key = book.signer_public("svc-discord");
    assert_eq!(
        run.file["services"]["svc-discord"]["r9_svc"],
        atem_client::membership::service_key_fingerprint(&svc_key).unwrap()
    );
    let l = ctx.chain(&[]);
    assert_eq!(
        l.member("svc-discord").unwrap().member.auth_key,
        svc_key,
        "E5 enrolled svc-discord's key"
    );
    run.pass("services: svc-discord's r9_svc is its E5 auth_key's service_key_fingerprint");
    let other_key = book.signer_public("svc-other");
    assert_eq!(
        ctx.chain(&["SO7_add_svc_other"])
            .member("svc-other")
            .unwrap()
            .member
            .auth_key,
        other_key,
        "SO7 enrolled svc-other's key"
    );

    // ---- records
    let records = run.get("records");
    assert_eq!(
        records, made["records"],
        "records: as control_vectors makes them"
    );
    let mut by_label = BTreeMap::new();
    let mut verdicts = BTreeSet::new();
    for v in records.as_array().unwrap() {
        let label = s(v, "label");
        let wire = v["record"].to_string();
        let object = SignedObject::parse(wire.as_bytes()).unwrap();
        assert_eq!(object.jcs(), s(v, "jcs"), "{label}");
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            s(v, "signing_input_hex"),
            "{label}"
        );
        assert_eq!(object.label(), SignLabel::HostWorkControl, "{label}");
        let parsed = ControlRecord::parse(wire.as_bytes());
        if let Some(code) = v.get("parse_error") {
            let e: ControlError = parsed.unwrap_err();
            assert_eq!(e.code(), code.as_str().unwrap(), "{label}");
            assert!(v.get("checks").is_none(), "{label}");
            verdicts.insert(format!("parse:{}", e.code()));
            run.pass(format!("{label}: refused at parse, {}", e.code()));
            continue;
        }
        let rec = parsed.unwrap_or_else(|e| panic!("{label}: {e}"));
        // The signature by the key named, but where the vector says it is corrupted.
        let bad = v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.get("reason") == Some(&Value::from("bad_signature")));
        let signed = rec
            .object()
            .verify(&book.signer_public(s(v, "signed_with")));
        assert_eq!(
            signed.is_err(),
            bad,
            "{label}: signed with {}",
            s(v, "signed_with")
        );
        // A service record's principal_key beside its key's r9Svc:
        // svc-discord's (E5) or svc-other's (SO7).
        let key_of = match rec.principal().name().as_str() {
            SVC => Some(&svc_key),
            SVC_OTHER => Some(&other_key),
            _ => None,
        };
        if let Some(key) = key_of {
            let r9_svc = principal_key_of(key).unwrap();
            assert_eq!(s(v, "r9_svc"), r9_svc.to_hex(), "{label}");
            let mismatch = v["checks"][0]["reason"] == "key_mismatch";
            assert_eq!(rec.principal_key() == r9_svc, !mismatch, "{label}");
        } else {
            assert!(v.get("r9_svc").is_none(), "{label}");
        }
        for c in v["checks"].as_array().unwrap() {
            let chain = chain_labels(c);
            let list = ctx.chain(&chain);
            let check = verify_control(&rec, &list);
            assert_eq!(
                verdict_of(&chain, &check, &rec),
                *c,
                "{label} on L + {chain:?}"
            );
            if let ControlCheck::Valid(valid) = &check {
                assert_eq!(valid.head, list.head(), "{label}");
            }
            verdicts.insert(format!(
                "{}:{}",
                s(c, "verdict"),
                c.get("reason").and_then(Value::as_str).unwrap_or("")
            ));
        }
        run.pass(format!(
            "{label}: parse, jcs, signing input, signature, verdicts"
        ));
        by_label.insert(label.to_owned(), rec);
    }
    // Every reason a verifier or the parse gives is pinned by a vector.
    let want: BTreeSet<String> = [
        "valid:",
        "pending:principal_unknown",
        "pending:signer_unknown",
        "refused:wrong_account",
        "refused:bad_signature",
        "refused:key_mismatch",
        "refused:signer_not_allowed",
        "refused:removed_manager",
        "refused:not_a_service",
        "parse:field_not_allowed",
        "parse:unknown_field",
        "parse:malformed",
    ]
    .map(String::from)
    .into_iter()
    .collect();
    assert_eq!(verdicts, want);
    // Service records for each action.
    let actions: BTreeSet<&str> = by_label
        .values()
        .filter(|r| r.principal().name() == SVC)
        .map(|r| r.action().name())
        .collect();
    assert_eq!(actions.len(), 5);
    // Unknown `about.by` is display only.
    assert!(!by_label["S8_revoke_unknown_by"].about().is_known_by());
    run.pass("every verification reason and parse code; service records of each action");

    // ---- sequences
    let sequences = run.get("sequences");
    assert_eq!(
        sequences, made["sequences"],
        "sequences: as control_vectors makes them"
    );
    let mut evicting = 0;
    for q in sequences.as_array().unwrap() {
        let label = s(q, "label");
        // From `initial` (read as a host reads its stored state), else new.
        let mut state = match q.get("initial") {
            Some(initial) => {
                let state = ControlState::from_json(&strict(initial).into_value()).unwrap();
                assert_eq!(state.to_json(), *initial, "{label}: initial");
                let full = initial["principals"][SVC]["records"].as_array().unwrap();
                assert_eq!(full.len(), MAX_RECORD_IDS, "{label}: svc-discord full");
                assert!(q["fill"].is_string(), "{label}: fill");
                evicting += 1;
                state
            }
            None => ControlState::new(&l),
        };
        for (i, step) in q["steps"].as_array().unwrap().iter().enumerate() {
            let chain = chain_labels(step);
            let rec = &by_label[s(step, "record")];
            let principal = rec.principal().name();
            let t = state.apply(rec, &ctx.chain(&chain), feed_pos(step));
            assert_eq!(
                applied_of(&t.applied),
                step["expect"],
                "{label} step {}",
                i + 1
            );
            assert_eq!(
                standing_json(&t.next.standing(&principal)),
                step["standing"],
                "{label} step {}: standing",
                i + 1
            );
            // Touched: the record's principal exactly when its part changed.
            let changed = state.part(&principal) != t.next.part(&principal);
            let touched = if changed { vec![principal] } else { vec![] };
            assert_eq!(t.touched(), touched, "{label} step {}: touched", i + 1);
            state = t.next;
        }
        assert_eq!(state.to_json(), q["state"], "{label}: state");
        let text = jcs(&q["state"]).unwrap();
        let back = ControlState::from_json(&strict(&q["state"]).into_value()).unwrap();
        assert_eq!(back, state, "{label}: from_json");
        assert_eq!(
            jcs(&back.to_json()).unwrap(),
            text,
            "{label}: to_json(from_json) is the same text"
        );
        // Split into its parts and recombined, the same state.
        let parts: Vec<(String, Value)> = state
            .principals()
            .into_iter()
            .map(|p| {
                let part = state.part(&p).unwrap();
                assert_eq!(part, q["state"]["principals"][&p], "{label}: {p}'s part");
                (p, part)
            })
            .collect();
        assert_eq!(
            parts.len(),
            q["state"]["principals"].as_object().unwrap().len()
        );
        let loaded = ControlState::from_parts(&l, parts).unwrap();
        assert_eq!(loaded.state, state, "{label}: from_parts");
        assert!(
            loaded.foreign.is_empty(),
            "{label}: no part of another list"
        );
        run.pass(format!(
            "{label}: every step's results, standing and touched, the state, its round trip and its parts"
        ));
    }
    assert_eq!(evicting, 4, "the four eviction sequences");

    // ---- the snapshot checker (Astation #114, items 2 and 6)
    let snapshots = run.get("snapshots");
    assert_eq!(
        snapshots, made["snapshots"],
        "snapshots: as control_vectors makes them"
    );
    let mut answers = BTreeSet::new();
    for case in snapshots.as_array().unwrap() {
        let label = s(case, "label");
        let list = ctx.chain(&chain_labels(case));
        let records = |key: &str| -> Vec<ControlRecord> {
            case[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| by_label[l.as_str().unwrap()].clone())
                .collect()
        };
        let (retained, snapshot) = (records("retained"), records("snapshot"));
        let marks: BTreeMap<String, u64> = case["marks"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(p, mark)| (p.clone(), mark.as_u64().unwrap()))
            .collect();
        let principals = |key: &str| -> BTreeSet<String> {
            case[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().to_owned())
                .collect()
        };
        let (covered, provisioned) = (principals("covered"), principals("provisioned"));
        let input = SnapshotInput {
            list: &list,
            origin: s(case, "origin"),
            candidate_feed_id: s(case, "candidate_feed_id"),
            retained: &retained,
            snapshot: &snapshot,
            marks: &marks,
            covered: &covered,
            provisioned: &provisioned,
        };
        let answer = check_snapshot_consistency(&input).unwrap();
        assert_eq!(consistency_json(&answer), case["expect"], "{label}");
        answers.insert(match &answer {
            SnapshotConsistency::Consistent => "consistent",
            SnapshotConsistency::Inconsistent(i) => i.code.code(),
        });
        // What each host has in force: the retained state, the snapshot
        // alone, the snapshot over the retained state.
        assert_eq!(
            stops_in_force(
                &list,
                &retained,
                &snapshot,
                s(case, "origin"),
                s(case, "candidate_feed_id")
            ),
            case["in_force"],
            "{label}: in force"
        );
        // A host that read the old feed keeps every stop it had.
        for (p, stops) in case["in_force"]["retained"].as_object().unwrap() {
            assert_eq!(
                case["in_force"]["snapshot_over_retained"][p], *stops,
                "{label}: {p} keeps its stops"
            );
        }
        run.pass(format!("{label}: {}", case["expect"]));
    }
    let want: BTreeSet<&str> = InconsistencyCode::ALL
        .iter()
        .map(|c| c.code())
        .chain(["consistent"])
        .collect();
    assert_eq!(
        answers, want,
        "every inconsistency code and a consistent case"
    );
    run.pass("snapshots: every inconsistency code, and consistent cases");
    run.finish();
}

/// The snapshot checker refuses input outside its grammar, before
/// anything is checked: an origin not in `normalize_relay`'s form, a
/// candidate feed that isn't a UUID v4, a mark or covered principal that
/// isn't a service's, canonical, a mark above 2^53 − 1, and a frozen device
/// list (it verifies nothing new, R9.4, so nothing could be compared).
#[test]
fn snapshot_consistency_refuses_input_outside_its_grammar() {
    let book = Book::load();
    let mlog = load("r9-vectors-membership-log");
    let ctx = Context::new(&mlog["log"], &mlog["others"], genesis_hash());
    let l = ctx.chain(&[]);
    let control = load("r9-vectors-host-work-control");
    let record = |label: &str| {
        let v = control["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["label"] == label)
            .unwrap();
        ControlRecord::parse(v["record"].to_string().as_bytes()).unwrap()
    };
    let snapshot = vec![record("A2_cover")];
    let marks = BTreeMap::from([(SVC.to_owned(), control_issued(13))]);
    let covered = BTreeSet::from([SVC.to_owned()]);
    let provisioned = BTreeSet::from([SVC.to_owned()]);
    let input = SnapshotInput {
        list: &l,
        origin: FEED_A.0,
        candidate_feed_id: FEED_A2.1,
        retained: &[],
        snapshot: &snapshot,
        marks: &marks,
        covered: &covered,
        provisioned: &provisioned,
    };
    assert_eq!(
        check_snapshot_consistency(&input).unwrap(),
        SnapshotConsistency::Consistent
    );
    let refused = |input: SnapshotInput, what: &str| {
        let e = check_snapshot_consistency(&input).unwrap_err();
        assert!(
            matches!(e, Error::Malformed(w) if w == what),
            "{what}: {e:?}"
        );
    };
    for origin in [
        "https://Station-dev.agora.build",
        "https://station-dev.agora.build/",
        "station-dev.agora.build",
        "",
    ] {
        refused(SnapshotInput { origin, ..input }, "snapshot origin");
    }
    for candidate_feed_id in [
        "9A8B7C6D-5E4F-4A3B-8C2D-1E0F9A8B7C6D",
        "9a8b7c6d-5e4f-1a3b-8c2d-1e0f9a8b7c6d",
        "feed-a2",
        "",
    ] {
        refused(
            SnapshotInput {
                candidate_feed_id,
                ..input
            },
            "snapshot candidate_feed_id",
        );
    }
    for (principal, mark) in [
        ("host:host-a", 1),
        ("member:dev-mac", 1),
        ("svc-discord", 1),
        ("service:", 1),
        (SVC, (1 << 53) - 1 + 1),
    ] {
        let marks = BTreeMap::from([(principal.to_owned(), mark)]);
        refused(
            SnapshotInput {
                marks: &marks,
                ..input
            },
            "snapshot marks",
        );
    }
    for principal in ["host:host-a", "member:dev-mac", "svc-discord"] {
        let covered = BTreeSet::from([principal.to_owned()]);
        refused(
            SnapshotInput {
                covered: &covered,
                ..input
            },
            "snapshot covered",
        );
        let provisioned = BTreeSet::from([principal.to_owned()]);
        refused(
            SnapshotInput {
                provisioned: &provisioned,
                ..input
            },
            "snapshot provisioned",
        );
    }
    // A frozen list: a current manager's entry beside E6, at its seq.
    let sibling = draft_on(
        "acct-test-1",
        &genesis_hash(),
        6,
        &ctx.hash("E5"),
        "dev-mac",
        ctx.now.wall_ms,
        &Action::Remove {
            device_id: "svc-discord".into(),
        },
    );
    let sibling = sign_entry(&book.provider, &book.signer("dev-mac"), sibling).unwrap();
    let frozen = l
        .evaluate_objects(&[sibling.object().clone()], &ctx.now)
        .next;
    assert!(frozen.frozen().is_some());
    refused(
        SnapshotInput {
            list: &frozen,
            ..input
        },
        "snapshot device list frozen",
    );
}

/// Writes `r9-vectors-host-work-control` from `control_vectors`.
#[test]
#[ignore = "writes the control-record vectors"]
fn write_control_vectors() {
    let book = Book::load();
    let mut text = serde_json::to_string_pretty(&control_vectors(&book)).unwrap();
    text.push('\n');
    std::fs::write(
        fixtures_dir().join("r9-vectors-host-work-control.json"),
        text,
    )
    .unwrap();
}

// ------------------------------------------------- the delegated wire shapes
//
// `r9-vectors-delegated-wire` (session-v1 R9.14; a host that opted in lists
// it): the shapes of `host_enc_key_get` and its `host_enc_key` answer, of
// receipts with and without provenance (`task_id`, `sender`) and of
// `host_senders_status` and its result, valid and refused; and the r9
// welcome's optional `verifier` (R9.2, R9.8; Atem's proposal, for
// Astation's agreement) with this build's own inventory. Every value comes
// from the crate's own builders; the valid answer's `enc_key` and `enc_sig`
// are `r9-vectors-membership-log`'s first `host_enc_key` pair, so its
// binding verifies against log L.

const WIRE_ID: &str = "c1c2c3c4-0000-4000-8000-000000000001";
const WIRE_RE: &str = "c1c2c3c4-0000-4000-8000-000000000002";
const WIRE_REQUEST: &str = "c1c2c3c4-0000-4000-8000-000000000003";

fn delegated_wire_vectors(book: &Book) -> Value {
    use atem_client::membership::{host_enc_sig_input, sign_host_enc_key};
    use atem_client::session::r9::{HostEncKey, host_enc_key_get, host_enc_key_new};
    use atem_client::session::wire::{
        Envelope, Op, Receipt, ReceiptKind, ReceiptState, SessionMessage, Target,
    };
    use serde_json::json;
    let log = log_l();
    let case = |name: &str, valid: bool, message: Value| json!({"name": name, "valid": valid, "message": message});

    // host_enc_key_get: exactly v, op and a UUID v4 id.
    let get = host_enc_key_get(WIRE_ID);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = get.clone();
        f(&mut m);
        m
    };
    let mut gets = vec![case("host_enc_key_get", true, get.clone())];
    for (name, m) in [
        (
            "host_enc_key_get_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "host_enc_key_get_version",
            edit(&|m| m["data"]["v"] = json!(2)),
        ),
        (
            "host_enc_key_get_id_is_uuid_v4",
            edit(&|m| m["data"]["id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        (
            "host_enc_key_get_id_not_null",
            edit(&|m| m["data"]["id"] = Value::Null),
        ),
        (
            "host_enc_key_get_needs_an_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("id");
            }),
        ),
        (
            "host_enc_key_get_is_a_session_message",
            edit(&|m| m["type"] = json!("terminal")),
        ),
    ] {
        gets.push(case(name, false, m));
    }
    gets.push(json!({
        "name": "host_enc_key_get_duplicate_key",
        "valid": false,
        "raw": format!(r#"{{"type":"session","data":{{"v":1,"op":"host_enc_key_get","id":"{WIRE_ID}","id":"{WIRE_RE}"}}}}"#),
    }));

    // host_enc_key: the host-a key of log L, bound by host-a's host_key.
    let enc_pub: [u8; 32] = b64u_decode("VmHgPdR1YmbgM0OShrmG5X-fQKiFf8UbteuY4GN9miA")
        .unwrap()
        .try_into()
        .unwrap();
    let genesis = log.genesis_hash();
    let enc_sig = sign_host_enc_key(
        &book.provider,
        &book.signer("host-a"),
        log.account_id(),
        &genesis,
        "host-a",
        1,
        &enc_pub,
    )
    .unwrap();
    let answer = HostEncKey {
        id: WIRE_RE.into(),
        re: WIRE_ID.into(),
        host_id: "host-a".into(),
        host_trust_gen: 1,
        enc_key: PublicKey::new(Alg::X25519, &enc_pub).unwrap(),
        enc_sig: enc_sig.clone(),
        request_id: None,
    }
    .to_json();
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = answer.clone();
        f(&mut m);
        m
    };
    let mut keys = vec![case("host_enc_key", true, answer.clone())];
    for (name, m) in [
        (
            "host_enc_key_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "host_enc_key_needs_re",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("re");
            }),
        ),
        (
            "host_enc_key_re_not_null",
            edit(&|m| m["data"]["re"] = Value::Null),
        ),
        (
            "host_enc_key_host_id_grammar",
            edit(&|m| m["data"]["host_id"] = json!("host a")),
        ),
        (
            "host_enc_key_host_trust_gen_from_one",
            edit(&|m| m["data"]["host_trust_gen"] = json!(0)),
        ),
        (
            "host_enc_key_is_x25519",
            edit(&|m| m["data"]["enc_key"]["alg"] = json!("ed25519")),
        ),
        (
            "host_enc_key_32_bytes",
            edit(&|m| m["data"]["enc_key"]["pub"] = json!(b64u(&enc_pub[..31]))),
        ),
        (
            "host_enc_key_key_object",
            edit(&|m| m["data"]["enc_key"]["extra"] = json!(1)),
        ),
        (
            "host_enc_key_sig_64_bytes",
            edit(&|m| m["data"]["enc_sig"] = json!(b64u(&enc_sig[..63]))),
        ),
        (
            "host_enc_key_sig_base64url",
            edit(&|m| m["data"]["enc_sig"] = json!("not base64url!")),
        ),
        (
            "host_enc_key_get_answer_has_no_state",
            edit(&|m| m["data"]["state"] = json!("pending")),
        ),
    ] {
        keys.push(case(name, false, m));
    }

    // host_enc_key_new (the routine rotation, agreed with Astation on
    // 2026-11-23, #120 comment 7089435308): exactly v, op, a UUID v4 id and
    // a UUID v4 request_id.
    let new = host_enc_key_new(WIRE_ID, WIRE_REQUEST);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = new.clone();
        f(&mut m);
        m
    };
    let mut news = vec![case("host_enc_key_new", true, new.clone())];
    for (name, m) in [
        (
            "host_enc_key_new_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "host_enc_key_new_version",
            edit(&|m| m["data"]["v"] = json!(2)),
        ),
        (
            "host_enc_key_new_id_is_uuid_v4",
            edit(&|m| m["data"]["id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        (
            "host_enc_key_new_request_id_is_uuid_v4",
            edit(&|m| m["data"]["request_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        (
            "host_enc_key_new_request_id_not_null",
            edit(&|m| m["data"]["request_id"] = Value::Null),
        ),
        (
            "host_enc_key_new_needs_a_request_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("request_id");
            }),
        ),
        (
            "host_enc_key_new_needs_an_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("id");
            }),
        ),
        (
            "host_enc_key_new_is_a_session_message",
            edit(&|m| m["type"] = json!("terminal")),
        ),
    ] {
        news.push(case(name, false, m));
    }
    news.push(json!({
        "name": "host_enc_key_new_duplicate_key",
        "valid": false,
        "raw": format!(r#"{{"type":"session","data":{{"v":1,"op":"host_enc_key_new","id":"{WIRE_ID}","request_id":"{WIRE_REQUEST}","request_id":"{WIRE_RE}"}}}}"#),
    }));

    // Its answer: a pending key, host-a's second key of log L ("host-a
    // host_enc_key 2", the one EK7_set rotates to), bound by host-a's
    // host_key, with the request's request_id and `state: "pending"`.
    let pending_key = book.public("host-a-enc-2/enc");
    let pending_pub = *pending_key.as_32().unwrap();
    let pending_sig = sign_host_enc_key(
        &book.provider,
        &book.signer("host-a"),
        log.account_id(),
        &genesis,
        "host-a",
        1,
        &pending_pub,
    )
    .unwrap();
    let pending_answer = |id: &str, re: &str, request_id: &str| HostEncKey {
        id: id.into(),
        re: re.into(),
        host_id: "host-a".into(),
        host_trust_gen: 1,
        enc_key: pending_key.clone(),
        enc_sig: pending_sig.clone(),
        request_id: Some(request_id.into()),
    };
    let pending = pending_answer(WIRE_RE, WIRE_ID, WIRE_REQUEST).to_json();
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = pending.clone();
        f(&mut m);
        m
    };
    let mut pendings = vec![case("host_enc_key_pending", true, pending.clone())];
    for (name, m) in [
        (
            "host_enc_key_pending_needs_state",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("state");
            }),
        ),
        (
            "host_enc_key_pending_needs_request_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("request_id");
            }),
        ),
        (
            "host_enc_key_pending_state_is_pending",
            edit(&|m| m["data"]["state"] = json!("current")),
        ),
        (
            "host_enc_key_pending_state_not_null",
            edit(&|m| m["data"]["state"] = Value::Null),
        ),
        (
            "host_enc_key_pending_request_id_is_uuid_v4",
            edit(&|m| m["data"]["request_id"] = json!("not-a-uuid")),
        ),
        (
            "host_enc_key_pending_request_id_not_null",
            edit(&|m| m["data"]["request_id"] = Value::Null),
        ),
        (
            "host_enc_key_pending_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
    ] {
        pendings.push(case(name, false, m));
    }

    // One pending key per generation: two managers' requests and a retry
    // after a lost answer (the same request_id under a fresh id) get the
    // same key, each answer echoing its own request's id and request_id.
    let exchange = |name: &str, id: &str, request_id: &str, reply: &str| {
        json!({
            "name": name,
            "request": host_enc_key_new(id, request_id),
            "answer": pending_answer(reply, id, request_id).to_json(),
        })
    };
    let exchanges = vec![
        exchange("first_manager", WIRE_ID, WIRE_REQUEST, WIRE_RE),
        exchange(
            "first_manager_retry_after_a_lost_answer",
            "c1c2c3c4-0000-4000-8000-000000000004",
            WIRE_REQUEST,
            "c1c2c3c4-0000-4000-8000-000000000005",
        ),
        exchange(
            "second_manager",
            "c1c2c3c4-0000-4000-8000-000000000006",
            "c1c2c3c4-0000-4000-8000-000000000007",
            "c1c2c3c4-0000-4000-8000-000000000008",
        ),
    ];

    // Receipts: provenance on a prompt receipt only, both or neither.
    let target = Target {
        account_id: "acct-test-1".into(),
        atem_device_id: "host-a".into(),
        host_trust_gen: 1,
        session_id: "ses-aaaaaaaaaaaa".into(),
        process_gen: "22222222-2222-4222-8222-222222222222".into(),
    };
    let receipt = |kind, state, task_id: Option<&str>, sender: Option<&str>| {
        atem_client::session::wire::to_value(&Envelope::Session(SessionMessage {
            id: WIRE_ID.into(),
            re: None,
            op: Op::Receipt(Receipt {
                request_id: "44444444-4444-4444-8444-000000000001".into(),
                target: target.clone(),
                kind,
                state,
                detail: None,
                updated_at: 1_793_620_800_000,
                lease: None,
                result: None,
                task_id: task_id.map(str::to_owned),
                sender: sender.map(str::to_owned),
            }),
        }))
    };
    const TASK: &str = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";
    let with = |sender: &str| {
        receipt(
            ReceiptKind::Prompt,
            ReceiptState::Executing,
            Some(TASK),
            Some(sender),
        )
    };
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = with("service:svc-1");
        f(&mut m);
        m
    };
    let mut receipts = vec![
        case(
            "receipt_without_provenance",
            true,
            receipt(ReceiptKind::Prompt, ReceiptState::Accepted, None, None),
        ),
        case(
            "receipt_of_a_stop_without_provenance",
            true,
            receipt(ReceiptKind::Stop, ReceiptState::Completed, None, None),
        ),
        case("receipt_provenance_service", true, with("service:svc-1")),
        case("receipt_provenance_member", true, with("member:dev-phone")),
        case("receipt_provenance_host", true, with("host:host-b")),
        // A host sender's selector task: its UUID v5 (host-work-v1 §11.5).
        case(
            "receipt_provenance_host_selector_task",
            true,
            receipt(
                ReceiptKind::Prompt,
                ReceiptState::Executing,
                Some("80160896-4fcd-5e6e-adac-98bac5497321"),
                Some("host:host-b"),
            ),
        ),
        case(
            "receipt_provenance_128_byte_id",
            true,
            with(&format!("service:{}", "s".repeat(128))),
        ),
    ];
    for (name, m) in [
        (
            "receipt_provenance_needs_sender",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("sender");
            }),
        ),
        (
            "receipt_provenance_needs_task_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("task_id");
            }),
        ),
        (
            "receipt_provenance_sender_not_null",
            edit(&|m| m["data"]["sender"] = Value::Null),
        ),
        (
            "receipt_provenance_task_id_not_null",
            edit(&|m| m["data"]["task_id"] = Value::Null),
        ),
        (
            "receipt_provenance_task_id_is_uuid_v4",
            edit(&|m| m["data"]["task_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        // A UUID v5 is a host sender's selector task only: a channel
        // sender's (a member's here, a service's above) is refused.
        (
            "receipt_provenance_selector_task_of_a_member",
            receipt(
                ReceiptKind::Prompt,
                ReceiptState::Executing,
                Some("80160896-4fcd-5e6e-adac-98bac5497321"),
                Some("member:dev-phone"),
            ),
        ),
        (
            "receipt_provenance_sender_not_local",
            edit(&|m| m["data"]["sender"] = json!("local")),
        ),
        (
            "receipt_provenance_sender_not_a_browser_grant",
            edit(&|m| m["data"]["sender"] = json!("browser:g-1")),
        ),
        (
            "receipt_provenance_sender_not_host_work",
            edit(&|m| m["data"]["sender"] = json!("host-work")),
        ),
        (
            "receipt_provenance_sender_has_an_id",
            edit(&|m| m["data"]["sender"] = json!("service:")),
        ),
        (
            "receipt_provenance_sender_id_at_most_128_bytes",
            edit(&|m| m["data"]["sender"] = json!(format!("service:{}", "s".repeat(129)))),
        ),
        (
            "receipt_provenance_only_on_a_prompt",
            edit(&|m| m["data"]["kind"] = json!("interrupt")),
        ),
    ] {
        receipts.push(case(name, false, m));
    }

    // host_senders_status and its result (host-work-v1 §11.5 "Host sender
    // status"): the request exactly v, op and a lowercase UUID v4 id, strict
    // JSON of at most 512 bytes as received; the result exactly v, op, id,
    // re (lowercase UUID v4s) and state, one of three words.
    let (status_requests, status_results) = host_senders_status_cases();

    // The r9 welcome's optional `verifier` (R9.2 "How a verifier reports
    // itself", R9.8; Atem's proposal, for Astation's agreement): a welcome
    // without one (as v0.8.0 to v0.8.5 hosts send it), with this build's,
    // with a newer host's (names this build doesn't know are read, never
    // judged), the bounds, and one refused case per rule.
    let welcomes = welcome_cases(&log);

    json!({
        "name": "r9-vectors-delegated-wire",
        "kind": "vectors",
        "requires": "r9",
        "note": "Delegated host work's session-v1 shapes (R9.14): host_enc_key_get (exactly v, op and a UUID v4 id), its answer host_enc_key (exactly v, op, id, re, host_id, host_trust_gen, enc_key {alg: x25519, pub: 32 bytes}, enc_sig: 64 bytes), and receipts with provenance (task_id a UUID v4, or for a host: sender the UUID v5 of a selector's fixed resolution (host-work-v1 §11.5; Atem's reading, for Astation's agreement), and sender member:/service:/host: with a 1-128 byte id, both or neither, on a prompt receipt only; absent, never null) and without; and the r9 welcome's optional verifier (R9.2 \"How a verifier reports itself\", R9.8; Atem's proposal, for Astation's agreement): absent, or exactly version (an integer from 1 to 2^32 - 1) and actions (1-64 names, sorted by bytes, each once, each 1-32 bytes of [a-z0-9_] starting with a letter; a name the reader doesn't know is read, never refused); `verifier` is this release's own (version 3: the fourteen actions of designs/projects.md section 1); and the welcome's optional display_name (designs/atem-identity.md; Atem's proposal, for Astation's agreement): absent, or a string exactly in its canonical form (session/identity-v1's rule: NFC, trimmed, 1-64 scalar values, no Cc, Cf, Zl, Zp or Co character), else the welcome is refused. Each case is valid or refused as a whole; a `raw` case is read as its exact text. The valid answer's enc_key and enc_sig are r9-vectors-membership-log's first host_enc_key pair: enc_sig verifies with host-a's host_key of log L over enc_sig_input_hex. host_enc_key_new (the routine rotation, agreed with Astation on 2026-11-23, #120 comment 7089435308): exactly v, op, a UUID v4 id and a UUID v4 request_id; its answer (host_enc_key_pending) is a host_enc_key with that request's request_id and state \"pending\", both or neither (a get's answer has neither), its key log L's second host-a key (host_enc_key_pending_binding). host_enc_key_new_exchanges: one pending key per generation, so two managers' requests and a retry after a lost answer (the same request_id, a fresh id) get the same key, each answer echoing its own request's id (re) and request_id and answering no other. host_senders_status (host-work-v1 §11.5 \"Host sender status\"; every r9 welcome lists host.senders.status): exactly v (1), op and a lowercase UUID v4 id, read as strict JSON of at most 512 bytes as received (whitespace counts); its answer host_senders_status_result: exactly v (1), op, id and re (lowercase UUID v4s) and state, one of disabled, paused and enabled.",
        "host_senders_status": status_requests,
        "host_senders_status_result": status_results,
        "host_enc_key_binding": {
            "account_id": log.account_id(),
            "genesis_hash": genesis.to_hex(),
            "host_id": "host-a",
            "host_trust_gen": 1,
            "enc_sig_input_hex": hex(host_enc_sig_input(log.account_id(), &genesis, "host-a", 1, &enc_pub).as_bytes()),
        },
        "host_enc_key_get": gets,
        "host_enc_key": keys,
        "host_enc_key_new": news,
        "host_enc_key_pending_binding": {
            "enc_sig_input_hex": hex(host_enc_sig_input(log.account_id(), &genesis, "host-a", 1, &pending_pub).as_bytes()),
        },
        "host_enc_key_pending": pendings,
        "host_enc_key_new_exchanges": exchanges,
        "receipt": receipts,
        "verifier": atem_client::membership::VerifierInventory::ours().to_json(),
        "welcome": welcomes,
    })
}

/// The `host_senders_status` and `host_senders_status_result` sections of
/// `r9-vectors-delegated-wire`: each built by the crate's own builders, then
/// one refused case per rule; the request's bound at and over 512 bytes as
/// exact `raw` text.
fn host_senders_status_cases() -> (Vec<Value>, Vec<Value>) {
    use atem_client::session::host_senders_status::{REQUEST, State, Status, request};
    use serde_json::json;
    let case = |name: &str, valid: bool, message: Value| json!({"name": name, "valid": valid, "message": message});
    let valid = request(WIRE_ID);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = valid.clone();
        f(&mut m);
        m
    };
    let mut requests = vec![case("host_senders_status", true, valid.clone())];
    for (name, m) in [
        (
            "host_senders_status_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "host_senders_status_unknown_envelope_field",
            edit(&|m| m["extra"] = json!(1)),
        ),
        (
            "host_senders_status_version",
            edit(&|m| m["data"]["v"] = json!(2)),
        ),
        (
            "host_senders_status_id_is_lowercase",
            edit(&|m| m["data"]["id"] = json!(WIRE_ID.to_uppercase())),
        ),
        (
            "host_senders_status_id_is_uuid_v4",
            edit(&|m| m["data"]["id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        (
            "host_senders_status_id_not_null",
            edit(&|m| m["data"]["id"] = Value::Null),
        ),
        (
            "host_senders_status_needs_an_id",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("id");
            }),
        ),
        (
            "host_senders_status_is_a_session_message",
            edit(&|m| m["type"] = json!("terminal")),
        ),
    ] {
        requests.push(case(name, false, m));
    }
    // As text: the fixtures hold integers only.
    let text = valid.to_string();
    assert_eq!(text.matches(r#""v":1"#).count(), 1);
    requests.push(json!({
        "name": "host_senders_status_version_is_an_integer",
        "valid": false,
        "raw": text.replace(r#""v":1"#, r#""v":1.5"#),
    }));
    requests.push(json!({
        "name": "host_senders_status_duplicate_key",
        "valid": false,
        "raw": format!(r#"{{"type":"session","data":{{"v":1,"op":"{REQUEST}","id":"{WIRE_ID}","id":"{WIRE_RE}"}}}}"#),
    }));
    let at = format!("{text}{}", " ".repeat(512 - text.len()));
    requests.push(json!({"name": "host_senders_status_at_512_bytes", "valid": true, "raw": at}));
    requests.push(json!({
        "name": "host_senders_status_over_512_bytes",
        "valid": false,
        "raw": format!("{at} "),
    }));

    let result = |state| {
        Status {
            id: WIRE_RE.into(),
            re: WIRE_ID.into(),
            state,
        }
        .to_json()
    };
    let paused = result(State::Paused);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = paused.clone();
        f(&mut m);
        m
    };
    let mut results = vec![
        case(
            "host_senders_status_result_disabled",
            true,
            result(State::Disabled),
        ),
        case("host_senders_status_result_paused", true, paused.clone()),
        case(
            "host_senders_status_result_enabled",
            true,
            result(State::Enabled),
        ),
    ];
    for (name, m) in [
        (
            "host_senders_status_result_unknown_field",
            edit(&|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "host_senders_status_result_unknown_envelope_field",
            edit(&|m| m["extra"] = json!(1)),
        ),
        (
            "host_senders_status_result_version",
            edit(&|m| m["data"]["v"] = json!(2)),
        ),
        (
            "host_senders_status_result_unknown_state",
            edit(&|m| m["data"]["state"] = json!("on")),
        ),
        (
            "host_senders_status_result_state_is_lowercase",
            edit(&|m| m["data"]["state"] = json!("Enabled")),
        ),
        (
            "host_senders_status_result_state_not_null",
            edit(&|m| m["data"]["state"] = Value::Null),
        ),
        (
            "host_senders_status_result_needs_a_state",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("state");
            }),
        ),
        (
            "host_senders_status_result_id_is_lowercase",
            edit(&|m| m["data"]["id"] = json!(WIRE_RE.to_uppercase())),
        ),
        (
            "host_senders_status_result_re_is_uuid_v4",
            edit(&|m| m["data"]["re"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ),
        (
            "host_senders_status_result_needs_re",
            edit(&|m| {
                m["data"].as_object_mut().unwrap().remove("re");
            }),
        ),
    ] {
        results.push(case(name, false, m));
    }
    results.push(json!({
        "name": "host_senders_status_result_duplicate_key",
        "valid": false,
        "raw": format!(
            r#"{{"type":"session","data":{{"v":1,"op":"host_senders_status_result","id":"{WIRE_RE}","re":"{WIRE_ID}","state":"paused","state":"enabled"}}}}"#
        ),
    }));
    (requests, results)
}

/// The `welcome` section of `r9-vectors-delegated-wire`: one welcome to log
/// L's head, then its `verifier` varied.
fn welcome_cases(log: &Membership) -> Vec<Value> {
    use atem_client::membership::{VerifierInventory, known_actions};
    use atem_client::principal::{ClientKind, Permission};
    use atem_client::session::r9::{PendingRecovery, R9_FEATURES, REVISION, Welcome};
    use atem_client::session::revision::{
        APPROVAL_CARD_REASON, APPROVAL_LEASE_FREE, APPROVAL_SESSION_RULES, CHAT_COVERAGE,
        CHAT_HISTORY, CHAT_HISTORY_END, CHAT_LOOKUP, CHAT_SEND_ACQUIRE, RECEIPT_RESULT,
    };
    use serde_json::json;
    // The r8 features, pinned: the published welcome cases keep their bytes
    // as features are added since (`session.model`).
    const FEATURES: &[&str] = &[
        CHAT_HISTORY_END,
        CHAT_HISTORY,
        CHAT_LOOKUP,
        CHAT_COVERAGE,
        RECEIPT_RESULT,
        APPROVAL_SESSION_RULES,
        APPROVAL_CARD_REASON,
        CHAT_SEND_ACQUIRE,
        APPROVAL_LEASE_FREE,
    ];
    let base = Welcome {
        id: WIRE_ID.into(),
        re: Some(WIRE_RE.into()),
        account_id: log.account_id().into(),
        atem_device_id: "host-a".into(),
        host_trust_gen: 1,
        runtime_gen: "c1c2c3c4-0000-4000-8000-0000000000a1".into(),
        controller_session: "c1c2c3c4-0000-4000-8000-0000000000a2".into(),
        attachment_gen: "c1c2c3c4-0000-4000-8000-0000000000a3".into(),
        client_kind: ClientKind::Native,
        permissions: vec![Permission::Control, Permission::View],
        authorization_ms_left: 86_400_000,
        server_time: 1_793_620_800_000,
        revision: REVISION,
        features: FEATURES
            .iter()
            .chain(R9_FEATURES)
            .map(|f| f.to_string())
            .collect(),
        principal: "member:dev-phone".into(),
        scope: None,
        head: log.head(),
        pending_recovery: Vec::<PendingRecovery>::new(),
        channel_id: s(&load("r9-vectors-channel-handshake"), "channel_id").into(),
        verifier: None,
        display_name: None,
        cred: None,
    };
    let with = |verifier: Option<VerifierInventory>| {
        let mut w = base.clone();
        w.verifier = verifier;
        w.to_json()
    };
    let ours = VerifierInventory::ours();
    let inventory = |version: u32, actions: Vec<String>| {
        Some(VerifierInventory::new(version, actions).expect("a valid inventory"))
    };
    let mut newer: Vec<String> = ours.actions().to_vec();
    newer.push("later_action".into());
    newer.sort();
    // This verifier's actions and `n` made-up ones, sorted: a newer
    // verifier lists every action of the versions before it (R9.2, versions
    // only widen).
    let names = |n: usize| {
        let mut all = ours.actions().to_vec();
        all.extend((0..n).map(|i| format!("action_{i:02}")));
        all.sort();
        all
    };
    let case = |name: &str, valid: bool, message: Value| json!({"name": name, "valid": valid, "message": message});
    let mut cases = vec![
        case("welcome_without_verifier", true, with(None)),
        case("welcome_with_verifier", true, with(Some(ours.clone()))),
        case(
            "welcome_verifier_of_a_newer_host",
            true,
            with(inventory(4, newer)),
        ),
        case(
            "welcome_verifier_64_actions",
            true,
            with(inventory(4, names(64 - ours.actions().len()))),
        ),
        case(
            "welcome_verifier_32_byte_action",
            true,
            with(inventory(4, {
                let mut all = ours.actions().to_vec();
                all.push(format!("a{}", "_".repeat(31)));
                all.sort();
                all
            })),
        ),
        case(
            "welcome_verifier_largest_version",
            true,
            with(inventory(u32::MAX, ours.actions().to_vec())),
        ),
    ];
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut m = with(Some(ours.clone()));
        f(&mut m["data"]["verifier"]);
        m
    };
    let known: Vec<&str> = known_actions().to_vec();
    for (name, m) in [
        ("welcome_verifier_not_null", edit(&|v| *v = Value::Null)),
        (
            "welcome_verifier_is_an_object",
            edit(&|v| *v = json!([3, known])),
        ),
        (
            "welcome_verifier_unknown_field",
            edit(&|v| v["extra"] = json!(1)),
        ),
        (
            "welcome_verifier_needs_version",
            edit(&|v| {
                v.as_object_mut().unwrap().remove("version");
            }),
        ),
        (
            "welcome_verifier_needs_actions",
            edit(&|v| {
                v.as_object_mut().unwrap().remove("actions");
            }),
        ),
        (
            "welcome_verifier_version_from_one",
            edit(&|v| v["version"] = json!(0)),
        ),
        (
            "welcome_verifier_version_below_2_32",
            edit(&|v| v["version"] = json!(1u64 << 32)),
        ),
        (
            "welcome_verifier_version_is_a_number",
            edit(&|v| v["version"] = json!("3")),
        ),
        (
            "welcome_verifier_actions_is_an_array",
            edit(&|v| v["actions"] = json!("add")),
        ),
        (
            "welcome_verifier_actions_not_empty",
            edit(&|v| v["actions"] = json!([])),
        ),
        (
            "welcome_verifier_at_most_64_actions",
            edit(&|v| v["actions"] = json!(names(65 - ours.actions().len()))),
        ),
        (
            "welcome_verifier_actions_sorted",
            edit(&|v| v["actions"] = json!(["remove", "add"])),
        ),
        (
            "welcome_verifier_actions_once",
            edit(&|v| v["actions"] = json!(["add", "add", "remove"])),
        ),
        (
            "welcome_verifier_action_is_a_string",
            edit(&|v| v["actions"] = json!(["add", 7])),
        ),
        (
            "welcome_verifier_action_not_empty",
            edit(&|v| v["actions"] = json!([""])),
        ),
        (
            "welcome_verifier_action_lower_case",
            edit(&|v| v["actions"] = json!(["Add"])),
        ),
        (
            "welcome_verifier_action_no_hyphen",
            edit(&|v| v["actions"] = json!(["add-host"])),
        ),
        (
            "welcome_verifier_action_starts_with_a_letter",
            edit(&|v| v["actions"] = json!(["_add"])),
        ),
        (
            "welcome_verifier_action_at_most_32_bytes",
            edit(&|v| v["actions"] = json!([format!("a{}", "_".repeat(32))])),
        ),
    ] {
        cases.push(case(name, false, m));
    }
    // The welcome's optional `display_name` (designs/atem-identity.md;
    // Atem's proposal, for Astation's agreement): any script, in its
    // canonical form (`identity::DisplayName::read`); anything else refuses
    // the welcome, as a malformed `verifier` does.
    let named = |name: Value| {
        let mut m = with(Some(ours.clone()));
        m["data"]["display_name"] = name;
        m
    };
    for name in [
        "Genie",
        "私のパソコン端末",
        "我的电脑 🚀",
        "Genie 👨\u{200d}💻",
    ] {
        let w = atem_client::identity::DisplayName::read(name).expect("canonical");
        let mut welcome = base.clone();
        welcome.verifier = Some(ours.clone());
        welcome.display_name = Some(w);
        assert_eq!(welcome.to_json(), named(json!(name)));
    }
    cases.push(case(
        "welcome_with_display_name",
        true,
        named(json!("Genie")),
    ));
    cases.push(case(
        "welcome_display_name_any_script",
        true,
        named(json!("私のパソコン端末")),
    ));
    cases.push(case(
        "welcome_display_name_emoji",
        true,
        named(json!("我的电脑 🚀")),
    ));
    cases.push(case(
        "welcome_display_name_emoji_zwj_sequence",
        true,
        named(json!("Genie 👨\u{200d}💻")),
    ));
    for (name, value) in [
        ("welcome_display_name_not_null", Value::Null),
        ("welcome_display_name_is_a_string", json!(7)),
        ("welcome_display_name_not_blank", json!("   ")),
        ("welcome_display_name_trimmed", json!(" Genie")),
        ("welcome_display_name_nfc", json!("e\u{301}cole")),
        ("welcome_display_name_no_control", json!("a\u{7}b")),
        (
            "welcome_display_name_no_bidi_override",
            json!("evil\u{202e}gpj"),
        ),
        (
            "welcome_display_name_no_line_separator",
            json!("a\u{2028}b"),
        ),
        ("welcome_display_name_no_private_use", json!("pua\u{e001}")),
        (
            "welcome_display_name_no_trailing_zwj",
            json!("Genie\u{200d}"),
        ),
        ("welcome_display_name_no_stray_tag", json!("Genie\u{e0041}")),
        ("welcome_display_name_at_most_64", json!("名".repeat(65))),
    ] {
        cases.push(case(name, false, named(value)));
    }
    // Text the vectors' integer-only JSON can't hold, or a parser would
    // fold: a fraction, a duplicate key.
    let text = with(inventory(2, vec!["add".into()])).to_string();
    let at = r#""verifier":{"actions":["add"],"version":2}"#;
    assert!(text.contains(at), "{text}");
    for (name, raw) in [
        (
            "welcome_verifier_version_is_an_integer",
            r#""verifier":{"actions":["add"],"version":2.5}"#,
        ),
        (
            "welcome_verifier_duplicate_key",
            r#""verifier":{"actions":["add"],"version":2,"version":3}"#,
        ),
    ] {
        cases.push(json!({"name": name, "valid": false, "raw": text.replace(at, raw)}));
    }
    cases
}

#[test]
#[ignore = "writes the delegated wire shape vectors"]
fn write_delegated_wire_vectors() {
    let value = delegated_wire_vectors(&Book::load());
    let mut text = serde_json::to_string_pretty(&value).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join("r9-vectors-delegated-wire.json"), text).unwrap();
}

/// `r9-vectors-delegated-wire`: each case read as the shared core reads it
/// (valid or refused as a whole), the valid ones written back byte for
/// byte, and the answer's binding verified against log L.
#[test]
fn delegated_wire() {
    use atem_client::membership::{host_enc_sig_input, verify_host_enc_sig};
    use atem_client::session::r9::{
        HostEncKey, HostEncKeyGet, HostEncKeyNew, Incoming, host_enc_key_get, host_enc_key_new,
    };
    use atem_client::session::wire::{self as swire, Envelope};
    let mut run = Run::new("r9-vectors-delegated-wire");
    let book = Book::load();
    let bytes = |case: &Value| -> Vec<u8> {
        match case.get("raw") {
            Some(raw) => raw.as_str().unwrap().as_bytes().to_vec(),
            None => case["message"].to_string().into_bytes(),
        }
    };
    for case in run.get("host_enc_key_get").as_array().unwrap() {
        let name = s(case, "name");
        let read = HostEncKeyGet::decode(&bytes(case));
        assert_eq!(read.is_ok(), case["valid"] == true, "{name}");
        if let Ok(read) = read {
            assert_eq!(host_enc_key_get(&read.id), case["message"], "{name}");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read"
            } else {
                "refused"
            }
        ));
    }
    // host_senders_status: the host's strict reader (`read_request`, the
    // 512-byte bound as received), a valid case written back by the builder;
    // its result: the client's (`Incoming::parse`), written back as read.
    for case in run.get("host_senders_status").as_array().unwrap() {
        use atem_client::session::host_senders_status::{read_request, request};
        let name = s(case, "name");
        let read = read_request(&bytes(case));
        assert_eq!(read.is_ok(), case["valid"] == true, "{name}");
        if let Ok(id) = read {
            let message: Value = serde_json::from_slice(&bytes(case)).unwrap();
            assert_eq!(request(&id), message, "{name}");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read"
            } else {
                "refused"
            }
        ));
    }
    for case in run.get("host_senders_status_result").as_array().unwrap() {
        let name = s(case, "name");
        let read = match Incoming::parse(&bytes(case)) {
            Ok(Incoming::HostSendersStatus(status)) => Some(status),
            _ => None,
        };
        assert_eq!(read.is_some(), case["valid"] == true, "{name}");
        if let Some(status) = read {
            assert_eq!(status.to_json(), case["message"], "{name}");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read and written back"
            } else {
                "refused"
            }
        ));
    }
    let binding = run.get("host_enc_key_binding");
    let log = log_l();
    assert_eq!(s(&binding, "account_id"), log.account_id());
    assert_eq!(s(&binding, "genesis_hash"), log.genesis_hash().to_hex());
    for case in run.get("host_enc_key").as_array().unwrap() {
        let name = s(case, "name");
        let read = match Incoming::parse(&bytes(case)) {
            Ok(Incoming::HostEncKey(answer)) => Some(answer),
            _ => None,
        };
        assert_eq!(read.is_some(), case["valid"] == true, "{name}");
        if let Some(answer) = read {
            assert_eq!(answer.to_json(), case["message"], "{name}");
            let enc_pub = answer.enc_key.as_32().unwrap();
            assert_eq!(
                hex(host_enc_sig_input(
                    log.account_id(),
                    &log.genesis_hash(),
                    &answer.host_id,
                    answer.host_trust_gen,
                    enc_pub
                )
                .as_bytes()),
                s(&binding, "enc_sig_input_hex"),
                "{name}"
            );
            verify_host_enc_sig(
                &book.signer_public("host-a"),
                log.account_id(),
                &log.genesis_hash(),
                &answer.host_id,
                answer.host_trust_gen,
                enc_pub,
                &answer.enc_sig,
            )
            .unwrap();
            assert!(answer.action(false, 1).is_ok(), "{name}: drafts the entry");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read, binding verified"
            } else {
                "refused"
            }
        ));
    }
    for case in run.get("host_enc_key_new").as_array().unwrap() {
        let name = s(case, "name");
        let read = HostEncKeyNew::decode(&bytes(case));
        assert_eq!(read.is_ok(), case["valid"] == true, "{name}");
        if let Ok(read) = read {
            assert_eq!(
                host_enc_key_new(&read.id, &read.request_id),
                case["message"],
                "{name}"
            );
            assert!(HostEncKeyGet::decode(&bytes(case)).is_err(), "{name}");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read"
            } else {
                "refused"
            }
        ));
    }
    let pending_binding = run.get("host_enc_key_pending_binding");
    let pending_of = |answer: &HostEncKey, name: &str| {
        let enc_pub = answer.enc_key.as_32().unwrap();
        assert_eq!(
            hex(host_enc_sig_input(
                log.account_id(),
                &log.genesis_hash(),
                &answer.host_id,
                answer.host_trust_gen,
                enc_pub
            )
            .as_bytes()),
            s(&pending_binding, "enc_sig_input_hex"),
            "{name}"
        );
        verify_host_enc_sig(
            &book.signer_public("host-a"),
            log.account_id(),
            &log.genesis_hash(),
            &answer.host_id,
            answer.host_trust_gen,
            enc_pub,
            &answer.enc_sig,
        )
        .unwrap();
    };
    for case in run.get("host_enc_key_pending").as_array().unwrap() {
        let name = s(case, "name");
        let read = match Incoming::parse(&bytes(case)) {
            Ok(Incoming::HostEncKey(answer)) => Some(answer),
            _ => None,
        };
        assert_eq!(read.is_some(), case["valid"] == true, "{name}");
        if let Some(answer) = read {
            assert_eq!(answer.to_json(), case["message"], "{name}");
            assert!(answer.request_id.is_some(), "{name}");
            pending_of(&answer, name);
            assert!(answer.action(false, 1).is_ok(), "{name}: drafts the entry");
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read, binding verified"
            } else {
                "refused"
            }
        ));
    }
    let exchanges = run.get("host_enc_key_new_exchanges");
    let exchanges = exchanges.as_array().unwrap();
    let read: Vec<(HostEncKeyNew, Box<HostEncKey>)> = exchanges
        .iter()
        .map(|x| {
            let request = HostEncKeyNew::decode(x["request"].to_string().as_bytes()).unwrap();
            let Ok(Incoming::HostEncKey(answer)) =
                Incoming::parse(x["answer"].to_string().as_bytes())
            else {
                panic!("{}: an answer", s(x, "name"));
            };
            assert_eq!(answer.to_json(), x["answer"]);
            pending_of(&answer, s(x, "name"));
            (request, answer)
        })
        .collect();
    for (i, (request, answer)) in read.iter().enumerate() {
        let name = s(&exchanges[i], "name");
        // The same pending key for every request.
        assert_eq!(answer.enc_key, read[0].1.enc_key, "{name}");
        assert_eq!(answer.enc_sig, read[0].1.enc_sig, "{name}");
        // Each answer answers its own request, and none other.
        for (j, (other, _)) in read.iter().enumerate() {
            assert_eq!(
                answer.answers_new(&other.id, &other.request_id, "host-a", 1),
                i == j,
                "{name} against {}",
                s(&exchanges[j], "name")
            );
        }
        assert!(
            !answer.answers(&request.id, "host-a", 1),
            "{name}: no get's answer"
        );
        run.pass(format!(
            "{name}: the same pending key, its own request echoed"
        ));
    }
    for case in run.get("receipt").as_array().unwrap() {
        let name = s(case, "name");
        let read = swire::decode(&bytes(case));
        assert_eq!(read.is_ok(), case["valid"] == true, "{name}");
        if let Ok(Envelope::Session(message)) = read {
            assert_eq!(
                swire::to_value(&Envelope::Session(message)),
                case["message"],
                "{name}"
            );
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read and written back"
            } else {
                "refused"
            }
        ));
    }
    // This build's verifier, pinned (version 3: designs/projects.md
    // section 1's fourteen actions).
    let ours = atem_client::membership::VerifierInventory::ours();
    assert_eq!(run.get("verifier"), ours.to_json());
    assert_eq!(ours.version(), atem_client::membership::VERIFIER_VERSION);
    run.pass("verifier: this build's version and actions");
    for case in run.get("welcome").as_array().unwrap() {
        let name = s(case, "name");
        let read = match Incoming::parse(&bytes(case)) {
            Ok(Incoming::Welcome(welcome)) => Some(welcome),
            Ok(other) => panic!("{name}: not a welcome: {other:?}"),
            Err(_) => None,
        };
        assert_eq!(read.is_some(), case["valid"] == true, "{name}");
        if let Some(welcome) = read {
            assert_eq!(welcome.to_json(), case["message"], "{name}");
            assert_eq!(
                welcome.verifier().map(|v| v.to_json()),
                case["message"]["data"].get("verifier").cloned(),
                "{name}"
            );
            assert_eq!(
                welcome
                    .display_name
                    .as_ref()
                    .map(|n| serde_json::json!(n.as_str())),
                case["message"]["data"].get("display_name").cloned(),
                "{name}"
            );
        }
        run.pass(format!(
            "{name}: {}",
            if case["valid"] == true {
                "read and written back"
            } else {
                "refused"
            }
        ));
    }
    // The fixture is the crate's own output.
    assert_eq!(
        delegated_wire_vectors(&book),
        run.file.clone(),
        "regenerate with write_delegated_wire_vectors"
    );
}

// ------------------------------------------- the Station calls' byte goldens
//
// `r9-vectors-station-calls` (delegated host-work design I.5.8; host-work-v1
// §11.4): the six Station calls and the three refusals as the shared core's
// own builders write them, each as its exact text, with its decoded fields,
// and the invalid variants a reader refuses, each with its code. Custom
// Stations and Astation's `:8080` proxy read these as the known answers.
// `write_station_calls_vectors` (ignored) writes the file from
// `station_call_vectors`; `station_calls_build_byte_for_byte` checks the
// builders reproduce every `wire` from its `fields` (and that the file is
// what the generator makes now), `station_calls_decode_to_their_fields` that
// the readers give those fields back and judge every page record as the file
// says, and `station_calls_refuse_the_invalid_variants` that each invalid
// text is refused with its code. `scripts/check-r9-vectors.py` checks the
// texts independently: strict I-JSON, the compact form in RFC 8785 key
// order, and a reader written from the spec for every case.

use atem_client::control::{
    AckResult, ApplicationResult, CallRefused, ControlAck, ControlSync, ControlSyncResult,
    EffectKind, EffectResult, EffectWhy, FeedEntry, FeedHead, Heads, MAX_WHY_BYTES,
    MembershipFetch, MembershipFetchResult, RefusalCode, RefusedCall, RelayError, SyncMismatch,
    ToHost, ToStation, Why,
};

const STATION_CALLS: &str = "r9-vectors-station-calls";

/// R9.9's bound for every relay message, in bytes as sent.
const RELAY_MAX_BYTES: usize = 256 * 1024;

/// The file, with its name, kind and requirement checked.
fn station_calls_file() -> Run {
    Run::new(STATION_CALLS)
}

/// A case's text: `wire` as written, or built from its `wire_fill` recipe
/// (`prefix`, `count` times `fill`, `suffix`).
fn call_wire(case: &Value) -> String {
    if let Some(text) = case.get("wire") {
        return text.as_str().unwrap().to_owned();
    }
    let fill = &case["wire_fill"];
    let count = fill["count"].as_u64().unwrap() as usize;
    format!(
        "{}{}{}",
        s(fill, "prefix"),
        s(fill, "fill").repeat(count),
        s(fill, "suffix")
    )
}

fn call_head(value: &Value) -> Head {
    Head {
        seq: value["seq"].as_u64().unwrap(),
        hash: Hash32::from_hex(s(value, "hash")).unwrap(),
    }
}

fn call_effects(value: &Value) -> Vec<EffectResult> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|e| EffectResult {
            effect: EffectKind::from_code(s(e, "effect")).unwrap(),
            result: ApplicationResult::from_code(s(e, "result")).unwrap(),
            why: e
                .get("why")
                .map(|why| EffectWhy::read(why.as_str().unwrap()).unwrap()),
        })
        .collect()
}

fn call_ack(f: &Value) -> ControlAck {
    ControlAck {
        account_id: s(f, "account_id").into(),
        genesis_hash: Hash32::from_hex(s(f, "genesis_hash")).unwrap(),
        host_id: s(f, "host_id").into(),
        host_trust_gen: f["host_trust_gen"].as_u64().unwrap(),
        origin: s(f, "origin").into(),
        feed_id: s(f, "feed_id").into(),
        cursor: f["cursor"].as_u64().unwrap(),
        results: f["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| AckResult {
                record_id: s(r, "record_id").into(),
                effects: call_effects(&r["effects"]),
            })
            .collect(),
    }
}

/// A case's message as the core's builders write it, from its `fields`
/// alone. A page record the control parser refuses can't be given to
/// `FeedEntry::new` (a Station serves only what it stored): its slot is
/// built with a record that parses and the record the case names is put in
/// its place, as a Station's fault would.
fn build_call(case: &Value) -> String {
    let f = &case["fields"];
    let message = match s(case, "op") {
        "control_sync" => ControlSync {
            request_id: s(f, "request_id").into(),
            origin: s(f, "origin").into(),
            feed_id: f.get("feed_id").map(|v| v.as_str().unwrap().to_owned()),
            after: f["after"].as_u64().unwrap(),
        }
        .to_json(),
        "control_sync_result" => {
            let control = load("r9-vectors-host-work-control");
            let stand_in =
                ControlRecord::parse(control["records"][0]["record"].to_string().as_bytes())
                    .unwrap();
            let records = f["records"].as_array().unwrap();
            let page = ControlSyncResult {
                request_id: s(f, "request_id").into(),
                origin: s(f, "origin").into(),
                feed_id: s(f, "feed_id").into(),
                after: f["after"].as_u64().unwrap(),
                head: f["head"].as_u64().unwrap(),
                station_time: f["station_time"].as_u64().unwrap(),
                records: records
                    .iter()
                    .map(|r| {
                        let record = ControlRecord::parse(r["record"].to_string().as_bytes())
                            .unwrap_or_else(|_| stand_in.clone());
                        FeedEntry::new(r["feed_seq"].as_u64().unwrap(), &record)
                    })
                    .collect(),
            };
            let mut unparsed = false;
            let built = page.to_json().map(|mut value| {
                for (slot, r) in records.iter().enumerate() {
                    if ControlRecord::parse(r["record"].to_string().as_bytes()).is_err() {
                        value["records"][slot]["record"] = r["record"].clone();
                        unparsed = true;
                    }
                }
                value
            });
            // Such a page is marked in its case, and only such a page.
            assert_eq!(
                case.get("hand_assembled") == Some(&serde_json::json!(true)),
                unparsed,
                "{}: hand_assembled",
                s(case, "name")
            );
            built
        }
        "heads" => Heads {
            feeds: f["feeds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|feed| FeedHead {
                    origin: s(feed, "origin").into(),
                    feed_id: s(feed, "feed_id").into(),
                    head: feed["head"].as_u64().unwrap(),
                    station_time: feed["station_time"].as_u64().unwrap(),
                })
                .collect(),
            membership: call_head(&f["membership"]),
        }
        .to_json(),
        "control_ack" => call_ack(f).to_json(),
        "membership_fetch" => MembershipFetch {
            after: f["after"].as_u64().unwrap(),
        }
        .to_json(),
        "membership_fetch_result" => MembershipFetchResult {
            head: call_head(&f["head"]),
            entries: f["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| SignedObject::from_strict(&strict(e)).unwrap())
                .collect(),
        }
        .to_json(),
        op => {
            let call = [
                RefusedCall::ControlSync,
                RefusedCall::MembershipFetch,
                RefusedCall::ControlAck,
            ]
            .into_iter()
            .find(|c| c.op() == op)
            .unwrap_or_else(|| panic!("no builder for {op}"));
            CallRefused {
                call,
                code: RefusalCode::from_code(s(f, "code")).unwrap(),
            }
            .to_json()
        }
    };
    message.unwrap().to_string()
}

fn describe_effects(effects: &[EffectResult]) -> Value {
    Value::Array(
        effects
            .iter()
            .map(|e| {
                let mut v =
                    serde_json::json!({"effect": e.effect.code(), "result": e.result.code()});
                if let Some(why) = &e.why {
                    v["why"] = why.code().into();
                }
                v
            })
            .collect(),
    )
}

/// What a host's call decodes to, as the file's `fields` write it.
fn describe_to_station(message: &ToStation) -> Value {
    use serde_json::json;
    match message {
        ToStation::ControlSync(sync) => {
            let mut f =
                json!({"request_id": sync.request_id, "origin": sync.origin, "after": sync.after});
            if let Some(feed_id) = &sync.feed_id {
                f["feed_id"] = json!(feed_id);
            }
            f
        }
        ToStation::ControlAck(ack) => json!({
            "account_id": ack.account_id,
            "genesis_hash": ack.genesis_hash.to_hex(),
            "host_id": ack.host_id,
            "host_trust_gen": ack.host_trust_gen,
            "origin": ack.origin,
            "feed_id": ack.feed_id,
            "cursor": ack.cursor,
            "results": ack.results.iter().map(|r| {
                json!({"record_id": r.record_id, "effects": describe_effects(&r.effects)})
            }).collect::<Vec<_>>(),
        }),
        ToStation::MembershipFetch(fetch) => json!({"after": fetch.after}),
        ToStation::CustodyPut(put) => json!({
            "request_id": put.request_id,
            "object": serde_json::from_slice::<Value>(put.object_bytes()).unwrap(),
        }),
    }
}

/// What a Station's message decodes to, as the file's `fields` write it.
fn describe_to_host(message: &ToHost) -> Value {
    use serde_json::json;
    match message {
        ToHost::ControlSyncResult(page) => json!({
            "request_id": page.request_id,
            "origin": page.origin,
            "feed_id": page.feed_id,
            "after": page.after,
            "head": page.head,
            "station_time": page.station_time,
            "records": page.records.iter()
                .map(|e| json!({"feed_seq": e.feed_seq, "record": e.raw()}))
                .collect::<Vec<_>>(),
        }),
        ToHost::Heads(heads) => json!({
            "feeds": heads.feeds.iter().map(|f| json!({
                "origin": f.origin, "feed_id": f.feed_id, "head": f.head,
                "station_time": f.station_time,
            })).collect::<Vec<_>>(),
            "membership": heads.membership.to_json(),
        }),
        ToHost::MembershipFetchResult(result) => json!({
            "head": result.head.to_json(),
            "entries": result.entries.iter().map(SignedObject::to_json).collect::<Vec<_>>(),
        }),
        ToHost::ControlSyncRefused(code)
        | ToHost::MembershipFetchRefused(code)
        | ToHost::ControlAckRefused(code) => json!({"code": code.code()}),
        ToHost::CustodyPutResult(result) => {
            let mut f =
                json!({"request_id": result.request_id, "outcome": result.outcome.as_str()});
            if let Some(stored) = result.stored() {
                f["stored"] = serde_json::from_slice::<Value>(stored).unwrap();
            }
            f
        }
    }
}

/// The control parser's verdict on each record of a page, parallel to its
/// records (`judged` in the file): `parses` with the `record_id`, or not
/// with the parse's code.
fn judged_records(page: &ControlSyncResult) -> Value {
    use serde_json::json;
    Value::Array(
        page.records
            .iter()
            .map(|entry| match entry.parse_record() {
                Ok(record) => json!({"feed_seq": entry.feed_seq, "parses": true,
                    "record_id": record.body().record_id}),
                Err(e) => json!({"feed_seq": entry.feed_seq, "parses": false, "error": e.code()}),
            })
            .collect(),
    )
}

/// The reader `direction` names: `to_station` reads a host's calls,
/// `to_host` a Station's messages.
fn read_call(direction: &str, bytes: &[u8]) -> Result<(Value, Option<Value>), RelayError> {
    match direction {
        "to_station" => ToStation::decode(bytes).map(|m| (describe_to_station(&m), None)),
        "to_host" => ToHost::decode(bytes).map(|m| {
            let judged = match &m {
                ToHost::ControlSyncResult(page) => Some(judged_records(page)),
                _ => None,
            };
            (describe_to_host(&m), judged)
        }),
        other => panic!("no reader {other}"),
    }
}

/// The message's own type's reader, for an `op` it reads.
fn read_typed(op: &str, bytes: &[u8]) -> Result<(), RelayError> {
    match op {
        "control_sync" => ControlSync::decode(bytes).map(drop),
        "control_sync_result" => ControlSyncResult::decode(bytes).map(drop),
        "heads" => Heads::decode(bytes).map(drop),
        "control_ack" => ControlAck::decode(bytes).map(drop),
        "membership_fetch" => MembershipFetch::decode(bytes).map(drop),
        "membership_fetch_result" => MembershipFetchResult::decode(bytes).map(drop),
        refused => CallRefused::decode(bytes).map(|r| assert_eq!(r.call.op(), refused)),
    }
}

const STATION_CALL_OPS: [&str; 9] = [
    "control_sync",
    "control_sync_result",
    "heads",
    "control_ack",
    "membership_fetch",
    "membership_fetch_result",
    "control_sync_refused",
    "membership_fetch_refused",
    "control_ack_refused",
];

/// Every valid message, byte for byte from its fields.
#[test]
fn station_calls_build_byte_for_byte() {
    let mut run = station_calls_file();
    // Unlock custody's frames: `custody_frames_*`.
    run.get("custody");
    assert_eq!(run.get("max_message_bytes"), RELAY_MAX_BYTES);
    run.get("why_codes");
    run.get("invalid");
    run.get("matching");
    for case in run.get("at_the_bound").as_array().unwrap() {
        let name = s(case, "name");
        assert_eq!(
            call_wire(case).len(),
            RELAY_MAX_BYTES,
            "{name}: exactly the bound"
        );
        assert_eq!(case["wire_fill"]["bytes"], RELAY_MAX_BYTES, "{name}");
        run.pass(format!("{name}: exactly 262,144 bytes"));
    }
    let calls = run.get("calls");
    let mut ops = BTreeSet::new();
    for case in calls.as_array().unwrap() {
        let name = s(case, "name");
        let wire = s(case, "wire");
        assert_eq!(build_call(case), wire, "{name}");
        assert!(wire.len() <= RELAY_MAX_BYTES, "{name}: within the bound");
        ops.insert(s(case, "op").to_owned());
        run.pass(format!("{name}: built byte for byte"));
    }
    assert_eq!(
        ops,
        STATION_CALL_OPS.iter().map(|op| op.to_string()).collect(),
        "every call and every refusal has a golden"
    );
    // The fixture is the crate's own output.
    assert_eq!(
        station_call_vectors(),
        run.file.clone(),
        "regenerate with write_station_calls_vectors"
    );
    run.finish();
}

/// Every valid message, read by its side's reader, gives back its fields
/// (and the control parser's verdict on each page record); the other side's
/// reader refuses it as another message.
#[test]
fn station_calls_decode_to_their_fields() {
    let mut run = station_calls_file();
    // Unlock custody's frames: `custody_frames_*`.
    run.get("custody");
    run.get("max_message_bytes");
    run.get("why_codes");
    run.get("invalid");
    run.get("matching");
    // A text of exactly the bound is read (the same bound for every call
    // that can carry a large page), and gives back what `accepts` says.
    for case in run.get("at_the_bound").as_array().unwrap() {
        let name = s(case, "name");
        let wire = call_wire(case);
        assert_eq!(wire.len(), RELAY_MAX_BYTES, "{name}");
        let (fields, judged) = read_call(s(case, "direction"), wire.as_bytes()).unwrap();
        let accepts = &case["accepts"];
        assert_eq!(fields["head"], accepts["head"], "{name}: head");
        let held = fields.get("records").or_else(|| fields.get("entries"));
        let key = if fields.get("records").is_some() {
            "records"
        } else {
            "entries"
        };
        assert_eq!(
            held.unwrap().as_array().unwrap().len() as u64,
            accepts[key].as_u64().unwrap(),
            "{name}: {key}"
        );
        let parses = judged.map(|j| {
            Value::Array(
                j.as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v["parses"].clone())
                    .collect(),
            )
        });
        assert_eq!(
            parses.as_ref(),
            accepts.get("records_parse"),
            "{name}: records"
        );
        read_typed(s(case, "op"), wire.as_bytes()).unwrap();
        let other = read_call("to_station", wire.as_bytes()).unwrap_err();
        assert_eq!(
            other.code(),
            "wrong_message",
            "{name}: read by the other side"
        );
        run.pass(format!("{name}: read"));
    }
    let calls = run.get("calls");
    for case in calls.as_array().unwrap() {
        let name = s(case, "name");
        let wire = s(case, "wire");
        let direction = s(case, "direction");
        let (fields, judged) = read_call(direction, wire.as_bytes()).unwrap();
        assert_eq!(fields, case["fields"], "{name}: decoded fields");
        assert_eq!(
            judged.as_ref(),
            case.get("judged"),
            "{name}: judged records"
        );
        read_typed(s(case, "op"), wire.as_bytes()).unwrap();
        // The compact text in key order: parsed and written again, the same.
        let parsed: Value = serde_json::from_str(wire).unwrap();
        assert_eq!(parsed.to_string(), wire, "{name}: compact, keys in order");
        // The other side's reader doesn't read it.
        let other = match direction {
            "to_station" => "to_host",
            _ => "to_station",
        };
        assert_eq!(
            read_call(other, wire.as_bytes()).unwrap_err().code(),
            "wrong_message",
            "{name}: read by the other side"
        );
        run.pass(format!("{name}: decoded"));
    }
    run.finish();
}

/// Typed reasons (O5): the goldens' reasons decode as the vocabulary's
/// codes, and those of a later version as unrecognized, their results
/// unchanged; every reason sits beside an effect not in force.
#[test]
fn station_call_reasons_are_known_or_unrecognized() {
    let file = load(STATION_CALLS);
    let case = |name: &str| {
        let c = file["calls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no golden {name}"));
        ControlAck::decode(s(c, "wire").as_bytes()).unwrap()
    };
    let whys = |ack: &ControlAck| -> Vec<(ApplicationResult, Option<EffectWhy>)> {
        ack.results
            .iter()
            .flat_map(|r| r.effects.clone())
            .map(|e| (e.result, e.why))
            .collect()
    };
    let known = whys(&case("control_ack_with_reasons"));
    assert!(known.iter().any(|(r, _)| *r == ApplicationResult::Applied));
    for (result, why) in &known {
        let not_in_force = matches!(
            result,
            ApplicationResult::Pending | ApplicationResult::Refused
        );
        assert_eq!(why.is_some(), not_in_force, "{result:?}");
        assert!(
            why.as_ref()
                .is_none_or(|w| matches!(w, EffectWhy::Known(_)))
        );
    }
    // The vocabulary, as the file lists it: exactly the core's, in its
    // order, and each code a reason's form.
    let codes: Vec<String> = file["why_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        codes,
        Why::vocabulary()
            .iter()
            .map(|w| w.code().to_owned())
            .collect::<Vec<_>>()
    );
    assert!(codes.iter().all(|c| EffectWhy::well_formed(c)));
    let later = whys(&case("control_ack_with_unrecognized_reasons"));
    assert_eq!(
        later
            .iter()
            .map(|(r, w)| (*r, matches!(w, Some(EffectWhy::Unrecognized(_)))))
            .collect::<Vec<_>>(),
        [
            (ApplicationResult::Refused, true),
            (ApplicationResult::Refused, true),
            (ApplicationResult::Pending, false),
        ]
    );
    assert_eq!(later[1].1.as_ref().unwrap().code().len(), MAX_WHY_BYTES);
}

/// Every invalid variant is refused, with its code, by its side's reader and
/// by the message's own type's.
#[test]
fn station_calls_refuse_the_invalid_variants() {
    let mut run = station_calls_file();
    // Unlock custody's frames: `custody_frames_*`.
    run.get("custody");
    run.get("max_message_bytes");
    run.get("why_codes");
    run.get("calls");
    run.get("at_the_bound");
    run.get("matching");
    let invalid = run.get("invalid");
    let mut codes = BTreeSet::new();
    let mut sized = BTreeSet::new();
    for case in invalid.as_array().unwrap() {
        let name = s(case, "name");
        let wire = call_wire(case);
        if let Some(fill) = case.get("wire_fill") {
            assert_eq!(wire.len() as u64, fill["bytes"].as_u64().unwrap(), "{name}");
            sized.insert((s(case, "op").to_owned(), wire.len()));
        }
        let code = s(case, "code");
        let error = read_call(s(case, "reader"), wire.as_bytes()).unwrap_err();
        assert_eq!(error.code(), code, "{name}");
        if code != "wrong_message" {
            let typed = read_typed(s(case, "op"), wire.as_bytes()).unwrap_err();
            assert_eq!(typed.code(), code, "{name}: the message's own reader");
        }
        codes.insert(code.to_owned());
        run.pass(format!("{name}: refused {code}"));
    }
    // The byte bound is refused one byte over and well over, for each call
    // that can carry a large page: `membership_fetch_result` included (no
    // 512 KiB exemption outside stage 3's mailbox calls).
    assert_eq!(
        sized,
        ["control_sync_result", "membership_fetch_result"]
            .iter()
            .flat_map(|op| [RELAY_MAX_BYTES + 1, 300_000].map(|n| (op.to_string(), n)))
            .collect(),
        "the byte bound's texts"
    );
    assert_eq!(
        codes,
        [
            "malformed",
            "not_strict",
            "too_large",
            "unknown_field",
            "wrong_message"
        ]
        .iter()
        .map(|c| c.to_string())
        .collect(),
        "every refusal code the readers give"
    );
    // Correlation (#164 comment 6858189009): each refused form of the
    // call's id and the result's echo has its text.
    let names: BTreeSet<&str> = invalid
        .as_array()
        .unwrap()
        .iter()
        .map(|c| s(c, "name"))
        .collect();
    for name in CORRELATION_REFUSALS {
        assert!(names.contains(name), "no invalid text {name}");
    }
    run.finish();
}

/// The refused forms of correlation the file must hold: a missing, upper
/// case or non-v4 `request_id` on a call and on a result, a result without
/// its `after`, a record at or below `after`, and `head` below `after` with
/// records. (A result on another feed than its call's is a matching case:
/// no reader sees the call.)
const CORRELATION_REFUSALS: [&str; 10] = [
    "control_sync_request_id_missing",
    "control_sync_request_id_upper_case",
    "control_sync_request_id_not_uuid_v4",
    "control_sync_result_request_id_missing",
    "control_sync_result_request_id_upper_case",
    "control_sync_result_request_id_not_uuid_v4",
    "control_sync_result_after_missing",
    "control_sync_result_record_at_after",
    "control_sync_result_record_below_after",
    "control_sync_result_head_below_after_with_records",
];

/// Correlation: each `matching` case's calls and result, read by their own
/// readers, and `ControlSyncResult::answers`'s verdict on the result for
/// each call (`answers`, or the first field that differs), as the file
/// says; every verdict is covered.
#[test]
fn station_calls_match_results_to_their_calls() {
    let mut run = station_calls_file();
    // Unlock custody's frames: `custody_frames_*`.
    run.get("custody");
    run.get("max_message_bytes");
    run.get("why_codes");
    run.get("calls");
    run.get("at_the_bound");
    run.get("invalid");
    let matching = run.get("matching");
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    for case in matching.as_array().unwrap() {
        let name = s(case, "name");
        assert!(names.insert(name.to_owned()), "{name}: a name of its own");
        let result = ControlSyncResult::decode(s(case, "result").as_bytes())
            .unwrap_or_else(|e| panic!("{name}: the result: {e}"));
        let calls = case["calls"].as_array().unwrap();
        let verdicts = case["verdicts"].as_array().unwrap();
        assert_eq!(calls.len(), verdicts.len(), "{name}: a verdict per call");
        assert!(!calls.is_empty(), "{name}");
        for (i, (call, verdict)) in calls.iter().zip(verdicts).enumerate() {
            let call = ControlSync::decode(call.as_str().unwrap().as_bytes())
                .unwrap_or_else(|e| panic!("{name}: call {i}: {e}"));
            let got = match result.answers(&call) {
                Ok(()) => "answers",
                Err(m) => m.code(),
            };
            assert_eq!(got, verdict.as_str().unwrap(), "{name}: call {i}");
            if got != "answers" {
                assert_eq!(SyncMismatch::from_code(got).map(|m| m.code()), Some(got));
            }
            seen.insert(got.to_owned());
        }
        run.pass(format!("{name}: matched"));
    }
    assert_eq!(
        seen,
        ["answers", "request_id", "origin", "feed_id", "after"]
            .iter()
            .map(|v| v.to_string())
            .collect(),
        "every verdict"
    );
    for name in [
        "two_calls_at_the_same_cursor",
        "a_late_reply_to_a_retired_call",
        "discovery_answered_on_the_current_feed",
        "a_named_feed_read_from_0_answers_on_its_feed",
        "a_named_feed_read_from_0_is_answered_on_that_feed_only",
    ] {
        assert!(names.contains(name), "no matching case {name}");
    }
    run.finish();
}

/// The golden file's calls and invalid variants as they are written.
struct CallBook {
    calls: Vec<Value>,
    invalid: Vec<Value>,
    wires: BTreeMap<String, String>,
}

impl CallBook {
    /// A message the builders wrote, with its decoded fields.
    fn valid(
        &mut self,
        name: &str,
        op: &str,
        direction: &str,
        note: &str,
        fields: Value,
        message: Value,
    ) {
        let wire = message.to_string();
        self.wires.insert(name.to_owned(), wire.clone());
        self.calls.push(serde_json::json!({
            "name": name, "op": op, "direction": direction, "note": note,
            "fields": fields, "wire": wire,
        }));
    }

    /// The text of a valid message, parsed, for an invalid variant to change.
    fn parsed(&self, name: &str) -> Value {
        serde_json::from_str(&self.wires[name]).unwrap()
    }

    /// A text a reader refuses, with the code it refuses it with.
    fn bad(&mut self, name: &str, op: &str, reader: &str, code: &str, wire: impl Into<String>) {
        self.invalid.push(serde_json::json!({
            "name": name, "op": op, "reader": reader, "code": code, "wire": wire.into(),
        }));
    }

    /// `valid`'s message with `edit` applied, refused.
    fn bad_edit(&mut self, name: &str, from: &str, code: &str, edit: impl FnOnce(&mut Value)) {
        let mut message = self.parsed(from);
        edit(&mut message);
        let op = message["op"].as_str().unwrap().to_owned();
        let reader = if [
            "control_sync",
            "control_ack",
            "membership_fetch",
            "custody_put",
        ]
        .contains(&op.as_str())
        {
            "to_station"
        } else {
            "to_host"
        };
        self.bad(name, &op, reader, code, message.to_string());
    }
}

/// `r9-vectors-station-calls`, as the shared core's builders make it now.
fn station_call_vectors() -> Value {
    use serde_json::json;
    const STATION_TIME: u64 = 1_793_620_940_000;
    let control = load("r9-vectors-host-work-control");
    let mlog = load("r9-vectors-membership-log");
    let station = |name: &str| {
        let st = &control["stations"][name];
        (s(st, "origin").to_owned(), s(st, "feed_id").to_owned())
    };
    let (origin, feed) = station("A");
    let (origin_b, feed_b) = station("B");
    let (_, feed_a2) = station("A2");
    let account = s(&control, "account_id").to_owned();
    let genesis = Hash32::from_hex(s(&control, "genesis_hash")).unwrap();
    let control_record = |label: &str| -> Value {
        control["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["label"] == label)
            .unwrap_or_else(|| panic!("no control record {label}"))["record"]
            .clone()
    };
    let record_id = |label: &str| s(&control_record(label)["body"], "record_id").to_owned();
    let entry = |label: &str| -> Value {
        mlog["log"]
            .as_array()
            .unwrap()
            .iter()
            .chain(mlog["others"].as_array().unwrap())
            .find(|e| e["label"] == label)
            .unwrap_or_else(|| panic!("no entry {label}"))
            .clone()
    };
    let feed_entry = |seq: u64, label: &str| {
        let record = ControlRecord::parse(control_record(label).to_string().as_bytes()).unwrap();
        FeedEntry::new(seq, &record)
    };
    let log_head = Head {
        seq: mlog["head"]["seq"].as_u64().unwrap(),
        hash: Hash32::from_hex(s(&mlog["head"], "hash")).unwrap(),
    };
    let mut g = CallBook {
        calls: Vec::new(),
        invalid: Vec::new(),
        wires: BTreeMap::new(),
    };

    // ------------------------------------------------------- control_sync
    // Correlation (amended in place on Astation's request, #164 comment
    // 6858189009): every call names itself with a fresh `request_id`, a
    // lowercase UUID v4 (here a test id of its own, `mail_uuid`), and its
    // result carries the same id and echoes its `after`.
    let request = |label: &str| mail_uuid(&format!("station-calls {label}"), 4);
    let r_known = request("a known feed after 2");
    let r_first = request("discovery");
    let r_from_0 = request("a known feed from 0");
    let r_largest = request("the largest position");
    let r_next = request("the next page after 5");
    let r_bound = request("a page at the bound");
    let r_retry = request("a retry after 2");
    let r_other = request("another call");
    let sync = |request_id: &str, feed_id: Option<&str>, after: u64| {
        ControlSync {
            request_id: request_id.to_owned(),
            origin: origin.clone(),
            feed_id: feed_id.map(str::to_owned),
            after,
        }
        .to_json()
        .unwrap()
    };
    g.valid(
        "control_sync_with_feed_id",
        "control_sync",
        "to_station",
        "the host knows the feed: read it after position 2, the last it read; request_id names this call (a fresh lowercase UUID v4 for every call)",
        json!({"request_id": r_known, "origin": origin, "feed_id": feed, "after": 2}),
        sync(&r_known, Some(&feed), 2),
    );
    g.valid(
        "control_sync_without_feed_id",
        "control_sync",
        "to_station",
        "the host doesn't know the feed yet (initial discovery): no feed_id, and a cursor belongs to a feed, so after is 0; the result names the account's current feed",
        json!({"request_id": r_first, "origin": origin, "after": 0}),
        sync(&r_first, None, 0),
    );
    // Asked by Astation with its sign-off of the correlation (#156 comment
    // 6885246159): the host's own first read and its rescan name the feed
    // and ask from 0.
    g.valid(
        "control_sync_with_feed_id_from_0",
        "control_sync",
        "to_station",
        "the host knows the feed and reads it from position 0: its first read of the announced feed (a new store's) or a rescan after the feed went back under the same feed_id; the result echoes both, and only a page on the named feed answers it",
        json!({"request_id": r_from_0, "origin": origin, "feed_id": feed, "after": 0}),
        sync(&r_from_0, Some(&feed), 0),
    );
    g.valid(
        "control_sync_at_the_largest_position",
        "control_sync",
        "to_station",
        "after at 2^53 - 1, the largest integer",
        json!({"request_id": r_largest, "origin": origin, "feed_id": feed, "after": 9_007_199_254_740_991u64}),
        sync(&r_largest, Some(&feed), 9_007_199_254_740_991),
    );

    // ------------------------------------------------ control_sync_result
    let page = |request_id: &str, feed_id: &str, after: u64, head: u64, records: Vec<FeedEntry>| {
        ControlSyncResult {
            request_id: request_id.to_owned(),
            origin: origin.clone(),
            feed_id: feed_id.to_owned(),
            after,
            head,
            station_time: STATION_TIME,
            records,
        }
        .to_json()
        .unwrap()
    };
    let wire_record =
        |seq: u64, label: &str| json!({"feed_seq": seq, "record": control_record(label)});
    g.valid(
        "control_sync_result_empty_feed",
        "control_sync_result",
        "to_host",
        "the answer to control_sync_without_feed_id (its request_id, its after 0): the account's current feed at this Station, here A2, with no record yet: head 0, no records",
        json!({"request_id": r_first, "origin": origin, "feed_id": feed_a2, "after": 0, "head": 0,
            "station_time": STATION_TIME, "records": []}),
        page(&r_first, &feed_a2, 0, 0, vec![]),
    );
    g.valid(
        "control_sync_result_with_records",
        "control_sync_result",
        "to_host",
        "the answer to control_sync_with_feed_id (its request_id, the feed it named, its after 2): three records of the control vectors strictly after position 2, ascending, the last at the head",
        json!({"request_id": r_known, "origin": origin, "feed_id": feed, "after": 2, "head": 5,
            "station_time": STATION_TIME,
            "records": [wire_record(3, "S1_cover"), wire_record(4, "S4_revoke"), wire_record(5, "M1_revoke")]}),
        page(
            &r_known,
            &feed,
            2,
            5,
            vec![
                feed_entry(3, "S1_cover"),
                feed_entry(4, "S4_revoke"),
                feed_entry(5, "M1_revoke"),
            ],
        ),
    );
    g.valid(
        "control_sync_result_from_0",
        "control_sync_result",
        "to_host",
        "the answer to control_sync_with_feed_id_from_0 (its request_id, the feed it named, its after 0): the records strictly after 0 up to the head, here the three at 3 to 5 (positions may have gaps)",
        json!({"request_id": r_from_0, "origin": origin, "feed_id": feed, "after": 0, "head": 5,
            "station_time": STATION_TIME,
            "records": [wire_record(3, "S1_cover"), wire_record(4, "S4_revoke"), wire_record(5, "M1_revoke")]}),
        page(
            &r_from_0,
            &feed,
            0,
            5,
            vec![
                feed_entry(3, "S1_cover"),
                feed_entry(4, "S4_revoke"),
                feed_entry(5, "M1_revoke"),
            ],
        ),
    );
    g.valid(
        "control_sync_result_head_below_after",
        "control_sync_result",
        "to_host",
        "the answer to control_sync_at_the_largest_position on the same feed, whose head (5) is below the call's after: no records (any would be above the head). The feed went back under the same id: the host rescans it from 0 and never moves its cursor on this page",
        json!({"request_id": r_largest, "origin": origin, "feed_id": feed,
            "after": 9_007_199_254_740_991u64, "head": 5, "station_time": STATION_TIME, "records": []}),
        page(&r_largest, &feed, 9_007_199_254_740_991, 5, vec![]),
    );
    // A page whose records the control parser judges one at a time: a record
    // with an unknown field, a string, a null (a record may be any JSON
    // value) and a gap in the positions. The builder can't write a record it
    // doesn't parse (a Station serves only what it stored): their slots are
    // built with a record that parses and the value is put in its place.
    {
        let stand_in =
            ControlRecord::parse(control_record("S1_cover").to_string().as_bytes()).unwrap();
        let slots: Vec<(u64, Value)> = vec![
            (6, control_record("S5_revoke_interrupt")),
            (7, control_record("P4_unknown_field")),
            (8, json!("not a record")),
            (9, Value::Null),
            (11, control_record("S6_interrupt")),
        ];
        let entries = slots
            .iter()
            .map(
                |(seq, record)| match ControlRecord::parse(record.to_string().as_bytes()) {
                    Ok(record) => FeedEntry::new(*seq, &record),
                    Err(_) => FeedEntry::new(*seq, &stand_in),
                },
            )
            .collect();
        let mut message = page(&r_next, &feed, 5, 11, entries);
        for (slot, (_, record)) in slots.iter().enumerate() {
            if ControlRecord::parse(record.to_string().as_bytes()).is_err() {
                message["records"][slot]["record"] = record.clone();
            }
        }
        let fields = json!({"request_id": r_next, "origin": origin, "feed_id": feed, "after": 5,
            "head": 11, "station_time": STATION_TIME,
            "records": slots.iter().map(|(seq, record)| json!({"feed_seq": seq, "record": record})).collect::<Vec<_>>()});
        g.valid(
            "control_sync_result_with_records_that_do_not_parse",
            "control_sync_result",
            "to_host",
            "the next call's page (after 5): a page is read whole and each record judged on its own: one with an unknown field, a string and a null don't parse, and the page, the feed's position and the records after them stand (gaps in the positions are allowed)",
            fields,
            message,
        );
    }
    // The page built with records put in their slots is marked in its case.
    g.calls
        .iter_mut()
        .find(|c| c["name"] == "control_sync_result_with_records_that_do_not_parse")
        .unwrap()["hand_assembled"] = json!(true);
    // `judged` on every page: the control parser's verdict on each record.
    for case in g
        .calls
        .iter_mut()
        .filter(|c| c["op"] == "control_sync_result")
    {
        let page = ControlSyncResult::decode(s(case, "wire").as_bytes()).unwrap();
        case["judged"] = judged_records(&page);
    }

    // -------------------------------------------------------------- heads
    let feed_head = |origin: &str, feed_id: &str, head: u64, station_time: u64| FeedHead {
        origin: origin.to_owned(),
        feed_id: feed_id.to_owned(),
        head,
        station_time,
    };
    let feed_json = |origin: &str, feed_id: &str, head: u64, station_time: u64| json!({"origin": origin, "feed_id": feed_id, "head": head, "station_time": station_time});
    g.valid(
        "heads_two_stations",
        "heads",
        "to_host",
        "two feeds, each of another Station, and the device list's head (log L's)",
        json!({"feeds": [feed_json(&origin, &feed, 3, STATION_TIME), feed_json(&origin_b, &feed_b, 12, STATION_TIME - 500)],
            "membership": log_head.to_json()}),
        Heads {
            feeds: vec![
                feed_head(&origin, &feed, 3, STATION_TIME),
                feed_head(&origin_b, &feed_b, 12, STATION_TIME - 500),
            ],
            membership: log_head,
        }
        .to_json()
        .unwrap(),
    );
    g.valid(
        "heads_without_feeds",
        "heads",
        "to_host",
        "no feed covers a principal with work on this host: only the device list's head",
        json!({"feeds": [], "membership": log_head.to_json()}),
        Heads {
            feeds: vec![],
            membership: log_head,
        }
        .to_json()
        .unwrap(),
    );
    let many = |n: u64| -> Vec<(String, u64)> {
        (1..=n)
            .map(|i| (format!("00000000-0000-4000-8000-{i:012x}"), i))
            .collect()
    };
    g.valid(
        "heads_64_feeds",
        "heads",
        "to_host",
        "the most feeds one heads announces: 64, each once",
        json!({"feeds": many(64).iter().map(|(f, i)| feed_json(&origin, f, *i, STATION_TIME)).collect::<Vec<_>>(),
            "membership": log_head.to_json()}),
        Heads {
            feeds: many(64).iter().map(|(f, i)| feed_head(&origin, f, *i, STATION_TIME)).collect(),
            membership: log_head,
        }
        .to_json()
        .unwrap(),
    );

    // -------------------------------------------------------- control_ack
    // Each effect `(effect, result, why)`: a reason (O5) only where the
    // effect isn't in force.
    let effects_why = |codes: &[(&str, &str, Option<&str>)]| -> Vec<EffectResult> {
        codes
            .iter()
            .map(|(e, r, why)| EffectResult {
                effect: EffectKind::from_code(e).unwrap(),
                result: ApplicationResult::from_code(r).unwrap(),
                why: why.map(|why| EffectWhy::read(why).unwrap()),
            })
            .collect()
    };
    let effects_why_json = |codes: &[(&str, &str, Option<&str>)]| -> Value {
        Value::Array(
            codes
                .iter()
                .map(|(e, r, why)| match why {
                    Some(why) => json!({"effect": e, "result": r, "why": why}),
                    None => json!({"effect": e, "result": r}),
                })
                .collect(),
        )
    };
    let effects = |codes: &[(&str, &str)]| -> Vec<EffectResult> {
        codes
            .iter()
            .map(|(e, r)| EffectResult {
                effect: EffectKind::from_code(e).unwrap(),
                result: ApplicationResult::from_code(r).unwrap(),
                why: None,
            })
            .collect()
    };
    let effects_json = |codes: &[(&str, &str)]| -> Value {
        Value::Array(
            codes
                .iter()
                .map(|(e, r)| json!({"effect": e, "result": r}))
                .collect(),
        )
    };
    let record_result = |id: &str, codes: &[(&str, &str)]| {
        (
            AckResult {
                record_id: id.to_owned(),
                effects: effects(codes),
            },
            json!({"record_id": id, "effects": effects_json(codes)}),
        )
    };
    let record_why = |id: &str, codes: &[(&str, &str, Option<&str>)]| {
        (
            AckResult {
                record_id: id.to_owned(),
                effects: effects_why(codes),
            },
            json!({"record_id": id, "effects": effects_why_json(codes)}),
        )
    };
    let ack = |name: &str,
               note: &str,
               feed_id: &str,
               cursor: u64,
               results: Vec<(AckResult, Value)>,
               g: &mut CallBook| {
        let (typed, shown): (Vec<_>, Vec<_>) = results.into_iter().unzip();
        let message = ControlAck {
            account_id: account.clone(),
            genesis_hash: genesis,
            host_id: "host-b".into(),
            host_trust_gen: 1,
            origin: origin.clone(),
            feed_id: feed_id.to_owned(),
            cursor,
            results: typed,
        }
        .to_json()
        .unwrap();
        g.valid(
            name,
            "control_ack",
            "to_station",
            note,
            json!({"account_id": account, "genesis_hash": genesis.to_hex(), "host_id": "host-b",
                "host_trust_gen": 1, "origin": origin, "feed_id": feed_id, "cursor": cursor,
                "results": shown}),
            message,
        );
    };
    ack(
        "control_ack_cursor_only",
        "the host read the feed to position 5 and has applied nothing to report: the cursor says only how far it read",
        &feed,
        5,
        vec![],
        &mut g,
    );
    ack(
        "control_ack_record_results",
        "results of the reset feed's snapshot, by record_id, each with the effect its record carries: a cover applied, a hold pending, a release refused",
        &feed_a2,
        3,
        vec![
            record_result(&record_id("A2_cover"), &[("cover", "applied")]),
            record_result(&record_id("A2_hold"), &[("hold", "pending")]),
            record_result(&record_id("A2_release"), &[("release", "refused")]),
        ],
        &mut g,
    );
    ack(
        "control_ack_revoke_results",
        "a revoke (its revocation), a revoke with interrupt_running (revocation already in force, interrupt applied) and a later interrupt_running (its interrupt)",
        &feed,
        6,
        vec![
            record_result(&record_id("S4_revoke"), &[("revocation", "applied")]),
            record_result(
                &record_id("S5_revoke_interrupt"),
                &[("revocation", "duplicate"), ("interrupt", "applied")],
            ),
            record_result(&record_id("S6_interrupt"), &[("interrupt", "applied")]),
        ],
        &mut g,
    );
    ack(
        "control_ack_two_results",
        "two records' results in one ack: a cover's and a revoke with interrupt_running's (revocation and interrupt)",
        &feed,
        5,
        vec![
            record_result(&record_id("S1_cover"), &[("cover", "applied")]),
            record_result(
                &record_id("S5_revoke_interrupt"),
                &[("revocation", "duplicate"), ("interrupt", "applied")],
            ),
        ],
        &mut g,
    );
    ack(
        "control_ack_64_results",
        "the most results one ack carries: 64, each record once (ids of no vectors record)",
        &feed,
        64,
        many(64)
            .iter()
            .map(|(id, _)| {
                record_result(
                    &id.replace("00000000-0000-4000-8000", "11111111-1111-4111-8111"),
                    &[("cover", "applied")],
                )
            })
            .collect(),
        &mut g,
    );
    // Typed reasons (O5, Astation's review of PR 2, #120 comment
    // 6848326392): each effect not in force says why; information only.
    ack(
        "control_ack_with_reasons",
        "partial effects with typed reasons (O5): each effect pending or refused says why, a code of the shared why vocabulary (a release issued before the hold in force, an interrupt waiting for its revocation, a stop signed by a removed manager on both its effects, a release that may be an evicted one replayed, a principal the list doesn't hold yet); the effects in force beside them say nothing. A reason never changes a result and counts nothing",
        &feed,
        9,
        vec![
            record_why(
                &record_id("W1_release_withheld"),
                &[("release", "refused", Some("not_after_hold"))],
            ),
            record_why(
                &record_id("S6_interrupt"),
                &[("interrupt", "pending", Some("not_revoked"))],
            ),
            record_why(&record_id("S1_cover"), &[("cover", "applied", None)]),
            record_why(
                &record_id("S5_revoke_interrupt"),
                &[
                    ("revocation", "duplicate", None),
                    ("interrupt", "applied", None),
                ],
            ),
            record_why(
                &record_id("M3_revoke_by_removed_manager"),
                &[
                    ("revocation", "refused", Some("removed_manager")),
                    ("interrupt", "refused", Some("removed_manager")),
                ],
            ),
            record_why(
                &record_id("S3_release"),
                &[("release", "refused", Some("possible_replay"))],
            ),
            record_why(
                &record_id("V5_principal_unknown"),
                &[("revocation", "pending", Some("principal_unknown"))],
            ),
        ],
        &mut g,
    );
    let longest = format!("a_later_reason_{}", "z".repeat(MAX_WHY_BYTES - 15));
    assert_eq!(longest.len(), MAX_WHY_BYTES);
    ack(
        "control_ack_with_unrecognized_reasons",
        "reasons this reader doesn't know (a later version's), one at the 64-byte bound: well formed (1 to 64 bytes of [a-z0-9_]), so read as unrecognized, information only; each result is unchanged and the reason is written back as it came",
        &feed,
        9,
        vec![
            record_why(
                &record_id("W1_release_withheld"),
                &[("release", "refused", Some("a_later_reason"))],
            ),
            record_why(
                &record_id("W2_release_refused_before"),
                &[("release", "refused", Some(&longest))],
            ),
            record_why(
                &record_id("S6_interrupt"),
                &[("interrupt", "pending", Some("not_revoked"))],
            ),
        ],
        &mut g,
    );

    // ------------------------------------------------ the device-list fetch
    g.valid(
        "membership_fetch",
        "membership_fetch",
        "to_station",
        "the host holds the device list to seq 2",
        json!({"after": 2}),
        MembershipFetch { after: 2 }.to_json().unwrap(),
    );
    let labels = ["E3", "E4", "E5", "E6"];
    let entries: Vec<Value> = labels.iter().map(|l| entry(l)["entry"].clone()).collect();
    g.valid(
        "membership_fetch_result",
        "membership_fetch_result",
        "to_host",
        "the entries after seq 2 (log L's E3 to E6, an R9.3 carriage) and the Station's head; no echo of after, no more",
        json!({"head": log_head.to_json(), "entries": entries}),
        MembershipFetchResult {
            head: log_head,
            entries: entries.iter().map(|e| SignedObject::from_strict(&strict(e)).unwrap()).collect(),
        }
        .to_json()
        .unwrap(),
    );
    g.valid(
        "membership_fetch_result_no_entries",
        "membership_fetch_result",
        "to_host",
        "the host is current: the head and no entries",
        json!({"head": log_head.to_json(), "entries": []}),
        MembershipFetchResult {
            head: log_head,
            entries: vec![],
        }
        .to_json()
        .unwrap(),
    );

    // ---------------------------------------------------------- refusals
    for call in [
        RefusedCall::ControlSync,
        RefusedCall::MembershipFetch,
        RefusedCall::ControlAck,
    ] {
        g.valid(
            call.op(),
            call.op(),
            "to_host",
            "the Station refuses the call on this link (agreed with Astation, 2026-11-11): exactly this, naming nothing",
            json!({"code": "forbidden"}),
            CallRefused { call, code: RefusalCode::Forbidden }.to_json().unwrap(),
        );
    }

    // ============================================================ invalid
    let sync_wire = |after: &str| {
        format!(
            r#"{{"after":{after},"feed_id":"{feed}","op":"control_sync","origin":"{origin}","request_id":"{r_known}","type":"relay"}}"#
        )
    };
    g.bad_edit(
        "control_sync_unknown_field",
        "control_sync_with_feed_id",
        "unknown_field",
        |v| v["mailbox"] = json!(1),
    );
    g.bad_edit(
        "control_sync_feed_id_null",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["feed_id"] = Value::Null,
    );
    g.bad(
        "control_sync_duplicate_key",
        "control_sync",
        "to_station",
        "not_strict",
        format!(
            r#"{{"after":2,"after":3,"feed_id":"{feed}","op":"control_sync","origin":"{origin}","request_id":"{r_known}","type":"relay"}}"#
        ),
    );
    g.bad_edit(
        "control_sync_after_without_a_feed_id",
        "control_sync_without_feed_id",
        "malformed",
        |v| v["after"] = json!(5),
    );
    g.bad_edit(
        "control_sync_origin_with_a_path",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["origin"] = json!(format!("{origin}/")),
    );
    g.bad_edit(
        "control_sync_origin_not_lowercase",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["origin"] = json!("https://Station-dev.agora.build"),
    );
    g.bad_edit(
        "control_sync_origin_plain_http",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["origin"] = json!("http://station-dev.agora.build"),
    );
    g.bad_edit(
        "control_sync_feed_id_not_uuid_v4",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["feed_id"] = json!("6f1c2b3a-4d5e-5f60-8a7b-9c0d1e2f3a4b"),
    );
    g.bad_edit(
        "control_sync_feed_id_not_lowercase",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["feed_id"] = json!(feed.to_uppercase()),
    );
    g.bad(
        "control_sync_after_a_fraction",
        "control_sync",
        "to_station",
        "not_strict",
        sync_wire("1.5"),
    );
    g.bad(
        "control_sync_after_an_unsafe_integer",
        "control_sync",
        "to_station",
        "not_strict",
        sync_wire("9007199254740992"),
    );
    g.bad(
        "control_sync_after_negative",
        "control_sync",
        "to_station",
        "malformed",
        sync_wire("-1"),
    );
    g.bad_edit(
        "control_sync_after_missing",
        "control_sync_with_feed_id",
        "malformed",
        |v| {
            v.as_object_mut().unwrap().remove("after");
        },
    );
    g.bad_edit(
        "control_sync_after_as_text",
        "control_sync_with_feed_id",
        "malformed",
        |v| v["after"] = json!("2"),
    );
    // Correlation: the call's id is required, a lowercase UUID v4.
    // (`r_known` with its version nibble made 5.)
    let not_v4 = format!("{}5{}", &r_known[..14], &r_known[15..]);
    assert!(!atem_client::session::wire::is_uuid_v4(&not_v4));
    for (name, from) in [
        ("control_sync", "control_sync_with_feed_id"),
        ("control_sync_result", "control_sync_result_with_records"),
    ] {
        g.bad_edit(
            &format!("{name}_request_id_missing"),
            from,
            "malformed",
            |v| {
                v.as_object_mut().unwrap().remove("request_id");
            },
        );
        g.bad_edit(&format!("{name}_request_id_null"), from, "malformed", |v| {
            v["request_id"] = Value::Null
        });
        g.bad_edit(
            &format!("{name}_request_id_upper_case"),
            from,
            "malformed",
            |v| v["request_id"] = json!(r_known.to_uppercase()),
        );
        g.bad_edit(
            &format!("{name}_request_id_not_uuid_v4"),
            from,
            "malformed",
            |v| v["request_id"] = json!(not_v4),
        );
    }
    g.bad_edit(
        "control_sync_not_a_relay_message",
        "control_sync_with_feed_id",
        "wrong_message",
        |v| v["type"] = json!("session"),
    );
    let wire = g.wires["control_sync_with_feed_id"].clone();
    g.bad(
        "a_call_read_as_a_stations_message",
        "control_sync",
        "to_host",
        "wrong_message",
        wire,
    );
    let wire = g.wires["heads_two_stations"].clone();
    g.bad(
        "a_stations_message_read_as_a_call",
        "heads",
        "to_station",
        "wrong_message",
        wire,
    );
    g.bad(
        "a_json_array",
        "control_sync",
        "to_station",
        "wrong_message",
        "[]",
    );
    g.bad("not_json", "control_sync", "to_station", "not_strict", "{");
    let push = r#"{"hints":[],"op":"push_hint","type":"relay"}"#;
    g.bad(
        "another_relay_message_to_a_station",
        "control_sync",
        "to_station",
        "wrong_message",
        push,
    );
    g.bad(
        "another_relay_message_to_a_host",
        "heads",
        "to_host",
        "wrong_message",
        push,
    );

    // control_sync_result
    let result_wire = |head: u64, records: &str| {
        format!(
            r#"{{"after":0,"feed_id":"{feed}","head":{head},"op":"control_sync_result","origin":"{origin}","records":{records},"request_id":"{r_first}","station_time":{STATION_TIME},"type":"relay"}}"#
        )
    };
    // A page of one record that is no record (any JSON value is read), for the
    // variants of a page's structure to change.
    let base = "control_sync_result_empty_feed";
    let one = |v: &mut Value| {
        v["head"] = json!(1);
        v["records"] = json!([{"feed_seq": 1, "record": 0}]);
    };
    g.bad_edit(
        "control_sync_result_unknown_field",
        base,
        "unknown_field",
        |v| v["more"] = json!(true),
    );
    g.bad_edit(
        "control_sync_result_item_unknown_field",
        base,
        "unknown_field",
        |v| {
            one(v);
            v["records"][0]["extra"] = json!(1)
        },
    );
    g.bad_edit(
        "control_sync_result_item_without_a_record",
        base,
        "malformed",
        |v| {
            one(v);
            v["records"][0].as_object_mut().unwrap().remove("record");
        },
    );
    g.bad_edit("control_sync_result_65_records", base, "too_large", |v| {
        v["head"] = json!(65);
        v["records"] = Value::Array(
            (1..=65)
                .map(|i| json!({"feed_seq": i, "record": 0}))
                .collect(),
        );
    });
    g.bad_edit(
        "control_sync_result_feed_seq_above_the_head",
        base,
        "malformed",
        |v| {
            one(v);
            v["records"][0]["feed_seq"] = json!(2)
        },
    );
    g.bad_edit(
        "control_sync_result_feed_seq_not_ascending",
        base,
        "malformed",
        |v| {
            v["head"] = json!(2);
            v["records"] = json!([{"feed_seq": 2, "record": 0}, {"feed_seq": 1, "record": 0}]);
        },
    );
    g.bad_edit(
        "control_sync_result_feed_seq_twice",
        base,
        "malformed",
        |v| {
            v["head"] = json!(2);
            v["records"] = json!([{"feed_seq": 1, "record": 0}, {"feed_seq": 1, "record": 0}]);
        },
    );
    g.bad_edit(
        "control_sync_result_feed_seq_zero",
        base,
        "malformed",
        |v| {
            one(v);
            v["records"][0]["feed_seq"] = json!(0)
        },
    );
    g.bad_edit("control_sync_result_head_as_text", base, "malformed", |v| {
        v["head"] = json!("0")
    });
    g.bad_edit(
        "control_sync_result_origin_with_a_path",
        base,
        "malformed",
        |v| v["origin"] = json!(format!("{origin}/")),
    );
    g.bad_edit(
        "control_sync_result_feed_id_not_uuid_v4",
        base,
        "malformed",
        |v| v["feed_id"] = json!("not-a-feed"),
    );
    g.bad_edit(
        "control_sync_result_station_time_missing",
        base,
        "malformed",
        |v| {
            v.as_object_mut().unwrap().remove("station_time");
        },
    );
    g.bad_edit(
        "control_sync_result_records_not_an_array",
        base,
        "malformed",
        |v| v["records"] = json!({}),
    );
    // Correlation: the echoed `after` is required, and the records are
    // strictly after it; a page whose head is below its after holds none.
    g.bad_edit(
        "control_sync_result_after_missing",
        "control_sync_result_with_records",
        "malformed",
        |v| {
            v.as_object_mut().unwrap().remove("after");
        },
    );
    g.bad_edit(
        "control_sync_result_after_null",
        "control_sync_result_with_records",
        "malformed",
        |v| v["after"] = Value::Null,
    );
    g.bad_edit(
        "control_sync_result_record_at_after",
        base,
        "malformed",
        |v| {
            v["after"] = json!(1);
            v["head"] = json!(2);
            v["records"] = json!([{"feed_seq": 1, "record": 0}, {"feed_seq": 2, "record": 0}]);
        },
    );
    g.bad_edit(
        "control_sync_result_record_below_after",
        base,
        "malformed",
        |v| {
            v["after"] = json!(2);
            v["head"] = json!(3);
            v["records"] = json!([{"feed_seq": 1, "record": 0}, {"feed_seq": 3, "record": 0}]);
        },
    );
    g.bad_edit(
        "control_sync_result_head_below_after_with_records",
        base,
        "malformed",
        |v| {
            v["after"] = json!(5);
            v["head"] = json!(3);
            v["records"] = json!([{"feed_seq": 6, "record": 0}]);
        },
    );
    g.bad(
        "control_sync_result_duplicate_key_inside_a_record",
        "control_sync_result",
        "to_host",
        "not_strict",
        result_wire(1, r#"[{"feed_seq":1,"record":{"a":1,"a":2}}]"#),
    );
    g.bad(
        "control_sync_result_fraction_inside_a_record",
        "control_sync_result",
        "to_host",
        "not_strict",
        result_wire(1, r#"[{"feed_seq":1,"record":{"a":1.5}}]"#),
    );
    g.bad(
        "control_sync_result_unsafe_integer_inside_a_record",
        "control_sync_result",
        "to_host",
        "not_strict",
        result_wire(1, r#"[{"feed_seq":1,"record":{"a":9007199254740992}}]"#),
    );
    g.bad(
        "control_sync_result_lone_surrogate_inside_a_record",
        "control_sync_result",
        "to_host",
        "not_strict",
        result_wire(1, r#"[{"feed_seq":1,"record":"\ud800"}]"#),
    );
    g.bad(
        "control_sync_result_record_nested_past_the_depth_bound",
        "control_sync_result",
        "to_host",
        "not_strict",
        result_wire(
            1,
            &format!(
                r#"[{{"feed_seq":1,"record":{}{}}}]"#,
                "[".repeat(200),
                "]".repeat(200)
            ),
        ),
    );
    // The byte bound (R9.9: 262,144 bytes as sent, before any parse) for each
    // call that can carry a large page: a page's record (any JSON value, here
    // one long string) and a fetch result's entry (here a signed object of
    // log L whose signature is padded). A text at the bound is read, one byte
    // over (and well over, 300,000) is `too_large`; the pair share a prefix and
    // a suffix and differ in the fill by one. The other calls are bounded by
    // their counts and grammars well below it.
    let at_bound = {
        let page_prefix = format!(
            r#"{{"after":0,"feed_id":"{feed}","head":1,"op":"control_sync_result","origin":"{origin}","records":[{{"feed_seq":1,"record":""#
        );
        let page_suffix = format!(
            r#""}}],"request_id":"{r_bound}","station_time":{STATION_TIME},"type":"relay"}}"#
        );
        let fetch_entry = |label: &str| {
            let e = entry(label)["entry"].clone();
            let prefix = format!(
                r#"{{"entries":[{{"body":{},"sig":"{}"#,
                e["body"],
                s(&e, "sig")
            );
            (prefix, s(&e, "sig").len())
        };
        let fetch_suffix = format!(
            r#""}}],"head":{{"hash":"{}","seq":{}}},"op":"membership_fetch_result","type":"relay"}}"#,
            log_head.hash.to_hex(),
            log_head.seq
        );
        let recipe = |prefix: &str, fill: &str, suffix: &str, bytes: usize| {
            json!({"prefix": prefix, "fill": fill, "count": bytes - prefix.len() - suffix.len(),
                "suffix": suffix, "bytes": bytes})
        };
        // The first entry of log L whose padded signature is still base64url
        // at the bound (a length of 1 mod 4 can't be).
        let (label, fetch_prefix) = ["E3", "E4", "E5", "E6"]
            .into_iter()
            .map(|label| (label, fetch_entry(label)))
            .find(|(_, (prefix, sig_len))| {
                (sig_len + RELAY_MAX_BYTES - prefix.len() - fetch_suffix.len()) % 4 != 1
            })
            .map(|(label, (prefix, _))| (label, prefix))
            .unwrap();
        let fetch_at_bound = recipe(&fetch_prefix, "A", &fetch_suffix, RELAY_MAX_BYTES);
        for (op, prefix, fill, suffix) in [
            ("control_sync_result", &page_prefix, "x", &page_suffix),
            ("membership_fetch_result", &fetch_prefix, "A", &fetch_suffix),
        ] {
            for (what, bytes) in [
                ("over_262144_bytes", RELAY_MAX_BYTES + 1),
                ("300000_bytes", 300_000),
            ] {
                g.invalid.push(json!({
                    "name": format!("{op}_{what}"),
                    "op": op, "reader": "to_host", "code": "too_large",
                    "wire_fill": recipe(prefix, fill, suffix, bytes),
                }));
            }
        }
        json!([
            {
                "name": "control_sync_result_at_262144_bytes",
                "op": "control_sync_result", "direction": "to_host",
                "note": "exactly the bound: a page of one record that is a string of 'x' (not a record: it doesn't parse, the page standing); the one byte longer text is control_sync_result_over_262144_bytes",
                "wire_fill": recipe(&page_prefix, "x", &page_suffix, RELAY_MAX_BYTES),
                "accepts": {"head": 1, "records": 1, "records_parse": [false]},
            },
            {
                "name": "membership_fetch_result_at_262144_bytes",
                "op": "membership_fetch_result", "direction": "to_host",
                "note": format!("exactly the bound, the same bound as every other relay message (no 512 KiB exemption: only stage 3's mailbox calls get that): one entry of log L ({label}) whose signature is padded with 'A', so it is read as a message but its signature would not verify; the one byte longer text is membership_fetch_result_over_262144_bytes"),
                "wire_fill": fetch_at_bound,
                "accepts": {"head": log_head.to_json(), "entries": 1},
            },
        ])
    };

    // heads
    let h = "heads_two_stations";
    g.bad_edit("heads_unknown_mailbox_field", h, "unknown_field", |v| {
        v["mailbox"] = json!({"head": 1, "mailbox_id": feed})
    });
    g.bad_edit("heads_a_feed_twice", h, "malformed", |v| {
        v["feeds"][1] = v["feeds"][0].clone()
    });
    g.bad_edit("heads_65_feeds", h, "too_large", |v| {
        v["feeds"] = Value::Array((0..65).map(|_| json!(0)).collect())
    });
    g.bad_edit("heads_membership_seq_zero", h, "malformed", |v| {
        v["membership"]["seq"] = json!(0)
    });
    g.bad_edit("heads_membership_hash_not_lowercase", h, "malformed", |v| {
        v["membership"]["hash"] = json!(log_head.hash.to_hex().to_uppercase())
    });
    g.bad_edit("heads_membership_unknown_field", h, "unknown_field", |v| {
        v["membership"]["extra"] = json!(1)
    });
    g.bad_edit("heads_membership_missing", h, "malformed", |v| {
        v.as_object_mut().unwrap().remove("membership");
    });
    g.bad_edit("heads_feeds_missing", h, "malformed", |v| {
        v.as_object_mut().unwrap().remove("feeds");
    });
    g.bad_edit("heads_feed_unknown_field", h, "unknown_field", |v| {
        v["feeds"][0]["extra"] = json!(1)
    });

    // control_ack
    let a = "control_ack_two_results";
    g.bad_edit("control_ack_unknown_field", a, "unknown_field", |v| {
        v["extra"] = json!(1)
    });
    g.bad_edit("control_ack_65_results", a, "too_large", |v| {
        v["results"] = Value::Array((0..65).map(|_| json!(0)).collect())
    });
    g.bad_edit("control_ack_a_record_twice", a, "malformed", |v| {
        v["results"] = json!([v["results"][0].clone(), v["results"][0].clone()])
    });
    g.bad_edit("control_ack_effects_out_of_order", a, "malformed", |v| {
        v["results"][1]["effects"] = json!([
            {"effect": "interrupt", "result": "applied"},
            {"effect": "revocation", "result": "duplicate"}
        ])
    });
    g.bad_edit(
        "control_ack_effects_no_record_carries",
        a,
        "malformed",
        |v| {
            v["results"][0]["effects"] = json!([
                {"effect": "cover", "result": "applied"},
                {"effect": "revocation", "result": "applied"}
            ])
        },
    );
    g.bad_edit("control_ack_effects_empty", a, "malformed", |v| {
        v["results"][0]["effects"] = json!([])
    });
    g.bad_edit("control_ack_effects_three", a, "malformed", |v| {
        v["results"][0]["effects"] = json!([
            {"effect": "revocation", "result": "applied"},
            {"effect": "interrupt", "result": "applied"},
            {"effect": "hold", "result": "applied"}
        ])
    });
    g.bad_edit("control_ack_a_result_by_entry", a, "unknown_field", |v| {
        v["results"][0]["entry"] = json!({"seq": 6, "entry_hash": log_head.hash.to_hex()})
    });
    g.bad_edit(
        "control_ack_a_result_without_record_id",
        a,
        "malformed",
        |v| {
            v["results"][0].as_object_mut().unwrap().remove("record_id");
        },
    );
    g.bad_edit("control_ack_an_unknown_result", a, "malformed", |v| {
        v["results"][0]["effects"][0]["result"] = json!("maybe")
    });
    g.bad_edit("control_ack_host_trust_gen_zero", a, "malformed", |v| {
        v["host_trust_gen"] = json!(0)
    });
    g.bad_edit(
        "control_ack_genesis_hash_not_lowercase",
        a,
        "malformed",
        |v| v["genesis_hash"] = json!(genesis.to_hex().to_uppercase()),
    );
    g.bad_edit("control_ack_cursor_missing", a, "malformed", |v| {
        v.as_object_mut().unwrap().remove("cursor");
    });
    g.bad_edit(
        "control_ack_result_unknown_field",
        a,
        "unknown_field",
        |v| v["results"][0]["extra"] = json!(1),
    );
    g.bad_edit("control_ack_account_id_empty", a, "malformed", |v| {
        v["account_id"] = json!("")
    });
    g.bad_edit("control_ack_feed_id_missing", a, "malformed", |v| {
        v.as_object_mut().unwrap().remove("feed_id");
    });
    // Typed reasons (O5): `why` refuses the whole ack when it isn't a
    // well-formed reason beside an effect not in force.
    let r = "control_ack_with_reasons";
    for (name, why) in [
        ("control_ack_why_null", Value::Null),
        ("control_ack_why_not_a_string", json!(7)),
        ("control_ack_why_empty", json!("")),
        (
            "control_ack_why_over_64_bytes",
            json!("z".repeat(MAX_WHY_BYTES + 1)),
        ),
        ("control_ack_why_upper_case", json!("Not_after_hold")),
        (
            "control_ack_why_outside_the_characters",
            json!("not-after-hold"),
        ),
    ] {
        g.bad_edit(name, r, "malformed", |v| {
            v["results"][0]["effects"][0]["why"] = why
        });
    }
    g.bad_edit("control_ack_why_beside_applied", r, "malformed", |v| {
        v["results"][2]["effects"][0]["why"] = json!("order")
    });
    g.bad_edit("control_ack_why_beside_duplicate", r, "malformed", |v| {
        v["results"][3]["effects"][0]["why"] = json!("order")
    });
    g.bad_edit(
        "control_ack_effect_unknown_field",
        r,
        "unknown_field",
        |v| v["results"][0]["effects"][0]["reason"] = json!("not_after_hold"),
    );
    let wire = g.wires[r].clone();
    let doubled = wire.replacen(
        r#""why":"not_after_hold""#,
        r#""why":"order","why":"not_after_hold""#,
        1,
    );
    assert_ne!(doubled, wire);
    g.bad(
        "control_ack_why_duplicate_key",
        "control_ack",
        "to_station",
        "not_strict",
        doubled,
    );

    // membership_fetch
    let f = "membership_fetch";
    g.bad_edit("membership_fetch_unknown_field", f, "unknown_field", |v| {
        v["feed_id"] = json!(feed)
    });
    g.bad_edit("membership_fetch_after_null", f, "malformed", |v| {
        v["after"] = Value::Null
    });
    g.bad_edit("membership_fetch_after_missing", f, "malformed", |v| {
        v.as_object_mut().unwrap().remove("after");
    });

    // membership_fetch_result
    let r = "membership_fetch_result_no_entries";
    g.bad_edit("membership_fetch_result_65_entries", r, "too_large", |v| {
        v["entries"] = Value::Array((0..65).map(|_| json!(0)).collect())
    });
    g.bad_edit(
        "membership_fetch_result_an_entry_that_is_not_an_object",
        r,
        "malformed",
        |v| v["entries"] = json!([0]),
    );
    g.bad_edit(
        "membership_fetch_result_head_seq_zero",
        r,
        "malformed",
        |v| v["head"]["seq"] = json!(0),
    );
    g.bad_edit(
        "membership_fetch_result_head_hash_not_hex",
        r,
        "malformed",
        |v| v["head"]["hash"] = json!("beb1"),
    );
    g.bad_edit(
        "membership_fetch_result_echoes_after",
        r,
        "unknown_field",
        |v| v["after"] = json!(2),
    );
    g.bad_edit(
        "membership_fetch_result_carries_more",
        r,
        "unknown_field",
        |v| v["more"] = json!(false),
    );
    g.bad_edit(
        "membership_fetch_result_entries_missing",
        r,
        "malformed",
        |v| {
            v.as_object_mut().unwrap().remove("entries");
        },
    );

    // the three refusals
    for call in [
        RefusedCall::ControlSync,
        RefusedCall::MembershipFetch,
        RefusedCall::ControlAck,
    ] {
        let op = call.op();
        let name = |what: &str| format!("{op}_{what}");
        g.bad_edit(&name("unknown_code"), op, "malformed", |v| {
            v["code"] = json!("not_found")
        });
        g.bad_edit(&name("code_null"), op, "malformed", |v| {
            v["code"] = Value::Null
        });
        g.bad_edit(&name("code_missing"), op, "malformed", |v| {
            v.as_object_mut().unwrap().remove("code");
        });
        g.bad_edit(&name("code_not_lowercase"), op, "malformed", |v| {
            v["code"] = json!("Forbidden")
        });
        g.bad_edit(&name("names_a_feed"), op, "unknown_field", |v| {
            v["feed_id"] = json!(feed)
        });
        g.bad(
            &name("duplicate_key"),
            op,
            "to_host",
            "not_strict",
            format!(r#"{{"code":"forbidden","code":"forbidden","op":"{op}","type":"relay"}}"#),
        );
        let wire = g.wires[op].clone();
        g.bad(
            &name("read_as_a_call"),
            op,
            "to_station",
            "wrong_message",
            wire,
        );
    }

    // ============================================================ matching
    // Whether a page answers a call (`ControlSyncResult::answers`): the same
    // request_id, origin, feed (when the call named one) and after. Each
    // case's result read against each of its calls: `answers`, or the first
    // field that differs. Every text is a builder's: a changed golden is
    // read and written again.
    let rebuilt = |name: &str, edit: &dyn Fn(&mut Value)| -> String {
        let mut v = g.parsed(name);
        edit(&mut v);
        ControlSyncResult::decode(v.to_string().as_bytes())
            .unwrap()
            .to_json()
            .unwrap()
            .to_string()
    };
    let call = |name: &str| json!(g.wires[name]);
    let answer = |name: &str| json!(g.wires[name]);
    let retry = json!(sync(&r_retry, Some(&feed), 2).to_string());
    let known = "control_sync_with_feed_id";
    let records = "control_sync_result_with_records";
    let matching = |name: &str, note: &str, calls: Vec<Value>, result: Value, verdicts: &[&str]| json!({"name": name, "note": note, "calls": calls, "result": result, "verdicts": verdicts});
    let matching = vec![
        matching(
            "the_answer_to_its_call",
            "control_sync_result_with_records answers control_sync_with_feed_id: the same request_id, origin, feed and after",
            vec![call(known)],
            answer(records),
            &["answers"],
        ),
        matching(
            "discovery_answered_on_the_current_feed",
            "a call that named no feed (initial discovery, after 0) is answered on whichever feed the result names: the account's current one (here A2)",
            vec![call("control_sync_without_feed_id")],
            answer("control_sync_result_empty_feed"),
            &["answers"],
        ),
        matching(
            "a_named_feed_read_from_0_answers_on_its_feed",
            "control_sync_result_from_0 answers control_sync_with_feed_id_from_0: a call that named its feed and asked from 0 is answered by a page on that feed that echoes its request_id and after 0",
            vec![call("control_sync_with_feed_id_from_0")],
            answer("control_sync_result_from_0"),
            &["answers"],
        ),
        matching(
            "a_named_feed_read_from_0_is_answered_on_that_feed_only",
            "after 0 is no discovery when the call names its feed: the page that answers a discovery call (control_sync_result_empty_feed, on A2), under this call's id, answers nothing",
            vec![call("control_sync_with_feed_id_from_0")],
            json!(rebuilt(
                "control_sync_result_empty_feed",
                &|v| v["request_id"] = json!(r_from_0)
            )),
            &["feed_id"],
        ),
        matching(
            "a_feed_gone_back_answers_its_call",
            "a page whose head is below the call's after on the same feed answers its call: it is empty, and the host rescans the feed from 0 instead of moving its cursor",
            vec![call("control_sync_at_the_largest_position")],
            answer("control_sync_result_head_below_after"),
            &["answers"],
        ),
        matching(
            "another_calls_id",
            "the same page under another request_id answers no call this host made: it advances nothing",
            vec![call(known)],
            json!(rebuilt(records, &|v| v["request_id"] = json!(r_other))),
            &["request_id"],
        ),
        matching(
            "another_origin",
            "the same page from another Station (B's origin): no answer",
            vec![call(known)],
            json!(rebuilt(records, &|v| v["origin"] = json!(origin_b))),
            &["origin"],
        ),
        matching(
            "another_feed",
            "a call that named a feed (A) is answered only on that feed: a result on another feed (A2) answers nothing, even under the call's id (a named feed gone stale is control_sync_refused)",
            vec![call(known)],
            json!(rebuilt(records, &|v| v["feed_id"] = json!(feed_a2))),
            &["feed_id"],
        ),
        matching(
            "another_after",
            "the call's id on a page that echoes another after (1, not 2): no answer",
            vec![call(known)],
            json!(rebuilt(records, &|v| v["after"] = json!(1))),
            &["after"],
        ),
        matching(
            "a_discovery_call_is_answered_from_the_start_only",
            "a call that named no feed asked from 0: a page that echoes another after answers it on no feed",
            vec![call("control_sync_without_feed_id")],
            json!(rebuilt(records, &|v| v["request_id"] = json!(r_first))),
            &["after"],
        ),
        matching(
            "two_calls_at_the_same_cursor",
            "two calls at the same cursor (after 2 on feed A: the first and a retry after its timeout, or a new link generation's call) differ only by their request_id, so a page answers exactly one of them: here the retry",
            vec![call(known), retry.clone()],
            json!(rebuilt(records, &|v| v["request_id"] = json!(r_retry))),
            &["request_id", "answers"],
        ),
        matching(
            "a_late_reply_to_a_retired_call",
            "the first call (control_sync_with_feed_id) timed out and was retired, and the host asked again at the same cursor with a fresh id: the first call's late page (control_sync_result_with_records) doesn't answer the live call, so it advances nothing and opens no gate",
            vec![retry],
            answer(records),
            &["request_id"],
        ),
    ];

    json!({
        "name": STATION_CALLS,
        "kind": "vectors",
        "requires": "r9",
        "note": "The six Station calls (control_sync, control_sync_result, heads, control_ack, membership_fetch, membership_fetch_result) and the three refusals (control_sync_refused, membership_fetch_refused, control_ack_refused) of host-work-v1 §11.4, as the shared core's own builders write them (a host makes them with its control feeds on). `calls`: each valid message `{name, op, direction, note, fields, wire, judged?, hand_assembled?}`. `wire` is the exact text: compact, keys in RFC 8785 order (the builders' order), no whitespace; `direction` says who reads it (`to_station`: a host's call, `to_host`: a Station's message; the other reader refuses it as another message); `fields` are what it decodes to (an absent optional field is absent; every value as sent, a page's record as a value). `judged`, for a page: the control parser's verdict on each record, parallel to the records (`parses` with the `record_id`, or not with its parse `error`): a record the parser refuses never costs the page, the feed's position or the records after it. A Station builder can't write such a record (a Station serves only what it stored), so that page's text is a builder's page with the records put in their slots and its case says `hand_assembled: true`: a Station builder given its `fields` refuses it, with the parse code of the first record the parser refuses (that a null or a string record is a record the parser refuses, and the page stands, is Atem's reading of \"any JSON type\", agreed with Astation on 2026-11-13, #120 comment 6848326392: a strict-JSON page may hold individually invalid records, whose evidence is kept, which aren't applied, and whose delivery is no application evidence). `at_the_bound`: valid texts of exactly `max_message_bytes` bytes, as `wire_fill` recipes `{name, op, direction, note, wire_fill, accepts}` (`accepts`: what the reader gives back: the head, the number of records or entries and, for a page, whether each record parses: `records_parse`), one for each call that can carry a large page (a page's record, a fetch result's entry): the bound is the same for both, `membership_fetch_result` included. `invalid`: texts a reader refuses `{name, op, reader, code, wire}` with the code it gives (`too_large`, `not_strict`, `wrong_message`, `unknown_field` or `malformed`); each has one fault (a text with two is refused by whichever the reader reaches first: the size bound, the strict parse, the message and its op, unknown fields, then the fields' values); `wire_fill` stands for a text of `bytes` bytes written as `prefix`, `count` times `fill`, then `suffix`; the over-the-bound texts of both large-page calls are 262,145 and 300,000 bytes. `max_message_bytes` is R9.9's bound for every relay message, in bytes as sent, checked before any parse. `why_codes` is the shared vocabulary of typed reasons (O5, host-work-v1 §11.4 wire rule 10, for Astation's sign-off), in the core's order: a well-formed reason outside it is a later version's, read as unrecognized. Correlation (amended in place on Astation's request, #164 comment 6858189009; unshipped, so no new version): a `control_sync` carries `request_id`, a lowercase UUID v4 the host makes fresh for every call (a timeout's retry and a new link generation's call included; here test ids), and its `control_sync_result` carries the same `request_id` and echoes the call's `after`; a page's records are strictly after its `after`, ascending and none above `head` (gaps legal), so a page whose `head` is below its `after` (the feed went back on the same id: the host rescans) holds none. `matching`: whether a result answers a call, by the shared helper (`ControlSyncResult::answers`, the bindings' `relay_control_sync_answers`) `{name, note, calls, result, verdicts}`: `calls` are call texts, `result` a result text (each a builder's), and `verdicts`, parallel to `calls`, is the helper's verdict on the result for each: `answers` (the same `request_id`, origin, feed when the call named one, and `after`), else the first field that differs, in that order (`request_id`, `origin`, `feed_id`, `after`); a call that names its feed is answered on that feed only, from 0 too (the host's first read of the announced feed or its rescan: `control_sync_with_feed_id_from_0`), and only a call that names none is discovery. The link generation, account and genesis the host captured with its call are the caller's to compare, and only its one live call counts: a retired call's late page answers nothing live. The three refusals stay metadata-free: no id, no cursor. Every valid text is strict I-JSON; `scripts/check-r9-vectors.py` reads every text, valid and invalid, with a reader written from the spec.",
        "max_message_bytes": RELAY_MAX_BYTES,
        // The shared vocabulary of reasons (O5), written out by hand in the
        // core's order; the runner holds it equal to `Why::vocabulary`.
        "why_codes": [
            "principal_unknown", "signer_unknown", "list_frozen", "not_revoked",
            "wrong_account", "bad_signature", "key_mismatch", "signer_not_allowed",
            "removed_manager", "not_a_service", "order", "after_revoke", "collision",
            "not_newer", "possible_replay", "not_after_hold",
        ],
        "calls": g.calls,
        "at_the_bound": at_bound,
        "invalid": g.invalid,
        "matching": matching,
        "custody": custody_call_vectors(),
    })
}

// ------------------------------------- the custody frames (#234, row 2)
//
// `custody` in `r9-vectors-station-calls`: unlock custody's `custody_put`
// and `custody_put_result` (e2e-encryption.md "Unlock custody (#234)", "The
// Station"), as the shared core's builders write them, with texts at the
// bound, refused texts and correlation. They sit under their own key, apart
// from §11.4's calls, so that the binding suites, which learn these frames
// with custody's exports (plan row 5), read the rest of the file as before.
// Every custody object a golden carries is one of `custody/custody-v1.json`'s,
// as its compact JSON (`custody_frames_carry_the_custody_vectors_objects`).

use atem_client::control::{CustodyPut, CustodyPutResult};
use atem_client::custody::{Code as CustodyCode, Outcome, ReferenceStore};

/// `custody/custody-v1.json`'s objects by name, each as its compact JSON
/// (that file holds `epoch` 2^53, beyond strict I-JSON: read as plain JSON).
fn custody_objects() -> BTreeMap<String, String> {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    file["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (s(o, "name").to_owned(), o["object"].to_string()))
        .collect()
}

/// `custody/custody-v1.json`'s device list at each head (log L and C7 to
/// C13), as the custody vectors' Station judged them.
fn custody_lists() -> BTreeMap<u64, Membership> {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    let entries: Vec<Entry> = file["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| Entry::from_strict(&strict(&item["entry"])).unwrap())
        .collect();
    let genesis = Hash32::from_hex(s(&file["inputs"], "genesis_hash")).unwrap();
    let now = HostNow {
        wall_ms: 1_793_264_500_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    (1..=entries.len())
        .map(|head| {
            let list = Membership::verify_chain(
                s(&file["inputs"], "account_id"),
                &genesis,
                &entries[..head],
                &now,
            )
            .unwrap()
            .membership;
            (head as u64, list)
        })
        .collect()
}

/// The side `direction` names reading a custody frame: the fields it
/// decodes to.
fn read_custody(direction: &str, bytes: &[u8]) -> Result<Value, RelayError> {
    read_call(direction, bytes).map(|(fields, _)| fields)
}

/// A custody golden's message, as the core's builders write it from its
/// `fields` (each object as the compact JSON of its value).
fn build_custody(case: &Value) -> String {
    let f = &case["fields"];
    match s(case, "op") {
        "custody_put" => CustodyPut::with_object_text(s(f, "request_id"), f["object"].to_string())
            .to_text()
            .unwrap(),
        "custody_put_result" => CustodyPutResult::new(
            s(f, "request_id"),
            Outcome::of_str(s(f, "outcome")).unwrap(),
            f.get("stored").map(Value::to_string),
        )
        .to_text()
        .unwrap(),
        op => panic!("no custody builder for {op}"),
    }
}

/// The message's own type's reader.
fn read_custody_typed(op: &str, bytes: &[u8]) -> Result<(), RelayError> {
    match op {
        "custody_put" => CustodyPut::decode(bytes).map(drop),
        "custody_put_result" => CustodyPutResult::decode(bytes).map(drop),
        op => panic!("no custody reader for {op}"),
    }
}

/// `r9-vectors-station-calls`'s `custody`, as the shared core's builders
/// make it now.
fn custody_call_vectors() -> Value {
    use serde_json::json;
    let objects = custody_objects();
    let object = |name: &str| objects[name].clone();
    let value = |name: &str| serde_json::from_str::<Value>(&objects[name]).unwrap();
    let request = |label: &str| mail_uuid(&format!("custody-calls {label}"), 4);
    let r_put = request("epoch 1 to dev-mac");
    let r_retry = request("epoch 1 to dev-mac, put again");
    let r_unchanged = request("a retry of the same bytes");
    let r_conflict = request("another sealing at the same order");
    let r_superseded = request("a lower order");
    let r_slot = request("a refusal with the slot's copy");
    let r_empty = request("a refusal on an empty slot");
    let r_malformed = request("an object that is no copy");
    let r_other_host = request("a copy of host-a on host-b's link");
    let r_bound = request("at the bound");
    let mut g = CallBook {
        calls: Vec::new(),
        invalid: Vec::new(),
        wires: BTreeMap::new(),
    };
    let put = |request_id: &str, object: &str| {
        CustodyPut::with_object_text(request_id, object)
            .to_text()
            .unwrap()
    };
    let answer = |request_id: &str, outcome: Outcome, stored: Option<&str>| {
        CustodyPutResult::new(request_id, outcome, stored.map(|n| objects[n].clone()))
            .to_text()
            .unwrap()
    };
    let valid =
        |g: &mut CallBook, name: &str, op: &str, note: &str, fields: Value, text: String| {
            let direction = if op == "custody_put" {
                "to_station"
            } else {
                "to_host"
            };
            let message: Value = serde_json::from_str(&text).unwrap();
            g.valid(name, op, direction, note, fields, message);
            assert_eq!(g.wires[name], text, "{name}: the builder's compact text");
        };

    // -------------------------------------------------------- custody_put
    valid(
        &mut g,
        "custody_put",
        "custody_put",
        "host-a's epoch 1 copy for dev-mac (custody-v1's e1-dev-mac) put on its Station link: request_id names this put (a fresh lowercase UUID v4 for every put), object is the copy as its exact text (the Station stores and serves those bytes)",
        json!({"request_id": r_put, "object": value("e1-dev-mac")}),
        put(&r_put, &object("e1-dev-mac")),
    );
    valid(
        &mut g,
        "custody_put_of_an_object_that_is_no_copy",
        "custody_put",
        "a put whose object isn't a custody copy (custody-v1's unknown-field: a body field no copy has) is still a custody_put: the frame reads its object only as a JSON object, and the Station answers it malformed (custody_put_result_malformed)",
        json!({"request_id": r_malformed, "object": value("unknown-field")}),
        put(&r_malformed, &object("unknown-field")),
    );

    // ------------------------------------------------- custody_put_result
    // Each result is the core's reference Station's answer (its put rule,
    // `put_check`, on custody-v1's objects at its heads), never written by
    // hand: the puts before it, its own put, and what the golden names.
    let lists = custody_lists();
    let answer_of = |puts: &[(u64, &str, &str)]| {
        let mut store = ReferenceStore::default();
        let mut last = None;
        for (head, name, link_host) in puts {
            last = Some(store.put(objects[*name].as_bytes(), link_host, &lists[head]));
        }
        last.unwrap()
    };
    type Scenario<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a [(u64, &'a str, &'a str)],
        Outcome,
        Option<&'a str>,
    );
    let results: [Scenario; 8] = [
        (
            "custody_put_result_stored",
            "the answer to custody_put (its request_id): stored, the slot's object after the put is the put's own, verbatim (custody-v1's dev-mac-slot, step 0)",
            &r_put,
            &[(6, "e1-dev-mac", "host-a")],
            Outcome::Stored,
            Some("e1-dev-mac"),
        ),
        (
            "custody_put_result_unchanged",
            "the same copy put again (the same jcs(body), sig, enc and ct): unchanged, with the slot's copy (dev-mac-slot, step 1)",
            &r_unchanged,
            &[(6, "e1-dev-mac", "host-a"), (6, "e1-dev-mac", "host-a")],
            Outcome::Unchanged,
            Some("e1-dev-mac"),
        ),
        (
            "custody_put_result_conflict",
            "another copy at the slot's order (e1-conflict): custody_conflict, with the slot's copy (dev-mac-slot, step 2)",
            &r_conflict,
            &[(6, "e1-dev-mac", "host-a"), (6, "e1-conflict", "host-a")],
            Outcome::CustodyConflict,
            Some("e1-dev-mac"),
        ),
        (
            "custody_put_result_superseded",
            "a copy below the slot's (e1-dev-mac over e2-dev-mac): custody_superseded, with the slot's copy (dev-mac-slot, step 4)",
            &r_superseded,
            &[(7, "e2-dev-mac", "host-a"), (7, "e1-dev-mac", "host-a")],
            Outcome::CustodySuperseded,
            Some("e2-dev-mac"),
        ),
        (
            "custody_put_result_refused_with_the_slots_copy",
            "a refusal carries the slot's object too: e2-dev-mac, signed at seq 7, put on a Station at 6 whose slot holds e1-dev-mac: head_unknown (refusal-with-the-slots-copy, step 1)",
            &r_slot,
            &[(6, "e1-dev-mac", "host-a"), (6, "e2-dev-mac", "host-a")],
            Outcome::Refused(CustodyCode::HeadUnknown),
            Some("e1-dev-mac"),
        ),
        (
            "custody_put_result_refused_on_an_empty_slot",
            "a refusal on an empty slot: no stored (dev-phone's copy, deleted at its demotion; dev-phone-slot, step 2)",
            &r_empty,
            &[(7, "e2-dev-phone", "host-a"), (8, "e2-dev-phone", "host-a")],
            Outcome::Refused(CustodyCode::NotACustodian),
            None,
        ),
        (
            "custody_put_result_malformed",
            "the answer to custody_put_of_an_object_that_is_no_copy: malformed; the put names no slot, so no stored",
            &r_malformed,
            &[(6, "unknown-field", "host-a")],
            Outcome::Refused(CustodyCode::Malformed),
            None,
        ),
        (
            "custody_put_result_not_this_host",
            "host-a's copy put on host-b's link while host-a's slot holds it: not_this_host; it names no slot of the link's host, so no stored (Atem's reading, for Astation's agreement; refusal-with-the-slots-copy, step 2)",
            &r_other_host,
            &[(6, "e1-dev-mac", "host-a"), (6, "e1-dev-mac", "host-b")],
            Outcome::Refused(CustodyCode::NotThisHost),
            None,
        ),
    ];
    for (name, note, request_id, puts, outcome, stored) in results {
        let given = answer_of(puts);
        assert_eq!(
            given.outcome, outcome,
            "{name}: the reference Station's outcome"
        );
        assert_eq!(
            given.stored.as_deref(),
            stored.map(|n| objects[n].as_bytes()),
            "{name}: the reference Station's stored"
        );
        let mut fields = json!({"request_id": request_id, "outcome": outcome.as_str()});
        if let Some(stored) = stored {
            fields["stored"] = value(stored);
        }
        let text = CustodyPutResult::of_answer(request_id, &given)
            .unwrap()
            .to_text()
            .unwrap();
        assert_eq!(text, answer(request_id, outcome, stored), "{name}");
        valid(&mut g, name, "custody_put_result", note, fields, text);
    }

    // ------------------------------------------------------- the bound
    // 262,144 bytes as sent, before any parse, as every relay message: a
    // put's object and a result's stored here one long string field (read
    // by the frame as an object; `put_check` would answer it malformed,
    // over its 16 KiB).
    let recipe = |prefix: &str, suffix: &str, bytes: usize| {
        json!({"prefix": prefix, "fill": "x", "count": bytes - prefix.len() - suffix.len(),
            "suffix": suffix, "bytes": bytes})
    };
    let put_prefix = r#"{"object":{"x":""#;
    let put_suffix = format!(r#""}},"op":"custody_put","request_id":"{r_bound}","type":"relay"}}"#);
    let result_prefix = format!(
        r#"{{"op":"custody_put_result","outcome":"head_unknown","request_id":"{r_bound}","stored":{{"x":""#
    );
    let result_suffix = r#""},"type":"relay"}"#;
    let filled = |prefix: &str, suffix: &str, bytes: usize| {
        format!(
            "{prefix}{}{suffix}",
            "x".repeat(bytes - prefix.len() - suffix.len())
        )
    };
    let object_bytes = |prefix: &str, suffix: &str| {
        let text = filled(prefix, suffix, RELAY_MAX_BYTES);
        CustodyPut::decode(text.as_bytes())
            .map(|p: CustodyPut| p.object_bytes().len())
            .or_else(|_| {
                CustodyPutResult::decode(text.as_bytes())
                    .map(|r: CustodyPutResult| r.stored().unwrap().len())
            })
            .unwrap()
    };
    let at_bound = json!([
        {
            "name": "custody_put_at_262144_bytes",
            "op": "custody_put", "direction": "to_station",
            "note": "exactly the bound: a put whose object is one long string field (read as an object; put_check answers it malformed, over a copy's 16 KiB); the one byte longer text is custody_put_over_262144_bytes",
            "wire_fill": recipe(put_prefix, &put_suffix, RELAY_MAX_BYTES),
            "accepts": {"object_bytes": object_bytes(put_prefix, &put_suffix)},
        },
        {
            "name": "custody_put_result_at_262144_bytes",
            "op": "custody_put_result", "direction": "to_host",
            "note": "exactly the bound: a refusal whose stored is one long string field (read as an object; read_answer moves nothing on it); the one byte longer text is custody_put_result_over_262144_bytes",
            "wire_fill": recipe(&result_prefix, result_suffix, RELAY_MAX_BYTES),
            "accepts": {"outcome": "head_unknown", "stored_bytes": object_bytes(&result_prefix, result_suffix)},
        },
    ]);
    for (op, reader, prefix, suffix) in [
        ("custody_put", "to_station", put_prefix, put_suffix.as_str()),
        (
            "custody_put_result",
            "to_host",
            result_prefix.as_str(),
            result_suffix,
        ),
    ] {
        for (what, bytes) in [
            ("over_262144_bytes", RELAY_MAX_BYTES + 1),
            ("300000_bytes", 300_000),
        ] {
            g.invalid.push(json!({
                "name": format!("{op}_{what}"),
                "op": op, "reader": reader, "code": "too_large",
                "wire_fill": recipe(prefix, suffix, bytes),
            }));
        }
    }

    // --------------------------------------------------------- refused
    let p = "custody_put";
    g.bad_edit("custody_put_unknown_field", p, "unknown_field", |v| {
        v["slot"] = json!("host-a/dev-mac")
    });
    g.bad_edit("custody_put_request_id_missing", p, "malformed", |v| {
        v.as_object_mut().unwrap().remove("request_id");
    });
    g.bad_edit("custody_put_request_id_upper_case", p, "malformed", |v| {
        v["request_id"] = json!(r_put.to_uppercase())
    });
    g.bad_edit("custody_put_request_id_not_uuid_v4", p, "malformed", |v| {
        v["request_id"] = json!(mail_uuid("custody-calls a v5 id", 5))
    });
    g.bad_edit("custody_put_object_missing", p, "malformed", |v| {
        v.as_object_mut().unwrap().remove("object");
    });
    g.bad_edit("custody_put_object_null", p, "malformed", |v| {
        v["object"] = Value::Null
    });
    g.bad_edit("custody_put_object_a_string", p, "malformed", |v| {
        v["object"] = json!(object("e1-dev-mac"))
    });
    g.bad_edit("custody_put_object_an_array", p, "malformed", |v| {
        v["object"] = json!([value("e1-dev-mac")])
    });
    let golden = g.wires[p].clone();
    g.bad(
        "custody_put_object_with_a_duplicate_key",
        p,
        "to_station",
        "not_strict",
        golden.replacen(r#"{"body":{"#, r#"{"body":{"v":1,"#, 1),
    );
    g.bad(
        "custody_put_object_with_a_fraction",
        p,
        "to_station",
        "not_strict",
        golden.replacen(r#""epoch":1,"#, r#""epoch":1.0,"#, 1),
    );
    g.bad(
        "custody_put_read_by_a_host",
        "custody_put",
        "to_host",
        "wrong_message",
        golden.clone(),
    );
    g.bad_edit("custody_put_not_a_relay_message", p, "wrong_message", |v| {
        v["type"] = json!("session")
    });
    let r = "custody_put_result_stored";
    g.bad_edit(
        "custody_put_result_unknown_field",
        r,
        "unknown_field",
        |v| v["code"] = json!("stored"),
    );
    g.bad_edit(
        "custody_put_result_request_id_missing",
        r,
        "malformed",
        |v| {
            v.as_object_mut().unwrap().remove("request_id");
        },
    );
    g.bad_edit(
        "custody_put_result_request_id_upper_case",
        r,
        "malformed",
        |v| v["request_id"] = json!(r_put.to_uppercase()),
    );
    g.bad_edit("custody_put_result_outcome_missing", r, "malformed", |v| {
        v.as_object_mut().unwrap().remove("outcome");
    });
    g.bad_edit("custody_put_result_outcome_unknown", r, "malformed", |v| {
        v["outcome"] = json!("deleted")
    });
    g.bad_edit(
        "custody_put_result_outcome_a_reads_code",
        r,
        "malformed",
        |v| v["outcome"] = json!("stale"),
    );
    g.bad_edit(
        "custody_put_result_outcome_list_behind",
        r,
        "malformed",
        |v| v["outcome"] = json!("list_behind"),
    );
    g.bad_edit(
        "custody_put_result_outcome_upper_case",
        r,
        "malformed",
        |v| v["outcome"] = json!("STORED"),
    );
    g.bad_edit("custody_put_result_stored_null", r, "malformed", |v| {
        v["stored"] = Value::Null
    });
    g.bad_edit("custody_put_result_stored_a_string", r, "malformed", |v| {
        v["stored"] = json!(object("e1-dev-mac"))
    });
    g.bad_edit("custody_put_result_stored_an_array", r, "malformed", |v| {
        v["stored"] = json!([value("e1-dev-mac")])
    });
    for outcome in [
        "stored",
        "unchanged",
        "custody_conflict",
        "custody_superseded",
    ] {
        g.bad_edit(
            &format!("custody_put_result_{outcome}_without_stored"),
            r,
            "malformed",
            |v| {
                v["outcome"] = json!(outcome);
                v.as_object_mut().unwrap().remove("stored");
            },
        );
    }
    for (name, from) in [
        ("malformed", "custody_put_result_malformed"),
        ("not_this_host", "custody_put_result_not_this_host"),
    ] {
        g.bad_edit(
            &format!("custody_put_result_{name}_with_stored"),
            from,
            "malformed",
            |v| v["stored"] = value("e1-dev-mac"),
        );
    }
    g.bad(
        "custody_put_result_read_by_the_station",
        "custody_put_result",
        "to_station",
        "wrong_message",
        g.wires[r].clone(),
    );

    // ----------------------------------------------------- correlation
    // A result answers the put whose request_id it carries, and no other:
    // `CustodyPutResult::answers`. A retry is a new put with a fresh id.
    let retry = put(&r_retry, &object("e1-dev-mac"));
    let stored_under = |request_id: &str| answer(request_id, Outcome::Stored, Some("e1-dev-mac"));
    let matching = |name: &str,
                    note: &str,
                    calls: Vec<String>,
                    result: String,
                    verdicts: &[&str]| json!({"name": name, "note": note, "calls": calls, "result": result, "verdicts": verdicts});
    let matching = vec![
        matching(
            "the_answer_to_its_put",
            "custody_put_result_stored answers custody_put: the same request_id",
            vec![g.wires["custody_put"].clone()],
            g.wires["custody_put_result_stored"].clone(),
            &["answers"],
        ),
        matching(
            "a_retry_is_answered_under_its_own_id",
            "the same copy put again after a lost answer is a new put with a fresh request_id: the answer under the retry's id answers the retry only",
            vec![g.wires["custody_put"].clone(), retry.clone()],
            stored_under(&r_retry),
            &["request_id", "answers"],
        ),
        matching(
            "a_late_answer_to_a_retired_put",
            "the first put's answer, arriving after its retry was sent, answers no live put: the host reads nothing from it",
            vec![retry],
            g.wires["custody_put_result_stored"].clone(),
            &["request_id"],
        ),
        matching(
            "another_puts_answer",
            "an answer under another put's id (custody_put_result_unchanged's) answers custody_put nothing, whatever its outcome and stored",
            vec![g.wires["custody_put"].clone()],
            g.wires["custody_put_result_unchanged"].clone(),
            &["request_id"],
        ),
    ];

    json!({
        "note": "Unlock custody's two frames (e2e-encryption.md \"Unlock custody (#234)\", \"The Station\"; agreed with Astation, #120 7727695614), as the shared core's builders write them, under their own key so the binding suites read the rest of this file as before (their exports are plan row 5's). `custody_put{request_id, object}` (host → Station) and `custody_put_result{request_id, outcome, stored?}` (Station → host), each strict as every relay message (at most `max_message_bytes` as sent, before any parse; one strict I-JSON parse; exactly its fields; `request_id` a lowercase UUID v4). `object` and `stored` are JSON objects kept as their exact text: the frame reads them only as objects (Atem's reading, for Astation's agreement), and their own checks are the put's (`custody::put_check`, whose `malformed` is an outcome the Station answers for any strict I-JSON object; one that isn't strict I-JSON is a frame it drops) and the host's (`custody::read_answer`). Every object a golden carries is one of `custody/custody-v1.json`'s, as its compact JSON, and each result is the core's reference Station's answer (`custody::ReferenceStore`) to the puts its note names. `outcome` is exactly one of the put's (Atem's reading, for Astation's agreement: an outcome outside them is a frame the host drops, and puts again): `stored`, `unchanged`, `custody_conflict`, `custody_superseded`, or a refusal of its checks (`malformed`, `not_this_host`, `binding`, `head_unknown`, `host_not_current`, `host_trust_gen_not_current`, `bad_signature`, `head_mismatch`, `not_a_custodian`, `not_for_this_key`, `bad_sealed`). `stored` is the slot's object after the put, verbatim, absent when the slot is empty and never null (the custody vectors' `\"stored\": null` is test notation, plan ruling O21): present for the order's four outcomes, absent for `malformed` and `not_this_host` (the put names no slot of the link's host), either for the other refusals (Atem's readings, for Astation's agreement). `calls`, `at_the_bound` (`accepts`: the length of the object or stored text the reader keeps, and a result's outcome), `invalid` and `matching` (`calls` are put texts, `verdicts` parallel to them: `answers`, the same `request_id`, or `request_id`) have the shapes of the §11.4 sections above. No refusal frame exists for a put (plan ruling O20).",
        "calls": g.calls,
        "at_the_bound": at_bound,
        "invalid": g.invalid,
        "matching": matching,
    })
}

/// The custody frames (`custody`): each golden built byte for byte from its
/// fields, read back to them by its side's reader and its type's own, and
/// refused by the other side's; each text at the bound read; each invalid
/// text refused with its code; each matching verdict
/// `CustodyPutResult::answers`'s; every outcome form covered.
#[test]
fn custody_frames_build_read_refuse_and_match() {
    let file = load(STATION_CALLS);
    let custody = &file["custody"];
    let keys: BTreeSet<&str> = custody
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["at_the_bound", "calls", "invalid", "matching", "note"]
            .into_iter()
            .collect()
    );
    let mut forms = BTreeSet::new();
    for case in custody["calls"].as_array().unwrap() {
        let name = s(case, "name");
        let wire = s(case, "wire");
        let direction = s(case, "direction");
        assert_eq!(build_custody(case), wire, "{name}: built byte for byte");
        assert_eq!(
            read_custody(direction, wire.as_bytes()).unwrap(),
            case["fields"],
            "{name}: decoded"
        );
        read_custody_typed(s(case, "op"), wire.as_bytes()).unwrap();
        let parsed: Value = serde_json::from_str(wire).unwrap();
        assert_eq!(parsed.to_string(), wire, "{name}: compact, keys in order");
        let other = if direction == "to_station" {
            "to_host"
        } else {
            "to_station"
        };
        assert_eq!(
            read_custody(other, wire.as_bytes()).unwrap_err().code(),
            "wrong_message",
            "{name}: the other side"
        );
        let f = &case["fields"];
        forms.insert(match s(case, "op") {
            "custody_put" => "put".to_owned(),
            _ => {
                let outcome = Outcome::of_str(s(f, "outcome")).unwrap();
                let kind = if outcome.carries_stored() {
                    "order"
                } else {
                    "refusal"
                };
                format!("{kind}, stored {}", f.get("stored").is_some())
            }
        });
    }
    assert_eq!(
        forms,
        [
            "put",
            "order, stored true",
            "refusal, stored true",
            "refusal, stored false"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        "a put, an order outcome, and a refusal with and without stored"
    );
    for case in custody["at_the_bound"].as_array().unwrap() {
        let name = s(case, "name");
        let wire = call_wire(case);
        assert_eq!(wire.len(), RELAY_MAX_BYTES, "{name}");
        let accepts = &case["accepts"];
        match s(case, "op") {
            "custody_put" => {
                let put = CustodyPut::decode(wire.as_bytes()).unwrap();
                assert_eq!(
                    put.object_bytes().len() as u64,
                    accepts["object_bytes"].as_u64().unwrap()
                );
                assert_eq!(put.to_text().unwrap(), wire, "{name}: written back");
            }
            _ => {
                let result = CustodyPutResult::decode(wire.as_bytes()).unwrap();
                assert_eq!(result.outcome.as_str(), s(accepts, "outcome"));
                assert_eq!(
                    result.stored().unwrap().len() as u64,
                    accepts["stored_bytes"].as_u64().unwrap()
                );
                assert_eq!(result.to_text().unwrap(), wire, "{name}: written back");
            }
        }
        let other = if s(case, "direction") == "to_station" {
            "to_host"
        } else {
            "to_station"
        };
        assert_eq!(
            read_custody(other, wire.as_bytes()).unwrap_err().code(),
            "wrong_message"
        );
    }
    let mut codes = BTreeSet::new();
    let mut sized = BTreeSet::new();
    for case in custody["invalid"].as_array().unwrap() {
        let name = s(case, "name");
        let wire = call_wire(case);
        if let Some(fill) = case.get("wire_fill") {
            assert_eq!(wire.len() as u64, fill["bytes"].as_u64().unwrap(), "{name}");
            sized.insert((s(case, "op").to_owned(), wire.len()));
        }
        assert!(
            ["custody_put", "custody_put_result"].contains(&s(case, "op")),
            "{name}: a custody frame's op"
        );
        let code = s(case, "code");
        let error = read_custody(s(case, "reader"), wire.as_bytes()).unwrap_err();
        assert_eq!(error.code(), code, "{name}");
        if code != "wrong_message" {
            let typed = read_custody_typed(s(case, "op"), wire.as_bytes()).unwrap_err();
            assert_eq!(typed.code(), code, "{name}: the message's own reader");
        }
        codes.insert(code.to_owned());
    }
    assert_eq!(
        sized,
        ["custody_put", "custody_put_result"]
            .iter()
            .flat_map(|op| [RELAY_MAX_BYTES + 1, 300_000].map(|n| (op.to_string(), n)))
            .collect(),
        "the byte bound's texts"
    );
    assert_eq!(
        codes,
        [
            "malformed",
            "not_strict",
            "too_large",
            "unknown_field",
            "wrong_message"
        ]
        .iter()
        .map(|c| c.to_string())
        .collect()
    );
    let mut verdicts = BTreeSet::new();
    for case in custody["matching"].as_array().unwrap() {
        let name = s(case, "name");
        let result = CustodyPutResult::decode(s(case, "result").as_bytes()).unwrap();
        let calls = case["calls"].as_array().unwrap();
        let want = case["verdicts"].as_array().unwrap();
        assert_eq!(calls.len(), want.len(), "{name}");
        for (call, want) in calls.iter().zip(want) {
            let put = CustodyPut::decode(call.as_str().unwrap().as_bytes()).unwrap();
            let got = if result.answers(&put) {
                "answers"
            } else {
                "request_id"
            };
            assert_eq!(got, want.as_str().unwrap(), "{name}");
            verdicts.insert(got);
        }
    }
    assert_eq!(verdicts, ["answers", "request_id"].into_iter().collect());
}

/// Every custody object the frames' goldens carry (a put's object, a
/// result's stored) is one of `custody/custody-v1.json`'s, as its compact
/// JSON, so the frames and the custody vectors name the same copies.
#[test]
fn custody_frames_carry_the_custody_vectors_objects() {
    let file = load(STATION_CALLS);
    let objects: BTreeSet<String> = custody_objects().into_values().collect();
    let mut carried = 0;
    for case in file["custody"]["calls"].as_array().unwrap() {
        for key in ["object", "stored"] {
            if let Some(object) = case["fields"].get(key) {
                assert!(
                    objects.contains(&object.to_string()),
                    "{}: its {key} is a custody vector's",
                    s(case, "name")
                );
                carried += 1;
            }
        }
    }
    assert!(carried >= 7, "{carried}");
}

/// Writes `r9-vectors-station-calls` from `station_call_vectors`.
#[test]
#[ignore = "writes the Station call goldens"]
fn write_station_calls_vectors() {
    let mut text = serde_json::to_string_pretty(&station_call_vectors()).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join("r9-vectors-station-calls.json"), text).unwrap();
}

// ------------------------- delegated host work: envelopes and results (mail)

// `r9-vectors-host-envelope` (delegated host-work design II.4.2, II.4.4,
// III.1; host-work-v1 §11.5): `atem-envelope` and `atem-result` objects
// between three hosts of log L's account, and the verdict the receiver's
// checks give each against a device list and a receiver. The lists are log L
// followed by the file's `entries` (signed by dev-mac); every object is
// sealed by the shared core's own `seal_envelope_with_ikm` or
// `seal_result_with_ikm` (`built`), by the same HPKE seal over raw bytes no
// sender's builder writes (a plaintext with `null`, one too large, one not
// canonical, a dropped reply), or is another object's bytes changed after
// signing. `write_host_envelope_vectors` (ignored) writes the file from
// `host_envelope_vectors`; `host_envelope` checks the file is exactly what
// it makes now, every value from its parts, and every check's verdict
// through `open_envelope` or `accept_result`.

/// `created_at` of the objects (but those whose times are the point).
const MAIL_T0: u64 = 1_793_620_800_000;
/// Their `expires_at`: an hour later.
const MAIL_EXPIRES: u64 = MAIL_T0 + 3_600_000;
/// The receiver's clock, unless a check names another.
const MAIL_NOW: u64 = MAIL_T0 + 1_000;
/// `signed_at` of the file's entries: this plus `seq` seconds (display only).
const MAIL_ENTRY_T0: u64 = MAIL_T0 - 3_600_000;
/// The list every object is signed at: log L and five entries (head 11).
const MAIL_B: [&str; 5] = [
    "M7_add_host_b",
    "M8_enc_a",
    "M9_enc_b",
    "M10_add_host_evil",
    "M11_project",
];
/// The project of the file's lists: its `messaging` is what lets the three
/// hosts send each other mail (designs/projects.md section 6).
const MAIL_PROJECT: &str = "5d2a7c14-9e3b-4f68-a1c0-6b8e4d2f7a93";

/// A test id: the first 16 bytes of SHA-256(enc(["atem-r9-test-id", label]))
/// as a UUID of `version` (4; 5 for a reply's `result_id`).
fn mail_uuid(label: &str, version: u8) -> String {
    let mut b: [u8; 32] = Sha256::digest(enc(&[b"atem-r9-test-id", label.as_bytes()])).into();
    b[6] = (b[6] & 0x0f) | (version << 4);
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

/// A UUID v4 of the host-envelope vectors.
fn mail_id(label: &str) -> String {
    mail_uuid(&format!("host-envelope {label}"), 4)
}

/// The ephemeral's ikmE: SHA-256(enc(["atem-r9-test-ikm", label])).
fn mail_ikm(label: &str) -> [u8; 32] {
    Sha256::digest(enc(&[b"atem-r9-test-ikm", label.as_bytes()])).into()
}

/// A host at a trust generation.
#[derive(Clone, Copy)]
struct MailHost(&'static str, u64);

const MAIL_A1: MailHost = MailHost("host-a", 1);
const MAIL_A2: MailHost = MailHost("host-a", 2);
const MAIL_B1: MailHost = MailHost("host-b", 1);
const MAIL_B2: MailHost = MailHost("host-b", 2);
const MAIL_EVIL: MailHost = MailHost("host-evil", 1);

impl MailHost {
    /// Every host encryption key it made at its generation (r9-vectors-keys
    /// names): host-a and host-b made both of theirs at generation 1.
    fn generated(self) -> &'static [&'static str] {
        match (self.0, self.1) {
            ("host-a", 1) => &["host-a-enc-1", "host-a-enc-2"],
            ("host-b", 1) => &["host-b-enc-1", "host-b-enc-2"],
            _ => &[],
        }
    }

    fn host_ref(self) -> HostRef {
        HostRef {
            host_id: self.0.into(),
            host_trust_gen: self.1,
        }
    }

    /// Its host key in the book (`r9-vectors-keys`).
    fn key(self) -> KeyId {
        KeyId::new(format!("{}/host_key", host_key_name(self.0, self.1)))
    }
}

/// The plaintext one of the builders seals.
enum MailPlain {
    Envelope(EnvelopePlain),
    Result(ResultPlain),
}

/// Builds the host-envelope vectors on log L with the test keys.
struct MailVectors<'a> {
    book: &'a Book,
    genesis: Hash32,
    now: HostNow,
    log_l: Vec<Entry>,
    entries: BTreeMap<String, Entry>,
    entry_vectors: Vec<Value>,
    objects: BTreeMap<String, SignedObject>,
    object_vectors: Vec<Value>,
    checks: Vec<Value>,
}

impl<'a> MailVectors<'a> {
    fn new(book: &'a Book) -> Self {
        let file = load("r9-vectors-membership-log");
        let log_l = file["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Entry::from_strict(&strict(&v["entry"])).unwrap())
            .collect();
        MailVectors {
            book,
            genesis: genesis_hash(),
            now: HostNow {
                wall_ms: MAIL_NOW,
                mono_ms: 1_000,
                boot_id: "boot-1".into(),
            },
            log_l,
            entries: BTreeMap::new(),
            entry_vectors: Vec::new(),
            objects: BTreeMap::new(),
            object_vectors: Vec::new(),
            checks: Vec::new(),
        }
    }

    /// Log L followed by the file's entries `chain`.
    fn list(&self, chain: &[&str]) -> Membership {
        let entries: Vec<Entry> = self
            .log_l
            .iter()
            .cloned()
            .chain(chain.iter().map(|l| self.entries[*l].clone()))
            .collect();
        let verified =
            Membership::verify_chain("acct-test-1", &self.genesis, &entries, &self.now).unwrap();
        assert!(verified.deferred.is_none());
        verified.membership
    }

    fn enc_pub(&self, name: &str) -> PublicKey {
        self.book.public(&format!("{name}/enc"))
    }

    fn add_host(&self, host: MailHost) -> Action {
        Action::AddHost {
            host: HostRecord {
                host_id: host.0.into(),
                host_trust_gen: host.1,
                host_key: self.book.provider.public_key(&host.key()).unwrap(),
                machine: None,
            },
        }
    }

    /// A `host_enc_key` of the key `enc_name`, the host vouching for it with
    /// its key of that generation.
    fn enc_key(&self, host: MailHost, enc_name: &str, retire_previous: bool) -> Action {
        use atem_client::membership::{host_enc_key, sign_host_enc_key};
        let key = self.enc_pub(enc_name);
        let sig = sign_host_enc_key(
            &self.book.provider,
            &host.key(),
            "acct-test-1",
            &self.genesis,
            host.0,
            host.1,
            key.as_32().unwrap(),
        )
        .unwrap();
        host_enc_key(host.0, host.1, &key, &sig, retire_previous, MAIL_ENTRY_T0).unwrap()
    }

    /// A `project_set` of the file's project with `hosts`.
    fn project(&self, hosts: &[&str], messaging: bool) -> Action {
        atem_client::membership::project_set(
            Project {
                id: MAIL_PROJECT.into(),
                name: "Mail".into(),
                address: "mail".into(),
                hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
                messaging,
                repos_hash: None,
            },
            MAIL_ENTRY_T0,
        )
        .unwrap()
    }

    /// `action`, signed by dev-mac as the entry after L + `chain`.
    fn entry(&mut self, label: &str, chain: &[&str], note: &str, action: Action) {
        let m = self.list(chain);
        let seq = m.head().seq + 1;
        let body = m.draft("dev-mac", MAIL_ENTRY_T0 + seq * 1000, &action);
        let object =
            SignedObject::sign(&self.book.provider, &self.book.signer("dev-mac"), body).unwrap();
        let entry = Entry::parse(object.clone()).unwrap();
        assert_eq!(m.check_next(&entry), Check::Valid, "{label}");
        self.entry_vectors.push(serde_json::json!({
            "label": label,
            "note": note,
            "chain": chain,
            "entry": object.to_json(),
            "entry_hash": entry.hash().to_hex(),
        }));
        self.entries.insert(label.to_owned(), entry);
    }

    /// The body before the seal: `sender` to `recipient`, sealed to its key
    /// `enc_name`, the id of `id_label`, signed at the head of L + `head`.
    fn fields(
        &self,
        id_label: &str,
        sender: MailHost,
        recipient: MailHost,
        enc_name: &str,
        head: &[&str],
    ) -> MailFields {
        MailFields {
            account_id: "acct-test-1".into(),
            genesis_hash: self.genesis,
            sender: sender.host_ref(),
            recipient: recipient.host_ref(),
            enc_kid: enc_kid(&self.enc_pub(enc_name)).unwrap(),
            id: mail_id(id_label),
            created_at: MAIL_T0,
            expires_at: MAIL_EXPIRES,
            signed_at_head: self.list(head).head(),
        }
    }

    /// Records an object and what makes it: `extra` names its signer, the
    /// seal and where its bytes came from.
    fn record(&mut self, label: &str, note: &str, object: SignedObject, extra: Value) {
        let kind = match object.label() {
            SignLabel::Envelope => "envelope",
            SignLabel::Result => "result",
            other => panic!("{label}: {other:?}"),
        };
        let mut v = serde_json::json!({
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
        self.objects.insert(label.to_owned(), object);
        self.object_vectors.push(v);
    }

    /// The seal's inputs and outputs (`sealed`): the key sealed to, `info`,
    /// `sealed_hash`, the ephemeral and the plaintext (its length and
    /// SHA-256 instead when it is over 4 KiB).
    fn sealed(
        &self,
        kind: MailKind,
        fields: &MailFields,
        object: &SignedObject,
        plaintext: &[u8],
        enc_name: &str,
        ikm_label: &str,
    ) -> Value {
        let part = object.sealed().unwrap();
        let mut v = serde_json::json!({
            "to": enc_name,
            "info_hex": hex(&seal_info(kind, fields)),
            "sealed_hash": Hash32::of_enc(&[&part.enc, &part.ct]).to_hex(),
            "ikm_label": ikm_label,
            "ikmE_hex": hex(&mail_ikm(ikm_label)),
        });
        if plaintext.len() > 4096 {
            v["plaintext_bytes"] = plaintext.len().into();
            v["plaintext_sha256"] = hex(&Sha256::digest(plaintext)).into();
        } else {
            v["plaintext"] = std::str::from_utf8(plaintext).unwrap().into();
        }
        v
    }

    /// `plain` sealed by the shared core's builder to `enc_name` and signed by
    /// the sender's host key of its generation.
    fn seal(
        &mut self,
        label: &str,
        note: &str,
        fields: MailFields,
        plain: MailPlain,
        enc_name: &str,
    ) {
        let ikm_label = format!("host-envelope {label}");
        let ikm = mail_ikm(&ikm_label);
        let to = self.enc_pub(enc_name);
        let signer = host_key_name(&fields.sender.host_id, fields.sender.host_trust_gen);
        let key = KeyId::new(format!("{signer}/host_key"));
        let provider = &self.book.provider;
        let (kind, object, plaintext) = match plain {
            MailPlain::Envelope(p) => (
                MailKind::Envelope,
                seal_envelope_with_ikm(provider, &key, &fields, &p, &to, &ikm).unwrap(),
                p.to_bytes().unwrap().to_vec(),
            ),
            MailPlain::Result(p) => (
                MailKind::Result,
                seal_result_with_ikm(provider, &key, &fields, &p, &to, &ikm).unwrap(),
                p.to_bytes().unwrap().to_vec(),
            ),
        };
        let sealed = self.sealed(kind, &fields, &object, &plaintext, enc_name, &ikm_label);
        let extra = serde_json::json!({
            "signed_with": signer,
            "built": true,
            "sealed": sealed,
        });
        self.record(label, note, object, extra);
    }

    /// Raw `plaintext` (one no sender's builder writes) under the same seal
    /// and signature.
    fn seal_raw(
        &mut self,
        label: &str,
        note: &str,
        kind: MailKind,
        fields: MailFields,
        plaintext: &[u8],
        enc_name: &str,
    ) {
        use atem_client::signed::SealedPart;
        let ikm_label = format!("host-envelope {label}");
        let to = self.enc_pub(enc_name);
        let sealed = hpke::seal_with_ikm(
            to.as_32().unwrap(),
            &seal_info(kind, &fields),
            b"",
            plaintext,
            &mail_ikm(&ikm_label),
        )
        .unwrap();
        let signer = host_key_name(&fields.sender.host_id, fields.sender.host_trust_gen);
        let key = KeyId::new(format!("{signer}/host_key"));
        let body = MailBody::from_fields(fields.clone(), sealed.hash()).to_value(kind);
        let object = SignedObject::sign(&self.book.provider, &key, body)
            .unwrap()
            .with_sealed(SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            });
        let details = self.sealed(kind, &fields, &object, plaintext, enc_name, &ikm_label);
        let extra = serde_json::json!({
            "signed_with": signer,
            "built": false,
            "sealed": details,
        });
        self.record(label, note, object, extra);
    }

    /// `from`'s body with `edit` applied, re-signed by `by`, its sealed part
    /// kept (`sealed_from`).
    fn resign(
        &mut self,
        label: &str,
        note: &str,
        from: &str,
        by: MailHost,
        edit: impl FnOnce(&mut MailFields),
    ) {
        let source = self.objects[from].clone();
        let (kind, body) = MailBody::from_object(&source).unwrap();
        let mut fields = body.fields();
        edit(&mut fields);
        let body = MailBody::from_fields(fields, body.sealed_hash).to_value(kind);
        let object = SignedObject::sign(&self.book.provider, &by.key(), body)
            .unwrap()
            .with_sealed(source.sealed().unwrap().clone());
        let extra = serde_json::json!({
            "signed_with": host_key_name(by.0, by.1),
            "built": false,
            "sealed_from": from,
        });
        self.record(label, note, object, extra);
    }

    /// `from`'s wire object with `edit` applied after signing (`edited_from`).
    fn edit(&mut self, label: &str, note: &str, from: &str, edit: impl FnOnce(&mut Value)) {
        let mut wire = self.objects[from].to_json();
        edit(&mut wire);
        let object = SignedObject::from_strict(&strict(&wire)).unwrap();
        let extra = serde_json::json!({"built": false, "edited_from": from});
        self.record(label, note, object, extra);
    }

    /// A check of `object`: the verdict `expect` of `open_envelope` (no
    /// `outbox`) or `accept_result`, on L + `chain`, by the receiver
    /// `(host, its keys)`, which made every key [`MailHost::generated`]
    /// names, at `now`.
    #[allow(clippy::too_many_arguments)]
    fn check(
        &mut self,
        label: &str,
        note: &str,
        object: &str,
        chain: &[&str],
        receiver: (MailHost, &[&str]),
        now: u64,
        outbox: Option<Value>,
        expect: Value,
    ) {
        let generated = receiver.0.generated();
        self.check_made(
            label, note, object, chain, receiver, generated, now, outbox, expect,
        );
    }

    /// [`Self::check`] by a receiver that made only the keys `generated`.
    #[allow(clippy::too_many_arguments)]
    fn check_made(
        &mut self,
        label: &str,
        note: &str,
        object: &str,
        chain: &[&str],
        receiver: (MailHost, &[&str]),
        generated: &[&str],
        now: u64,
        outbox: Option<Value>,
        expect: Value,
    ) {
        assert!(self.objects.contains_key(object), "{label}: {object}");
        let mut v = serde_json::json!({
            "label": label,
            "note": note,
            "object": object,
            "call": if outbox.is_some() { "accept_result" } else { "open_envelope" },
            "chain": chain,
            "receiver": {
                "host_id": receiver.0.0,
                "host_trust_gen": receiver.0.1,
                "keys": receiver.1,
                "generated": generated,
            },
            "now": now,
            "expect": expect,
        });
        if let Some(outbox) = outbox {
            v["outbox"] = outbox;
        }
        self.checks.push(v);
    }

    fn refused(&self, object: &str, reason: &str) -> Value {
        serde_json::json!({
            "verdict": "refused",
            "reason": reason,
            "evidence": evidence_hash(&self.objects[object]).to_hex(),
        })
    }

    /// Refused after step 4: the claim is the body's sender's, whose key
    /// verified the copy.
    fn refused_authenticated(&self, object: &str, reason: &str) -> Value {
        let body = self.objects[object].body();
        serde_json::json!({
            "verdict": "refused_authenticated",
            "object_id": s(body, "id"),
            "reason": reason,
            "sender": {
                "host_id": s(&body["sender"], "host_id"),
                "host_trust_gen": body["sender"]["host_trust_gen"],
            },
        })
    }
}

fn mail_open(sender: &str) -> Value {
    serde_json::json!({"verdict": "open", "sender": format!("host:{sender}")})
}

fn mail_pending(host: MailHost) -> Value {
    serde_json::json!({"verdict": "pending", "host_id": host.0, "host_trust_gen": host.1})
}

/// The request Message of a host sender (`Message::valid_from_host`): from
/// `fields`' sender, with its id and times, a notice for the recipient host.
fn mail_message(fields: &MailFields) -> atem_client::session::messages::Message {
    use atem_client::host_principal::host_principal;
    use atem_client::session::host_work::HostTarget;
    use atem_client::session::messages::{Destination, Message, MessageKind, Recipient};
    Message {
        message_id: fields.id.clone(),
        workflow_id: mail_id("workflow"),
        sender: host_principal(&fields.sender.host_id),
        kind: MessageKind::Request,
        reply_to: None,
        from_session: None,
        created_at: fields.created_at,
        expires_at: fields.expires_at,
        recipients: vec![Recipient {
            recipient_id: mail_id("request recipient"),
            host: HostTarget {
                account_id: fields.account_id.clone(),
                atem_device_id: fields.recipient.host_id.clone(),
                host_trust_gen: fields.recipient.host_trust_gen,
            },
            destination: Destination::Host,
        }],
        text: "Review the contract".into(),
        context: vec![],
        mark: None,
    }
}

/// A `result` snapshot naming task `task`'s own reply (host-work-v1 §11.5):
/// its id `result:<result_id>`, its text the reply's ids and digest.
fn mail_naming(task: &str) -> atem_client::session::host_work::ContextSnapshot {
    use atem_client::session::host_work::{ContextSnapshot, digest};
    let reply = digest(b"Done: the client uses /v2/orders");
    ContextSnapshot::naming_reply(task, Some(&reply))
}

/// A Memory snapshot of `text`.
fn mail_snapshot(id: &str, text: String) -> atem_client::session::host_work::ContextSnapshot {
    use atem_client::session::host_work::{ContextKind, ContextSnapshot, digest};
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: id.into(),
        version: 1,
        digest: digest(text.as_bytes()),
        text,
    }
}

/// `mail_message(fields)` with three snapshots, the last sized so the
/// Message serializes to exactly `target` bytes.
fn mail_message_of_size(
    fields: &MailFields,
    target: usize,
) -> atem_client::session::messages::Message {
    let build = |last: usize| {
        let mut m = mail_message(fields);
        m.context = vec![
            mail_snapshot("ctx-0", "a".repeat(80 * 1024)),
            mail_snapshot("ctx-1", "b".repeat(80 * 1024)),
            mail_snapshot("ctx-2", "c".repeat(last)),
        ];
        m
    };
    let len = |m: &atem_client::session::messages::Message| serde_json::to_vec(m).unwrap().len();
    let probe = 80 * 1024;
    let m = build(probe + target - len(&build(probe)));
    assert_eq!(len(&m), target);
    m
}

/// A submitted reply to `task` (`dropped`: the host no longer keeps its
/// text); its `result_id` is the task's (host-work-v1 §11.5, "`result_id`").
fn mail_reply(task: &str, dropped: bool) -> atem_client::session::host_work::ResultReply {
    use atem_client::session::host_work::{ReplyState, ResultReply, digest, result_id};
    let text = "Done: the contract reads well.";
    ResultReply {
        result_id: result_id(task),
        state: ReplyState::Submitted,
        digest: digest(text.as_bytes()),
        text: if dropped { String::new() } else { text.into() },
        context: vec![],
        submitted_at: Some(MAIL_T0 + 60_000),
        dropped,
    }
}

/// The host-envelope vectors file, as `write_host_envelope_vectors` writes it.
fn host_envelope_vectors(book: &Book) -> Value {
    use atem_client::session::messages::{Delivery, RecipientReceipt};
    let mut g = MailVectors::new(book);
    let b = MAIL_B;
    let on_b =
        |more: &[&'static str]| -> Vec<&'static str> { b.iter().chain(more).copied().collect() };

    // The device list: log L, host-b, both hosts' encryption keys, a third
    // host and the project that holds the three with messaging on (B, head
    // 11), then one change at a time on B.
    let add_b = g.add_host(MAIL_B1);
    g.entry(
        "M7_add_host_b",
        &[],
        "add_host host-b at generation 1",
        add_b,
    );
    let enc_a = g.enc_key(MAIL_A1, "host-a-enc-1", false);
    g.entry(
        "M8_enc_a",
        &b[..1],
        "host_enc_key: host-a's key host-a-enc-1",
        enc_a,
    );
    let enc_b = g.enc_key(MAIL_B1, "host-b-enc-1", false);
    g.entry(
        "M9_enc_b",
        &b[..2],
        "host_enc_key: host-b's key host-b-enc-1",
        enc_b,
    );
    let add_evil = g.add_host(MAIL_EVIL);
    g.entry(
        "M10_add_host_evil",
        &b[..3],
        "add_host host-evil (the test key host-evil, a third host of the account, with no encryption key)",
        add_evil,
    );
    let everyone = g.project(&["host-a", "host-b", "host-evil"], true);
    g.entry(
        "M11_project",
        &b[..4],
        "project_set: the project Mail with host-a, host-b and host-evil, messaging on: list B, head 11",
        everyone,
    );
    let reverify_a = g.add_host(MAIL_A2);
    g.entry(
        "M12_reverify_a",
        &b,
        "host-a re-verified on B: add_host at generation 2 (its key host-a-gen-2)",
        reverify_a,
    );
    let without_a = g.project(&["host-b", "host-evil"], true);
    g.entry(
        "M12_leave_a",
        &b,
        "project_set: Mail without host-a",
        without_a,
    );
    let everyone = g.project(&["host-a", "host-b", "host-evil"], true);
    g.entry(
        "M13_rejoin_a",
        &on_b(&["M12_leave_a"]),
        "project_set: Mail with host-a again",
        everyone,
    );
    let messaging_off = g.project(&["host-a", "host-b", "host-evil"], false);
    g.entry(
        "M12_messaging_off",
        &b,
        "project_set: Mail with messaging off",
        messaging_off,
    );
    g.entry(
        "M12_remove_project",
        &b,
        "project_remove: Mail removed",
        atem_client::membership::project_remove(MAIL_PROJECT, MAIL_ENTRY_T0).unwrap(),
    );
    g.entry(
        "M12_remove_a",
        &b,
        "remove_host host-a on B",
        Action::RemoveHost {
            host_id: "host-a".into(),
        },
    );
    let rotate = g.enc_key(MAIL_A1, "host-a-enc-2", false);
    g.entry(
        "M12_rotate_a",
        &b,
        "host_enc_key: host-a rotates to host-a-enc-2 (the previous key opens mail for its 24 h window)",
        rotate,
    );
    let rotate_retire = g.enc_key(MAIL_A1, "host-a-enc-2", true);
    g.entry(
        "M12_rotate_a_retire",
        &b,
        "host_enc_key: host-a rotates to host-a-enc-2 with retire_previous",
        rotate_retire,
    );
    let reverify_b = g.add_host(MAIL_B2);
    g.entry(
        "M12_reverify_b",
        &b,
        "host-b re-verified on B: add_host at generation 2 (its key host-b-gen-2)",
        reverify_b,
    );
    let without_b = g.project(&["host-a", "host-evil"], true);
    g.entry(
        "M12_leave_b",
        &b,
        "project_set: Mail without host-b",
        without_b,
    );
    g.entry(
        "M12_remove_b",
        &b,
        "remove_host host-b on B",
        Action::RemoveHost {
            host_id: "host-b".into(),
        },
    );
    let rotate_b = g.enc_key(MAIL_B1, "host-b-enc-2", false);
    g.entry(
        "M12_rotate_b",
        &b,
        "host_enc_key: host-b rotates to host-b-enc-2 (a key it handed out)",
        rotate_b,
    );

    // Envelopes from host-a to host-b, sealed to host-b-enc-1, signed at B's
    // head (but where the point is another).
    let ab = |g: &MailVectors, label: &str| g.fields(label, MAIL_A1, MAIL_B1, "host-b-enc-1", &b);
    let task = mail_id("task");
    let cancel = |task: &str| EnvelopePlain::Cancel {
        task_id: task.into(),
    };
    let f = ab(&g, "request");
    let request = MailPlain::Envelope(EnvelopePlain::Request {
        message: mail_message(&f),
    });
    g.seal(
        "request",
        "a request: a host-work-v1 §5 Message from host:host-a, a notice for host-b",
        f,
        request,
        "host-b-enc-1",
    );
    let f = ab(&g, "cancel");
    g.seal(
        "cancel",
        "a cancel of the request's task",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = ab(&g, "complete");
    let complete = EnvelopePlain::Complete {
        task_id: task.clone(),
        result: mail_snapshot("ctx-result", "The contract reads well.".into()),
    };
    g.seal(
        "complete",
        "a complete of the request's task with a result snapshot",
        f,
        MailPlain::Envelope(complete),
        "host-b-enc-1",
    );
    // A complete naming the reply the sending host got back: a `result`
    // snapshot whose id is the task's own `result:<result_id>` (Atem's
    // reading, for Astation); one naming another task's reply is refused.
    let f = ab(&g, "complete_names_reply");
    let complete = EnvelopePlain::Complete {
        task_id: task.clone(),
        result: mail_naming(&task),
    };
    g.seal(
        "complete_names_reply",
        "a complete of the request's task naming the reply it got back: a result snapshot whose id is the task's own result:<result_id>",
        f,
        MailPlain::Envelope(complete),
        "host-b-enc-1",
    );
    let f = ab(&g, "complete_names_another_reply");
    let text = jcs(&serde_json::json!({
        "kind": "complete",
        "result": serde_json::to_value(mail_naming(&mail_id("another task"))).unwrap(),
        "task_id": task,
    }))
    .unwrap();
    g.seal_raw(
        "complete_names_another_reply",
        "a complete of the request's task whose result snapshot names another task's reply; no builder seals it",
        MailKind::Envelope,
        f,
        text.as_bytes(),
        "host-b-enc-1",
    );
    // A `result` snapshot carrying the reply's text, not its naming
    // (review L2): refused too.
    let f = ab(&g, "complete_copies_the_reply");
    let mut copied = mail_naming(&task);
    copied.text = "Done: the client uses /v2/orders".into();
    copied.digest = atem_client::session::host_work::digest(copied.text.as_bytes());
    let text = jcs(&serde_json::json!({
        "kind": "complete",
        "result": serde_json::to_value(&copied).unwrap(),
        "task_id": task,
    }))
    .unwrap();
    g.seal_raw(
        "complete_copies_the_reply",
        "a complete whose result snapshot has the task's reply id but copies the reply's text instead of naming it; no builder seals it",
        MailKind::Envelope,
        f,
        text.as_bytes(),
        "host-b-enc-1",
    );
    let f = ab(&g, "request_max");
    let message = mail_message_of_size(&f, 240 * 1024);
    g.seal(
        "request_max",
        "a request whose Message is 245,760 bytes, host-work v1's bound: its plaintext is 29 bytes more, 245,789, and the sealed object fits a 512 KiB mailbox call",
        f,
        MailPlain::Envelope(EnvelopePlain::Request { message }),
        "host-b-enc-1",
    );
    let f = ab(&g, "request_over");
    let message = mail_message_of_size(&f, 240 * 1024 + 1);
    let plaintext = jcs(&serde_json::json!({
        "kind": "request",
        "message": serde_json::to_value(&message).unwrap(),
    }))
    .unwrap();
    assert_eq!(plaintext.len(), 240 * 1024 + 30);
    g.seal_raw(
        "request_over",
        "a request whose Message is one byte over host-work v1's bound (plaintext 245,790 bytes); no builder seals it",
        MailKind::Envelope,
        f,
        plaintext.as_bytes(),
        "host-b-enc-1",
    );
    let mut f = ab(&g, "pin_mismatch");
    f.account_id = "acct-other".into();
    g.seal(
        "pin_mismatch",
        "a cancel naming another account",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = g.fields("gen2_before_add_host", MAIL_A2, MAIL_B1, "host-b-enc-1", &b);
    g.seal(
        "gen2_before_add_host",
        "a cancel by host-a claiming generation 2 (signed with host-a-gen-2) at B's head, where host-a's newest add_host is generation 1",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = g.fields(
        "gen2",
        MAIL_A2,
        MAIL_B1,
        "host-b-enc-1",
        &on_b(&["M12_reverify_a"]),
    );
    g.seal(
        "gen2",
        "a cancel by host-a at generation 2, signed at the head of B + M12_reverify_a (seq 12)",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let mut f = ab(&g, "wrong_hash");
    f.signed_at_head.hash = g.entries["M9_enc_b"].hash();
    g.seal(
        "wrong_hash",
        "a cancel whose signed_at_head is seq 11 with the hash of the entry at seq 9",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = g.fields(
        "head_ahead",
        MAIL_A1,
        MAIL_B1,
        "host-b-enc-1",
        &on_b(&["M12_rotate_a"]),
    );
    g.seal(
        "head_ahead",
        "a cancel by host-a at generation 1, signed at the head of B + M12_rotate_a (seq 12)",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = ab(&g, "ids_mismatch");
    let mut message = mail_message(&f);
    message.message_id = mail_id("another message");
    g.seal(
        "ids_mismatch",
        "a request whose Message's message_id isn't the body's id",
        f,
        MailPlain::Envelope(EnvelopePlain::Request { message }),
        "host-b-enc-1",
    );
    let f = ab(&g, "attachments");
    let mut message = mail_message(&f);
    message.mark = Some(atem_client::session::mark::MarkTask {
        mark_id: "mark_123".into(),
        url: "http://localhost:3000".into(),
        title: "Page".into(),
        screenshot: atem_client::session::attachments::Attachment {
            attachment_id: mail_id("screenshot"),
            digest: atem_client::session::host_work::digest(b"png"),
            size: 68,
            media_type: "image/png".into(),
        },
        annotations: vec![],
    });
    g.seal(
        "attachments",
        "a request whose Message carries a mark (an attachment): none in this version",
        f,
        MailPlain::Envelope(EnvelopePlain::Request { message }),
        "host-b-enc-1",
    );
    let f = ab(&g, "from_session");
    let mut message = mail_message(&f);
    message.from_session = Some("ses-abcdefghijkl".into());
    g.seal(
        "from_session",
        "a request whose Message carries from_session (local only): not a host sender's Message",
        f,
        MailPlain::Envelope(EnvelopePlain::Request { message }),
        "host-b-enc-1",
    );
    let f = ab(&g, "plaintext_null");
    let text = format!(r#"{{"kind":"cancel","note":null,"task_id":"{task}"}}"#);
    g.seal_raw(
        "plaintext_null",
        "a cancel plaintext holding a null member; no builder seals it",
        MailKind::Envelope,
        f,
        text.as_bytes(),
        "host-b-enc-1",
    );
    let f = ab(&g, "plaintext_not_canonical");
    let text = format!(r#"{{"task_id":"{task}","kind":"cancel"}}"#);
    g.seal_raw(
        "plaintext_not_canonical",
        "a cancel plaintext whose members aren't in canonical order; the builder seals only the canonical form",
        MailKind::Envelope,
        f,
        text.as_bytes(),
        "host-b-enc-1",
    );
    let mut f = ab(&g, "bad_times");
    f.expires_at = f.created_at;
    g.seal(
        "bad_times",
        "a cancel whose expires_at equals its created_at",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let mut f = ab(&g, "lifetime_too_long");
    f.expires_at = f.created_at + 86_400_001;
    g.seal(
        "lifetime_too_long",
        "a cancel that expires 24 h and 1 ms after its created_at",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = g.fields(
        "cancel_to_new_key",
        MAIL_A1,
        MAIL_B1,
        "host-b-enc-2",
        &on_b(&["M12_rotate_b"]),
    );
    g.seal(
        "cancel_to_new_key",
        "a cancel sealed to host-b's new key host-b-enc-2, signed at the head of B + M12_rotate_b (seq 12), where host-a's list has the rotation",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-2",
    );
    let f = g.fields("cancel_to_a", MAIL_B1, MAIL_A1, "host-a-enc-1", &b);
    g.seal(
        "cancel_to_a",
        "a cancel from host-b to host-a, sealed to host-a-enc-1",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-a-enc-1",
    );
    let f = g.fields("evil_cancel", MAIL_EVIL, MAIL_B1, "host-b-enc-1", &b);
    g.seal(
        "evil_cancel",
        "a cancel from host-evil to host-b at B's head (seq 11)",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let f = g.fields(
        "evil_cancel_to_new_key",
        MAIL_EVIL,
        MAIL_B1,
        "host-b-enc-2",
        &on_b(&["M12_rotate_b"]),
    );
    g.seal(
        "evil_cancel_to_new_key",
        "a cancel from host-evil to host-b sealed to host-b-enc-2, signed at the head of B + M12_rotate_b (seq 12)",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-2",
    );
    let f = g.fields(
        "evil_at_head_9",
        MAIL_EVIL,
        MAIL_B1,
        "host-b-enc-1",
        &b[..3],
    );
    g.seal(
        "evil_at_head_9",
        "a cancel from host-evil to host-b signed at seq 9, before host-evil's add_host",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    let at_13 = on_b(&["M12_leave_a", "M13_rejoin_a"]);
    let f = g.fields(
        "removed_head_ahead",
        MAIL_A1,
        MAIL_B1,
        "host-b-enc-1",
        &at_13,
    );
    g.seal(
        "removed_head_ahead",
        "a cancel by host-a at generation 1, signed at the head of B + M12_leave_a + M13_rejoin_a (seq 13)",
        f,
        MailPlain::Envelope(cancel(&task)),
        "host-b-enc-1",
    );
    g.resign(
        "resigned",
        "host-evil strips the request and re-signs it as its own (sender host-evil): its signature verifies, but the seal's info binds host-a. Its verdict claims (host-evil, id), never host-a's (host-a, id): host-a's own request, judged after it, still opens (request_opens)",
        "request",
        MAIL_EVIL,
        |f| f.sender = MAIL_EVIL.host_ref(),
    );
    g.resign(
        "resigned_keeping_sender",
        "host-evil re-signs the request's body as it is (sender host-a)",
        "request",
        MAIL_EVIL,
        |_| {},
    );
    g.resign(
        "head_ahead_bad_signature",
        "head_ahead's body signed by host-b's key: host-a's at generation 1 is known, so the signature is checked before waiting",
        "head_ahead",
        MAIL_B1,
        |_| {},
    );
    g.resign(
        "cancel_to_new_key_bad_signature",
        "cancel_to_new_key's body signed by host-b's key: host-a's at generation 1 is known, so the signature is checked before the key",
        "cancel_to_new_key",
        MAIL_B1,
        |_| {},
    );
    let to_a = enc_kid(&g.enc_pub("host-a-enc-1")).unwrap();
    g.edit(
        "redirected_edited",
        "host-evil's cancel with its recipient changed to host-a (and host-a's enc_kid) after signing",
        "evil_cancel",
        |v| {
            v["body"]["recipient"] =
                serde_json::json!({"host_id": "host-a", "host_trust_gen": 1, "enc_kid": to_a})
        },
    );
    let other_hash = s(g.objects["cancel"].body(), "sealed_hash").to_owned();
    g.edit(
        "tampered_sealed_hash",
        "the request with its body's sealed_hash changed (to the cancel's) after signing",
        "request",
        |v| v["body"]["sealed_hash"] = other_hash.into(),
    );
    g.edit(
        "tampered_ct",
        "the request with a byte of its ciphertext changed after signing: not the sender's copy",
        "request",
        |v| {
            let mut ct = b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = b64u(&ct).into();
        },
    );
    g.edit(
        "head_ahead_tampered_ct",
        "head_ahead with a byte of its ciphertext changed after signing: a variant of a known sender's waiting object",
        "head_ahead",
        |v| {
            let mut ct = b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = b64u(&ct).into();
        },
    );
    g.edit(
        "bare",
        "the request without its sealed part",
        "request",
        |v| {
            let o = v.as_object_mut().unwrap();
            o.remove("enc");
            o.remove("ct");
        },
    );

    // Results from host-b (which ran the request) to host-a, sealed to
    // host-a-enc-1.
    let ba = |g: &MailVectors, label: &str| g.fields(label, MAIL_B1, MAIL_A1, "host-a-enc-1", &b);
    let request_id = mail_id("request");
    let status = || ResultPlain::Status {
        message_id: mail_id("request"),
        recipients: vec![RecipientReceipt {
            recipient_id: mail_id("request recipient"),
            delivery: Delivery::Stored {},
        }],
    };
    let f = ba(&g, "status");
    g.seal(
        "status",
        "host-b's receipt for the request: stored",
        f,
        MailPlain::Result(status()),
        "host-a-enc-1",
    );
    let f = ba(&g, "refusal");
    let refusal = ResultPlain::Refusal {
        object_id: mail_id("cancel"),
        refused: "invalid_request".into(),
    };
    g.seal(
        "refusal",
        "host-b refused the cancel envelope at check 5 or 6",
        f,
        MailPlain::Result(refusal),
        "host-a-enc-1",
    );
    let f = ba(&g, "result");
    let result = ResultPlain::Result {
        task_id: task.clone(),
        reply: mail_reply(&task, false),
    };
    g.seal(
        "result",
        "the agent's reply to the request's task, as reply_query returns it once submitted; its result_id is the task's, UUIDv5(NAMESPACE_OID, \"result:\" + task_id)",
        f,
        MailPlain::Result(result),
        "host-a-enc-1",
    );
    let f = ba(&g, "result_id_mismatch");
    let mut reply = mail_reply(&task, false);
    reply.result_id = atem_client::session::host_work::result_id(&mail_id("another task"));
    g.seal(
        "result_id_mismatch",
        "a reply to the request's task whose result_id is another task's: a builder seals it (the plaintext alone is well formed); the sending host refuses it",
        f,
        MailPlain::Result(ResultPlain::Result {
            task_id: task.clone(),
            reply,
        }),
        "host-a-enc-1",
    );
    let f = g.fields("evil_status", MAIL_EVIL, MAIL_A1, "host-a-enc-1", &b);
    g.seal(
        "evil_status",
        "a status for the request from host-evil, a host of the account the outbox row didn't go to",
        f,
        MailPlain::Result(status()),
        "host-a-enc-1",
    );
    let f = g.fields(
        "status_head_ahead",
        MAIL_B1,
        MAIL_A1,
        "host-a-enc-1",
        &on_b(&["M12_leave_a", "M13_rejoin_a"]),
    );
    g.seal(
        "status_head_ahead",
        "host-b's status for the request, signed at the head of B + M12_leave_a + M13_rejoin_a (seq 13)",
        f,
        MailPlain::Result(status()),
        "host-a-enc-1",
    );
    let f = g.fields(
        "status_to_new_key",
        MAIL_B1,
        MAIL_A1,
        "host-a-enc-2",
        &on_b(&["M12_rotate_a"]),
    );
    g.seal(
        "status_to_new_key",
        "host-b's receipt for the request, sealed to host-a's new key host-a-enc-2, signed at the head of B + M12_rotate_a (seq 12), where host-b's list has the rotation",
        f,
        MailPlain::Result(status()),
        "host-a-enc-2",
    );
    let f = ba(&g, "dropped_reply");
    let text = jcs(&serde_json::json!({
        "kind": "result",
        "task_id": &task,
        "reply": serde_json::to_value(mail_reply(&task, true)).unwrap(),
    }))
    .unwrap();
    g.seal_raw(
        "dropped_reply",
        "a result whose reply the host dropped (no text left); no builder seals it",
        MailKind::Result,
        f,
        text.as_bytes(),
        "host-a-enc-1",
    );

    // A selector's status forms (host-work-v1 §11.5, "Status forms of a
    // selector's resolution"): the contract's two examples, as host-b seals
    // them, and two resolutions no builder seals.
    let resolved_text = r#"{"kind":"status","message_id":"3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b","recipients":[{"delivery":{"state":"resolved","tasks":[{"detail":"waiting for a ready agent","receipt_id":"79404b10-9aa1-4764-b3a2-b76e12f0af8c","state":"queued","task_id":"80160896-4fcd-5e6e-adac-98bac5497321"}]},"recipient_id":"7c6b5a49-3827-4e16-9d05-f4e3d2c1b0a9"}]}"#;
    let no_match_text = r#"{"kind":"status","message_id":"3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b","recipients":[{"delivery":{"state":"no_match"},"recipient_id":"7c6b5a49-3827-4e16-9d05-f4e3d2c1b0a9"}]}"#;
    // A task its host sender completed with the reply named (host-work-v1
    // §11.5): its `work.result` names the task's own reply; one naming
    // another task's reply isn't a status (review L1).
    let completed = |task: &str| {
        let named = mail_naming(task);
        resolved_text
            .replace("waiting for a ready agent", "explicit correlated result published")
            .replace(
                r#""receipt_id":"79404b10-9aa1-4764-b3a2-b76e12f0af8c","#,
                &format!(
                    r#""receipt_id":"79404b10-9aa1-4764-b3a2-b76e12f0af8c","result":{{"digest":"{}","id":"{}","kind":"result","version":1}},"#,
                    named.digest, named.id
                ),
            )
            .replace(r#""state":"queued""#, r#""state":"completed""#)
    };
    let completed_text = completed("80160896-4fcd-5e6e-adac-98bac5497321");
    let completed_other = completed(&mail_id("another task"));
    for (label, text, note) in [
        (
            "status_completed_names_reply",
            completed_text.as_str(),
            "host-b's status of a select task its sender completed naming the reply: the work result's reference is the task's own reply (kind result, id result:<result_id>)",
        ),
        (
            "status_resolved",
            resolved_text,
            "host-b's status for a select recipient it resolved: one task, named by its selector task id UUIDv5(NAMESPACE_OID, json([message_id, recipient_id, session_id])) of session ses-ab23cd45ef67 (host-work-v1 §11.5's example)",
        ),
        (
            "status_no_match",
            no_match_text,
            "host-b's status for a select recipient whose selectors matched no agent it would take the sender's work for (host-work-v1 §11.5's example)",
        ),
    ] {
        let f = ba(&g, label);
        let plain = ResultPlain::parse(text.as_bytes()).unwrap();
        assert_eq!(&plain.to_bytes().unwrap()[..], text.as_bytes(), "{label}");
        g.seal(label, note, f, MailPlain::Result(plain), "host-a-enc-1");
    }
    for (label, text, note) in [
        (
            "status_resolved_no_tasks",
            resolved_text.replace(
                r#"[{"detail":"waiting for a ready agent","receipt_id":"79404b10-9aa1-4764-b3a2-b76e12f0af8c","state":"queued","task_id":"80160896-4fcd-5e6e-adac-98bac5497321"}]"#,
                "[]",
            ),
            "a resolution with no task (resolved holds 1 to the recipient's budget); no builder seals it",
        ),
        (
            "status_resolved_v4_task",
            resolved_text.replace(
                "80160896-4fcd-5e6e-adac-98bac5497321",
                "7c6b5a49-3827-4e16-9d05-f4e3d2c1b0a9",
            ),
            "a resolution whose task is named by the recipient's own UUID v4 id, not a selector task id; no builder seals it",
        ),
        (
            "status_completed_names_another_reply",
            completed_other,
            "a completed task whose work result's reference names another task's reply; no builder seals it",
        ),
    ] {
        assert!(ResultPlain::parse(text.as_bytes()).is_err(), "{label}");
        let f = ba(&g, label);
        g.seal_raw(label, note, MailKind::Result, f, text.as_bytes(), "host-a-enc-1");
    }

    // The verdicts. Envelopes: host-b at generation 1 with its key.
    let to_b: (MailHost, &[&str]) = (MAIL_B1, &["host-b-enc-1"]);
    let at =
        |g: &mut MailVectors,
         label: &str,
         object: &str,
         chain: &[&str],
         expect: Value,
         note: &str| { g.check(label, note, object, chain, to_b, MAIL_NOW, None, expect) };
    for (label, object) in [
        ("request_opens", "request"),
        ("cancel_opens", "cancel"),
        ("complete_opens", "complete"),
        ("complete_names_reply_opens", "complete_names_reply"),
        ("request_max_opens", "request_max"),
    ] {
        at(
            &mut g,
            label,
            object,
            &b,
            mail_open("host-a"),
            "checks 1 to 6 pass",
        );
    }
    let e = g.refused_authenticated("request_over", "plaintext_too_large");
    at(
        &mut g,
        "request_over_too_large",
        "request_over",
        &b,
        e,
        "the plaintext is over the request's bound",
    );
    let e = g.refused("pin_mismatch", "pin_mismatch");
    at(
        &mut g,
        "pin_mismatch",
        "pin_mismatch",
        &b,
        e,
        "check 1: another account",
    );
    let e = g.refused_authenticated("resigned", "open_failed");
    at(
        &mut g,
        "resigned",
        "resigned",
        &b,
        e,
        "a re-signed copy: host-evil is authenticated, the seal doesn't open",
    );
    let e = g.refused("resigned_keeping_sender", "bad_signature");
    at(
        &mut g,
        "resigned_keeping_sender",
        "resigned_keeping_sender",
        &b,
        e,
        "host-evil's signature isn't host-a's",
    );
    let e = g.refused("request", "not_for_this_host");
    g.check(
        "redirected",
        "a redirected copy: host-b's request handed to host-evil",
        "request",
        &b,
        (MAIL_EVIL, &[]),
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("redirected_edited", "bad_signature");
    g.check(
        "redirected_edited",
        "a redirected copy whose recipient was changed: the signature breaks",
        "redirected_edited",
        &b,
        (MAIL_A1, &["host-a-enc-1"]),
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("request", "recipient_generation_not_current");
    g.check(
        "recipient_generation_not_current",
        "host-b re-verified (generation 2): mail to its generation 1 never opens",
        "request",
        &on_b(&["M12_reverify_b"]),
        (MAIL_B2, &[]),
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("request", "stale_sender_generation");
    at(
        &mut g,
        "stale_generation",
        "request",
        &on_b(&["M12_reverify_a"]),
        e,
        "a stale generation: host-a re-verified after signing",
    );
    at(
        &mut g,
        "newer_generation_pending",
        "gen2",
        &b,
        mail_pending(MAIL_A2),
        "a newer generation, signed at a head beyond B: pending",
    );
    at(
        &mut g,
        "newer_generation_opens",
        "gen2",
        &on_b(&["M12_reverify_a"]),
        mail_open("host-a"),
        "the same object once the list has host-a's generation 2",
    );
    let e = g.refused("gen2_before_add_host", "generation_ahead");
    at(
        &mut g,
        "generation_ahead",
        "gen2_before_add_host",
        &b,
        e,
        "a generation the list doesn't hold, at a head it holds",
    );
    let e = g.refused("gen2_before_add_host", "generation_ahead");
    at(
        &mut g,
        "generation_ahead_add_host_after_head",
        "gen2_before_add_host",
        &on_b(&["M12_reverify_a"]),
        e,
        "the claimed generation's add_host (seq 12) comes after signed_at_head (seq 11)",
    );
    let e = g.refused("tampered_sealed_hash", "bad_signature");
    at(
        &mut g,
        "tampered_sealed_hash",
        "tampered_sealed_hash",
        &b,
        e,
        "a tampered sealed_hash breaks the signature",
    );
    let e = g.refused("tampered_ct", "sealed_hash_mismatch");
    at(
        &mut g,
        "tampered_ct",
        "tampered_ct",
        &b,
        e,
        "the signed sealed_hash names other bytes than the sealed part: the signature never covered them, so the copy isn't the sender's (refused unauthenticated, claiming no id; the sender's own copy still opens)",
    );
    let e = g.refused("tampered_ct", "sealed_hash_mismatch");
    g.check(
        "tampered_ct_expired",
        "the same copy at its expires_at: intact before any authenticated verdict, so still sealed_hash_mismatch, never expired",
        "tampered_ct",
        &b,
        to_b,
        MAIL_EXPIRES,
        None,
        e,
    );
    at(
        &mut g,
        "signed_before_rejoin_opens",
        "request",
        &on_b(&["M12_leave_a", "M13_rejoin_a"]),
        mail_open("host-a"),
        "signed at seq 11, before host-a left the project and came back: the receiver judges messaging at its own head, where the project holds both hosts",
    );
    let e = g.refused("evil_at_head_9", "generation_ahead");
    at(
        &mut g,
        "signed_at_head_before_first_add_host",
        "evil_at_head_9",
        &b,
        e,
        "signed at seq 9, before host-evil's add_host (seq 10): a sender signs at a head that includes its own add_host",
    );
    let e = g.refused("wrong_hash", "signed_at_head_wrong_hash");
    at(
        &mut g,
        "signed_at_head_wrong_hash",
        "wrong_hash",
        &b,
        e,
        "signed_at_head names a wrong hash",
    );
    for (label, entry, note) in [
        (
            "sender_left_the_project",
            "M12_leave_a",
            "the request that opened at B, once host-a is out of the project",
        ),
        (
            "receiver_left_the_project",
            "M12_leave_b",
            "the same, once host-b itself is out of the project",
        ),
        (
            "messaging_off",
            "M12_messaging_off",
            "the same, once the project's messaging is off",
        ),
        (
            "project_removed",
            "M12_remove_project",
            "the same, once the project is removed",
        ),
    ] {
        let e = g.refused("request", "no_messaging_project");
        at(&mut g, label, "request", &on_b(&[entry]), e, note);
    }
    let e = g.refused("request", "removed_sender");
    at(
        &mut g,
        "removed_sender",
        "request",
        &on_b(&["M12_remove_a"]),
        e,
        "the request that opened at B, once host-a is removed",
    );
    let e = g.refused("removed_head_ahead", "removed_sender");
    at(
        &mut g,
        "removed_sender_head_ahead",
        "removed_head_ahead",
        &on_b(&["M12_remove_a"]),
        e,
        "a removed host at the generation it last held, signed beyond the receiver's head: refused at any head (that generation never returns)",
    );
    let e = g.refused("removed_head_ahead", "expired");
    g.check(
        "removed_sender_head_ahead_times_first",
        "the same, at its expires_at: the body's times come first",
        "removed_head_ahead",
        &on_b(&["M12_remove_a"]),
        to_b,
        MAIL_EXPIRES,
        None,
        e,
    );
    at(
        &mut g,
        "no_messaging_project_head_ahead_pending",
        "removed_head_ahead",
        &on_b(&["M12_leave_a"]),
        mail_pending(MAIL_A1),
        "an envelope of a host out of the project, signed beyond the receiver's head, waits: an entry it lacks may put the host back",
    );
    at(
        &mut g,
        "rejoined_sender_opens",
        "removed_head_ahead",
        &on_b(&["M12_leave_a", "M13_rejoin_a"]),
        mail_open("host-a"),
        "the same object once the list has the project_set it was signed after",
    );
    at(
        &mut g,
        "new_key_head_ahead_pending",
        "cancel_to_new_key",
        &b,
        mail_pending(MAIL_A1),
        "sealed to a key host-b made and handed out but hasn't applied (its host_enc_key is beyond its head; the key is in generated): it waits",
    );
    let e = g.refused("cancel_to_new_key_bad_signature", "bad_signature");
    at(
        &mut g,
        "new_key_head_ahead_bad_signature",
        "cancel_to_new_key_bad_signature",
        &b,
        e,
        "the same key, from a known generation: the signature is checked before waiting",
    );
    let e = g.refused("cancel_to_new_key", "enc_key_not_accepted");
    g.check_made(
        "never_generated_key_head_ahead",
        "sealed to a key host-b never made (not in generated): refused even beyond its head, with no wait, since no entry it lacks can make that key one it accepts",
        "cancel_to_new_key",
        &b,
        to_b,
        &["host-b-enc-1"],
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("cancel_to_new_key_bad_signature", "bad_signature");
    g.check_made(
        "never_generated_key_head_ahead_bad_signature",
        "the same, from a known generation: the signature is checked before the key",
        "cancel_to_new_key_bad_signature",
        &b,
        to_b,
        &["host-b-enc-1"],
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("cancel_to_new_key", "expired");
    g.check_made(
        "never_generated_key_head_ahead_times_first",
        "the same at its expires_at: the body's times come before the key",
        "cancel_to_new_key",
        &b,
        to_b,
        &["host-b-enc-1"],
        MAIL_EXPIRES,
        None,
        e,
    );
    g.check(
        "new_key_opens",
        "once host-b applies the rotation and lists the key, it opens",
        "cancel_to_new_key",
        &on_b(&["M12_rotate_b"]),
        (MAIL_B1, &["host-b-enc-2", "host-b-enc-1"]),
        MAIL_NOW,
        None,
        mail_open("host-a"),
    );
    let e = g.refused("cancel_to_new_key", "enc_key_not_accepted");
    at(
        &mut g,
        "new_key_not_listed",
        "cancel_to_new_key",
        &on_b(&["M12_rotate_b"]),
        e,
        "the rotation applied but the key not listed: this head settles it",
    );
    let e = g.refused("evil_at_head_9", "unknown_sender");
    at(
        &mut g,
        "unknown_sender",
        "evil_at_head_9",
        &b[..3],
        e,
        "no add_host names host-evil up to the receiver's head (9)",
    );
    at(
        &mut g,
        "unknown_sender_head_ahead_pending",
        "evil_cancel",
        &b[..3],
        mail_pending(MAIL_EVIL),
        "an unknown sender signed at a head beyond the receiver's: pending",
    );
    at(
        &mut g,
        "evil_cancel_opens",
        "evil_cancel",
        &b,
        mail_open("host-evil"),
        "the same object once the list has host-evil",
    );
    at(
        &mut g,
        "head_ahead_pending",
        "head_ahead",
        &b,
        mail_pending(MAIL_A1),
        "signed at a head beyond B, the signature verified first: pending",
    );
    g.check_made(
        "listed_key_not_generated_head_ahead_pending",
        "the same, by a receiver whose generated lists nothing: a key it accepts now waits whatever generated says (only a key in neither is refused)",
        "head_ahead",
        &b,
        to_b,
        &[],
        MAIL_NOW,
        None,
        mail_pending(MAIL_A1),
    );
    let e = g.refused("evil_cancel_to_new_key", "enc_key_not_accepted");
    g.check_made(
        "unverifiable_never_generated_key_head_ahead",
        "an unknown sender signed beyond the receiver's head (its copy can't be verified yet), sealed to a key host-b never made: refused, unauthenticated, with no wait",
        "evil_cancel_to_new_key",
        &b[..3],
        to_b,
        &["host-b-enc-1"],
        MAIL_NOW,
        None,
        e,
    );
    let e = g.refused("evil_cancel_to_new_key", "expired");
    g.check_made(
        "unverifiable_never_generated_key_head_ahead_times_first",
        "the same at its expires_at: the body's times come before the key",
        "evil_cancel_to_new_key",
        &b[..3],
        to_b,
        &["host-b-enc-1"],
        MAIL_EXPIRES,
        None,
        e,
    );
    at(
        &mut g,
        "head_ahead_opens",
        "head_ahead",
        &on_b(&["M12_rotate_a"]),
        mail_open("host-a"),
        "the same object once the list reaches its head",
    );
    let e = g.refused("head_ahead_bad_signature", "bad_signature");
    at(
        &mut g,
        "head_ahead_bad_signature",
        "head_ahead_bad_signature",
        &b,
        e,
        "beyond B, from a known generation: the signature is checked before waiting",
    );
    let e = g.refused("head_ahead_tampered_ct", "sealed_hash_mismatch");
    at(
        &mut g,
        "head_ahead_tampered_ct",
        "head_ahead_tampered_ct",
        &b,
        e,
        "beyond B, from a known generation: verified means signed and intact, so a ciphertext variant is refused, never held",
    );
    let e = g.refused_authenticated("request", "expired");
    g.check(
        "expired",
        "the request at its expires_at",
        "request",
        &b,
        to_b,
        MAIL_EXPIRES,
        None,
        e,
    );
    let e = g.refused_authenticated("request", "created_too_far_ahead");
    g.check(
        "created_too_far_ahead",
        "the request on a clock 60,001 ms behind its created_at",
        "request",
        &b,
        to_b,
        MAIL_T0 - 60_001,
        None,
        e,
    );
    let e = g.refused_authenticated("bad_times", "bad_times");
    at(
        &mut g,
        "bad_times",
        "bad_times",
        &b,
        e,
        "expires_at isn't after created_at",
    );
    let e = g.refused_authenticated("lifetime_too_long", "lifetime_too_long");
    at(
        &mut g,
        "lifetime_too_long",
        "lifetime_too_long",
        &b,
        e,
        "more than 24 h between created_at and expires_at",
    );
    let e = g.refused_authenticated("ids_mismatch", "plaintext_mismatch");
    at(
        &mut g,
        "plaintext_ids_mismatch",
        "ids_mismatch",
        &b,
        e,
        "the plaintext's ids don't match the body's",
    );
    let e = g.refused_authenticated("attachments", "attachments_not_allowed");
    at(
        &mut g,
        "attachments",
        "attachments",
        &b,
        e,
        "a host sender's Message carries no attachments",
    );
    let e = g.refused_authenticated("from_session", "invalid_message");
    at(
        &mut g,
        "invalid_message",
        "from_session",
        &b,
        e,
        "not a Message a host sender may send",
    );
    let e = g.refused_authenticated("plaintext_null", "plaintext_null");
    at(
        &mut g,
        "plaintext_null",
        "plaintext_null",
        &b,
        e,
        "a null in the plaintext",
    );
    let e = g.refused_authenticated("complete_names_another_reply", "plaintext_malformed");
    at(
        &mut g,
        "complete_names_another_reply",
        "complete_names_another_reply",
        &b,
        e,
        "a result snapshot names only its own task's reply",
    );
    let e = g.refused_authenticated("complete_copies_the_reply", "plaintext_malformed");
    at(
        &mut g,
        "complete_copies_the_reply",
        "complete_copies_the_reply",
        &b,
        e,
        "a result snapshot names the reply, never copies it",
    );
    let e = g.refused_authenticated("plaintext_not_canonical", "plaintext_malformed");
    at(
        &mut g,
        "plaintext_not_canonical",
        "plaintext_not_canonical",
        &b,
        e,
        "a plaintext that isn't its canonical form",
    );
    let e = g.refused("bare", "malformed");
    at(
        &mut g,
        "malformed",
        "bare",
        &b,
        e,
        "check 1: an envelope carries enc and ct",
    );
    let e = g.refused("status", "wrong_kind");
    g.check(
        "wrong_kind",
        "a result given to open_envelope",
        "status",
        &b,
        (MAIL_A1, &["host-a-enc-1"]),
        MAIL_NOW,
        None,
        e,
    );
    // host-a's keys: the previous one opens mail only inside its window and
    // never after a rotation with retire_previous.
    for (label, chain, keys, expect, note) in [
        (
            "cancel_to_a_opens",
            b.to_vec(),
            &["host-a-enc-1"][..],
            mail_open("host-b"),
            "sealed to host-a's current key",
        ),
        (
            "previous_key_in_window",
            on_b(&["M12_rotate_a"]),
            &["host-a-enc-2", "host-a-enc-1"][..],
            mail_open("host-b"),
            "host-a rotated; its previous key's window is open",
        ),
        (
            "previous_key_after_window",
            on_b(&["M12_rotate_a"]),
            &["host-a-enc-2"][..],
            g.refused("cancel_to_a", "enc_key_not_accepted"),
            "host-a rotated; its previous key's window has closed",
        ),
        (
            "retired_previous_key",
            on_b(&["M12_rotate_a_retire"]),
            &["host-a-enc-2"][..],
            g.refused("cancel_to_a", "enc_key_not_accepted"),
            "a retired previous key: refused at once",
        ),
    ] {
        g.check(
            label,
            note,
            "cancel_to_a",
            &chain,
            (MAIL_A1, keys),
            MAIL_NOW,
            None,
            expect,
        );
    }

    // Results: host-a's outbox row for the request went to host-b.
    let outbox = |message_id: &str| {
        serde_json::json!({
            "recipient": {"host_id": "host-b", "host_trust_gen": 1},
            "message_id": message_id,
            "cancel_complete_ids": [mail_id("cancel"), mail_id("complete")],
            "task_ids": [&task],
        })
    };
    let to_a: (MailHost, &[&str]) = (MAIL_A1, &["host-a-enc-1"]);
    let accepted = serde_json::json!({"verdict": "accepted", "sender": "host:host-b"});
    for (label, object) in [
        ("status_accepted", "status"),
        ("refusal_accepted", "refusal"),
        ("result_accepted", "result"),
    ] {
        g.check(
            label,
            "checks 1 to 6 pass and it answers the row",
            object,
            &b,
            to_a,
            MAIL_NOW,
            Some(outbox(&request_id)),
            accepted.clone(),
        );
    }
    let e = g.refused("evil_status", "not_the_recipient");
    g.check(
        "result_from_non_recipient",
        "a result from a host the row didn't go to",
        "evil_status",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        e,
    );
    g.check(
        "result_new_key_head_ahead_pending",
        "a result sealed to a key host-a made and handed out but hasn't applied: it waits",
        "status_to_new_key",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        mail_pending(MAIL_B1),
    );
    g.check(
        "result_new_key_accepted",
        "once host-a applies the rotation and lists the key, it is accepted",
        "status_to_new_key",
        &on_b(&["M12_rotate_a"]),
        (MAIL_A1, &["host-a-enc-2", "host-a-enc-1"]),
        MAIL_NOW,
        Some(outbox(&request_id)),
        accepted.clone(),
    );
    let e = g.refused("status_to_new_key", "enc_key_not_accepted");
    g.check_made(
        "result_never_generated_key_head_ahead",
        "a result sealed to a key host-a never made: refused even beyond its head",
        "status_to_new_key",
        &b,
        to_a,
        &["host-a-enc-1"],
        MAIL_NOW,
        Some(outbox(&request_id)),
        e,
    );
    g.check(
        "removed_result_head_ahead_pending",
        "a removed host's result signed beyond the receiver's head waits (its signature checked first), to be kept as data",
        "status_head_ahead",
        &on_b(&["M12_remove_b"]),
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        mail_pending(MAIL_B1),
    );
    g.check_made(
        "result_listed_key_not_generated_head_ahead_pending",
        "a result signed beyond the receiver's head, sealed to a key it accepts now, by a receiver whose generated lists nothing: it waits",
        "status_head_ahead",
        &b,
        to_a,
        &[],
        MAIL_NOW,
        Some(outbox(&request_id)),
        mail_pending(MAIL_B1),
    );
    for (label, chain, detail, note) in [
        (
            "result_no_messaging_project",
            on_b(&["M12_leave_b"]),
            "result not delivered: no project with messaging holds both hosts",
            "host-b out of the project: verified with its key, kept as data",
        ),
        (
            "result_sender_removed",
            on_b(&["M12_remove_b"]),
            "result not delivered: sender removed",
            "host-b removed: verified with its last key, kept as data",
        ),
    ] {
        let e = serde_json::json!({"verdict": "not_delivered", "sender": "host:host-b", "reason": detail});
        g.check(
            label,
            note,
            "status",
            &chain,
            to_a,
            MAIL_NOW,
            Some(outbox(&request_id)),
            e,
        );
    }
    let e = g.refused_authenticated("dropped_reply", "plaintext_malformed");
    g.check(
        "dropped_reply",
        "a dropped reply isn't a result",
        "dropped_reply",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        e,
    );
    // The selector forms answer the row of the select message: its id, and
    // the resolution's task as the sending host records it from the status.
    let select_row = |task_ids: &[&str]| {
        serde_json::json!({
            "recipient": {"host_id": "host-b", "host_trust_gen": 1},
            "message_id": "3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b",
            "cancel_complete_ids": [],
            "task_ids": task_ids,
        })
    };
    let resolved_row = select_row(&["80160896-4fcd-5e6e-adac-98bac5497321"]);
    for (label, object, note, row) in [
        (
            "status_resolved_accepted",
            "status_resolved",
            "a status carrying a select recipient's resolution: accepted; the sending host records its task ids, in order",
            resolved_row.clone(),
        ),
        (
            "status_no_match_accepted",
            "status_no_match",
            "a status carrying a select recipient's no_match: accepted, final for that message",
            select_row(&[]),
        ),
        (
            "status_completed_names_reply_accepted",
            "status_completed_names_reply",
            "a status of a task completed with its reply named: accepted",
            resolved_row.clone(),
        ),
    ] {
        g.check(
            label,
            note,
            object,
            &b,
            to_a,
            MAIL_NOW,
            Some(row),
            accepted.clone(),
        );
    }
    for (label, note) in [
        (
            "status_resolved_no_tasks",
            "resolved with no task isn't a status plaintext",
        ),
        (
            "status_resolved_v4_task",
            "resolved naming a task by the recipient's own id isn't a status plaintext",
        ),
        (
            "status_completed_names_another_reply",
            "a work result naming another task's reply isn't a status plaintext",
        ),
    ] {
        let e = g.refused_authenticated(label, "plaintext_malformed");
        g.check(
            label,
            note,
            label,
            &b,
            to_a,
            MAIL_NOW,
            Some(resolved_row.clone()),
            e,
        );
    }
    let e = g.refused_authenticated("result_id_mismatch", "result_id_mismatch");
    g.check(
        "result_id_mismatch",
        "a result whose reply's result_id isn't the derivation from its task_id (host-work-v1 §11.5, \"result_id\"): refused authenticated, nothing reported back",
        "result_id_mismatch",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        e,
    );
    // Both checks fail: the row's resolution doesn't list the task either.
    // The `result_id` check comes first (host-work-v1 §11.5, Atem's reading
    // agreed with Astation 2026-11-16).
    let mut off_row = outbox(&request_id);
    off_row["task_ids"] = serde_json::json!([mail_id("another task")]);
    let e = g.refused_authenticated("result_id_mismatch", "result_id_mismatch");
    g.check(
        "result_id_mismatch_off_the_row",
        "a result whose reply's result_id isn't its task's, for a task the outbox row's resolution doesn't list: it fails both checks and is refused result_id_mismatch, the check that runs first (with the plaintext, before the row's)",
        "result_id_mismatch",
        &b,
        to_a,
        MAIL_NOW,
        Some(off_row),
        e,
    );
    let e = g.refused_authenticated("status", "does_not_answer_outbox_row");
    g.check(
        "does_not_answer_outbox_row",
        "a status for another message than the row's",
        "status",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&mail_id("another message"))),
        e,
    );
    let e = g.refused("request", "wrong_kind");
    g.check(
        "result_wrong_kind",
        "an envelope given to accept_result",
        "request",
        &b,
        to_a,
        MAIL_NOW,
        Some(outbox(&request_id)),
        e,
    );

    serde_json::json!({
        "name": "r9-vectors-host-envelope",
        "kind": "vectors",
        "requires": "r9",
        "note": "Envelopes and results between hosts (delegated host-work II.4.2, II.4.4; host-work-v1 §11.5). Each object is {body, sig, enc, ct}: the body signed by the sender's host_key (Ed25519) over enc([\"atem-envelope-v1\" or \"atem-result-v1\", jcs(body)]); the plaintext sealed with RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, empty AAD, to the recipient's host encryption key, info = enc([\"atem-envelope-seal-v1\" or \"atem-result-seal-v1\", account_id, genesis_hash (32 bytes), sender.host_id, u64(sender.host_trust_gen), recipient.host_id, u64(recipient.host_trust_gen), enc_kid, id, u64(created_at), u64(expires_at)]); sealed_hash = SHA-256(enc([enc, ct])). The sender's ephemeral is DeriveKeyPair(ikmE), ikmE = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). Device lists: log L of r9-vectors-membership-log followed by `chain`, labels of `entries` (signed by dev-mac); the objects are signed at B = L + M7..M11 (head 11; M11 is the project that holds the three hosts with messaging on) unless their signed_at_head says otherwise. Two hosts may send each other mail while one live project with messaging holds both at the receiver's own head (designs/projects.md section 6): else an envelope is refused no_messaging_project and a result kept as data. Objects: `signed_with` names the r9-vectors-keys host key whose signature `sig` is; `built` objects are what seal_envelope / seal_result make from the body's fields, `sealed.plaintext` and ikmE; `sealed` gives the seal's inputs and outputs (`plaintext`, or `plaintext_bytes` and `plaintext_sha256` over 4 KiB); `sealed_from` names the object whose sealed part it carries, `edited_from` the object it is after a change made after signing. Checks: `call` (open_envelope, or accept_result with `outbox`, the sending host's row) on L + `chain`, by `receiver` (its host_id, current host_trust_gen, the keys it accepts and every key it made at that generation, `generated`; r9-vectors-keys names), at `now`; `expect` is the verdict: open or accepted (with `sender`; the plaintext is the object's), not_delivered (with `sender` and the return grant's detail as `reason`), pending (the claimed host_id and host_trust_gen), refused (before the copy is shown to be the sender's, signed and intact (step 4): `reason` and `evidence` = SHA-256(enc([jcs(body), sig, enc, ct])), enc and ct empty when absent; it claims no id) or refused_authenticated (after it: the object's id, `reason` and `sender`, the {host_id, host_trust_gen} whose key verified it; it claims the id for that sender, (sender.host_id, id)). A key in neither `keys` nor `generated` is refused enc_key_not_accepted even beyond the receiver's head, after the checks that settle at any head, the times and a known generation's signature; one in `generated` only waits there. A result's reply carries its task's result_id = UUIDv5(NAMESPACE_OID 6ba7b812-9dad-11d1-80b4-00c04fd430c8, \"result:\" + task_id) (host-work-v1 §11.5, \"result_id\"): accept_result refuses another authenticated as result_id_mismatch, after the plaintext's strict reading and before the outbox row, whatever the sender's standing (Atem's reading, host-work-v1 §11.5). A status's select recipient may carry {\"state\":\"no_match\"} or {\"state\":\"resolved\",\"tasks\":[…]} (host-work-v1 §11.5, \"Status forms of a selector's resolution\"): 1 to 32 §5 work receipts, each named by a distinct selector task id (a UUID v5), `result` omitted while null; never the recipient's own id.",
        "account_id": "acct-test-1",
        "genesis_hash": g.genesis.to_hex(),
        "now": MAIL_NOW,
        "entries": g.entry_vectors,
        "objects": g.object_vectors,
        "checks": g.checks,
    })
}

/// A verdict as a check's `expect` writes it, and the plaintext it opened.
fn mail_verdict(verdict: EnvelopeVerdict) -> (Value, Option<Vec<u8>>) {
    match verdict {
        EnvelopeVerdict::Open { plain, sender } => (
            serde_json::json!({"verdict": "open", "sender": sender}),
            Some(plain.to_bytes().unwrap().to_vec()),
        ),
        EnvelopeVerdict::Pending {
            host_id,
            host_trust_gen,
        } => (
            serde_json::json!({"verdict": "pending", "host_id": host_id, "host_trust_gen": host_trust_gen}),
            None,
        ),
        EnvelopeVerdict::Refused { reason, evidence } => (
            serde_json::json!({"verdict": "refused", "reason": reason, "evidence": evidence.to_hex()}),
            None,
        ),
        EnvelopeVerdict::RefusedAuthenticated {
            object_id,
            reason,
            sender,
        } => (
            serde_json::json!({
                "verdict": "refused_authenticated",
                "object_id": object_id,
                "reason": reason,
                "sender": {"host_id": sender.host_id, "host_trust_gen": sender.host_trust_gen},
            }),
            None,
        ),
        EnvelopeVerdict::Unavailable { error } => panic!("unavailable: {error}"),
    }
}

/// [`mail_verdict`] for a result.
fn mail_result_verdict(verdict: ResultVerdict) -> (Value, Option<Vec<u8>>) {
    match verdict {
        ResultVerdict::Accepted { plain, sender } => (
            serde_json::json!({"verdict": "accepted", "sender": sender}),
            Some(plain.to_bytes().unwrap().to_vec()),
        ),
        ResultVerdict::NotDelivered {
            plain,
            sender,
            reason,
        } => (
            serde_json::json!({"verdict": "not_delivered", "sender": sender, "reason": reason}),
            Some(plain.to_bytes().unwrap().to_vec()),
        ),
        ResultVerdict::Pending {
            host_id,
            host_trust_gen,
        } => mail_verdict(EnvelopeVerdict::Pending {
            host_id,
            host_trust_gen,
        }),
        ResultVerdict::Refused { reason, evidence } => {
            mail_verdict(EnvelopeVerdict::Refused { reason, evidence })
        }
        ResultVerdict::RefusedAuthenticated {
            object_id,
            reason,
            sender,
        } => mail_verdict(EnvelopeVerdict::RefusedAuthenticated {
            object_id,
            reason,
            sender,
        }),
        ResultVerdict::Unavailable { error } => panic!("unavailable: {error}"),
    }
}

#[test]
fn host_envelope() {
    let mut run = Run::new("r9-vectors-host-envelope");
    let book = Book::load();
    let made = host_envelope_vectors(&book);
    for (field, value) in made.as_object().unwrap() {
        assert_eq!(
            run.get(field),
            *value,
            "{field}: as host_envelope_vectors makes it"
        );
    }
    run.pass("the file is exactly what the shared core's builders make now");
    let file = run.file.clone();

    // The entries: each the valid next entry on L + its chain.
    let mut g = MailVectors::new(&book);
    for v in file["entries"].as_array().unwrap() {
        let label = s(v, "label");
        let entry = Entry::from_strict(&strict(&v["entry"])).unwrap();
        assert_eq!(entry.hash().to_hex(), s(v, "entry_hash"), "{label}");
        let chain: Vec<&str> = chain_labels(v);
        assert_eq!(g.list(&chain).check_next(&entry), Check::Valid, "{label}");
        g.entries.insert(label.to_owned(), entry);
    }
    run.pass("entries: each valid on L + its chain (dev-mac), entry_hash");

    // The objects: signature, seal, plaintext and bounds from their parts.
    let mut plaintexts: BTreeMap<String, Value> = BTreeMap::new();
    let objects: BTreeMap<String, &Value> = file["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (s(v, "label").to_owned(), v))
        .collect();
    for (label, v) in &objects {
        let wire = v["object"].to_string();
        assert!(
            wire.len() <= atem_client::host_mail::MAX_MAIL_OBJECT_BYTES,
            "{label}"
        );
        let object = SignedObject::from_strict(&strict(&v["object"])).unwrap();
        assert_eq!(object.jcs(), s(v, "jcs"), "{label}");
        assert!(object.jcs().len() <= 4096, "{label}");
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            s(v, "signing_input_hex")
        );
        let kind = match s(v, "kind") {
            "envelope" => MailKind::Envelope,
            _ => MailKind::Result,
        };
        assert_eq!(object.label(), kind.sign_label(), "{label}");
        if let Some(name) = v.get("signed_with").and_then(Value::as_str) {
            object.verify(&book.signer_public(name)).unwrap();
        }
        if let Some(from) = v.get("edited_from").and_then(Value::as_str) {
            assert_eq!(
                object.sig(),
                b64u_decode(s(&objects[from]["object"], "sig")).unwrap()
            );
        }
        if let Some(from) = v.get("sealed_from").and_then(Value::as_str) {
            assert_eq!(
                v["object"]["enc"], objects[from]["object"]["enc"],
                "{label}"
            );
            assert_eq!(v["object"]["ct"], objects[from]["object"]["ct"], "{label}");
        }
        let Some(sealed) = v.get("sealed") else {
            continue;
        };
        let (_, body) = MailBody::from_object(&object).unwrap();
        let fields = body.fields();
        let info = seal_info(kind, &fields);
        assert_eq!(hex(&info), s(sealed, "info_hex"), "{label}");
        let part = object.sealed().unwrap();
        assert_eq!(
            body.sealed_hash.to_hex(),
            s(sealed, "sealed_hash"),
            "{label}"
        );
        assert!(body.names(part), "{label}");
        let to = s(sealed, "to");
        assert_eq!(
            enc_kid(&book.public(&format!("{to}/enc"))).unwrap(),
            fields.enc_kid
        );
        let secret = unhex32(s(&book.keys[to]["enc"], "secret_hex"));
        let plain = hpke::open_with_secret(&secret, &part.enc, &part.ct, &info, b"").unwrap();
        match sealed.get("plaintext") {
            Some(text) => assert_eq!(&plain[..], text.as_str().unwrap().as_bytes(), "{label}"),
            None => {
                assert_eq!(
                    plain.len() as u64,
                    sealed["plaintext_bytes"].as_u64().unwrap()
                );
                assert_eq!(
                    hex(&Sha256::digest(&plain[..])),
                    s(sealed, "plaintext_sha256")
                );
            }
        }
        let ikm = mail_ikm(s(sealed, "ikm_label"));
        assert_eq!(hex(&ikm), s(sealed, "ikmE_hex"));
        let resealed = hpke::seal_with_ikm(
            book.public(&format!("{to}/enc")).as_32().unwrap(),
            &info,
            b"",
            &plain,
            &ikm,
        )
        .unwrap();
        assert_eq!(
            (resealed.enc.to_vec(), resealed.ct),
            (part.enc.clone(), part.ct.clone())
        );
        if v["built"] == true {
            // The builder makes it from its parts, byte for byte.
            let signer = KeyId::new(format!("{}/host_key", s(v, "signed_with")));
            let to = book.public(&format!("{to}/enc"));
            let rebuilt = match kind {
                MailKind::Envelope => seal_envelope_with_ikm(
                    &book.provider,
                    &signer,
                    &fields,
                    &EnvelopePlain::parse(&plain).unwrap(),
                    &to,
                    &ikm,
                ),
                MailKind::Result => seal_result_with_ikm(
                    &book.provider,
                    &signer,
                    &fields,
                    &ResultPlain::parse(&plain).unwrap(),
                    &to,
                    &ikm,
                ),
            }
            .unwrap();
            assert_eq!(rebuilt, object, "{label}");
        }
        plaintexts.insert(label.clone(), Value::from(hex(&plain)));
    }
    run.pass(format!(
        "objects ({}): jcs, signing input, signatures, info, sealed_hash, open, the seal from ikmE, builders reproduce the built ones",
        objects.len()
    ));

    // Every check, through the receiver's checks.
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in file["checks"].as_array().unwrap() {
        let label = s(c, "label");
        let list = g.list(&chain_labels(c));
        let receiver = &c["receiver"];
        let kid = |name: &str| {
            atem_client::keys::enc_kid_bytes(&book.public(&format!("{name}/enc"))).unwrap()
        };
        let names = |field: &str| -> Vec<&str> {
            receiver[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap())
                .collect()
        };
        let me = MailRecipient {
            host_id: s(receiver, "host_id").into(),
            host_trust_gen: receiver["host_trust_gen"].as_u64().unwrap(),
            keys: names("keys")
                .into_iter()
                .map(|name| (KeyId::new(format!("{name}/enc")), kid(name)))
                .collect(),
            generated: names("generated").into_iter().map(kid).collect(),
        };
        let object_label = s(c, "object");
        let object = SignedObject::from_strict(&strict(&objects[object_label]["object"])).unwrap();
        let now = c["now"].as_u64().unwrap();
        let (got, plain) = match s(c, "call") {
            "open_envelope" => {
                mail_verdict(open_envelope(&object, &list, &me, &book.provider, now))
            }
            "accept_result" => {
                let o = &c["outbox"];
                let strs = |k: &str| -> Vec<String> {
                    o[k].as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_owned())
                        .collect()
                };
                let outbox = ExpectedResult {
                    recipient: HostRef {
                        host_id: s(&o["recipient"], "host_id").into(),
                        host_trust_gen: o["recipient"]["host_trust_gen"].as_u64().unwrap(),
                    },
                    message_id: s(o, "message_id").into(),
                    cancel_complete_ids: strs("cancel_complete_ids"),
                    task_ids: strs("task_ids"),
                };
                mail_result_verdict(accept_result(
                    &object,
                    &list,
                    &me,
                    &outbox,
                    &book.provider,
                    now,
                ))
            }
            other => panic!("{other}"),
        };
        assert_eq!(got, c["expect"], "{label}");
        if let Some(plain) = plain {
            assert_eq!(
                Value::from(hex(&plain)),
                plaintexts[object_label],
                "{label}"
            );
        }
        *counts
            .entry(s(&c["expect"], "verdict").to_owned())
            .or_default() += 1;
    }
    run.pass(format!(
        "checks: every verdict as open_envelope / accept_result give it ({counts:?})"
    ));

    // Every reason the receiver's checks name has a check.
    let reasons: BTreeSet<&str> = file["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["expect"].get("reason").and_then(Value::as_str))
        .collect();
    for reason in atem_client::host_mail::receive::reason::ALL {
        assert!(reasons.contains(reason), "no check refuses for {reason}");
    }
    run.pass("every reason of host_mail::receive has a check");

    // The place of the `result_id` check (host-work-v1 §11.5, Atem's
    // reading agreed with Astation): a result failing both it and the
    // outbox row's check is `result_id_mismatch`. Read from the data: the
    // reply's `result_id` against its task, the task against the row.
    let mut both = Vec::new();
    for c in file["checks"].as_array().unwrap() {
        if c["call"] != "accept_result" {
            continue;
        }
        let sealed = &objects[s(c, "object")]["sealed"];
        let Some(plain) = sealed.get("plaintext").and_then(Value::as_str) else {
            continue;
        };
        let plain: Value = serde_json::from_str(plain).unwrap();
        if plain["kind"] != "result" {
            continue;
        }
        let task = s(&plain, "task_id");
        let mismatch =
            s(&plain["reply"], "result_id") != atem_client::session::host_work::result_id(task);
        let off_row = !c["outbox"]["task_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == task);
        if mismatch && off_row {
            assert_eq!(
                c["expect"]["reason"],
                "result_id_mismatch",
                "{}",
                s(c, "label")
            );
            both.push(s(c, "label").to_owned());
        }
        if !mismatch && off_row {
            assert_eq!(
                c["expect"]["reason"],
                "does_not_answer_outbox_row",
                "{}",
                s(c, "label")
            );
        }
    }
    assert!(
        !both.is_empty(),
        "a result failing both the result_id and the row checks"
    );
    run.pass(format!(
        "a result failing both the result_id and the row checks is result_id_mismatch ({both:?})"
    ));
    run.finish();
}

/// Writes `r9-vectors-host-envelope` from `host_envelope_vectors`.
#[test]
#[ignore = "writes the host-envelope vectors"]
fn write_host_envelope_vectors() {
    let book = Book::load();
    let mut text = serde_json::to_string_pretty(&host_envelope_vectors(&book)).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join("r9-vectors-host-envelope.json"), text).unwrap();
}
