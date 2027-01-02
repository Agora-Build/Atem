//! No binding lock is held while the app's provider signs: a provider
//! whose `sign` waits (as an owner-auth prompt does) until another thread
//! has read the same objects must complete. Covers the channel signature
//! (`ClientConnection::on_accept`), a browser grant, an entry, a K-backup
//! entry, a manager's credential statement, a manager's K statements
//! (`sign_key_statement`), a custodian's open of a `key_needed` hint
//! (`KeyHint.open`) and a phone's native mail. Before the fix, the grant and the handshake held the log's lock
//! through the prompt and a UI thread reading the log blocked. The same
//! native handshake also checks `WelcomeInfo.verifier`,
//! `send_host_enc_key_new`, the owner's commands and what an app hears of the
//! chat messages that wait.
// The provider-taking calls are the UniFFI layer's (default feature).
#![cfg(feature = "uniffi")]

#[path = "../../atem-client/tests/support/mod.rs"]
#[allow(unused_imports)]
mod support;

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use atem_client::KeyProvider as _;
use atem_client::provider::KeyId;
use atem_client_ffi::connection::ClientConnection;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::publish::{EntryPublisher, KBackupWriter};
use atem_client_ffi::types::{
    BackupStep, ClientIdentity, ConnectionState, HostClock, KeyAlg, PrincipalKind, PublicKeyData,
    SignRequest,
};
use support::host::{HostConn, HostCore, HostSession};
use support::*;

const WALL: u64 = 1_793_264_001_000;

fn clock() -> HostClock {
    HostClock {
        wall_ms: WALL,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    }
}

fn entries(v: &Vectors) -> Vec<String> {
    ["E1", "E2", "E3", "E4", "E5", "E6"]
        .iter()
        .map(|l| v.object(l).to_json().to_string())
        .collect()
}

type Probe = Box<dyn Fn() + Send + Sync>;

/// The test book's keys, whose `sign` runs `probe` on another thread and
/// waits for it (5 s at most) before signing.
struct Prompting {
    book: Book,
    probe: Mutex<Option<Arc<Probe>>>,
    prompts: Mutex<Vec<SignRequest>>,
}

impl Prompting {
    /// Runs the probe on another thread and waits for it (5 s at most).
    fn wait_for_probe(&self) -> Result<(), ProviderError> {
        if let Some(probe) = self.probe.lock().unwrap().clone() {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                probe();
                let _ = tx.send(());
            });
            rx.recv_timeout(Duration::from_secs(5))
                .map_err(|_| failed("the other thread blocked on a binding lock"))?;
        }
        Ok(())
    }

    fn new() -> Arc<Self> {
        Arc::new(Prompting {
            book: Book::load(),
            probe: Mutex::new(None),
            prompts: Mutex::new(Vec::new()),
        })
    }

    fn set_probe(&self, probe: Probe) {
        *self.probe.lock().unwrap() = Some(Arc::new(probe));
    }
}

fn failed(e: impl std::fmt::Display) -> ProviderError {
    ProviderError::Failed {
        reason: e.to_string(),
    }
}

impl AppKeyProvider for Prompting {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let k = self
            .book
            .provider
            .public_key(&KeyId::new(key_id))
            .map_err(failed)?;
        Ok((&k).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.wait_for_probe()?;
        self.prompts.lock().unwrap().push(request.clone());
        let fields = atem_client::encoding::dec(&request.input).map_err(failed)?;
        let label = [
            atem_client::SignLabel::MembershipEntry,
            atem_client::SignLabel::BrowserGrant,
            atem_client::SignLabel::ChannelClient,
            atem_client::SignLabel::VerifierReport,
            atem_client::SignLabel::SignerReport,
            atem_client::SignLabel::StationBinding,
            atem_client::SignLabel::ScopeDirectory,
            atem_client::SignLabel::NativeEnvelope,
            atem_client::SignLabel::AccountStateV2,
            atem_client::SignLabel::GrantV2,
            atem_client::SignLabel::HostLock,
            atem_client::SignLabel::Command,
        ]
        .into_iter()
        .find(|l| l.as_str().as_bytes() == fields[0])
        .ok_or_else(|| failed("label"))?;
        // A body's input is its label and the body; a credential
        // statement's, its fields.
        let input = atem_client::SigningInput::fields(label, &fields[1..]);
        self.book
            .provider
            .sign(&KeyId::new(request.key_id), &input)
            .map_err(failed)
    }

    fn x25519(&self, _: String, _: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }

    /// The book's open, after the probe (a custodian's open of a hint).
    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        self.wait_for_probe()?;
        self.book
            .provider
            .hpke_open(&KeyId::new(key_id), &enc, &ct, &info, &aad)
            .map(|plain| plain.to_vec())
            .map_err(|_| ProviderError::UnknownKey)
    }
}

fn log_l() -> Arc<MembershipLog> {
    MembershipLog::verify(
        ACCOUNT.into(),
        genesis_hash().to_hex(),
        entries(&Vectors::load()),
        clock(),
    )
    .unwrap()
}

/// The test host (`atem-client/tests/support/host.rs`) at log L, serving
/// one session.
fn host_core() -> HostCore {
    let book = Book::load();
    let core_log = atem_client::membership::Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &Vectors::load().entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
        &support::Clock::at(WALL).now,
    )
    .unwrap()
    .membership;
    let seed = unhex32(
        book.keys["host-a"]["host_key"]["secret_hex"]
            .as_str()
            .unwrap(),
    );
    HostCore::new(
        core_log,
        support::Clock::at(WALL).now,
        &seed,
        vec![HostSession {
            session_id: "ses-aaaaaaaaaaaa".into(),
            process_gen: "22222222-2222-4222-8222-222222222222".into(),
            group: None,
        }],
    )
}

fn phone() -> Arc<ClientConnection> {
    ClientConnection::new(
        "host-a".into(),
        ClientIdentity {
            kind: PrincipalKind::Native,
            device_id: Some("dev-phone".into()),
            key_id: "dev-phone/auth".into(),
            grant_json: None,
        },
        None,
    )
    .unwrap()
}

#[test]
fn the_channel_signature_holds_no_lock() {
    let log = log_l();
    let mut core = host_core();
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let provider = Prompting::new();
    let (l, c) = (log.clone(), conn.clone());
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
        assert_eq!(c.state(), ConnectionState::AwaitSignature);
    }));
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), provider.clone(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    let welcome = conn.on_welcome(first, log, 1_000).unwrap();
    assert_eq!(welcome.principal, "member:dev-phone");
    assert_eq!(provider.prompts.lock().unwrap().len(), 1);
}

/// `WelcomeInfo.verifier` (session-v1 R9.2 "How a verifier reports
/// itself"; Atem's proposal, for Astation's agreement): the host's
/// inventory when its welcome carried one, `None` when it didn't, and a
/// malformed one refuses the welcome (`malformed`, detail `verifier`). It
/// shares this file's native handshake.
#[test]
fn the_welcome_info_carries_the_hosts_verifier() {
    use atem_client::membership::VerifierInventory;
    use atem_client_ffi::error::AtemError;
    use atem_client_ffi::types::WelcomeInfo;
    type Rewrite = fn(&mut HostCore);
    let welcome = |setup: Rewrite| -> Result<WelcomeInfo, AtemError> {
        let log = log_l();
        let mut core = host_core();
        setup(&mut core);
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        let info = conn.on_welcome(first, log, 1_000);
        if let Ok(info) = &info {
            assert_eq!(
                conn.welcome().as_ref(),
                Some(info),
                "welcome() as on_welcome"
            );
        }
        info
    };
    let ours = atem_client_ffi::log::verifier_inventory();
    assert_eq!(ours.version, 3);

    let info = welcome(|core| {
        core.welcome_override = Some(|w| w.verifier = Some(VerifierInventory::ours()));
    })
    .unwrap();
    assert_eq!(info.verifier, Some(ours.clone()));
    let json: serde_json::Value = serde_json::from_str(&info.json).unwrap();
    assert_eq!(
        json["data"]["verifier"]["actions"],
        serde_json::json!(ours.actions)
    );

    let info = welcome(|_| {}).unwrap();
    assert_eq!(info.verifier, None);

    let refused = welcome(|core| {
        core.welcome_json_override = Some(|w| {
            w["data"]["verifier"] = serde_json::json!({"version": 0, "actions": ["add"]});
        });
    })
    .unwrap_err();
    assert_eq!(
        refused,
        AtemError::Invalid {
            code: "malformed".into(),
            detail: "verifier".into()
        }
    );
}

/// A member's verifier report (Astation #101): the body is built under
/// the log's lock, which is released before the provider signs.
#[test]
fn a_verifier_report_holds_no_lock() {
    let log = log_l();
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    let challenge = atem_client_ffi::member_report::verifier_report_challenge(
        "member:dev-phone".into(),
        "astation-ios".into(),
        "https://station-dev.agora.build".into(),
        1,
        WALL - 1_000,
        WALL + 20_000,
    )
    .unwrap();
    let report = atem_client_ffi::member_report::sign_verifier_report(
        provider.clone(),
        log.clone(),
        challenge.clone(),
        "member:dev-phone".into(),
        "astation-ios".into(),
        "https://station-dev.agora.build".into(),
        "dev-phone/auth".into(),
        WALL,
    )
    .unwrap();
    atem_client_ffi::member_report::verify_verifier_report(log, report, challenge, WALL).unwrap();
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert!(!prompts[0].fresh_confirmation);
}

/// A phone's native mail (designs/offline-tasks.md §7.3): the recipient and
/// the head are read from a copy of the log, whose lock is released before
/// the provider asks the owner (`NativeMail`, the routine confirmation).
#[test]
fn a_native_mail_holds_no_lock() {
    let native = load("r9-vectors-native-envelope");
    let now = native["now"].as_u64().unwrap();
    let log = MembershipLog::verify(
        ACCOUNT.into(),
        genesis_hash().to_hex(),
        entries(&Vectors::load()),
        HostClock {
            wall_ms: now,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap();
    let b: Vec<String> = native["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            ["N7_add_host_b", "N8_enc_b", "N9_add_desk"].contains(&e["label"].as_str().unwrap())
        })
        .map(|e| e["entry"].to_string())
        .collect();
    let carried = log
        .extend(
            b,
            HostClock {
                wall_ms: now,
                mono_ms: 1_000,
                boot_id: "boot-1".into(),
            },
        )
        .unwrap();
    assert_eq!(carried.stop, None);
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    atem_client_ffi::native_mail::native_mail_seal_stop(
        provider.clone(),
        "dev-phone/auth".into(),
        log,
        atem_client_ffi::native_mail::NativeMailData {
            device_id: "dev-phone".into(),
            host_id: "host-b".into(),
            created_at: now,
            expires_at: now + 3_600_000,
        },
        atem_client_ffi::native_mail::NativeStopData::Cancel {
            task_id: "34796763-3c02-4118-ab6a-370cbb88ebae".into(),
        },
    )
    .unwrap();
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert_eq!(
        prompts[0].purpose,
        atem_client_ffi::types::SigningPurpose::NativeMail
    );
    assert!(!prompts[0].fresh_confirmation);
}

/// A manager's signer report (Astation #114 item 4): the body is built
/// from the journal under the log's lock, which is released before the
/// provider asks the owner's fresh confirmation.
#[test]
fn a_signer_report_holds_no_lock() {
    let log = log_l();
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    let challenge = atem_client_ffi::member_report::signer::signer_report_challenge(
        "member:dev-phone".into(),
        "astation-ios".into(),
        "https://station-dev.agora.build".into(),
        1,
        WALL - 1_000,
        WALL + 20_000,
        atem_client_ffi::types::SignerReportRecovery {
            generation: "7".into(),
            plan_id: "5b7c9d1e-2f3a-4b5c-8d6e-7f8091a2b3c4".into(),
            candidate_feed_id: "7a2d3c4b-5e6f-4071-9b8c-0d1e2f3a4b5c".into(),
            source_hash: "5a".repeat(32),
            evidence_hash: "e7".repeat(32),
        },
    )
    .unwrap();
    let journal = atem_client_ffi::types::SignerJournalView {
        id: atem_client::encoding::b64u(b"vectors-journal!"),
        since: 4,
        revision: 0,
        records: Vec::new(),
        drafts: Vec::new(),
        processes: vec![atem_client_ffi::member_report::verifier_report_process()],
    };
    let report = atem_client_ffi::member_report::signer::sign_signer_report(
        provider.clone(),
        log.clone(),
        challenge.clone(),
        "member:dev-phone".into(),
        "astation-ios".into(),
        "https://station-dev.agora.build".into(),
        journal,
        "dev-phone/auth".into(),
        WALL,
    )
    .unwrap();
    atem_client_ffi::member_report::signer::verify_signer_report(
        log,
        report,
        challenge,
        Vec::new(),
        vec![atem_client_ffi::member_report::verifier_report_process()],
        WALL,
    )
    .unwrap();
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].fresh_confirmation);
}

/// A manager's Station binding proof (delegated host-work III.5 (b)): the
/// challenge is checked under the log's lock, which is released before the
/// provider asks the owner's fresh confirmation.
#[test]
fn a_station_binding_holds_no_lock() {
    use atem_client_ffi::station_binding::{
        sign_station_binding, station_binding_challenge, verify_station_binding,
    };
    use atem_client_ffi::types::{AuthClaims, BindingAction, ExpectedBinding};
    let log = log_l();
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    let claims = AuthClaims {
        issuer: "https://auth.dev.agora.build".into(),
        subject: "ab00000000000000000000000001".into(),
        auth_time: WALL / 1000 - 600,
    };
    let challenge = station_binding_challenge(
        BindingAction::Bind,
        "https://station-dev.agora.build".into(),
        claims.clone(),
        ACCOUNT.into(),
        genesis_hash().to_hex(),
        log.head(),
        "member:dev-phone".into(),
        ExpectedBinding::NeverBound,
        WALL - 1_000,
        WALL + 20_000,
    )
    .unwrap();
    let proof = sign_station_binding(
        provider.clone(),
        log.clone(),
        challenge.clone(),
        "member:dev-phone".into(),
        "https://station-dev.agora.build".into(),
        claims,
        "dev-phone/auth".into(),
        WALL,
    )
    .unwrap();
    assert!(
        verify_station_binding(log, proof, challenge, WALL)
            .unwrap()
            .at_head
    );
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].fresh_confirmation);
}

/// A manager's credential statement (`sign_cred_statement`): the statement
/// is checked under the log's lock, which is released before the provider
/// asks the owner's fresh confirmation.
#[test]
fn a_credential_statement_holds_no_lock() {
    use atem_client_ffi::credentials::{
        CredDirectory, CredStatement, CredStatementKind, cred_statement_encode,
        sign_cred_statement, verify_cred_statement,
    };
    let log = log_l();
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    let statement = cred_statement_encode(CredStatement::Directory {
        directory: CredDirectory {
            account: ACCOUNT.into(),
            signer: "dev-phone".into(),
            counter: 1,
            index_kid: "1d2e3f40".into(),
            entries: vec![],
        },
    })
    .unwrap();
    let signature = sign_cred_statement(
        provider.clone(),
        log.clone(),
        CredStatementKind::Directory,
        statement.clone(),
        "dev-phone".into(),
        "dev-phone/auth".into(),
    )
    .unwrap();
    verify_cred_statement(
        log,
        CredStatementKind::Directory,
        statement,
        signature,
        None,
        None,
    )
    .unwrap();
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].fresh_confirmation);
}

/// A manager's K statements (`sign_key_statement`): a request holds no log;
/// a state's and a grant's signatures (both routine) run while another
/// thread reads the same log.
#[test]
fn a_key_statement_holds_no_lock() {
    use atem_client_ffi::account_key::{
        KeyHost, KeyModeKind, KeySigned, key_check_state, key_current_kid, key_grant_request,
        key_listed_kids, key_state_request, sign_key_statement,
    };
    let keys: serde_json::Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/keys/keys-v1.json"
    ))
    .unwrap();
    let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
    let log = MembershipLog::verify(
        text(&keys["inputs"]["account_id"]),
        text(&keys["inputs"]["genesis_hash"]),
        keys["chain"].as_array().unwrap()[..11]
            .iter()
            .map(|e| e["entry"].to_string())
            .collect(),
        HostClock {
            wall_ms: keys["inputs"]["judge_now"].as_u64().unwrap(),
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap();
    let kid2 = key_current_kid(log.clone()).unwrap();
    let provider = Prompting::new();
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = key_current_kid(l.clone());
        let _ = key_listed_kids(l.clone());
    }));
    let request = key_state_request(
        log.clone(),
        "dev-mac".into(),
        KeyModeKind::Enabling,
        kid2.clone(),
    )
    .unwrap();
    let KeySigned::State { state } =
        sign_key_statement(provider.clone(), "dev-mac/auth".into(), request).unwrap()
    else {
        panic!("a state")
    };
    key_check_state(log.clone(), state.statement, state.signature).unwrap();
    let unhex = |t: &str| {
        (0..t.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let host = KeyHost {
        device_id: "host-a".into(),
        device_pub: unhex(keys["inputs"]["host"]["device_pub"].as_str().unwrap()),
    };
    let k2 = unhex(keys["inputs"]["k"][&kid2]["secret"].as_str().unwrap());
    let request = key_grant_request(log, "dev-mac".into(), host, kid2, k2).unwrap();
    let KeySigned::Grant { .. } =
        sign_key_statement(provider.clone(), "dev-mac/auth".into(), request).unwrap()
    else {
        panic!("a grant")
    };
    let prompts = provider.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 2);
    assert!(!prompts[0].fresh_confirmation, "a state: routine");
    assert!(!prompts[1].fresh_confirmation, "a grant: routine");
}

/// A custodian's open of a `key_needed` hint (`KeyHint.open`): the hint
/// holds no lock while the provider opens it; another thread reads the log
/// and offers the same hint to a book meanwhile.
#[test]
fn a_key_hint_opens_with_no_lock() {
    use atem_client_ffi::account_key::KeyNeedKind;
    use atem_client_ffi::push::{PushHintBook, verify_key_hint};
    use atem_client_ffi::types::PushVerifier;
    let push: serde_json::Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-push-hint.json"
    ))
    .unwrap();
    let now = push["verifier_now"].as_u64().unwrap();
    let log = log_l();
    let hint = verify_key_hint(
        push["key_needed"][0].to_string(),
        log.clone(),
        now,
        PushVerifier::Client,
    )
    .unwrap();
    let book = PushHintBook::new();
    let provider = Prompting::new();
    let (l, b, h) = (log.clone(), book.clone(), hint.clone());
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = b.offer_key(h.clone());
    }));
    let plain = hint
        .open(provider.clone(), "dev-mac/enc".into(), "dev-mac".into())
        .unwrap();
    assert_eq!(plain.need, KeyNeedKind::Grant);
    assert!(!book.is_key_resolved(hint.need()).unwrap());
}

#[test]
fn a_browser_grant_and_entries_hold_no_lock() {
    let book = Book::load();
    let log = log_l();
    let provider = Prompting::new();

    // A browser grant: a fresh confirmation while the UI reads the log.
    let l = log.clone();
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        let _ = l.members();
    }));
    let browser = book.public("browser/auth");
    let grant = atem_client_ffi::push::issue_browser_grant(
        log.clone(),
        provider.clone(),
        "dev-phone/auth".into(),
        "dev-phone".into(),
        PublicKeyData {
            alg: KeyAlg::P256,
            raw: browser.as_bytes().to_vec(),
        },
        "host-a".into(),
        1,
        Some("ses-aaaaaaaaaaaa".into()),
        vec!["view".into()],
        WALL,
        WALL + 600_000,
    )
    .unwrap();
    assert!(grant.contains("atem-browser-grant"));

    // An entry: the UI reads the log and the publisher's state meanwhile.
    let body = log
        .draft_entry(
            "dev-phone".into(),
            WALL,
            r#"{"action":"remove","device_id":"svc-discord"}"#.into(),
        )
        .unwrap();
    let publisher = EntryPublisher::new();
    publisher.prepare(log.clone(), body).unwrap();
    let (l, p) = (log.clone(), publisher.clone());
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        assert!(p.prepared_json().is_some());
    }));
    let request = publisher
        .sign(provider.clone(), "dev-phone/auth".into(), None)
        .unwrap();
    assert_eq!(request.expected.seq, 6);
    drop(publisher);

    // A K-backup entry: the UI reads the writer's step meanwhile.
    let kit = book.kit("recovery");
    let writer = KBackupWriter::start(
        log.clone(),
        vec!["b982533d".into()],
        Vec::new(),
        Vec::new(),
        (&kit.recovery_key()).into(),
        "dev-mac".into(),
    )
    .unwrap();
    let envelope = atem_client_ffi::kit::seal_k_backup(
        ACCOUNT.into(),
        genesis_hash().to_hex(),
        1,
        (&kit.recovery_key()).into(),
        vec![atem_client_ffi::types::AccountKey {
            kid: "b982533d".into(),
            k: vec![7u8; 32],
        }],
    )
    .unwrap();
    assert!(matches!(
        writer.sealed(log.clone(), envelope, WALL).unwrap(),
        BackupStep::Sign { .. }
    ));
    let (l, w) = (log.clone(), writer.clone());
    provider.set_probe(Box::new(move || {
        let _ = l.head();
        assert!(matches!(w.step(), BackupStep::Sign { .. }));
    }));
    assert!(matches!(
        writer
            .sign(provider.clone(), "dev-mac/auth".into())
            .unwrap(),
        BackupStep::Put { .. }
    ));
    let purposes: Vec<_> = provider
        .prompts
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.purpose)
        .collect();
    use atem_client_ffi::types::SigningPurpose::*;
    assert_eq!(purposes, vec![BrowserGrant, Remove, KeyBackup]);
}

/// `ClientConnection::send_host_enc_key_new` (the routine rotation of a
/// host's encryption key, agreed with Astation on 2026-11-23): refused by a
/// host that doesn't advertise `host.senders`; to one that does, the
/// pending key's answer arrives as a `session` family event echoing the
/// request's `id` and `request_id`, and a retry under the same
/// `request_id` gets the same key. It shares this file's native handshake.
#[test]
fn send_host_enc_key_new_through_the_binding() {
    use atem_client::session::host_work::SENDERS_FEATURE;
    use atem_client::session::r9::HostEncKey;
    use atem_client_ffi::types::ClientEvent;
    const REQUEST: &str = "aaaaaaaa-0000-4000-8000-0000000000c9";
    let attach = |senders: bool| {
        let log = log_l();
        let mut core = host_core();
        if senders {
            core.welcome_override = Some(|w| w.features.push(SENDERS_FEATURE.into()));
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    let (_, _, conn) = attach(false);
    assert!(conn.send_host_enc_key_new(REQUEST.into(), 1_000).is_err());
    let (mut core, mut host, conn) = attach(true);
    let mut keys = Vec::new();
    for _ in 0..2 {
        let out = conn.send_host_enc_key_new(REQUEST.into(), 1_000).unwrap();
        let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
        let events = conn.on_frame(reply, 1_000).unwrap();
        let [ClientEvent::Family { family, op, json }] = events.as_slice() else {
            panic!("one family event: {events:?}");
        };
        assert_eq!(
            (family.as_str(), op.as_deref()),
            ("session", Some("host_enc_key"))
        );
        let data: serde_json::Value = serde_json::from_str(json).unwrap();
        // The whole message, as the family's envelope carries it.
        let answer = HostEncKey::from_data(&data["data"]).expect("a host_enc_key");
        assert!(answer.answers_new(&out.id, REQUEST, "host-a", 1));
        keys.push(answer.enc_key);
    }
    assert_eq!(keys[0], keys[1], "the same pending key");
}

/// `ClientConnection::send_unlock_get` and `send_unlock_answer` (unlock
/// custody, `host.unlock`) through the binding, over the test host's
/// stand-in unlock: refused without the feature, nothing sealed; the hint's
/// `UnlockPlain` (`plain_of`) and an `UnlockAnswerBody` (`body_of`, a denial
/// and a grant) carried end to end, their answers read with
/// `unlock_pending_read` and `unlock_result_read`; a body the host's reader
/// would refuse refused before sealing; and a pending request that isn't
/// the hinted one refused by `on_frame` (`malformed`). It shares this
/// file's native handshake (dev-phone, an unlock custodian at log L).
#[test]
fn send_unlock_ops_through_the_binding() {
    use atem_client::session::unlock::UNLOCK_FEATURE;
    use atem_client_ffi::AtemError;
    use atem_client_ffi::custody::{
        UnlockAnswerBody, UnlockDeniedCode, UnlockGrantWire, UnlockOutcome, UnlockPlain,
        unlock_denied, unlock_pending_matches, unlock_pending_read, unlock_result_read,
    };
    use atem_client_ffi::types::ClientEvent;
    use support::host::unlock_asked;
    const UNLOCK: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
    let unlock = unlock_asked("for-epoch-2");
    let request = unlock.request.clone();
    let hinted = UnlockPlain {
        request_hash: atem_client::Hash32::of(&request).to_hex(),
    };
    let attach = |listed: bool| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| w.features.push(UNLOCK_FEATURE.into()));
            core.unlock_listed = true;
            core.unlock_memo.asked(UNLOCK, WALL + 300_000);
            core.unlocks.insert(UNLOCK.into(), unlock.clone());
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    let denial = || UnlockAnswerBody::Denied {
        denied: unlock_denied(UnlockDeniedCode::Time, "refused by the custodian".into()).unwrap(),
    };
    let grant = || UnlockAnswerBody::Grant {
        grant: UnlockGrantWire {
            statement: vec![1; 200],
            signature: vec![2; 64],
            encapped_key: vec![3; 32],
            ciphertext: vec![4; 48],
        },
    };
    let request_refused = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };

    // Without `host.unlock`: refused, nothing sealed.
    let (_, _, conn) = attach(false);
    assert_eq!(
        request_refused(
            conn.send_unlock_get(UNLOCK.into(), hinted.clone(), 1_000)
                .unwrap_err()
        ),
        "host feature not available"
    );
    assert_eq!(
        request_refused(
            conn.send_unlock_answer(UNLOCK.into(), denial(), 1_000)
                .unwrap_err()
        ),
        "host feature not available"
    );

    // With it: the pending request, then a denial recorded and a grant
    // accepted, each answer read from its family event.
    let (mut core, mut host, conn) = attach(true);
    let mut exchange = |frame: Vec<u8>| {
        let reply = host.on_frame(&mut core, &frame).frames.remove(0);
        conn.on_frame(reply, 1_000)
    };
    let family = |events: Vec<ClientEvent>, want: &str| {
        let [ClientEvent::Family { family, op, json }] = events.as_slice() else {
            panic!("one family event: {events:?}");
        };
        assert_eq!((family.as_str(), op.as_deref()), ("session", Some(want)));
        json.clone()
    };
    let out = conn
        .send_unlock_get(UNLOCK.into(), hinted.clone(), 1_000)
        .unwrap();
    let pending =
        unlock_pending_read(family(exchange(out.frame).unwrap(), "unlock_pending")).unwrap();
    assert_eq!(
        (pending.re.as_str(), pending.unlock_id.as_str()),
        (out.id.as_str(), UNLOCK)
    );
    assert_eq!(pending.request, request);
    assert_eq!(pending.signature, unlock.signature);
    assert!(unlock_pending_matches(pending, hinted.clone()).unwrap());
    for (body, want) in [
        (denial(), UnlockOutcome::Recorded),
        (grant(), UnlockOutcome::Accepted),
    ] {
        let out = conn.send_unlock_answer(UNLOCK.into(), body, 1_000).unwrap();
        let result =
            unlock_result_read(family(exchange(out.frame).unwrap(), "unlock_result")).unwrap();
        assert_eq!(
            (result.re.as_str(), result.outcome),
            (out.id.as_str(), want)
        );
    }

    // What the host's reader would refuse is refused before sealing: a
    // denial's reason that isn't service text, a hinted hash that isn't 64
    // lowercase hex. The channel carries on.
    let mut bad = unlock_denied(UnlockDeniedCode::Time, "x".into()).unwrap();
    bad.reason = "two\nlines".into();
    assert_eq!(
        conn.send_unlock_answer(
            UNLOCK.into(),
            UnlockAnswerBody::Denied { denied: bad },
            1_000
        )
        .unwrap_err()
        .code(),
        "malformed"
    );
    let not_hex = UnlockPlain {
        request_hash: "ab".into(),
    };
    assert_eq!(
        conn.send_unlock_get(UNLOCK.into(), not_hex, 1_000)
            .unwrap_err()
            .code(),
        "malformed"
    );
    assert!(!conn.is_closed());

    // The grant ended the unlock: a fetch now is the host's `stale_target`,
    // an error event naming the request.
    let out = conn
        .send_unlock_get(UNLOCK.into(), hinted.clone(), 1_000)
        .unwrap();
    let events = exchange(out.frame).unwrap();
    let [ClientEvent::Error { code, re, .. }] = events.as_slice() else {
        panic!("one error: {events:?}");
    };
    assert_eq!(
        (code.as_str(), re.as_deref()),
        ("stale_target", Some(out.id.as_str()))
    );

    // A pending request that isn't the hinted one: never handed to the app.
    let (mut core, mut host, conn) = attach(true);
    let other = UnlockPlain {
        request_hash: atem_client::Hash32::of(b"another request").to_hex(),
    };
    let out = conn.send_unlock_get(UNLOCK.into(), other, 1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(refused.code(), "malformed");
    assert_eq!(refused.to_string(), "malformed: not the hinted request");
}

/// `ClientConnection::send_key_get` and `send_key_put` (K rotation v2,
/// `host.keys`) through the binding, over the test host's stand-in
/// carrier at log L (no `k_backup` yet: no key): refused without the
/// feature, nothing sealed; the host's `key_info` read with `key_info_read`
/// (no current kid); a state put and judged pending (`kid_not_listed`, no
/// `k_backup` lists it), read with `key_put_result_read`; a put the host's
/// reader would refuse refused before sealing; a `key_info` naming another
/// device refused by `on_frame` (`malformed`).
#[test]
fn send_key_ops_through_the_binding() {
    use atem_client::session::keys::KEYS_FEATURE;
    use atem_client_ffi::AtemError;
    use atem_client_ffi::account_key::{
        KeyItemOutcome, KeySignedState, key_info_read, key_put_result_read,
    };
    use atem_client_ffi::types::ClientEvent;
    use support::host::StandInKeys;
    use support::keys::host_device_secret;
    let attach = |listed: bool, rewrite: Option<fn(&mut atem_client::session::keys::KeyInfo)>| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| w.features.push(KEYS_FEATURE.into()));
            core.keys_listed = true;
            core.key_agent = Some(StandInKeys::new(ACCOUNT, host_device_secret()));
            core.key_info_override = rewrite;
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    // A state by dev-mac (a custodian at log L) for a kid nothing lists.
    let keys: serde_json::Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/keys/keys-v1.json"
    ))
    .unwrap();
    let s4 = keys["statements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "S4")
        .unwrap();
    let hex = |v: &serde_json::Value| -> Vec<u8> {
        let t = v.as_str().unwrap();
        (0..t.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
            .collect()
    };
    let state = KeySignedState {
        statement: hex(&s4["statement_hex"]),
        signature: hex(&s4["signature_hex"]),
    };
    let request_refused = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };

    let (_, _, conn) = attach(false, None);
    assert_eq!(
        request_refused(conn.send_key_get(1_000).unwrap_err()),
        "host feature not available"
    );
    assert_eq!(
        request_refused(
            conn.send_key_put(Some(state.clone()), vec![], 1_000)
                .unwrap_err()
        ),
        "host feature not available"
    );

    let (mut core, mut host, conn) = attach(true, None);
    let mut exchange = |frame: Vec<u8>| {
        let reply = host.on_frame(&mut core, &frame).frames.remove(0);
        conn.on_frame(reply, 1_000)
    };
    let family = |events: Vec<ClientEvent>, want: &str| {
        let [ClientEvent::Family { family, op, json }] = events.as_slice() else {
            panic!("one family event: {events:?}");
        };
        assert_eq!((family.as_str(), op.as_deref()), ("session", Some(want)));
        json.clone()
    };
    let out = conn.send_key_get(1_000).unwrap();
    let info = key_info_read(family(exchange(out.frame).unwrap(), "key_info")).unwrap();
    assert_eq!(info.re, out.id);
    assert_eq!(info.device_id, "host-a");
    assert_eq!(info.current_kid, None, "no k_backup at log L: no key yet");
    assert_eq!(info.need, None);
    let out = conn
        .send_key_put(Some(state.clone()), vec![], 1_000)
        .unwrap();
    let result =
        key_put_result_read(family(exchange(out.frame).unwrap(), "key_put_result")).unwrap();
    assert_eq!(result.re, out.id);
    let item = result.state.unwrap();
    assert_eq!(
        (item.outcome, item.code.as_deref()),
        (KeyItemOutcome::Pending, Some("kid_not_listed"))
    );
    assert_eq!(
        conn.send_key_put(None, vec![], 1_000).unwrap_err().code(),
        "request"
    );
    assert!(!conn.is_closed());

    // A key_info of another device: never handed to the app.
    let (mut core, mut host, conn) = attach(true, Some(|i| i.device_id = "host-b".into()));
    let out = conn.send_key_get(1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(refused.code(), "malformed");
    assert_eq!(
        refused.to_string(),
        "malformed: a key_info of another device"
    );
}

/// The four `host.creds` sends (designs/credentials.md "Requests", "Lock by
/// hand", "Unlock") and the host's lock state through the binding, over the
/// test host's stand-in: refused without the feature, nothing sealed; each
/// answer read from its family event; the welcome's `cred` in `WelcomeInfo`
/// and a `cred_changed` as `ClientEvent::CredChanged`; an answer to nothing
/// asked refused by `on_frame` (`malformed`). It shares this file's native
/// handshake (dev-phone, a custodian at log L).
#[test]
fn send_creds_ops_through_the_binding() {
    use atem_client::credentials::{CredRequest, REQUEST_LIFETIME_MS};
    use atem_client::session::creds::{
        CREDS_FEATURE, CredCause, CredChanged, CredState, LockState,
    };
    use atem_client_ffi::cred_requests::{
        CredAnswer, CredAnswerOutcome, CredCause as Cause, LockState as State,
        cred_answer_result_read, cred_requests_result_read, host_lock_result_read,
    };
    use atem_client_ffi::credentials::CredSigned;
    use atem_client_ffi::custody::unlock_pending_read;
    use atem_client_ffi::host_lock::{HostLockRequest, sign_host_lock};
    use atem_client_ffi::types::ClientEvent;
    use support::host::{StandInCreds, unlock_asked};
    const REQUEST: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
    const UNLOCK: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
    fn locked(since: u64) -> CredState {
        CredState {
            state: LockState::Locked,
            since,
            cause: CredCause::Start,
            by: None,
            lock: 0,
            defaults: vec![],
            tools: None,
        }
    }
    let attach = |listed: bool| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| {
                w.features.push(CREDS_FEATURE.into());
                w.cred = Some(locked(WALL));
            });
            core.creds = Some(StandInCreds {
                open: vec![CredRequest {
                    request_id: REQUEST.into(),
                    reference: "FISH_AUDIO_DEMO_KEY".into(),
                    why: "Run the audio test".into(),
                    session_id: None,
                    group_id: None,
                    repo: None,
                    created_at: WALL,
                    expires_at: WALL + REQUEST_LIFETIME_MS,
                }],
                unlock: Some((UNLOCK.into(), unlock_asked("for-epoch-2"))),
                ..StandInCreds::default()
            });
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        let welcome = conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn, welcome)
    };
    // Lock Host, as an app makes it: the first statement for the host.
    let request = HostLockRequest::new(
        log_l(),
        "dev-phone".into(),
        "host-a".into(),
        true,
        false,
        WALL,
        None,
        "dev-phone/auth".into(),
    )
    .unwrap();
    let lock = CredSigned {
        statement: request.statement_bytes(),
        signature: sign_host_lock(Prompting::new(), request).unwrap(),
    };

    let (_, _, conn, welcome) = attach(false);
    assert!(welcome.cred.is_none());
    for refused in [
        conn.send_cred_requests(1_000),
        conn.send_cred_answer(REQUEST.into(), CredAnswer::Denied, 1_000),
        conn.send_host_lock(lock.clone(), 1_000),
        conn.send_unlock_begin(1_000),
    ] {
        let refused = refused.unwrap_err();
        assert_eq!(refused.to_string(), "request: host feature not available");
    }

    let (mut core, mut host, conn, welcome) = attach(true);
    let cred = welcome.cred.unwrap();
    assert!(matches!(cred.state, State::Locked) && cred.since == WALL);
    let mut exchange = |frame: Vec<u8>| {
        let reply = host.on_frame(&mut core, &frame).frames.remove(0);
        conn.on_frame(reply, 1_000)
    };
    let mut answer = |frame: Vec<u8>, want: &str| {
        let events = exchange(frame).unwrap();
        let [ClientEvent::Family { family, op, json }] = events.as_slice() else {
            panic!("one family event: {events:?}");
        };
        assert_eq!((family.as_str(), op.as_deref()), ("session", Some(want)));
        json.clone()
    };
    let out = conn.send_cred_requests(1_000).unwrap();
    let read = cred_requests_result_read(answer(out.frame, "cred_requests_result")).unwrap();
    assert_eq!((read.re, read.requests.len()), (out.id, 1));
    assert_eq!(read.requests[0].reference, "FISH_AUDIO_DEMO_KEY");
    for (choice, outcome) in [
        (CredAnswer::Global, CredAnswerOutcome::Recorded),
        (CredAnswer::Denied, CredAnswerOutcome::Ended),
    ] {
        let out = conn
            .send_cred_answer(REQUEST.into(), choice, 1_000)
            .unwrap();
        let read = cred_answer_result_read(answer(out.frame, "cred_answer_result")).unwrap();
        assert_eq!((read.re, read.outcome), (out.id, outcome));
    }
    let out = conn.send_host_lock(lock.clone(), 1_000).unwrap();
    let read = host_lock_result_read(answer(out.frame, "host_lock_result")).unwrap();
    assert_eq!((read.re, read.counter), (out.id, 1));
    let out = conn.send_unlock_begin(1_000).unwrap();
    let read = unlock_pending_read(answer(out.frame, "unlock_pending")).unwrap();
    assert_eq!((read.re, read.unlock_id), (out.id, UNLOCK.into()));

    // The host's state changes: its own event.
    let (mut core, mut host, conn, _) = attach(true);
    core.creds_answer_override =
        Some(|d| *d = CredChanged::new(locked(WALL + 1)).unwrap().to_json()["data"].clone());
    let out = conn.send_cred_requests(1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let events = conn.on_frame(reply, 1_000).unwrap();
    let [ClientEvent::CredChanged { cred }] = events.as_slice() else {
        panic!("one cred_changed: {events:?}");
    };
    assert!(cred.since == WALL + 1 && matches!(cred.cause, Cause::Start));

    // An answer to nothing asked: never handed to the app.
    core.creds_answer_override = Some(|d| d["re"] = UNLOCK.into());
    let out = conn.send_cred_requests(1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(refused.code(), "malformed");
    assert_eq!(refused.to_string(), "malformed: unbound host.creds answer");
}

/// A `!` command of the chat (session-v1 R9.19) through the binding: the
/// statement built on the open connection, signed with no lock held, and sent as
/// the prompt it says, whose receipts carry its run id; and what is refused
/// before anything is sent.
#[test]
fn a_chat_command_through_the_binding() {
    use atem_client::session::commands::COMMANDS_FEATURE;
    use atem_client_ffi::AtemError;
    use atem_client_ffi::commands::sign_command;
    use atem_client_ffi::types::{ClientEvent, SigningPurpose};
    const SES: &str = "ses-aaaaaaaaaaaa";
    let log = log_l();
    let mut core = host_core();
    core.welcome_override = Some(|w| w.features.push(COMMANDS_FEATURE.into()));
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), Prompting::new(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    conn.on_welcome(first, log.clone(), 1_000).unwrap();
    let listing = conn.list(1_000).unwrap();
    for frame in host.on_frame(&mut core, &listing.frame).frames {
        conn.on_frame(frame, 1_000).unwrap();
    }

    let detail = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };
    let request =
        |text: &str| conn.chat_command_request(log.clone(), SES.into(), text.into(), 1_000);
    for (text, why) in [
        ("ls", "a ! command starts with the !"),
        ("!", "a ! command is empty"),
        ("!ls\npwd", "a command is one line"),
        ("!ls\r", "text has a control character"),
    ] {
        assert_eq!(detail(request(text).map(|_| ()).unwrap_err()), why);
    }
    let id = "bbbbbbbb-0000-4000-8000-0000000000c1";
    let prompt = conn.submit_prompt(SES.into(), id.into(), "!ls".into(), vec![], None, 1_000);
    assert_eq!(
        detail(prompt.unwrap_err()),
        "a ! command needs its confirmation"
    );

    let provider = Prompting::new();
    let (l, c) = (log.clone(), conn.clone());
    provider.set_probe(Box::new(move || {
        let _ = (l.head(), c.state(), c.sessions());
    }));
    let asked = request(" !cargo test\n").unwrap();
    let statement = asked.statement();
    let run = statement.run.unwrap();
    assert_eq!(
        (run.text.as_str(), run.session_id.as_str(), run.in_chat),
        ("!cargo test", SES, true)
    );
    let signed = sign_command(provider.clone(), asked).unwrap();
    {
        let prompts = provider.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].purpose, SigningPurpose::Command);
        assert!(prompts[0].fresh_confirmation);
    }
    // The CMD tab's call doesn't take it, nor this one the CMD tab's.
    let sent = conn.send_command_run(signed.clone(), 1_000);
    assert_eq!(detail(sent.unwrap_err()), "the statement's kind isn't run");
    let tab = conn.command_run_request(log.clone(), SES.into(), "!ls".into(), 1_000);
    let tab = tab.unwrap();
    assert!(!tab.statement().run.unwrap().in_chat);
    let tab = sign_command(provider, tab).unwrap();
    assert_eq!(
        detail(conn.submit_chat_command(tab, 1_000).unwrap_err()),
        "the statement's kind isn't chat"
    );

    let out = conn.submit_chat_command(signed, 1_000).unwrap();
    let mut receipts = Vec::new();
    for frame in host.on_frame(&mut core, &out.frame).frames {
        for event in conn.on_frame(frame, 1_000).unwrap() {
            if let ClientEvent::Session { op, json, .. } = event {
                let json: serde_json::Value = serde_json::from_str(&json).unwrap();
                assert_eq!(op, "receipt", "{json}");
                receipts.push(json["data"]["request_id"].as_str().unwrap().to_owned());
            }
        }
    }
    assert_eq!(receipts, [statement.run_id.clone(), statement.run_id]);
}

/// `send_json` of a `!` command, whose submit an app builds itself (it adds
/// `takeover`, or goes under its lease): only with the statement that says it;
/// chat-v1's submit never, which has no place for it.
#[test]
fn a_chat_command_through_send_json() {
    use atem_client::account_key::SignedStatement;
    use atem_client::session::commands::{COMMANDS_FEATURE, CommandsRequest};
    use atem_client_ffi::AtemError;
    use atem_client_ffi::commands::sign_command;
    use atem_client_ffi::credentials::CredSigned;
    use atem_client_ffi::types::ClientEvent;
    use serde_json::{Value, json};
    const SES: &str = "ses-aaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbb-0000-4000-8000-0000000000c1";
    const UNCONFIRMED: &str = "a ! command needs its confirmation";
    const UNFIT: &str = "the signature doesn't fit";
    let log = log_l();
    let mut core = host_core();
    core.welcome_override = Some(|w| w.features.push(COMMANDS_FEATURE.into()));
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), Prompting::new(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    let welcome = conn.on_welcome(first, log.clone(), 1_000).unwrap();
    let listing = conn.list(1_000).unwrap();
    for frame in host.on_frame(&mut core, &listing.frame).frames {
        conn.on_frame(frame, 1_000).unwrap();
    }
    let target = json!({"account_id": welcome.account_id,
        "atem_device_id": welcome.atem_device_id, "host_trust_gen": welcome.host_trust_gen,
        "session_id": SES, "process_gen": "22222222-2222-4222-8222-222222222222"});
    let binding = |lease_epoch: Option<u64>| {
        let mut binding = json!({"target": target, "attachment_gen": welcome.attachment_gen});
        if let Some(epoch) = lease_epoch {
            binding["lease_epoch"] = json!(epoch);
        }
        binding
    };
    // A prompt's submit, `more` beside its payload.
    let prompt = |request_id: &str, payload: Value, lease: Option<u64>, more: Value| {
        let mut data = json!({"v": 1, "op": "submit", "id": atem_client::session::new_id(),
            "request_id": request_id, "kind": "prompt", "binding": binding(lease),
            "payload": payload});
        let more = more.as_object().unwrap().clone();
        data.as_object_mut().unwrap().extend(more);
        json!({"type": "session", "data": data}).to_string()
    };
    let signed = |text: &str| {
        let asked = conn.chat_command_request(log.clone(), SES.into(), text.into(), 1_000);
        let asked = asked.unwrap();
        let id = asked.statement().run_id;
        (id, sign_command(Prompting::new(), asked).unwrap())
    };
    let carrying = |text: &str, signed: &CredSigned| {
        let run = CommandsRequest::Run {
            id: OTHER.into(),
            signed: SignedStatement {
                statement: signed.statement.clone(),
                signature: signed.signature.clone(),
            },
        };
        let run = run.to_json();
        let (statement, signature) = (&run["data"]["statement"], &run["data"]["signature"]);
        json!({"text": text, "command": {"statement": statement, "signature": signature}})
    };
    let refusal = |message: String| match conn.send_json(message.clone(), 1_000) {
        Err(AtemError::Request { detail }) => detail,
        Err(other) => panic!("not a request refusal: {other:?}"),
        Ok(_) => panic!("sent: {message}"),
    };

    let (id, command) = signed("!ls");
    let good = carrying("!ls", &command);
    let with = |field: &str, value: Value| {
        let mut payload = good.clone();
        payload[field] = value;
        payload
    };
    let acquire = json!({"acquire": true});
    let waits = json!({"acquire": true, "deliver": "queue"});
    for (request_id, payload, more, why) in [
        (&*id, json!({"text": "!ls"}), &acquire, UNCONFIRMED),
        (&*id, json!({"text": " !ls"}), &acquire, UNCONFIRMED),
        (&*id, json!({"text": "!ls"}), &waits, UNCONFIRMED),
        (
            &*id,
            json!({"text": "!ls", "files": [OTHER]}),
            &acquire,
            UNCONFIRMED,
        ),
        (
            &*id,
            json!({"text": "!ls", "command": {}}),
            &acquire,
            "command",
        ),
        (
            &*id,
            with("text", json!("ls")),
            &acquire,
            "a ! command starts with the !",
        ),
        (&*id, with("text", json!("!ls -a")), &acquire, UNFIT),
        (&*id, good.clone(), &waits, "a ! command never waits"),
        (
            &*id,
            with("files", json!([OTHER])),
            &acquire,
            "a ! command takes no files",
        ),
        (OTHER, good.clone(), &acquire, UNFIT),
    ] {
        let message = prompt(request_id, payload.clone(), None, more.clone());
        assert_eq!(refusal(message), why, "{payload}");
    }
    for more in [json!({}), json!({"command": good["command"]})] {
        let mut data = json!({"v": 1, "op": "submit", "conversationId": "c1",
            "agentId": SES, "generation": "g1", "requestId": "r1", "text": "!ls",
            "binding": binding(None)});
        let more = more.as_object().unwrap().clone();
        data.as_object_mut().unwrap().extend(more);
        let message = json!({"type": "agentChat", "data": data}).to_string();
        assert_eq!(refusal(message), UNCONFIRMED);
    }

    // The forms an app builds, each with its own statement; the last goes under
    // the lease the first got.
    let mut lease_epoch = None;
    let takeover = json!({"acquire": true, "takeover": true,
        "expected_controller": {"controller_session": OTHER, "lease_epoch": 1}});
    for (more, under_lease) in [(acquire, false), (takeover, false), (json!({}), true)] {
        let (id, command) = signed("!ls");
        let lease = lease_epoch.filter(|_| under_lease);
        assert_eq!(lease.is_some(), under_lease);
        let message = prompt(&id, carrying("!ls", &command), lease, more);
        let frame = conn.send_json(message, 1_000).unwrap();
        let mut states = Vec::new();
        for frame in host.on_frame(&mut core, &frame).frames {
            for event in conn.on_frame(frame, 1_000).unwrap() {
                let ClientEvent::Session { op, json, .. } = event else {
                    continue;
                };
                assert_eq!(op, "receipt", "{json}");
                let receipt: Value = serde_json::from_str(&json).unwrap();
                let data = &receipt["data"];
                assert_eq!(data["request_id"], *id);
                states.push(data["state"].as_str().unwrap().to_owned());
                lease_epoch = lease_epoch.or(data["lease"]["lease_epoch"].as_u64());
            }
        }
        assert_eq!(states, ["accepted", "completed"]);
    }
}

/// A service's and a browser grant's `!` command through `send_json`, in both
/// forms: only with all five ops, and never with a `command`.
#[test]
fn a_services_chat_command_through_send_json() {
    use atem_client_ffi::AtemError;
    use serde_json::json;
    const RUN: &str = "bbbbbbbb-0000-4000-8000-0000000000c1";
    let grant = support::load("r9-vectors-browser-grant")["grant"].to_string();
    let service = ClientIdentity {
        kind: PrincipalKind::Service,
        device_id: Some("svc-discord".into()),
        key_id: "svc-discord/auth".into(),
        grant_json: None,
    };
    let browser = ClientIdentity {
        kind: PrincipalKind::Browser,
        device_id: None,
        key_id: "browser/auth".into(),
        grant_json: Some(grant),
    };
    for (identity, all_five) in [
        (service.clone(), false),
        (service, true),
        (browser.clone(), false),
        (browser, true),
    ] {
        let log = log_l();
        let mut core = host_core();
        if all_five {
            core.authority_override = Some(|authority| {
                let scope = authority.scope.as_mut().unwrap();
                scope.ops.extend(atem_client::principal::COMMAND_OPS);
            });
        }
        let mut host = HostConn::new(&mut core);
        let conn = ClientConnection::new("host-a".into(), identity, None).unwrap();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        let welcome = conn.on_welcome(first, log.clone(), 1_000).unwrap();
        let binding = json!({"attachment_gen": welcome.attachment_gen, "target": {
            "account_id": welcome.account_id, "atem_device_id": welcome.atem_device_id,
            "host_trust_gen": welcome.host_trust_gen, "session_id": "ses-aaaaaaaaaaaa",
            "process_gen": "22222222-2222-4222-8222-222222222222"}});
        let prompt = |payload: serde_json::Value| {
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": RUN,
                "request_id": RUN, "kind": "prompt", "binding": binding,
                "payload": payload, "acquire": true}})
        };
        let command = json!({"statement": "AAAA", "signature": "AAAA"});
        let signed = prompt(json!({"text": "!ls", "command": command}));
        let chat_v1 = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "c1", "agentId": "ses-aaaaaaaaaaaa", "generation": "g1",
            "requestId": "r1", "text": "!ls", "binding": binding}});
        let forms = [prompt(json!({"text": "!ls"})), chat_v1, signed];
        let got = forms.map(|message| match conn.send_json(message.to_string(), 1_000) {
            Ok(_) => None,
            Err(AtemError::Request { detail }) => Some(detail),
            Err(other) => panic!("not a request refusal: {other:?}"),
        });
        let missing = Some("a ! command needs all five permissions");
        let want = match all_five {
            true => [None, None, Some("the signature doesn't fit")],
            false => [missing; 3],
        };
        assert_eq!(got.each_ref().map(Option::as_deref), want);
    }
}

/// The owner's commands (session-v1 R9.19) through the binding, the test host
/// answering as a host will: nothing built for or sent to a host that doesn't
/// list `host.commands`; the statements built on the open connection and
/// signed by its key with no lock held (purpose `Command`, a fresh
/// confirmation); the five sends, each answer read from its family event; the
/// person's refusal; and an answer to nothing asked refused by `on_frame`.
#[test]
fn commands_through_the_binding() {
    use atem_client::session::commands::{
        COMMANDS_FEATURE, CommandChanged, CommandRuns, CommandText, Commands, CommandsRequest, Run,
        RunState,
    };
    use atem_client_ffi::AtemError;
    use atem_client_ffi::commands::{
        CommandMessage, CommandRunState, command_message_read, sign_command,
    };
    use atem_client_ffi::types::{ClientEvent, SigningPurpose};
    use serde_json::Value;
    const SES: &str = "ses-aaaaaaaaaaaa";
    const RUN: &str = "aaaaaaaa-0000-4000-8000-0000000000c1";
    // The switch as asked; the run asked for; no runs; a stopped run; three
    // bytes of output.
    fn serve(data: &Value, _: &str, _: &str) -> Vec<Value> {
        let message = serde_json::json!({"type": "session", "data": data}).to_string();
        let request = CommandsRequest::decode(message.as_bytes()).unwrap();
        let re = Some(request.id());
        let changed = |run_id: &str, text: String, state| {
            let run = Run {
                run_id: run_id.into(),
                device_id: "dev-phone".into(),
                text,
                started_at: WALL,
                ended_at: (state != RunState::Running).then_some(WALL),
                elapsed_ms: 0,
                state,
                size: 0,
            };
            CommandChanged::new(re, SES, run).unwrap().to_json()
        };
        vec![match &request {
            CommandsRequest::Set { on, .. } => Commands::new(re, on.is_some()).to_json(),
            CommandsRequest::Open { id, session_id } => {
                let runs = CommandRuns::new(id, session_id.as_deref(), Vec::new());
                runs.unwrap().to_json()
            }
            CommandsRequest::Run { signed, .. } => {
                let command = atem_client::commands::Command::parse(&signed.statement).unwrap();
                let atem_client::commands::CommandKind::Run(run) = command.kind else {
                    panic!("a run");
                };
                changed(&command.run_id, run.text, RunState::Running)
            }
            CommandsRequest::Stop { run_id, .. } => {
                changed(run_id, "make".into(), RunState::Stopped)
            }
            CommandsRequest::Read {
                id, run_id, from, ..
            } => CommandText::new(id, run_id, *from, "ok\n".into())
                .unwrap()
                .to_json(),
        }]
    }
    let attach = |listed: bool| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| w.features.push(COMMANDS_FEATURE.into()));
            core.items = Some(serve);
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        let listing = conn.list(1_000).unwrap();
        for frame in host.on_frame(&mut core, &listing.frame).frames {
            conn.on_frame(frame, 1_000).unwrap();
        }
        (core, host, conn)
    };

    let log = log_l();
    let detail = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };
    let run_request = |conn: &ClientConnection, text: &str| {
        conn.command_run_request(log.clone(), SES.into(), text.into(), 1_000)
    };
    let (_, _, conn) = attach(false);
    for refused in [
        conn.commands_on_request(log.clone(), 1_000).map(|_| ()),
        run_request(&conn, "make").map(|_| ()),
        conn.chat_command_request(log.clone(), SES.into(), "!make".into(), 1_000)
            .map(|_| ()),
        conn.send_commands_set(None, 1_000).map(|_| ()),
        conn.send_command_open(None, 1_000).map(|_| ()),
        conn.send_command_stop(SES.into(), RUN.into(), 1_000)
            .map(|_| ()),
        conn.send_command_read(SES.into(), RUN.into(), 0, 1_000)
            .map(|_| ()),
    ] {
        assert_eq!(detail(refused.unwrap_err()), "host feature not available");
    }

    let (mut core, mut host, conn) = attach(true);
    assert_eq!(
        detail(run_request(&conn, "ls\r").map(|_| ()).unwrap_err()),
        "text has a control character"
    );
    let provider = Prompting::new();
    let (l, c) = (log.clone(), conn.clone());
    provider.set_probe(Box::new(move || {
        let _ = (l.head(), c.state(), c.sessions());
    }));
    let on = conn.commands_on_request(log.clone(), 1_250).unwrap();
    assert!(on.statement().run.is_none());
    assert_eq!(on.statement().host_id, "host-a");
    assert_eq!(on.statement().age_ms, 250, "since the welcome");
    let on = sign_command(provider.clone(), on).unwrap();
    let run = run_request(&conn, "make test").unwrap();
    let run_id = run.statement().run_id;
    let asked = run.statement().run.unwrap();
    assert_eq!(
        (asked.session_id.as_str(), asked.text.as_str()),
        (SES, "make test")
    );
    let run = sign_command(provider.clone(), run).unwrap();
    for prompt in provider.prompts.lock().unwrap().iter() {
        assert_eq!(prompt.purpose, SigningPurpose::Command);
        assert!(prompt.fresh_confirmation);
        assert_eq!(prompt.key_id, "dev-phone/auth");
    }
    assert_eq!(provider.prompts.lock().unwrap().len(), 2);

    let mut answer = |out: atem_client_ffi::types::Outgoing, want: &str| {
        let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
        let events = conn.on_frame(reply, 1_000).unwrap();
        let [ClientEvent::Family { family, op, json }] = events.as_slice() else {
            panic!("one family event: {events:?}");
        };
        assert_eq!((family.as_str(), op.as_deref()), ("session", Some(want)));
        (out.id, command_message_read(json.clone()).unwrap())
    };
    for signed in [Some(on), None] {
        let turned_on = signed.is_some();
        let (id, got) = answer(conn.send_commands_set(signed, 1_000).unwrap(), "commands");
        let re = Some(id);
        assert_eq!(got, CommandMessage::Commands { re, on: turned_on });
    }
    for session_id in [Some(SES.to_owned()), None] {
        let out = conn.send_command_open(session_id.clone(), 1_000).unwrap();
        let (re, got) = answer(out, "command_runs");
        let runs = Vec::new();
        assert_eq!(
            got,
            CommandMessage::CommandRuns {
                re,
                session_id,
                runs
            }
        );
    }
    let started = answer(conn.send_command_run(run, 1_000).unwrap(), "command");
    let stop = conn.send_command_stop(SES.into(), run_id.clone(), 1_000);
    let stopped = answer(stop.unwrap(), "command");
    for ((id, got), want) in [
        (started, CommandRunState::Running),
        (stopped, CommandRunState::Stopped),
    ] {
        let CommandMessage::Command {
            re,
            session_id,
            run,
        } = got
        else {
            panic!("a run: {got:?}");
        };
        assert_eq!((re, session_id.as_str()), (Some(id), SES));
        assert_eq!((run.run_id, run.state), (run_id.clone(), want));
    }
    let read = conn.send_command_read(SES.into(), RUN.into(), 7, 1_000);
    let (re, got) = answer(read.unwrap(), "command_text");
    assert_eq!(
        got,
        CommandMessage::CommandText {
            re,
            run_id: RUN.into(),
            from: 7,
            text: "ok\n".into(),
            next: 10
        }
    );

    // The person declined, and a key that isn't this device's.
    struct Other(Option<Vec<u8>>);
    impl AppKeyProvider for Other {
        fn public_key(&self, _: String) -> Result<PublicKeyData, ProviderError> {
            Err(ProviderError::UnknownKey)
        }
        fn sign(&self, _: SignRequest) -> Result<Vec<u8>, ProviderError> {
            self.0.clone().ok_or(ProviderError::Cancelled {
                reason: "no".into(),
            })
        }
        fn x25519(&self, _: String, _: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
            Err(ProviderError::UnknownKey)
        }
        fn hpke_open(
            &self,
            _: String,
            _: Vec<u8>,
            _: Vec<u8>,
            _: Vec<u8>,
            _: Vec<u8>,
        ) -> Result<Vec<u8>, ProviderError> {
            Err(ProviderError::UnknownKey)
        }
    }
    for (signature, code) in [(None, "cancelled"), (Some(vec![1; 64]), "bad_signature")] {
        let request = run_request(&conn, "make").unwrap();
        let refused = sign_command(Arc::new(Other(signature)), request).unwrap_err();
        assert_eq!(refused.code(), code);
    }

    // An answer to nothing asked: never handed to the app.
    core.items = Some(|_, _, _| vec![Commands::new(Some(RUN), true).to_json()]);
    let out = conn.send_commands_set(None, 1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "malformed: unbound host.commands answer"
    );
    assert!(conn.is_closed());
    let closed = run_request(&conn, "make").map(|_| ()).unwrap_err();
    assert_eq!(detail(closed), "not attached");
}

/// `ClientConnection::send_work_resume`, `send_work_done` and
/// `send_activity_list` (items of v0.20.0, designs/messages-and-tasks.md §9
/// and §12; `host.work`, `host.activity`) through the binding, the test
/// host answering as a host will: refused without their feature, nothing
/// sealed; a decision checked as the host reads it before sealing, its
/// answer a `host_work_result` read with `item_result_read`; the list's
/// page read the same way, and the `activity_changed` after it with
/// `activity_changed_read`.
#[test]
fn send_item_ops_through_the_binding() {
    use atem_client::session::host_work::WORK_FEATURE;
    use atem_client::session::items::{
        ACTIVITY_FEATURE, Activity, ActivityChanged, Entry, EntryFrom, EntryTo, Item, Kind,
        Response, ResultBody, Status,
    };
    use atem_client_ffi::AtemError;
    use atem_client_ffi::items::{
        ActivityTo, ItemKind, ItemResult, ItemStatus, activity_changed_read, item_result_read,
    };
    use atem_client_ffi::types::ClientEvent;
    use serde_json::Value;
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
    const DECISION: &str = "aaaaaaaa-0000-4000-8000-0000000000a3";
    const ANSWER: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
    const GROUP: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";
    const AT: u64 = 1_793_264_005_000;
    fn entry(seq: u64, group: Option<&str>) -> Entry {
        Entry::new(
            seq,
            TASK,
            Kind::Task,
            group,
            EntryFrom {
                sender: "member:dev-phone".into(),
                session: None,
            },
            EntryTo::Host {
                host_id: "host-a".into(),
                sessions: vec!["ses-aaaaaaaaaaaa".into()],
            },
            Status::Working,
            None,
            4,
            AT,
            AT,
        )
        .unwrap()
    }
    // A decision's task as it then stands; one entry after the cursor, and
    // the change after it.
    fn serve(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let answer = |result: ResultBody| {
            Response {
                id: ANSWER.into(),
                re: data["id"].as_str().unwrap().into(),
                host: serde_json::from_value(data["host"].clone()).unwrap(),
                attachment_gen: attachment_gen.into(),
                channel_id: channel_id.into(),
                result,
            }
            .to_json()
        };
        let task = data["task_id"].as_str().unwrap_or_default();
        let status =
            |status| ResultBody::Item(Item::new(task, Kind::Task, status, None, 7, AT).unwrap());
        match data["op"].as_str() {
            Some("work_resume") => vec![answer(status(Status::Delivered))],
            Some("work_done") => vec![answer(status(Status::Completed))],
            _ => {
                let after = data["after"].as_u64().unwrap();
                let group = data["group_id"].as_str();
                let page = Activity::new(vec![entry(after + 1, group)], after + 1, false);
                let changed = ActivityChanged {
                    id: ANSWER.into(),
                    entry: entry(after + 2, group),
                };
                vec![
                    answer(ResultBody::Activity(page.unwrap())),
                    changed.to_json(),
                ]
            }
        }
    }
    let attach = |listed: bool| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| {
                w.features
                    .extend([WORK_FEATURE, ACTIVITY_FEATURE].map(String::from))
            });
            core.items = Some(serve);
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    let request_refused = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };

    let (_, _, conn) = attach(false);
    for refused in [
        conn.send_work_resume(TASK.into(), DECISION.into(), 1_000),
        conn.send_work_done(TASK.into(), DECISION.into(), 1_000),
        conn.send_activity_list(None, 0, 1_000),
    ] {
        assert_eq!(
            request_refused(refused.unwrap_err()),
            "host feature not available"
        );
    }
    assert!(!conn.is_closed());

    let (mut core, mut host, conn) = attach(true);
    let mut exchange = |frame: Vec<u8>| -> Vec<ClientEvent> {
        host.on_frame(&mut core, &frame)
            .frames
            .into_iter()
            .flat_map(|reply| conn.on_frame(reply, 1_000).unwrap())
            .collect()
    };
    let family = |event: &ClientEvent, want: &str| {
        let ClientEvent::Family { family, op, json } = event else {
            panic!("a family event: {event:?}");
        };
        assert_eq!((family.as_str(), op.as_deref()), ("session", Some(want)));
        json.clone()
    };
    // A decision the host's reader would refuse is refused before sealing.
    for refused in [
        conn.send_work_resume(TASK.into(), "again".into(), 1_000),
        conn.send_work_done("task-1".into(), DECISION.into(), 1_000),
        conn.send_activity_list(Some("atem".into()), 0, 1_000),
    ] {
        assert_eq!(request_refused(refused.unwrap_err()), "invalid_request");
    }
    for (done, status) in [
        (false, ItemStatus::Delivered),
        (true, ItemStatus::Completed),
    ] {
        let out = match done {
            false => conn.send_work_resume(TASK.into(), DECISION.into(), 1_000),
            true => conn.send_work_done(TASK.into(), DECISION.into(), 1_000),
        }
        .unwrap();
        let events = exchange(out.frame);
        assert_eq!(events.len(), 1, "{events:?}");
        let answer = item_result_read(family(&events[0], "host_work_result")).unwrap();
        assert_eq!((answer.id.as_str(), answer.re), (ANSWER, out.id));
        let ItemResult::Item { item } = answer.result else {
            panic!("a decision's answer is the task's status");
        };
        assert_eq!(
            (item.id.as_str(), item.kind, item.status, item.n, item.at),
            (TASK, ItemKind::Task, status, 7, AT)
        );
        assert_eq!((item.reason, item.content), (None, None));
    }
    // The list, and the change the host sends after its answer.
    let out = conn
        .send_activity_list(Some(GROUP.into()), 41, 1_000)
        .unwrap();
    let events = exchange(out.frame);
    assert_eq!(events.len(), 2, "{events:?}");
    let answer = item_result_read(family(&events[0], "host_work_result")).unwrap();
    assert_eq!(answer.re, out.id);
    let ItemResult::Activity { page } = answer.result else {
        panic!("the list's answer is a page");
    };
    assert_eq!((page.entries.len(), page.next, page.more), (1, 42, false));
    let listed = &page.entries[0];
    assert_eq!(
        (listed.seq, listed.id.as_str(), listed.group_id.as_deref()),
        (42, TASK, Some(GROUP))
    );
    assert_eq!(
        listed.to,
        ActivityTo::Host {
            host_id: "host-a".into(),
            sessions: vec!["ses-aaaaaaaaaaaa".into()],
        }
    );
    let changed = activity_changed_read(family(&events[1], "activity_changed")).unwrap();
    assert_eq!((changed.id.as_str(), changed.entry.seq), (ANSWER, 43));
    assert_eq!(changed.entry.status, ItemStatus::Working);
    assert!(!conn.is_closed());
}

/// `ClientConnection::send_schedule_list`, `send_schedule_get`,
/// `send_schedule_put` and `send_schedule_act` (designs/messages-and-tasks.md
/// §16; `host.schedules`) through the binding, the test host answering with
/// what it was asked: refused without the feature, nothing sealed; checked
/// as the host reads them before sealing; each answer a `host_work_result`
/// read with `item_result_read`, and the `schedule_changed` after the list
/// with `schedule_changed_read`; an answer for another schedule closes the
/// channel.
#[test]
fn send_schedule_ops_through_the_binding() {
    use atem_client::session::items::{
        EndedBy, LiveSession, Response, ResultBody, SCHEDULES_FEATURE, Schedule, ScheduleAgent,
        ScheduleAnswer, ScheduleChanged, ScheduleFields, ScheduleState as CoreState,
    };
    use atem_client_ffi::AtemError;
    use atem_client_ffi::items::{ItemResult, item_result_read};
    use atem_client_ffi::schedules::{
        ScheduleAct, ScheduleDetail, ScheduleEndedBy, ScheduleSession, ScheduleState,
        ScheduleTiming, schedule_changed_read,
    };
    use atem_client_ffi::types::ClientEvent;
    use serde_json::Value;
    const SCHEDULE: &str = "aaaaaaaa-0000-4000-8000-0000000000a8";
    const REQUEST: &str = "aaaaaaaa-0000-4000-8000-0000000000a3";
    const ANSWER: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
    const GENERATION: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";
    const TEXT: &str = "Run the tests and say what failed.";
    const AT: u64 = 1_793_264_005_000;
    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 24 * HOUR;
    /// The schedule as a put asks for it, or as it stands.
    fn schedule(data: &Value) -> Schedule {
        let timing = &data["timing"];
        let number = |v: &Value, or: u64| v.as_u64().unwrap_or(or);
        let every_ms = number(&timing["every_ms"], DAY);
        let length_ms = number(&timing["length_ms"], 14 * DAY);
        let starts_at = number(&timing["first_at"], AT);
        let ended = data["act"] == "end";
        Schedule::new(ScheduleFields {
            schedule_id: data["schedule_id"].as_str().unwrap_or(SCHEDULE).into(),
            rev: number(&data["rev"], 0) + 1,
            sender: "dev-phone".into(),
            agent: ScheduleAgent {
                provider: "claude".into(),
                cwd_label: "Atem".into(),
                session: data.get("session").map(|s| LiveSession {
                    session_id: s["session_id"].as_str().unwrap().into(),
                    process_gen: s["process_gen"].as_str().unwrap().into(),
                }),
            },
            text: data["text"].as_str().unwrap_or(TEXT).into(),
            every_ms,
            length_ms,
            run_ms: number(&data["run_ms"], HOUR),
            starts_at,
            ends_at: starts_at + length_ms,
            state: if ended {
                let by = EndedBy::Member("dev-phone".into());
                CoreState::Ended { at: AT, by }
            } else {
                CoreState::Active
            },
            asks_renewal: false,
            may_renew: false,
            next_at: (!ended).then_some(starts_at),
            waits: None,
            done: 0,
            failed: 0,
            missed: 0,
            failures: 0,
            last: None,
            last_missed: None,
        })
        .unwrap()
    }
    fn serve(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let schedule = schedule(data);
        let changed = ScheduleChanged {
            id: ANSWER.into(),
            schedule: schedule.clone(),
        };
        let listed = data["op"] == "schedule_list";
        let result = match data["op"].as_str() {
            Some("schedule_list") => ResultBody::Schedules(vec![schedule]),
            Some("schedule_get") => {
                let answer = ScheduleAnswer::whole(schedule, TEXT, Vec::new());
                ResultBody::Schedule(Box::new(answer.unwrap()))
            }
            _ => ResultBody::Schedule(Box::new(ScheduleAnswer::new(schedule))),
        };
        let answer = Response {
            id: ANSWER.into(),
            re: data["id"].as_str().unwrap().into(),
            host: serde_json::from_value(data["host"].clone()).unwrap(),
            attachment_gen: attachment_gen.into(),
            channel_id: channel_id.into(),
            result,
        };
        let mut sent = vec![answer.to_json()];
        sent.extend(listed.then(|| changed.to_json()));
        sent
    }
    let attach = |listed: bool| {
        let log = log_l();
        let mut core = host_core();
        if listed {
            core.welcome_override = Some(|w| w.features.push(SCHEDULES_FEATURE.into()));
            core.items = Some(serve);
        }
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    let request_refused = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };
    let timing = ScheduleTiming {
        every_ms: HOUR,
        length_ms: DAY,
        first_at: Some(AT + HOUR),
    };
    let session = ScheduleSession {
        session_id: "ses-aaaaaaaaaaaa".into(),
        process_gen: GENERATION.into(),
    };

    let (_, _, conn) = attach(false);
    let put = |conn: &ClientConnection, id: &str, rev, timing, session| {
        conn.send_schedule_put(
            id.into(),
            REQUEST.into(),
            rev,
            "Say hello.".into(),
            2 * HOUR,
            timing,
            session,
            1_000,
        )
    };
    let act = |conn: &ClientConnection, rev, act| {
        conn.send_schedule_act(SCHEDULE.into(), REQUEST.into(), rev, act, 1_000)
    };
    for refused in [
        conn.send_schedule_list(1_000),
        conn.send_schedule_get(SCHEDULE.into(), 1_000),
        put(
            &conn,
            SCHEDULE,
            0,
            Some(timing.clone()),
            Some(session.clone()),
        ),
        act(&conn, 1, ScheduleAct::Pause),
    ] {
        assert_eq!(
            request_refused(refused.unwrap_err()),
            "host feature not available"
        );
    }
    assert!(!conn.is_closed());

    let (mut core, mut host, conn) = attach(true);
    // What the host's reader would refuse is refused before sealing.
    let too_often = ScheduleTiming {
        every_ms: HOUR - 1,
        ..timing.clone()
    };
    for refused in [
        conn.send_schedule_get("schedule-1".into(), 1_000),
        put(&conn, SCHEDULE, 0, None, Some(session.clone())),
        put(&conn, SCHEDULE, 0, Some(timing.clone()), None),
        put(&conn, SCHEDULE, 0, Some(too_often), Some(session.clone())),
        put(&conn, SCHEDULE, 1, None, Some(session.clone())),
        act(&conn, 0, ScheduleAct::Pause),
    ] {
        assert_eq!(request_refused(refused.unwrap_err()), "invalid_request");
    }
    let mut exchange = |frame: Vec<u8>| -> Vec<(String, String)> {
        host.on_frame(&mut core, &frame)
            .frames
            .into_iter()
            .flat_map(|reply| conn.on_frame(reply, 1_000).unwrap())
            .map(|event| match event {
                ClientEvent::Family { op, json, .. } => (op.unwrap(), json),
                other => panic!("a family event: {other:?}"),
            })
            .collect()
    };
    // The list, and the change the host sends after its answer.
    let out = conn.send_schedule_list(1_000).unwrap();
    let events = exchange(out.frame);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].0, "host_work_result");
    let answer = item_result_read(events[0].1.clone()).unwrap();
    assert_eq!(answer.re, out.id);
    let ItemResult::Schedules { schedules } = answer.result else {
        panic!("the list's answer is the schedules");
    };
    assert_eq!(schedules.len(), 1);
    assert_eq!(
        (schedules[0].sender.as_str(), schedules[0].text.as_str()),
        ("member:dev-phone", TEXT)
    );
    assert_eq!(events[1].0, "schedule_changed");
    let changed = schedule_changed_read(events[1].1.clone()).unwrap();
    assert_eq!(changed.schedule, schedules[0]);

    let mut one = |out: atem_client_ffi::types::Outgoing| {
        let events = exchange(out.frame);
        assert_eq!(events.len(), 1, "{events:?}");
        let answer = item_result_read(events[0].1.clone()).unwrap();
        assert_eq!(answer.re, out.id);
        match answer.result {
            ItemResult::Schedule { schedule, detail } => (schedule, detail),
            other => panic!("a schedule: {other:?}"),
        }
    };
    let (got, detail) = one(conn.send_schedule_get(SCHEDULE.into(), 1_000).unwrap());
    assert_eq!(got.schedule_id, SCHEDULE);
    assert_eq!(
        detail,
        Some(ScheduleDetail {
            text: TEXT.into(),
            runs: Vec::new()
        })
    );
    // A put as it was built: every argument reached the host.
    let sent = put(
        &conn,
        SCHEDULE,
        0,
        Some(timing.clone()),
        Some(session.clone()),
    );
    let (made, detail) = one(sent.unwrap());
    assert_eq!((made.rev, made.text.as_str()), (1, "Say hello."));
    assert_eq!(
        (made.every_ms, made.length_ms, made.starts_at, made.run_ms),
        (HOUR, DAY, AT + HOUR, 2 * HOUR)
    );
    assert_eq!((made.agent.session, detail), (Some(session), None));
    let (changed, _) = one(put(&conn, SCHEDULE, 4, None, None).unwrap());
    assert_eq!((changed.rev, changed.every_ms), (5, DAY));
    let by = ScheduleEndedBy::Member {
        device_id: "dev-phone".into(),
    };
    for (name, state) in [
        (ScheduleAct::Renew, ScheduleState::Active),
        (ScheduleAct::End, ScheduleState::Ended { at: AT, by }),
    ] {
        let (now, _) = one(act(&conn, 5, name).unwrap());
        assert_eq!((now.rev, now.state), (6, state));
    }

    let another: fn(&Value, &str, &str) -> Vec<Value> = |data, attachment_gen, channel_id| {
        let mut data = data.clone();
        data["schedule_id"] = Value::from(REQUEST);
        serve(&data, attachment_gen, channel_id)
    };
    core.items = Some(another);
    let out = conn.send_schedule_get(SCHEDULE.into(), 1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(refused.to_string(), "malformed: unbound host work result");
    assert!(conn.is_closed());
}

/// `ClientConnection::send_work_cancel`, `send_work_query`,
/// `send_message_query` and `send_work_interrupt` (designs/messages-and-tasks.md
/// §4.2, §9, §10; host-work-v1 §11.2) through the binding, the test host
/// answering in the one status shape: refused without their feature
/// (`host.work`; `host.messages` for a message's query;
/// `host.interrupt_rollback` too for an interrupt's rollback), nothing
/// sealed; checked as the host reads them before sealing; each answer a
/// `host_work_result` read with `item_result_read`, a message's query's
/// with the message's content; an answer in host work's own shape closes
/// the channel.
#[test]
fn send_cancel_query_and_interrupt_through_the_binding() {
    use atem_client::session::host_work::{INTERRUPT_ROLLBACK_FEATURE, WORK_FEATURE};
    use atem_client::session::items::MESSAGES_FEATURE;
    use atem_client::session::items::{Content, Item, Kind, Reason, Response, ResultBody, Status};
    use atem_client::session::r9::Welcome;
    use atem_client_ffi::AtemError;
    use atem_client_ffi::items::{ItemInfo, ItemKind, ItemResult, ItemStatus, item_result_read};
    use atem_client_ffi::types::ClientEvent;
    use serde_json::Value;
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
    const ANSWER: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
    const MESSAGE: &str = "aaaaaaaa-0000-4000-8000-0000000000a6";
    const ROLLBACK: &str = "aaaaaaaa-0000-4000-8000-0000000000a7";
    const AT: u64 = 1_793_264_005_000;
    fn answer(data: &Value, attachment_gen: &str, channel_id: &str, item: Item) -> Value {
        Response {
            id: ANSWER.into(),
            re: data["id"].as_str().unwrap().into(),
            host: serde_json::from_value(data["host"].clone()).unwrap(),
            attachment_gen: attachment_gen.into(),
            channel_id: channel_id.into(),
            result: ResultBody::Item(item),
        }
        .to_json()
    }
    // The named item's status, in the one status shape.
    fn serve(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let task = data["task_id"].as_str().unwrap_or_default();
        let item = |kind, status, reason| Item::new(task, kind, status, reason, 8, AT).unwrap();
        let item = match data["op"].as_str() {
            Some("work_cancel") if task == MESSAGE => {
                item(Kind::Message, Status::Cancelled, Some(Reason::BySender))
            }
            Some("work_cancel") => item(Kind::Task, Status::Cancelled, Some(Reason::ByOwner)),
            Some("work_query") => item(Kind::Task, Status::Working, None),
            Some("work_interrupt") => item(Kind::Task, Status::Paused, Some(Reason::Interrupted)),
            _ => Item::new(
                data["message_id"].as_str().unwrap(),
                Kind::Message,
                Status::Consumed,
                None,
                1,
                AT,
            )
            .unwrap()
            .with_content(Content {
                text: "The build is green; say when to tag.".into(),
                context: Vec::new(),
                from_session: Some("ses-aaaaaaaaaaaa".into()),
            })
            .unwrap(),
        };
        vec![answer(data, attachment_gen, channel_id, item)]
    }
    // Host work's own answer to a `work_query`: no item.
    fn host_works(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let item = Item::new(TASK, Kind::Task, Status::Working, None, 3, AT).unwrap();
        let mut sent = answer(data, attachment_gen, channel_id, item);
        sent["data"]["result"] = serde_json::json!({"kind": "task", "task": {"task_id": TASK}});
        vec![sent]
    }
    type Serve = fn(&Value, &str, &str) -> Vec<Value>;
    type Features = fn(&mut Welcome);
    let attach = |features: Option<Features>, items: Option<Serve>| {
        let log = log_l();
        let mut core = host_core();
        core.welcome_override = features;
        core.items = items;
        let mut host = HostConn::new(&mut core);
        let conn = phone();
        let init = conn.start(log.clone(), 1_000).unwrap();
        let accept = host.on_frame(&mut core, &init).frames.remove(0);
        let finish = conn
            .on_accept(accept, log.clone(), Prompting::new(), 1_000)
            .unwrap();
        let first = host.on_frame(&mut core, &finish).frames.remove(0);
        conn.on_welcome(first, log, 1_000).unwrap();
        (core, host, conn)
    };
    let request_refused = |e: AtemError| match e {
        AtemError::Request { detail } => detail,
        other => panic!("not a request refusal: {other:?}"),
    };
    let no_feature = "host feature not available";

    let (_, _, conn) = attach(None, None);
    for refused in [
        conn.send_work_cancel(TASK.into(), 1_000),
        conn.send_work_query(TASK.into(), 1_000),
        conn.send_message_query(MESSAGE.into(), 1_000),
        conn.send_work_interrupt(TASK.into(), None, 1_000),
    ] {
        assert_eq!(request_refused(refused.unwrap_err()), no_feature);
    }
    assert!(!conn.is_closed());
    // `host.work` alone: no message's query, no rollback.
    let work_only: Features = |w| w.features.push(WORK_FEATURE.into());
    let (_, _, conn) = attach(Some(work_only), None);
    for refused in [
        conn.send_message_query(MESSAGE.into(), 1_000),
        conn.send_work_interrupt(TASK.into(), Some(ROLLBACK.into()), 1_000),
    ] {
        assert_eq!(request_refused(refused.unwrap_err()), no_feature);
    }
    conn.send_work_interrupt(TASK.into(), None, 1_000).unwrap();

    let all: Features = |w| {
        w.features
            .extend([WORK_FEATURE, MESSAGES_FEATURE, INTERRUPT_ROLLBACK_FEATURE].map(String::from))
    };
    let (mut core, mut host, conn) = attach(Some(all), Some(serve));
    // A request the host's reader would refuse is refused before sealing.
    for refused in [
        conn.send_work_cancel("task-1".into(), 1_000),
        conn.send_work_query("task-1".into(), 1_000),
        conn.send_message_query("message-1".into(), 1_000),
        conn.send_work_interrupt(TASK.into(), Some(TASK.into()), 1_000),
        conn.send_work_interrupt(TASK.into(), Some("undo-1".into()), 1_000),
    ] {
        assert_eq!(request_refused(refused.unwrap_err()), "invalid_request");
    }
    let mut answered = |out: atem_client_ffi::types::Outgoing| -> ItemInfo {
        let events: Vec<ClientEvent> = host
            .on_frame(&mut core, &out.frame)
            .frames
            .into_iter()
            .flat_map(|reply| conn.on_frame(reply, 1_000).unwrap())
            .collect();
        assert_eq!(events.len(), 1, "{events:?}");
        let ClientEvent::Family { family, op, json } = &events[0] else {
            panic!("a family event: {events:?}");
        };
        assert_eq!(
            (family.as_str(), op.as_deref()),
            ("session", Some("host_work_result"))
        );
        let answer = item_result_read(json.clone()).unwrap();
        assert_eq!((answer.id.as_str(), answer.re), (ANSWER, out.id));
        let ItemResult::Item { item } = answer.result else {
            panic!("the answer is the item's status");
        };
        item
    };
    let reason = |item: &ItemInfo| item.reason.as_ref().map(|r| r.text.clone());
    let item = answered(conn.send_work_cancel(TASK.into(), 1_000).unwrap());
    assert_eq!(
        (item.id.as_str(), item.kind, item.status, reason(&item)),
        (
            TASK,
            ItemKind::Task,
            ItemStatus::Cancelled,
            Some("by owner".into())
        )
    );
    let item = answered(conn.send_work_cancel(MESSAGE.into(), 1_000).unwrap());
    assert_eq!(
        (item.id.as_str(), item.kind, item.status, reason(&item)),
        (
            MESSAGE,
            ItemKind::Message,
            ItemStatus::Cancelled,
            Some("by sender".into())
        )
    );
    let item = answered(conn.send_work_query(TASK.into(), 1_000).unwrap());
    assert_eq!(
        (item.id.as_str(), item.kind, item.status, item.n),
        (TASK, ItemKind::Task, ItemStatus::Working, 8)
    );
    let item = answered(conn.send_message_query(MESSAGE.into(), 1_000).unwrap());
    assert_eq!(
        (item.id.as_str(), item.kind, item.status, item.n),
        (MESSAGE, ItemKind::Message, ItemStatus::Consumed, 1)
    );
    let content = item.content.expect("the message's content");
    assert_eq!(content.text, "The build is green; say when to tag.");
    assert_eq!(content.from_session.as_deref(), Some("ses-aaaaaaaaaaaa"));
    for rollback in [None, Some(ROLLBACK.to_owned())] {
        let item = answered(
            conn.send_work_interrupt(TASK.into(), rollback, 1_000)
                .unwrap(),
        );
        assert_eq!(
            (item.id.as_str(), item.status, reason(&item)),
            (TASK, ItemStatus::Paused, Some("interrupted".into()))
        );
    }
    assert!(!conn.is_closed());

    // Host work's own shape is no answer to the typed send.
    let (mut core, mut host, conn) = attach(Some(all), Some(host_works));
    let out = conn.send_work_query(TASK.into(), 1_000).unwrap();
    let reply = host.on_frame(&mut core, &out.frame).frames.remove(0);
    let refused = conn.on_frame(reply, 1_000).unwrap_err();
    assert_eq!(refused.code(), "malformed");
    assert!(conn.is_closed());
}

/// A `deliver: "queue"` sent with `acquire` while host work holds the lease
/// is taken without it (session-v1 §F): the app gets the `accepted` receipt,
/// the lease outcome says it holds none, and the connection carries on. A
/// prompt without `deliver` is `lease_held`, as before.
#[test]
fn a_message_that_waits_is_taken_without_the_lease() {
    use atem_client_ffi::types::{ClientEvent, Deliver};
    use serde_json::Value;
    const SES: &str = "ses-aaaaaaaaaaaa";
    const RID: &str = "bbbbbbbb-0000-4000-8000-0000000000c1";
    let log = log_l();
    let mut core = host_core();
    core.host_work = true;
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), Prompting::new(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    conn.on_welcome(first, log, 1_000).unwrap();
    let list = conn.list(1_000).unwrap();
    for frame in host.on_frame(&mut core, &list.frame).frames {
        conn.on_frame(frame, 1_000).unwrap();
    }

    let mut send = |rid: &str, deliver| {
        let out = conn
            .submit_prompt(SES.into(), rid.into(), "x".into(), vec![], deliver, 1_000)
            .unwrap();
        let mut events = Vec::new();
        for frame in host.on_frame(&mut core, &out.frame).frames {
            events.extend(conn.on_frame(frame, 1_000).unwrap());
        }
        assert!(
            events
                .iter()
                .any(|e| matches!(e, ClientEvent::Lease { outcome, .. }
                if outcome == "no_lease")),
            "{events:?}"
        );
        assert!(!conn.lease(SES.into(), 1_000).unwrap().controls);
        events
    };
    for rid in [RID, "bbbbbbbb-0000-4000-8000-0000000000c2"] {
        let events = send(rid, Some(Deliver::Queue));
        let receipt = events.iter().find_map(|e| match e {
            ClientEvent::Session { op, json, .. } if op == "receipt" => {
                serde_json::from_str::<Value>(json).ok()
            }
            _ => None,
        });
        let receipt = receipt.expect("the receipt reaches the app");
        assert_eq!(receipt["data"]["state"], "accepted");
        assert_eq!(receipt["data"]["request_id"], rid);
        assert!(receipt["data"].get("lease").is_none());
    }
    let events = send("bbbbbbbb-0000-4000-8000-0000000000c3", None);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::Error { code, .. }
        if code == "lease_held"))
    );
}

/// The FFI's `receipt_query` for a session that isn't in the list takes the
/// `process_gen` the message was sent to; without it the session is unknown.
#[test]
fn receipt_query_takes_the_process_gen_of_a_session_out_of_the_list() {
    let log = log_l();
    let mut core = host_core();
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), Prompting::new(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    conn.on_welcome(first, log, 1_000).unwrap();
    let ask = |process_gen: Option<String>| {
        conn.receipt_query(
            "ses-aaaaaaaaaaaa".into(),
            vec!["bbbbbbbb-0000-4000-8000-0000000000d1".into()],
            1_000,
            process_gen,
        )
    };
    assert!(ask(None).is_err());
    let query = ask(Some("22222222-2222-4222-8222-222222222222".into())).unwrap();
    let frame = host.on_frame(&mut core, &query.frame).frames.remove(0);
    let events = conn.on_frame(frame, 1_000).unwrap();
    assert!(events.iter().any(|e| matches!(e,
        atem_client_ffi::types::ClientEvent::Session { op, .. } if op == "receipts")));
}

/// What the host says of the chat messages that wait (`chat.queue`,
/// session-v1 §J) reaches the app as it came, each one event and in the
/// conversation's order (no resync): `waiting` in `opened` and in `status`,
/// `waiting`, `waiting_gone`, `cancel_result` and `send_anyway_result`. The
/// app's `cancel` and `send_anyway`, built with the session's read binding,
/// pass the host's check.
#[test]
fn the_app_hears_of_the_messages_that_wait() {
    use atem_client::session::items::ACTIVITY_FEATURE;
    use atem_client_ffi::types::ClientEvent;
    use serde_json::{Value, json};
    const SES: &str = "ses-aaaaaaaaaaaa";
    const ONE: &str = "44444444-4444-4444-8444-000000000001";
    const TWO: &str = "44444444-4444-4444-8444-000000000002";
    fn chat(sequence: u64, op: &str, fields: Value) -> Value {
        let mut data = json!({"v": 1, "op": op, "conversationId": "c1", "agentId": SES,
            "generation": "22222222-2222-4222-8222-222222222222", "sequence": sequence});
        data.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        json!({"type": "agentChat", "data": data})
    }
    fn events() -> Vec<Value> {
        let status = |n: u64, reason: &str| {
            json!({"state": "working", "since": 1_760_500_000_000_u64,
                   "waiting": {"n": n, "reason": reason}})
        };
        let mut typing = status(2, "typing");
        typing["waiting"]["anyway"] = json!(true);
        let file = json!({"file_id": "66666666-6666-4666-8666-000000000001",
            "name": "report.pdf", "size": 3, "media_type": "application/pdf"});
        vec![
            chat(
                0,
                "opened",
                json!({"status": status(1, "task"), "waiting": [ONE],
                       "unavailable": [], "approvalRules": []}),
            ),
            chat(
                1,
                "waiting",
                json!({"requestId": ONE, "text": "read this", "files": [file],
                       "at": 1_760_500_000_100_u64}),
            ),
            chat(
                2,
                "waiting",
                json!({"requestId": TWO, "text": "then lint", "at": 1_760_500_000_200_u64}),
            ),
            chat(3, "status", typing),
            chat(
                4,
                "waiting_gone",
                json!({"requestId": TWO, "outcome": "cancelled"}),
            ),
            chat(
                5,
                "cancel_result",
                json!({"requestId": TWO, "outcome": "cancelled"}),
            ),
            chat(
                6,
                "waiting_gone",
                json!({"requestId": ONE, "outcome": "given"}),
            ),
            chat(
                7,
                "send_anyway_result",
                json!({"outcome": "done", "draft": "back"}),
            ),
            chat(8, "send_anyway_result", json!({"outcome": "not_possible"})),
        ]
    }

    let log = log_l();
    let mut core = host_core();
    core.welcome_override = Some(|w| w.features.push(ACTIVITY_FEATURE.into()));
    // The stand-in host has no chat: it sends these for an item request.
    core.items = Some(|_, _, _| events());
    let mut host = HostConn::new(&mut core);
    let conn = phone();
    let init = conn.start(log.clone(), 1_000).unwrap();
    let accept = host.on_frame(&mut core, &init).frames.remove(0);
    let finish = conn
        .on_accept(accept, log.clone(), Prompting::new(), 1_000)
        .unwrap();
    let first = host.on_frame(&mut core, &finish).frames.remove(0);
    conn.on_welcome(first, log, 1_000).unwrap();
    let list = conn.list(1_000).unwrap();
    for frame in host.on_frame(&mut core, &list.frame).frames {
        conn.on_frame(frame, 1_000).unwrap();
    }

    let open = conn.chat_open(SES.into(), "c1".into(), 1_000).unwrap();
    assert!(host.on_frame(&mut core, &open.frame).frames.is_empty());
    let ask = conn.send_activity_list(None, 0, 1_000).unwrap();
    let frames = host.on_frame(&mut core, &ask.frame).frames;
    assert_eq!(frames.len(), events().len());
    for (frame, sent) in frames.into_iter().zip(events()) {
        let got = conn.on_frame(frame, 1_000).unwrap();
        let [ClientEvent::Family { family, op, json }] = got.as_slice() else {
            panic!("one family event: {got:?}");
        };
        assert_eq!(family, "agentChat");
        assert_eq!(op.as_deref(), sent["data"]["op"].as_str());
        assert_eq!(serde_json::from_str::<Value>(json).unwrap(), sent);
    }

    let binding = conn.binding_json(SES.into(), false, 1_000).unwrap();
    let binding: Value = serde_json::from_str(&binding).unwrap();
    let cancel = json!({"type": "agentChat", "data": {"v": 1, "op": "cancel",
        "conversationId": "c1", "agentId": SES, "requestId": ONE, "binding": binding}});
    let send_anyway = json!({"type": "agentChat", "data": {"v": 1, "op": "send_anyway",
        "conversationId": "c1", "agentId": SES, "binding": binding}});
    for request in [cancel, send_anyway] {
        let frame = conn.send_json(request.to_string(), 1_000).unwrap();
        // (The stand-in answers a chat request it takes with nothing.)
        assert!(host.on_frame(&mut core, &frame).frames.is_empty());
    }
}
