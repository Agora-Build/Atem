//! Unlock custody's unlock on the Astation link (custody_unlock.rs; plan
//! row 10), against a scripted link whose far end is the paired Astation as
//! a custodian ([`FakeCustodian`]) of a device list
//! (`fake_astation::custodian_list`), the in-process cred agent locked.
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use crate::memory::cred_agent::{CredAgentApi, test_agent};
use crate::memory::custody_unlock::{Granted, link_custodian, unlock_via_link};
use crate::memory::fake_astation::{
    ASTATION_ID, CustodianAnswer, FakeCustodian, FakeKeyServer, custodian_list, sealed_device,
};
use crate::memory::statements::{FakeAstation, SignedWire};
use crate::memory::storage_key::{SealedDeviceKeys, UnlockGrantWire};
use crate::memory::trust::TrustStore;
use crate::memory::unlock::AstationLink;
use crate::paths::CredPaths;
use crate::runtime::protocol::PrintLevel;
use crate::websocket_client::AstationMessage;

const KID: &str = "0a1b2c3d";
const WAIT: Duration = Duration::from_secs(5);

/// Messages a script makes from the request it answers.
type Before = Box<dyn Fn(&FakeCustodian, &SignedWire) -> Vec<AstationMessage> + Send>;

/// Messages a script makes from the request and its `unlock_id`, alone.
type Made = Box<dyn Fn(&FakeCustodian, &SignedWire, &str) -> Vec<AstationMessage> + Send>;

/// What the far end does with the next `unlockRequest`.
enum Script {
    /// The custodian's own answer (its checks 3 and 5, no prompt).
    Answer,
    /// A denial, as the owner or a custodian's checks give it.
    Deny {
        code: Option<&'static str>,
        revoked: bool,
        reason: &'static str,
        held: Option<Value>,
    },
    /// Messages made from the request first, then the custodian's answer.
    BeforeMade(Before),
    /// Only the messages made from the request and its `unlock_id`.
    Only(Made),
    /// Nothing.
    Silent,
}

struct CustodianLink {
    custodian: FakeCustodian,
    script: VecDeque<Script>,
    inbox: VecDeque<AstationMessage>,
    /// Every request seen, with its `unlock_id`.
    requests: Vec<(SignedWire, Option<String>)>,
    /// Everything else sent.
    other: Vec<AstationMessage>,
    printed: Vec<String>,
    /// With nothing queued, `recv` ends (the connection closed) instead of
    /// waiting.
    closes: bool,
    /// Run when the first request arrives (another path unlocks, say).
    on_request: Option<Box<dyn FnOnce() + Send>>,
}

impl CustodianLink {
    fn new(custodian: FakeCustodian, script: impl IntoIterator<Item = Script>) -> Self {
        Self {
            custodian,
            script: script.into_iter().collect(),
            inbox: VecDeque::new(),
            requests: Vec::new(),
            other: Vec::new(),
            printed: Vec::new(),
            closes: false,
            on_request: None,
        }
    }
}

impl AstationLink for CustodianLink {
    async fn send(&mut self, message: AstationMessage) -> Result<()> {
        let AstationMessage::UnlockRequest {
            request,
            signature,
            unlock_id,
        } = message
        else {
            self.other.push(message);
            return Ok(());
        };
        let request = SignedWire {
            statement: request,
            signature,
        };
        self.requests.push((request.clone(), unlock_id.clone()));
        if let Some(run) = self.on_request.take() {
            run();
        }
        // Unrelated traffic arrives before every answer, as on the socket.
        self.inbox.push_back(AstationMessage::EncryptionMode {
            account_state: None,
        });
        let answer = |custodian: &FakeCustodian| custodian.answer(&request).message();
        match self.script.pop_front().unwrap_or(Script::Answer) {
            Script::Answer => self.inbox.push_back(answer(&self.custodian)),
            Script::Deny {
                code,
                revoked,
                reason,
                held,
            } => self.inbox.push_back(AstationMessage::UnlockDenied {
                reason: reason.into(),
                revoked,
                code: code.map(Into::into),
                held,
                unlock_id: None,
            }),
            Script::BeforeMade(make) => {
                self.inbox.extend(make(&self.custodian, &request));
                self.inbox.push_back(answer(&self.custodian));
            }
            Script::Only(make) => {
                let id = unlock_id.unwrap_or_default();
                self.inbox.extend(make(&self.custodian, &request, &id));
            }
            Script::Silent => {}
        }
        Ok(())
    }

    async fn recv(&mut self) -> Option<AstationMessage> {
        match self.inbox.pop_front() {
            Some(message) => Some(message),
            None if self.closes => None,
            None => std::future::pending().await,
        }
    }

    async fn apply_encryption(&mut self, _: &AstationMessage) -> Result<Option<String>> {
        Ok(None)
    }

    fn print(&mut self, _: PrintLevel, text: &str) {
        self.printed.push(text.into());
    }
}

/// A verified host (`fake_astation`'s device) whose committed list makes
/// the paired Astation a custodian (dev-mac), its agent locked, and that
/// custodian holding its current file's key.
struct Rig {
    _dir: tempfile::TempDir,
    paths: CredPaths,
    agent: Arc<dyn CredAgentApi>,
    server: FakeKeyServer,
    unlock_auth_pub: [u8; 32],
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), KID);
        custodian_list(&paths, &server.astation);
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&paths));
        assert!(!agent.status().unwrap().unlocked);
        Rig {
            _dir: dir,
            paths,
            agent,
            server,
            unlock_auth_pub: keys.unlock_auth_pub(),
        }
    }

    fn key(&self) -> [u8; 32] {
        self.server.storage_keys[KID]
    }

    /// The paired Astation as a custodian holding the current file's key.
    fn custodian(&self) -> FakeCustodian {
        FakeCustodian::new(
            "dev-mac",
            self.server.astation.clone(),
            self.unlock_auth_pub,
        )
        .holding(KID, self.key(), 1)
    }

    async fn unlock(&self, link: &mut CustodianLink) -> Result<Granted> {
        unlock_via_link(link, &self.agent, &self.paths, ASTATION_ID, WAIT).await
    }

    fn device(&self) -> crate::memory::device_keys::DeviceKeys {
        let sealed = SealedDeviceKeys::load_from(&self.paths.device_keys_sealed)
            .unwrap()
            .unwrap();
        let unlock_auth =
            crate::memory::device_keys::UnlockAuthKey::load_from(&self.paths.unlock_auth_key)
                .unwrap()
                .unwrap();
        sealed.open(&self.key(), unlock_auth).unwrap()
    }

    fn revoked(&self) -> bool {
        TrustStore::load_from(&self.paths.trust)
            .unwrap()
            .revoked()
            .is_some()
    }
}

fn denial(code: &'static str) -> Script {
    Script::Deny {
        code: Some(code),
        revoked: false,
        reason: "refused",
        held: None,
    }
}

fn error_of(result: Result<Granted>) -> String {
    format!("{:#}", result.unwrap_err())
}

/// The paired Astation, a custodian, gets `unlockRequest` with a fresh
/// `unlock_id` (a UUID v4) and answers `atem-unlock-grant-v2`; the agent
/// unlocks, and nothing else goes on the link: the rotation that follows is
/// the runtime's driver's (no `storageKeyRotate`).
#[tokio::test]
async fn a_custodians_grant_on_the_link_unlocks() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    assert_eq!(
        rig.unlock(&mut link).await.unwrap(),
        Granted {
            storage_kid: KID.into(),
            signer: Some("dev-mac".into())
        }
    );
    assert_eq!(link.requests.len(), 1);
    let unlock_id = link.requests[0].1.clone().unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(&unlock_id).unwrap().get_version_num(),
        4
    );
    assert!(link.other.is_empty(), "{:?}", link.other.len());
    let status = rig.agent.status().unwrap();
    assert!(status.unlocked && status.escrowed);
    assert!(link.printed.is_empty(), "{:?}", link.printed);
}

/// A request of this host for another single-use key: what a stale or
/// replayed grant answers.
fn another_request(rig: &Rig) -> SignedWire {
    use crate::memory::device_keys::UnlockAuthKey;
    let unlock_auth = UnlockAuthKey::load_from(&rig.paths.unlock_auth_key)
        .unwrap()
        .unwrap();
    let challenge = crate::memory::cred_agent::UnlockChallenge {
        e_pub: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32]))
            .to_bytes(),
        nonce: [6; 32],
        storage_kid: KID.into(),
        device_id: crate::memory::fake_astation::DEVICE_ID.into(),
        account: crate::memory::fake_astation::ACCOUNT.into(),
    };
    crate::memory::cred_agent::build_unlock_request(&challenge, "boot-1", 1, &unlock_auth)
}

fn grant_message(grant: UnlockGrantWire) -> AstationMessage {
    CustodianAnswer::Grant(grant).message()
}

/// A grant that answers no request of the run (stale, replayed) is skipped
/// unspent; one that isn't v2 (an Astation without custody) is shown once;
/// one the agent refuses (a key that doesn't open the file) is shown, and
/// the wait goes on until the custodian's own grant.
#[tokio::test]
async fn grants_that_dont_unlock_are_skipped_and_the_wait_goes_on() {
    use base64::Engine;
    let rig = Rig::new();
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let stale = grant_message(
        rig.custodian()
            .grant(&another_request(&rig), KID, &rig.key()),
    );
    let v1 = AstationMessage::UnlockGrant {
        grant: SignedWire {
            statement: b64(&crate::memory::statements::UnlockGrant {
                account: crate::memory::fake_astation::ACCOUNT.into(),
                sign_gen: 1,
                device_id: crate::memory::fake_astation::DEVICE_ID.into(),
                storage_kid: KID.into(),
                request_hash: [1; 32],
                sealed_hash: [2; 32],
            }
            .encode()),
            signature: b64(&[1; 64]),
        },
        encapped_key: b64(&[2; 32]),
        ciphertext: b64(&[3; 48]),
    };
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::BeforeMade(Box::new(move |custodian, request| {
            vec![
                stale.clone(),
                v1.clone(),
                v1.clone(),
                grant_message(custodian.grant(request, KID, &[0x99; 32])),
            ]
        }))],
    );
    let granted = rig.unlock(&mut link).await.unwrap();
    assert_eq!(granted.signer.as_deref(), Some("dev-mac"));
    assert_eq!(link.printed.len(), 2, "{:?}", link.printed);
    assert!(
        link.printed[0].contains("isn't an atem-unlock-grant-v2"),
        "{:?}",
        link.printed
    );
    assert!(
        link.printed[1].contains("A grant naming dev-mac was refused")
            && link.printed[1].contains("open_failed")
            && link.printed[1].contains("Still waiting"),
        "{:?}",
        link.printed
    );
}

/// Only the owner's denial (`owner_denied`) ends the unlock; "Deny and
/// revoke" (`revoked`) is recorded in cred/state.json, as today's link
/// path records it (plan ruling O16).
#[tokio::test]
async fn the_owners_denial_ends_the_unlock() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("owner_denied"),
            revoked: false,
            reason: "no",
            held: None,
        }],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(error.contains("denied the unlock: no"), "{error}");
    assert!(!error.contains("revoked"), "{error}");
    assert!(!rig.revoked());
    assert!(!rig.agent.status().unwrap().unlocked);

    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("owner_denied"),
            revoked: true,
            reason: "denied and revoked",
            held: None,
        }],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(
        error.contains("this device was revoked; run `atem unpair`, then `atem pair`"),
        "{error}"
    );
    assert!(rig.revoked());
}

/// Plan-fixes row 10 (row 3's review R25): today's `revoked` (the flag, or
/// a reason saying so) is recorded before the run judges the denial,
/// whatever its code; an automatic code is recorded by the run and ends
/// nothing (the run drops `revoked` beside it), shown as it comes.
#[tokio::test]
async fn a_legacy_revoked_is_recorded_before_the_run_judges_it() {
    for (code, revoked, reason) in [
        (Some("no_custody"), true, "refused"),
        (
            Some("bad_request"),
            false,
            "the request does not belong to this verified device",
        ),
        (None, false, "this device was revoked"),
    ] {
        let rig = Rig::new();
        let mut link = CustodianLink::new(
            rig.custodian(),
            [Script::Deny {
                code,
                revoked,
                reason,
                held: None,
            }],
        );
        let error = error_of(rig.unlock(&mut link).await);
        assert!(rig.revoked(), "{code:?}");
        assert!(error.contains("this device was revoked"), "{error}");
        assert!(error.starts_with("The keys stay locked"), "{error}");
    }
}

/// An automatic refusal is recorded and shown, and the unlock stays open;
/// with the link the only path, it ends once the link answered. A code the
/// shared core doesn't know (or none: an Astation without custody) is no
/// answer at all.
#[tokio::test]
async fn automatic_refusals_are_recorded_and_unknown_codes_end_nothing() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [denial("no_custody")]);
    let error = error_of(rig.unlock(&mut link).await);
    assert!(
        error.contains("no custodian released the key: dev-mac answered no_custody"),
        "{error}"
    );
    assert_eq!(link.printed.len(), 1, "{:?}", link.printed);
    assert!(
        link.printed[0].contains("can't release the key: no_custody"),
        "{:?}",
        link.printed
    );
    assert!(!rig.revoked());

    for code in [None, Some("later")] {
        let rig = Rig::new();
        let mut link = CustodianLink::new(
            rig.custodian(),
            [Script::Deny {
                code,
                revoked: false,
                reason: "no",
                held: None,
            }],
        );
        let error = error_of(rig.unlock(&mut link).await);
        assert!(
            error.contains("denied the unlock without a code this host knows: no"),
            "{error}"
        );
        assert!(
            link.printed[0].contains("without a code this host knows"),
            "{:?}",
            link.printed
        );
    }
}

/// The retry for a held kid (plan rulings O10 and O11): a
/// `storage_kid_not_current` naming a kid one of the host's files carries
/// is asked again once, as a new unlock (a fresh `unlock_id` and request);
/// its grant unlocks. One naming a kid no file carries is recorded, with no
/// retry.
#[tokio::test]
async fn the_retry_for_a_held_kid() {
    let rig = Rig::new();
    // The custodian's newest copy is of `.prev`'s key (a restored Station).
    let prev = [0x44; 32];
    let sealed = SealedDeviceKeys::load_from(&rig.paths.device_keys_sealed)
        .unwrap()
        .unwrap();
    let opened = sealed
        .open_with_accounts(
            &rig.key(),
            crate::memory::device_keys::UnlockAuthKey::load_from(&rig.paths.unlock_auth_key)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .0;
    SealedDeviceKeys::seal(
        &opened,
        crate::memory::fake_astation::DEVICE_ID,
        "4e5f6a7b",
        &prev,
    )
    .unwrap()
    .save_to(&rig.paths.device_keys_prev)
    .unwrap();
    let custodian = FakeCustodian::new("dev-mac", rig.server.astation.clone(), rig.unlock_auth_pub)
        .holding("4e5f6a7b", prev, 2);
    let mut link = CustodianLink::new(custodian, [Script::Answer, Script::Answer]);
    let granted = rig.unlock(&mut link).await.unwrap();
    assert_eq!(granted.storage_kid, "4e5f6a7b");
    assert_eq!(link.requests.len(), 2);
    assert_ne!(link.requests[0].1, link.requests[1].1, "a fresh unlock_id");
    assert!(
        link.printed
            .iter()
            .any(|l| l.contains("Asking again, for storage key 4e5f6a7b")),
        "{:?}",
        link.printed
    );

    // A held kid no file carries: recorded, never asked.
    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("storage_kid_not_current"),
            revoked: false,
            reason: "not current",
            held: Some(json!({"storage_kid": "ffffffff", "epoch": 9})),
        }],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(error.contains("storage_kid_not_current"), "{error}");
    assert_eq!(link.requests.len(), 1);
}

/// Each request expires on its own; a link that closes ends the wait.
#[tokio::test]
async fn an_unanswered_unlock_expires_and_a_closed_link_ends_it() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Silent]);
    let error = format!(
        "{:#}",
        unlock_via_link(
            &mut link,
            &rig.agent,
            &rig.paths,
            ASTATION_ID,
            Duration::from_millis(200)
        )
        .await
        .unwrap_err()
    );
    assert!(
        error.contains("no custodian released the key within 0 s"),
        "{error}"
    );

    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Silent]);
    link.closes = true;
    let error = error_of(rig.unlock(&mut link).await);
    assert!(error.contains("connection closed"), "{error}");
}

/// The link carries an unlock only to a custodian: the paired Astation's
/// pinned key must be a custodian's `auth_key` at the committed head. No
/// list, no unlock (no home's branch, owner decision 2026-12-16).
#[test]
fn the_paired_astation_must_be_a_custodian() {
    let rig = Rig::new();
    assert_eq!(link_custodian(&rig.paths, ASTATION_ID).unwrap(), "dev-mac");
    // A list whose custodian is another Mac.
    custodian_list(&rig.paths, &FakeAstation::new());
    let error = format!("{:#}", link_custodian(&rig.paths, ASTATION_ID).unwrap_err());
    assert!(
        error.contains("isn't a custodian") && error.contains("its custodians are dev-mac"),
        "{error}"
    );
    let error = format!(
        "{:#}",
        link_custodian(&rig.paths, "astation-other").unwrap_err()
    );
    assert!(error.contains("isn't a custodian"), "{error}");
    // No list.
    std::fs::remove_file(
        crate::paths::ProfilePaths::in_dir(rig.paths.profile_dir())
            .pairing
            .membership,
    )
    .unwrap();
    let error = format!("{:#}", link_custodian(&rig.paths, ASTATION_ID).unwrap_err());
    assert!(error.contains("committed device list"), "{error}");
}

/// The keys unlocked meanwhile by another path (the r9 carrier, say): the
/// grant on the link finds them unlocked, and the unlock ends with them, no
/// signer named.
#[tokio::test]
async fn keys_unlocked_meanwhile_end_the_unlock() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    let (agent, device, key) = (rig.agent.clone(), rig.device(), rig.key());
    link.on_request = Some(Box::new(move || {
        agent
            .load_unlocked(crate::memory::fake_astation::DEVICE_ID, &device, KID, &key)
            .unwrap();
    }));
    assert_eq!(
        rig.unlock(&mut link).await.unwrap(),
        Granted {
            storage_kid: KID.into(),
            signer: None
        }
    );
}

/// A denial `{reason, code, unlock_id?}` on the link.
fn denied(code: Value, unlock_id: Option<&str>, held: Option<Value>) -> AstationMessage {
    AstationMessage::UnlockDenied {
        reason: "denied".into(),
        revoked: false,
        code: Some(code),
        held,
        unlock_id: unlock_id.map(Into::into),
    }
}

/// Review M4: a denial that names its request (`unlock_id`, asked of
/// Astation) answers only that one; a late denial of an earlier run's
/// request (another `unlock_id`) answers nothing here, and the custodian's
/// own answer still ends the unlock.
#[tokio::test]
async fn a_denial_naming_another_request_answers_nothing_here() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(|custodian, request, _| {
            vec![
                denied(
                    "owner_denied".into(),
                    Some("4d1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f"),
                    None,
                ),
                custodian.answer(request).message(),
            ]
        }))],
    );
    let granted = rig.unlock(&mut link).await.unwrap();
    assert_eq!(granted.signer.as_deref(), Some("dev-mac"));

    // Naming its own request: the owner's denial ends it.
    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(|_, _, id| {
            vec![denied("owner_denied".into(), Some(id), None)]
        }))],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(error.contains("denied the unlock: denied"), "{error}");
}

/// Review M8(a): a `code` that isn't a string is no code this host knows,
/// never a dropped message: the denial is read and shown.
#[tokio::test]
async fn a_code_of_another_type_is_read_as_unknown() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(|_, _, _| {
            vec![denied(json!(7), None, None)]
        }))],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(error.contains("without a code this host knows"), "{error}");
    assert!(link.printed[0].contains("(7)"), "{:?}", link.printed);
}

/// Review M5: a retry the agent can't begin (the held kid's file gone
/// since the request) is shown, never the command's error: the unlock goes
/// on with what it has (here, the link answered its one request, so it
/// ends with the recorded refusal; row 11's other custodians would still
/// be waited for).
#[tokio::test]
async fn a_retry_that_cant_begin_is_shown_and_the_unlock_goes_on() {
    let rig = Rig::new();
    let prev = rig.paths.device_keys_prev.clone();
    let device = rig.device();
    SealedDeviceKeys::seal(
        &device,
        crate::memory::fake_astation::DEVICE_ID,
        "4e5f6a7b",
        &[0x44; 32],
    )
    .unwrap()
    .save_to(&prev)
    .unwrap();
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(move |_, _, _| {
            // The file the held kid names is gone before the retry.
            std::fs::remove_file(&prev).unwrap();
            vec![denied(
                "storage_kid_not_current".into(),
                None,
                Some(json!({"storage_kid": "4e5f6a7b", "epoch": 2})),
            )]
        }))],
    );
    let error = error_of(rig.unlock(&mut link).await);
    assert!(
        error.contains("no custodian released the key: dev-mac answered storage_kid_not_current"),
        "{error}"
    );
    assert!(
        link.printed
            .iter()
            .any(|l| l.contains("Couldn't ask again for storage key 4e5f6a7b")),
        "{:?}",
        link.printed
    );
    assert_eq!(link.requests.len(), 1, "no retry went out");
}

/// Review M8(c): a grant this host couldn't take for a fault of its own
/// (its device list gone meanwhile) says that Astation sends a grant once
/// and `atem cred unlock` is to be run again.
#[tokio::test]
async fn a_host_fault_says_to_unlock_again() {
    let rig = Rig::new();
    let membership = crate::paths::ProfilePaths::in_dir(rig.paths.profile_dir())
        .pairing
        .membership;
    let mut link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(move |custodian, request, _| {
            std::fs::remove_file(&membership).unwrap();
            vec![custodian.answer(request).message()]
        }))],
    );
    let error = format!(
        "{:#}",
        unlock_via_link(
            &mut link,
            &rig.agent,
            &rig.paths,
            ASTATION_ID,
            Duration::from_millis(300)
        )
        .await
        .unwrap_err()
    );
    assert!(error.contains("within 0 s"), "{error}");
    assert!(
        link.printed[0].contains("couldn't be taken")
            && link.printed[0].contains("run `atem cred unlock` again"),
        "{:?}",
        link.printed
    );
}
