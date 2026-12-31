//! Unlock custody's `atem cred unlock` (custody_unlock.rs; plan rows 10 and
//! 11): the Astation-link path against a scripted link whose far end is the
//! paired Astation as a custodian ([`FakeCustodian`]) of a device list
//! (`fake_astation::custodian_list`), the in-process cred agent locked; and
//! the shared run its r9 path moves (the bridge's carrier, played here
//! through [`Unlocks`] as `runtime::custody::carrier` moves it).
use anyhow::Result;
use atem_client::custody::unlock::AskedBy;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use crate::memory::cred_agent::{CredAgentApi, test_agent};
use crate::memory::custody_unlock::{
    Custodians, Granted, LinkPath, LinkSlot, custodians_of, unlock,
};
use crate::memory::fake_astation::{
    ASTATION_ID, CustodianAnswer, DEVICE_ID, FakeCustodian, FakeKeyServer, commit_list,
    custodian_list, sealed_device,
};
use crate::memory::statements::{FakeAstation, SignedWire};
use crate::memory::storage_key::{SealedDeviceKeys, UnlockGrantWire};
use crate::memory::trust::TrustStore;
use crate::memory::unlock::AstationLink;
use crate::paths::CredPaths;
use crate::runtime::custody::unlock::Unlocks;
use crate::runtime::protocol::PrintLevel;
use crate::websocket_client::AstationMessage;
use std::sync::Mutex;

const KID: &str = "0a1b2c3d";
const WAIT: Duration = Duration::from_secs(5);
/// A request's life when a test waits for its expiry.
const SHORT: Duration = Duration::from_secs(1);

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
    requests: Vec<(SignedWire, String)>,
    /// The `ask` of each.
    asks: Vec<Value>,
    /// Everything else sent.
    other: Vec<AstationMessage>,
    /// With nothing queued, `recv` ends (the connection closed) instead of
    /// waiting.
    closes: bool,
    /// Run when the first request arrives (another path unlocks, say).
    on_request: Option<Box<dyn FnOnce() + Send>>,
    /// Every send fails (the connection went away under it).
    refuses_sends: bool,
}

impl CustodianLink {
    fn new(custodian: FakeCustodian, script: impl IntoIterator<Item = Script>) -> Self {
        Self {
            custodian,
            script: script.into_iter().collect(),
            inbox: VecDeque::new(),
            requests: Vec::new(),
            asks: Vec::new(),
            other: Vec::new(),
            closes: false,
            on_request: None,
            refuses_sends: false,
        }
    }
}

impl AstationLink for CustodianLink {
    async fn send(&mut self, message: AstationMessage) -> Result<()> {
        if self.refuses_sends {
            anyhow::bail!("the connection is closed");
        }
        let AstationMessage::UnlockRequest {
            request,
            signature,
            unlock_id,
            ask,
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
        self.asks.push(ask);
        if let Some(run) = self.on_request.take() {
            run();
        }
        // Unrelated traffic arrives before every answer, as on the socket.
        self.inbox.push_back(AstationMessage::StatusUpdate {
            status: "noise".into(),
            data: Default::default(),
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
                self.inbox
                    .extend(make(&self.custodian, &request, &unlock_id));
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
}

/// A verified host (`fake_astation`'s device) whose committed list makes
/// the paired Astation a custodian (dev-mac), its agent locked, and that
/// custodian holding its current file's key.
/// The in-process agent, its `custody_unlock_finish` held while `hold`
/// is set (a grant being judged).
struct Holding {
    inner: Arc<dyn CredAgentApi>,
    hold: Arc<std::sync::atomic::AtomicBool>,
}

impl CredAgentApi for Holding {
    fn call(
        &self,
        request: crate::memory::cred_agent::Request,
    ) -> Result<crate::memory::cred_agent::Reply> {
        if matches!(
            request,
            crate::memory::cred_agent::Request::CustodyUnlockFinish { .. }
        ) {
            while self.hold.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        self.inner.call(request)
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    paths: CredPaths,
    agent: Arc<dyn CredAgentApi>,
    /// Holds the agent's judgement of grants while set.
    hold: Arc<std::sync::atomic::AtomicBool>,
    server: FakeKeyServer,
    unlock_auth_pub: [u8; 32],
    unlocks: Unlocks,
}

/// What an unlock gave: its result, the link as it ended (none: it went
/// away), and what it showed.
struct Out {
    result: Result<Granted>,
    link: Option<Box<CustodianLink>>,
    printed: Vec<String>,
}

impl Out {
    fn link(&self) -> &CustodianLink {
        self.link.as_ref().expect("the link")
    }

    fn error(&self) -> String {
        format!("{:#}", self.result.as_ref().unwrap_err())
    }
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), KID);
        custodian_list(&paths, &server.astation);
        let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let agent: Arc<dyn CredAgentApi> = Arc::new(Holding {
            inner: Arc::new(test_agent(&paths)),
            hold: hold.clone(),
        });
        assert!(!agent.status().unwrap().unlocked);
        Rig {
            _dir: dir,
            paths,
            agent,
            hold,
            server,
            unlock_auth_pub: keys.unlock_auth_pub(),
            unlocks: Unlocks::new(),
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

    /// An unlock with the paired Astation's link up (`link`), each request
    /// lasting `ttl`.
    async fn unlock_for(&self, link: CustodianLink, ttl: Duration) -> Out {
        let path = LinkPath {
            astation_id: ASTATION_ID.into(),
            device: "dev-mac".into(),
            slot: LinkSlot::Up(link),
        };
        self.run(Some(path), ttl).await
    }

    async fn unlock(&self, link: CustodianLink) -> Out {
        self.unlock_for(link, WAIT).await
    }

    /// An unlock with `path` as its link path (none: the hints alone).
    async fn run(&self, path: Option<LinkPath<'static, CustodianLink>>, ttl: Duration) -> Out {
        let printed = Mutex::new(Vec::new());
        let say = |_: PrintLevel, text: &str| printed.lock().unwrap().push(text.to_string());
        let mut path = path;
        // A wait that never ends fails the test rather than hanging it.
        let result = tokio::time::timeout(
            ttl + Duration::from_secs(30),
            unlock(
                &self.unlocks,
                &self.agent,
                &self.paths,
                &AskedBy::Person,
                &mut path,
                &say,
                ttl,
            ),
        )
        .await
        .expect("the unlock ended");
        let link = path.and_then(|p| match p.slot {
            LinkSlot::Up(link) => Some(link),
            _ => None,
        });
        Out {
            result,
            link: link.map(Box::new),
            printed: printed.into_inner().unwrap(),
        }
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

/// The paired Astation, a custodian, gets `unlockRequest` with a fresh
/// `unlock_id` (a UUID v4) and answers `atem-unlock-grant-v2`; the agent
/// unlocks, and nothing else goes on the link: the rotation that follows is
/// the runtime's driver's (no `storageKeyRotate`).
#[tokio::test]
async fn a_custodians_grant_on_the_link_unlocks() {
    let rig = Rig::new();
    let out = rig
        .unlock(CustodianLink::new(rig.custodian(), [Script::Answer]))
        .await;
    assert_eq!(
        out.result.as_ref().unwrap(),
        &Granted {
            storage_kid: KID.into(),
            signer: Some("dev-mac".into())
        }
    );
    let link = out.link();
    assert_eq!(link.requests.len(), 1);
    let unlock_id = link.requests[0].1.clone();
    assert_eq!(
        uuid::Uuid::parse_str(&unlock_id).unwrap().get_version_num(),
        4
    );
    assert!(link.other.is_empty(), "{:?}", link.other.len());
    let status = rig.agent.status().unwrap();
    assert!(status.unlocked && status.custodian_held);
    assert!(out.printed.is_empty(), "{:?}", out.printed);
}

/// A request's `ask` has the proof of the machine this host's newest
/// `add_host` names, which the core's check takes; a host whose list names
/// none asks without one, and the unlock goes on.
#[tokio::test]
async fn a_request_has_the_proof_of_the_listed_machine() {
    use atem_client::custody::unlock::{MachineProof, request_hash, verify_machine_proof};
    use base64::Engine;
    let rig = Rig::new();
    let asks = async || {
        let link = CustodianLink::new(rig.custodian(), [denial("owner_denied")]);
        let mut link = rig.unlock(link).await.link.expect("the link");
        (link.requests.remove(0).0, link.asks.remove(0))
    };
    let (_, ask) = asks().await;
    assert_eq!(ask, json!({"by": "person"}), "no machine in the list");

    // Paired again: the machine it registers, in its new add_host.
    let pairing = crate::paths::ProfilePaths::in_dir(rig.paths.profile_dir()).pairing;
    let mut log = custodian_list(&rig.paths, &rig.server.astation);
    let mut host = log.log.host(DEVICE_ID).unwrap().clone();
    host.host_trust_gen = 2;
    host.machine = Some(crate::machine_proof::register(&pairing).machine);
    log.add_host_as("dev-mac", host);
    commit_list(&rig.paths, &log.log, DEVICE_ID);
    let (request, ask) = asks().await;
    let proof = MachineProof::from_json(&ask["machine"]).unwrap();
    let statement = base64::engine::general_purpose::STANDARD
        .decode(&request.statement)
        .unwrap();
    let hash = request_hash(&statement);
    assert_eq!(
        verify_machine_proof(&log.log, DEVICE_ID, &hash, &proof),
        Ok(())
    );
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
            // Another statement than a custodian's grant.
            statement: b64(&crate::memory::encoding::enc(&[
                b"atem-unlock-grant-v1",
                crate::memory::fake_astation::ACCOUNT.as_bytes(),
                &crate::memory::encoding::u64_field(1),
                crate::memory::fake_astation::DEVICE_ID.as_bytes(),
                KID.as_bytes(),
                &[1; 32],
                &[2; 32],
            ])),
            signature: b64(&[1; 64]),
        },
        encapped_key: b64(&[2; 32]),
        ciphertext: b64(&[3; 48]),
    };
    let link = CustodianLink::new(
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
    let out = rig.unlock(link).await;
    assert_eq!(
        out.result.as_ref().unwrap().signer.as_deref(),
        Some("dev-mac")
    );
    assert_eq!(out.printed.len(), 2, "{:?}", out.printed);
    assert!(
        out.printed[0].contains("isn't an atem-unlock-grant-v2"),
        "{:?}",
        out.printed
    );
    assert!(
        out.printed[1].contains("A grant naming dev-mac was refused")
            && out.printed[1].contains("open_failed")
            && out.printed[1].contains("Still waiting"),
        "{:?}",
        out.printed
    );
}

/// Only the owner's denial (`owner_denied`) ends the unlock; "Deny and
/// revoke" (`revoked`) is recorded in cred/state.json, as today's link
/// path records it (plan ruling O16).
#[tokio::test]
async fn the_owners_denial_ends_the_unlock() {
    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("owner_denied"),
            revoked: false,
            reason: "no",
            held: None,
        }],
    );
    let error = rig.unlock(link).await.error();
    assert!(error.contains("denied the unlock: no"), "{error}");
    assert!(!error.contains("revoked"), "{error}");
    assert!(!rig.revoked());
    assert!(!rig.agent.status().unwrap().unlocked);

    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("owner_denied"),
            revoked: true,
            reason: "denied and revoked",
            held: None,
        }],
    );
    let error = rig.unlock(link).await.error();
    assert!(
        error.contains("this device was revoked; run `atem unpair`, then `atem pair`"),
        "{error}"
    );
    assert!(rig.revoked());
}

/// Plan-fixes row 10 (row 3's review R25): today's `revoked` flag is
/// recorded before the run judges the denial, whatever its code; an
/// automatic code is recorded by the run and ends nothing (the run drops
/// `revoked` beside it), and the unlock waits for the other custodians
/// until it expires. A reason that only says so, with no flag, records
/// nothing (no compatibility with Astations that didn't send the flag,
/// the owner's decision of 2026-12-19).
#[tokio::test]
async fn a_revoked_flag_is_recorded_before_the_run_judges_it() {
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
        let link = CustodianLink::new(
            rig.custodian(),
            [Script::Deny {
                code,
                revoked,
                reason,
                held: None,
            }],
        );
        let error = rig.unlock_for(link, SHORT).await.error();
        assert_eq!(rig.revoked(), revoked, "{code:?}");
        assert_eq!(
            error.contains("this device was revoked"),
            revoked,
            "{error}"
        );
        assert!(error.starts_with("The keys stay locked"), "{error}");
    }
}

/// An automatic refusal is recorded and shown, and the unlock stays open
/// until it expires (the link is no longer the only path: row 11). A code
/// the shared core doesn't know (or none: an Astation without custody) is
/// no answer at all.
#[tokio::test]
async fn automatic_refusals_are_recorded_and_unknown_codes_end_nothing() {
    let rig = Rig::new();
    let link = CustodianLink::new(rig.custodian(), [denial("no_custody")]);
    let out = rig.unlock_for(link, SHORT).await;
    let error = out.error();
    assert!(
        error.contains(&format!(
            "no custodian released the key: Astation {ASTATION_ID} (dev-mac) answered no_custody"
        )),
        "{error}"
    );
    assert_eq!(out.printed.len(), 1, "{:?}", out.printed);
    assert!(
        out.printed[0].contains("can't release the key: no_custody"),
        "{:?}",
        out.printed
    );
    assert!(!rig.revoked());

    for code in [None, Some("later")] {
        let rig = Rig::new();
        let link = CustodianLink::new(
            rig.custodian(),
            [Script::Deny {
                code,
                revoked: false,
                reason: "no",
                held: None,
            }],
        );
        let out = rig.unlock_for(link, SHORT).await;
        assert!(
            out.error()
                .contains("no custodian released the key within 1 s"),
            "{}",
            out.error()
        );
        assert!(
            out.printed[0].contains("without a code this host knows"),
            "{:?}",
            out.printed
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
    let out = rig
        .unlock(CustodianLink::new(
            custodian,
            [Script::Answer, Script::Answer],
        ))
        .await;
    assert_eq!(out.result.as_ref().unwrap().storage_kid, "4e5f6a7b");
    assert_eq!(out.link().requests.len(), 2);
    assert_ne!(
        out.link().requests[0].1,
        out.link().requests[1].1,
        "a fresh unlock_id"
    );
    assert!(
        out.printed
            .iter()
            .any(|l| l.contains("Asking again, for storage key 4e5f6a7b")),
        "{:?}",
        out.printed
    );

    // A held kid no file carries: recorded, never asked.
    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("storage_kid_not_current"),
            revoked: false,
            reason: "not current",
            held: Some(json!({"storage_kid": "ffffffff", "epoch": 9})),
        }],
    );
    let out = rig.unlock_for(link, SHORT).await;
    assert!(
        out.error().contains("storage_kid_not_current"),
        "{}",
        out.error()
    );
    assert_eq!(out.link().requests.len(), 1);
}

/// Each request expires on its own, and the unlock with the last; a link
/// that closes no longer ends the wait (the other custodians may still
/// answer): it is shown, and the unlock expires.
#[tokio::test]
async fn an_unanswered_unlock_expires_and_a_closed_link_ends_only_its_path() {
    let rig = Rig::new();
    let link = CustodianLink::new(rig.custodian(), [Script::Silent]);
    let error = rig.unlock_for(link, SHORT).await.error();
    assert!(
        error.contains("no custodian released the key within 1 s"),
        "{error}"
    );

    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Silent]);
    link.closes = true;
    let out = rig.unlock_for(link, SHORT).await;
    assert!(out.link.is_none(), "the path ended");
    assert!(
        out.printed[0].contains("connection closed; waiting for the other custodians"),
        "{:?}",
        out.printed
    );
    assert!(
        out.error()
            .contains("no custodian released the key within 1 s"),
        "{}",
        out.error()
    );
}

/// A request that can't go on the link (its connection went away under the
/// send) ends the link's path only: shown, and the unlock waits for the
/// other custodians until it expires.
#[tokio::test]
async fn a_failed_send_ends_only_the_links_path() {
    let rig = Rig::new();
    let mut link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    link.refuses_sends = true;
    let out = rig.unlock_for(link, SHORT).await;
    assert!(out.link.is_none(), "the path ended");
    assert!(
        out.printed[0].contains("The request couldn't go on Astation")
            && out.printed[0].contains("waiting for the other custodians"),
        "{:?}",
        out.printed
    );
    assert!(
        out.error()
            .contains("no custodian released the key within 1 s"),
        "{}",
        out.error()
    );
}

/// The custodians at the committed head, and the paired Astation among
/// them only when its pinned key is a custodian's `auth_key` there. No
/// list, or no custodian, gives the reset steps.
#[test]
fn the_custodians_and_the_link_path() {
    let rig = Rig::new();
    assert_eq!(
        custodians_of(&rig.paths, Some(ASTATION_ID)).unwrap(),
        Custodians {
            all: vec!["dev-mac".into()],
            link: Some("dev-mac".into()),
        }
    );
    assert_eq!(
        custodians_of(&rig.paths, Some("astation-other"))
            .unwrap()
            .link,
        None
    );
    assert_eq!(custodians_of(&rig.paths, None).unwrap().link, None);
    // A list whose custodian is another Mac: the hints alone.
    custodian_list(&rig.paths, &FakeAstation::new());
    assert_eq!(
        custodians_of(&rig.paths, Some(ASTATION_ID)).unwrap(),
        Custodians {
            all: vec!["dev-mac".into()],
            link: None,
        }
    );
    // No custodian at the head (its one P-256 manager demoted by an
    // Ed25519 one): the reset.
    let mut log = custodian_list(&rig.paths, &rig.server.astation);
    log.add_native_ed25519("dev-ed", &["control", "manage", "view"]);
    log.set_native_roles_by("dev-ed", "dev-mac", &["control", "view"]);
    crate::memory::fake_astation::commit_list(
        &rig.paths,
        &log.log,
        crate::memory::fake_astation::DEVICE_ID,
    );
    let error = format!(
        "{:#}",
        custodians_of(&rig.paths, Some(ASTATION_ID)).unwrap_err()
    );
    assert!(
        error.contains("No custodian at this host's committed device list"),
        "{error}"
    );
    assert!(error.contains("atem unpair"), "{error}");
    // No list.
    std::fs::remove_file(
        crate::paths::ProfilePaths::in_dir(rig.paths.profile_dir())
            .pairing
            .membership,
    )
    .unwrap();
    let error = format!(
        "{:#}",
        custodians_of(&rig.paths, Some(ASTATION_ID)).unwrap_err()
    );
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
        rig.unlock(link).await.result.unwrap(),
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
    let link = CustodianLink::new(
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
    let granted = rig.unlock(link).await.result.unwrap();
    assert_eq!(granted.signer.as_deref(), Some("dev-mac"));

    // Naming its own request: the owner's denial ends it.
    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(|_, _, id| {
            vec![denied("owner_denied".into(), Some(id), None)]
        }))],
    );
    let error = rig.unlock(link).await.error();
    assert!(error.contains("denied the unlock: denied"), "{error}");
}

/// Review M8(a): a `code` that isn't a string is no code this host knows,
/// never a dropped message: the denial is read and shown.
#[tokio::test]
async fn a_code_of_another_type_is_read_as_unknown() {
    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(|_, _, _| {
            vec![denied(json!(7), None, None)]
        }))],
    );
    let out = rig.unlock_for(link, SHORT).await;
    assert!(
        out.printed[0].contains("without a code this host knows (7)"),
        "{:?}",
        out.printed
    );
    assert!(
        out.error().starts_with("The keys stay locked"),
        "{}",
        out.error()
    );
}

/// Review M5: a retry the agent can't begin (the held kid's file gone
/// since the request) is shown, never the command's error: the unlock goes
/// on with what it has, until it expires with the recorded refusal.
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
    let link = CustodianLink::new(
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
    let out = rig.unlock_for(link, SHORT).await;
    assert!(
        out.error()
            .contains("(dev-mac) answered storage_kid_not_current"),
        "{}",
        out.error()
    );
    assert!(
        out.printed
            .iter()
            .any(|l| l.contains("Couldn't ask again for storage key 4e5f6a7b")),
        "{:?}",
        out.printed
    );
    assert_eq!(out.link().requests.len(), 1, "no retry went out");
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
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Only(Box::new(move |custodian, request, _| {
            std::fs::remove_file(&membership).unwrap();
            vec![custodian.answer(request).message()]
        }))],
    );
    let out = rig.unlock_for(link, SHORT).await;
    assert!(out.error().contains("within 1 s"), "{}", out.error());
    assert!(
        out.printed[0].contains("couldn't be taken")
            && out.printed[0].contains("run `atem cred unlock` again"),
        "{:?}",
        out.printed
    );
}

// ── Row 11: one run, both paths ──

/// The r9 path's events, as the bridge's carrier puts them in the shared
/// record (`runtime::custody::carrier`): an `unlock_requested` hint signed,
/// an automatic refusal recorded with its `held`.
mod r9 {
    use super::*;
    use crate::runtime::custody::unlock::RunId;
    use atem_client::session::unlock::{AnswerBody, Denied, DeniedCode, UnlockAnswer};

    /// The run the command started (it starts one at a time).
    pub(super) async fn run_of(rig: &Rig) -> (RunId, String) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let orders = rig.unlocks.take_orders();
            if let Some(crate::runtime::custody::unlock::Order::Open { unlock_id, .. }) =
                orders.into_iter().next()
            {
                // The run's id: the record hands out ids in order, from 1.
                return (1, unlock_id);
            }
            assert!(std::time::Instant::now() < deadline, "no run started");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// `custodian`'s denial over r9, judged as the carrier judges it.
    pub(super) fn deny(rig: &Rig, unlock_id: &str, custodian: &str, denied: Denied) {
        let answer = UnlockAnswer {
            id: uuid::Uuid::new_v4().to_string(),
            unlock_id: unlock_id.into(),
            body: AnswerBody::Denied(denied.clone()),
        };
        rig.unlocks.judge_denied(custodian, &answer, &denied);
    }

    pub(super) fn code(code: DeniedCode) -> Denied {
        Denied::new(code, "the custodian's reason").unwrap()
    }

    /// `dev-phone`'s grant for `unlock_id` through the bridge's carrier,
    /// judged by the rig's agent: its `unlock_result`.
    pub(super) async fn grant(rig: &Rig, unlock_id: &str) -> String {
        use crate::runtime::custody::carrier::Carrier;
        use crate::session_protocol::r9::{UnlockCall, UnlockOp};
        use atem_client::session::unlock::{UnlockGet, UnlockPending};
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut carrier = Carrier::new(rig.unlocks.clone());
        let mut call = |op| {
            let call = UnlockCall {
                attachment: "att-phone".into(),
                custodian: "dev-phone".into(),
                op,
            };
            carrier.call(call, rig.unlocks.now())
        };
        let id = || uuid::Uuid::new_v4().to_string();
        let reply = call(UnlockOp::Get(UnlockGet {
            id: id(),
            unlock_id: unlock_id.into(),
        }))
        .unwrap();
        let data = &serde_json::from_slice::<Value>(&reply.bytes).unwrap()["data"];
        let pending = UnlockPending::from_data(data).unwrap();
        let request = SignedWire {
            statement: STANDARD.encode(&pending.request),
            signature: STANDARD.encode(pending.signature),
        };
        let grant = rig.custodian().grant(&request, KID, &rig.key());
        let grant = atem_client::custody::unlock::GrantWire::from_json(
            &serde_json::to_value(grant).unwrap(),
        )
        .unwrap();
        assert!(
            call(UnlockOp::Answer(Box::new(UnlockAnswer {
                id: id(),
                unlock_id: unlock_id.into(),
                body: AnswerBody::Grant(grant),
            })))
            .is_none(),
            "held until the agent answers"
        );
        loop {
            if let Some(reply) = carrier.poll().first() {
                let data = &serde_json::from_slice::<Value>(&reply.bytes).unwrap()["data"];
                return data["outcome"].as_str().unwrap().to_string();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// With no link path (the paired Astation isn't a custodian, or has no
/// link), the hints alone carry the unlock: their events are shown as they
/// come (the custodians notified, a refusal recorded), and the run waits
/// until a custodian's answer ends it: here the owner's denial on a phone.
#[tokio::test]
async fn the_hints_alone_carry_the_unlock() {
    let rig = Rig::new();
    let run = rig.run(None, WAIT);
    let answer = async {
        let (_, unlock_id) = r9::run_of(&rig).await;
        rig.unlocks
            .hinted_for(&unlock_id, vec!["dev-mac".into(), "dev-phone".into()]);
        r9::deny(
            &rig,
            &unlock_id,
            "dev-mac",
            r9::code(atem_client::custody::unlock::DeniedCode::NoCustody),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        r9::deny(
            &rig,
            &unlock_id,
            "dev-phone",
            r9::code(atem_client::custody::unlock::DeniedCode::OwnerDenied).with_revoked(true),
        );
    };
    let (out, ()) = tokio::join!(run, answer);
    let error = out.error();
    assert!(
        error.starts_with("dev-phone denied the unlock: the custodian's reason"),
        "{error}"
    );
    assert!(
        error.contains("it also revoked this host (Deny and revoke)"),
        "{error}"
    );
    assert!(!rig.revoked(), "the device list's entry is the revocation");
    assert_eq!(out.printed.len(), 2, "{:?}", out.printed);
    assert!(
        out.printed[0].contains("Notified dev-mac, dev-phone"),
        "{:?}",
        out.printed
    );
    assert!(
        out.printed[1].contains("dev-mac can't release the key: no_custody"),
        "{:?}",
        out.printed
    );
}

/// O25: with no link and no hint delivered (no relay acknowledged one), the
/// unlock expires saying no custodian was reached; one delivered, it says
/// no custodian released the key.
#[tokio::test]
async fn no_link_and_no_hint_delivered_says_so() {
    let rig = Rig::new();
    let out = rig.run(None, SHORT).await;
    assert!(
        out.error().contains("no custodian was reached within 1 s: no notice to a custodian was delivered, and no Astation link carried the request"),
        "{}",
        out.error()
    );
    let rig = Rig::new();
    let run = rig.run(None, SHORT);
    let deliver = async {
        let (_, unlock_id) = r9::run_of(&rig).await;
        rig.unlocks.delivered_for(&[unlock_id]);
    };
    let (out, ()) = tokio::join!(run, deliver);
    assert!(
        out.error()
            .contains("no custodian released the key within 1 s"),
        "{}",
        out.error()
    );
}

/// Both paths at once, the first grant wins: a custodian's grant over r9,
/// through the bridge's carrier and judged by the real cred agent, unlocks
/// the host and ends the unlock (`accepted`, named by the grant's signer)
/// while the link's request still waits.
#[tokio::test]
async fn both_paths_at_once_the_first_grant_wins() {
    let rig = Rig::new();
    let link = CustodianLink::new(rig.custodian(), [Script::Silent]);
    let run = rig.unlock(link);
    let r9 = async {
        let (_, unlock_id) = r9::run_of(&rig).await;
        r9::grant(&rig, &unlock_id).await
    };
    let (out, outcome) = tokio::join!(run, r9);
    assert_eq!(outcome, "accepted");
    assert_eq!(
        out.result.unwrap(),
        Granted {
            storage_kid: KID.into(),
            signer: Some("dev-mac".into())
        }
    );
    assert!(rig.agent.status().unwrap().unlocked, "unlocked for real");
    assert_eq!(
        out.link.unwrap().requests.len(),
        1,
        "the link was asked too"
    );
}

/// A host locked by hand, the link's copy of a grant there before the
/// statement that clears the lock: it waits for that, the copy on the
/// channel behind the statement unlocks the host, and nothing is said of the
/// first one.
#[tokio::test]
async fn a_link_grant_ahead_of_its_host_lock_says_nothing() {
    use crate::memory::host_lock::{Applied, update};
    use atem_client::account_key::SignedStatement;
    use atem_client::credentials::HostLock;
    let rig = Rig::new();
    let apply = |counter: u64, locked: bool| {
        let statement = HostLock {
            account: "acct".into(),
            signer: "dev-mac".into(),
            host_id: DEVICE_ID.into(),
            counter,
            locked,
            auto: true,
            time: 1,
        };
        let signed = SignedStatement {
            statement: statement.encode(),
            signature: vec![0; 64],
        };
        let applied = Applied {
            statement,
            signed,
            at: 1,
        };
        update(&rig.paths, |kept| kept.applied = Some(applied)).unwrap();
    };
    apply(1, true);
    let link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    let run = rig.unlock(link);
    let channel = async {
        let (_, unlock_id) = r9::run_of(&rig).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !rig.unlocks.take_lock_due() {
            let left = std::time::Instant::now() < deadline;
            assert!(left, "the link's grant was never refused");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        apply(2, false);
        r9::grant(&rig, &unlock_id).await
    };
    let (out, outcome) = tokio::join!(run, channel);
    assert_eq!(outcome, "accepted");
    assert_eq!(out.result.unwrap().signer.as_deref(), Some("dev-mac"));
    assert!(rig.agent.status().unwrap().unlocked);
    assert_eq!(out.printed, Vec::<String>::new());
}

/// Row 11's review, I1, across the paths: the owner's denial on the link
/// while a custodian's r9 grant is with the agent waits; the agent accepts
/// the grant, so the command reports the unlock (released by its signer),
/// never the denial.
#[tokio::test]
async fn a_link_denial_waits_for_the_grant_with_the_agent() {
    let rig = Rig::new();
    let link = CustodianLink::new(
        rig.custodian(),
        [Script::Deny {
            code: Some("owner_denied"),
            revoked: false,
            reason: "no",
            held: None,
        }],
    );
    let ticket = std::sync::Arc::new(Mutex::new(None));
    let (unlocks, taken) = (rig.unlocks.clone(), ticket.clone());
    // The grant goes to the agent as the request is sent on the link, so
    // it is out before the denial is read.
    let mut link = link;
    link.on_request = Some(Box::new(move || {
        let orders = unlocks.take_orders();
        let Some(crate::runtime::custody::unlock::Order::Open { unlock_id, .. }) =
            orders.into_iter().next()
        else {
            panic!("the unlock's hints ordered")
        };
        *taken.lock().unwrap() = unlocks.begin_grant(&unlock_id, unlocks.now());
    }));
    let run = rig.unlock(link);
    let judge = async {
        // The denial was read (the link's answer is queued at the send);
        // the agent then accepts the grant out.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ticket = ticket.lock().unwrap().take().expect("a grant out");
        rig.unlocks.end_grant(
            &ticket,
            crate::runtime::custody::unlock::GrantEnd::Unlocked {
                signer: "dev-phone".into(),
                storage_kid: KID.into(),
            },
        )
    };
    let (out, step) = tokio::join!(run, judge);
    assert_eq!(step, atem_client::custody::unlock::Step::Ended);
    assert_eq!(
        out.result.unwrap(),
        Granted {
            storage_kid: KID.into(),
            signer: Some("dev-phone".into())
        }
    );
}

/// The link comes while the unlock is open: the requests still open go on
/// it then (both paths at once), and its custodian's grant unlocks.
#[tokio::test]
async fn a_link_that_comes_later_joins_the_unlock() {
    let rig = Rig::new();
    let link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    let later = async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Some(link)
    };
    let path = LinkPath {
        astation_id: ASTATION_ID.into(),
        device: "dev-mac".into(),
        slot: LinkSlot::Waiting(Box::pin(later)),
    };
    let out = rig.run(Some(path), WAIT).await;
    assert_eq!(
        out.result.as_ref().unwrap().signer.as_deref(),
        Some("dev-mac")
    );
    assert_eq!(out.link().requests.len(), 1);
    assert!(
        out.printed[0].contains(&format!("Approve on Astation {ASTATION_ID} (dev-mac) too")),
        "{:?}",
        out.printed
    );
    // A link that never comes: the hints alone, until the unlock expires.
    let rig = Rig::new();
    let path: LinkPath<'static, CustodianLink> = LinkPath {
        astation_id: ASTATION_ID.into(),
        device: "dev-mac".into(),
        slot: LinkSlot::Waiting(Box::pin(async { None })),
    };
    let out = rig.run(Some(path), SHORT).await;
    assert!(
        out.error().contains("no custodian was reached"),
        "{}",
        out.error()
    );
}

/// A refusal recorded over r9 naming a kid a file carries starts the retry,
/// on the link too while it is up: the retry's own grant unlocks.
#[tokio::test]
async fn an_r9_refusal_starts_the_retry_on_both_paths() {
    let rig = Rig::new();
    let prev = [0x44; 32];
    SealedDeviceKeys::seal(
        &rig.device(),
        crate::memory::fake_astation::DEVICE_ID,
        "4e5f6a7b",
        &prev,
    )
    .unwrap()
    .save_to(&rig.paths.device_keys_prev)
    .unwrap();
    // The link's custodian holds `.prev`'s key: it answers the first request
    // `storage_kid_not_current`… but only once the r9 refusal asked again.
    let custodian = FakeCustodian::new("dev-mac", rig.server.astation.clone(), rig.unlock_auth_pub)
        .holding("4e5f6a7b", prev, 2);
    let link = CustodianLink::new(custodian, [Script::Silent, Script::Answer]);
    let run = rig.unlock(link);
    let refuse = async {
        let (_, unlock_id) = r9::run_of(&rig).await;
        r9::deny(
            &rig,
            &unlock_id,
            "dev-phone",
            r9::code(atem_client::custody::unlock::DeniedCode::StorageKidNotCurrent).with_held(
                atem_client::custody::unlock::HeldKid {
                    storage_kid: "4e5f6a7b".into(),
                    epoch: 2,
                },
            ),
        );
    };
    let (out, ()) = tokio::join!(run, refuse);
    assert_eq!(out.result.as_ref().unwrap().storage_kid, "4e5f6a7b");
    let requests = &out.link().requests;
    assert_eq!(requests.len(), 2, "the retry went on the link too");
    assert!(
        out.printed
            .iter()
            .any(|l| l.contains("dev-phone can't release the key: storage_kid_not_current")),
        "{:?}",
        out.printed
    );
}

/// Review I1 on the link path: the link's grant, while the agent judges
/// it, is counted on the run as the r9 path's are, so an owner's denial
/// over r9 meanwhile waits; the agent accepts the link's grant, the
/// command reports the unlock and the held denial gets `ended`.
#[tokio::test]
async fn a_link_grant_being_judged_holds_an_r9_denial() {
    use crate::runtime::custody::unlock::Judged;
    use atem_client::session::unlock::{
        AnswerBody, Denied, DeniedCode, UnlockAnswer, UnlockOutcome,
    };
    let rig = Rig::new();
    rig.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    let link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    let run = rig.unlock(link);
    let deny = async {
        // The agent goes on whatever happens here, so a failure fails the
        // test instead of hanging it.
        struct Release(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Release {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _release = Release(rig.hold.clone());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while rig.unlocks.out(1) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the link's grant never went out"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (_, unlock_id) = r9::run_of(&rig).await;
        let denied = Denied::new(DeniedCode::OwnerDenied, "no").unwrap();
        let answer = UnlockAnswer {
            id: uuid::Uuid::new_v4().to_string(),
            unlock_id,
            body: AnswerBody::Denied(denied.clone()),
        };
        let judged = rig.unlocks.judge_denied("dev-phone", &answer, &denied);
        rig.hold.store(false, std::sync::atomic::Ordering::SeqCst);
        judged
    };
    let (out, judged) = tokio::join!(run, deny);
    assert_eq!(judged, Judged::Held);
    assert_eq!(
        out.result.unwrap().signer.as_deref(),
        Some("dev-mac"),
        "the unlock, never the denial"
    );
    let resolved = rig.unlocks.take_resolved();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].outcome, UnlockOutcome::Ended);
}

/// Row 11's re-review, R1: the command goes away (its future dropped, as
/// `ops::guard` drops it when the CLI leaves) while the link's grant is with
/// the agent. The grant's count is released with it, so the run ends
/// (`Cancelled`) and resolves its unlocks, never held forever.
#[tokio::test]
async fn a_command_gone_mid_judgement_releases_its_grant() {
    use crate::runtime::custody::unlock::Order;
    let rig = Rig::new();
    rig.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    // The agent goes on whatever happens here, so a failure fails the test
    // instead of hanging it.
    struct Release(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _release = Release(rig.hold.clone());
    let link = CustodianLink::new(rig.custodian(), [Script::Answer]);
    let run = rig.unlock(link);
    let judging = async {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while rig.unlocks.out(1) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the link's grant never went out"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = run => panic!("the unlock ended while its grant was held"),
        () = judging => {}
    }
    // The command's future is gone; the agent's judgement is still held.
    assert_eq!(rig.unlocks.out(1), 0, "the count released with it");
    assert_eq!(rig.unlocks.open_runs(), 0, "cancelled");
    assert!(
        rig.unlocks
            .take_orders()
            .iter()
            .any(|o| matches!(o, Order::Close { .. })),
        "its unlocks resolved"
    );
}
