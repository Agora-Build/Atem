//! A test unlock custodian (#234, the custody plan's row 11): a native
//! manager of a [`TestLog`] with a P-256 `auth_key` (a custodian at the
//! list's head), doing what Astation's apps do with the shared core alone.
//! It opens its `unlock_requested` hint with its own `enc_key`
//! (`push::UnlockHint`), reads its copy of the host's storage key from the
//! Station with the core's reader (`custody::read_copy`: checks 1 to 15,
//! with its `enc_key`), runs a custodian's checks of the request the host
//! handed out (`custody::unlock::check_request`, prompt mode), and answers
//! with an `atem-unlock-grant-v2` built and signed by the core
//! (`UnlockGrantRequest`, the key sealed to the request's `e_pub`, signed
//! with its `auth_key` after the owner's one fresh confirmation) or with the
//! refusal its checks give (`denied`, `Denied::of`). The list it judges by
//! is the caller's (`log`): its own view of the account's list.
use super::astation::ASTATION;
use super::custody::{ACCOUNT, HOST, Rig, Setup, Via};
use super::delegated::private;
use super::r9::{Router, client_ms};
use super::r9log::{MAC, TestLog, auth, enc, secret};
use atem_client::SignedObject;
use atem_client::account_key::{
    HostKeyIdentity, KGrantWire, KeyMode, KeySigned, SignedStatement, key_grant_request,
    key_state_request, sign_key_statement,
};
use atem_client::connect::{Attached, Event as CEvent, Identity};
use atem_client::credentials::CredRequest;
use atem_client::custody::read_copy;
use atem_client::custody::unlock::{
    AskPerson, AutoEvidence, AutoUnlock, CheckedRequest, Confirmation, Mode, StationLock,
    UnlockGrantRequest, check_request, check_request_auto, sign_unlock_grant,
};
use atem_client::push::{
    CredRequestHint, Episode, EpisodeHint, UnlockHint, UnlockHintState, UnlockPlain, UnlockReason,
    Verifier,
};
use atem_client::session::creds::{
    CredAnswer, CredAnswerOutcome, CredAnswerResult, CredRequestsResult, CredState, HostLockResult,
};
use atem_client::session::keys::{KeyInfo, KeyPutResult};
use atem_client::session::unlock::{AnswerBody, Denied, DeniedCode, UnlockPending, UnlockResult};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use serde_json::json;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The longest a wait here waits (a passing run never gets near it).
const WAIT: Duration = Duration::from_secs(60);

/// A custodian of the test's list, by its device id.
pub struct Custodian {
    pub device_id: String,
}

/// The wall clock (ms), a custodian's clock in these tests.
pub fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

impl Custodian {
    pub fn new(device_id: &str) -> Custodian {
        Custodian {
            device_id: device_id.into(),
        }
    }

    /// The unlock hints of a relay message ([`Custodian::hints`]).
    pub fn unlock_hints(message: &Value, log: &TestLog, now: u64) -> Vec<UnlockHint> {
        Self::hints(message, log, now)
    }

    /// The hints of the kind `P` in a relay message (`push_hint`) the host
    /// sent, each verified as a custodian's app does at `now`; none for any
    /// other message (another kind's hints are refused by its verifier).
    fn hints<P: Episode>(message: &Value, log: &TestLog, now: u64) -> Vec<EpisodeHint<P>> {
        if message["type"] != "relay" || message["op"] != "push_hint" {
            return Vec::new();
        }
        message["hints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| {
                let object = SignedObject::parse(h.to_string().as_bytes()).ok()?;
                EpisodeHint::verify(&object, &log.log, now, Verifier::Client).ok()
            })
            .collect()
    }

    /// Whether `hint` is an open one for this custodian.
    pub fn is_mine(&self, hint: &UnlockHint) -> bool {
        matches!(hint.state(), UnlockHintState::Open { device_id, .. } if *device_id == self.device_id)
    }

    /// Its own hint opened with its `enc_key`: the request's hash.
    pub fn open(&self, hint: &UnlockHint, log: &TestLog) -> UnlockPlain {
        hint.open(&log.keys, &enc(&self.device_id), &self.device_id)
            .unwrap_or_else(|e| panic!("{} can't open its hint: {e:?}", self.device_id))
    }

    /// Its answer to the request `pending` handed out, holding `copy` (its
    /// slot at the Station, if any), at `log`'s head and its clock `now`:
    /// the grant when every check passes, else the refusal (`no_custody`
    /// with no copy, `storage_kid_not_current` naming the copy it holds,
    /// ...).
    pub fn answer(
        &self,
        pending: &UnlockPending,
        copy: Option<&[u8]>,
        log: &TestLog,
        now: u64,
    ) -> AnswerBody {
        self.answer_request(&pending.request, &pending.signature, copy, log, now)
    }

    /// [`Custodian::answer`] for the request's statement and unlock-auth
    /// signature as they came (the Astation link's `unlockRequest`).
    pub fn answer_request(
        &self,
        statement: &[u8],
        signature: &[u8],
        copy: Option<&[u8]>,
        log: &TestLog,
        now: u64,
    ) -> AnswerBody {
        let device = self.device_id.as_str();
        let opened = copy.map(|bytes| {
            read_copy(bytes, &log.log, device, None, now, &log.keys, &enc(device))
                .unwrap_or_else(|refusal| panic!("{device} can't read its copy: {refusal:?}"))
        });
        let checked = match check_request(
            &log.log,
            device,
            opened.as_ref().map(|o| &o.body),
            statement,
            signature,
            now,
            Mode::Prompt,
        ) {
            Ok(checked) => checked,
            Err(refusal) => return AnswerBody::Denied(Denied::of(&refusal)),
        };
        let opened = opened.expect("a request that checked holds a copy");
        self.grant(
            &checked,
            &opened.storage_key,
            &[Confirmation::Fresh],
            log,
            now,
        )
    }

    /// Its answer with no person, as an app that is open gives it
    /// (designs/credentials.md "Unlock", "Automatic unlock"): the grant when
    /// the core releases the request, the Station saying that the host has
    /// no lock statement, comes from the network of its last unlock and is
    /// the only one that claims to be it; else the condition that failed.
    pub fn answer_alone(
        &self,
        pending: &UnlockPending,
        copy: &[u8],
        log: &TestLog,
        now: u64,
    ) -> Result<AnswerBody, AskPerson> {
        let device = self.device_id.as_str();
        let opened = read_copy(copy, &log.log, device, None, now, &log.keys, &enc(device))
            .unwrap_or_else(|refusal| panic!("{device} can't read its copy: {refusal:?}"));
        let evidence = AutoEvidence {
            own_channel: true,
            lock: StationLock::HasNone,
            highest_seen: 0,
            same_network: true,
            only_link: true,
        };
        let verdict = check_request_auto(
            &log.log,
            device,
            Some(&opened.body),
            &pending.request,
            &pending.signature,
            now,
            &pending.ask,
            &evidence,
        );
        match verdict.unwrap_or_else(|refusal| panic!("{device} refuses the request: {refusal:?}"))
        {
            AutoUnlock::Release(checked) => {
                Ok(self.grant(&checked, &opened.storage_key, &[], log, now))
            }
            AutoUnlock::AskPerson(why) => Err(why),
        }
    }

    /// The grant of `key` for `checked`, signed under what the owner
    /// `confirmed`; or the refusal its last checks give.
    fn grant(
        &self,
        checked: &CheckedRequest,
        key: &[u8; 32],
        confirmed: &[Confirmation],
        log: &TestLog,
        now: u64,
    ) -> AnswerBody {
        let device = self.device_id.as_str();
        let request = match UnlockGrantRequest::new(&log.log, checked, key, now) {
            Ok(request) => request,
            Err(refusal) => return AnswerBody::Denied(Denied::of(&refusal)),
        };
        let after = || (&log.log, now);
        let grant = sign_unlock_grant(&log.keys, &auth(device), &request, confirmed, after)
            .unwrap_or_else(|refusal| panic!("{device} can't sign its grant: {refusal}"));
        AnswerBody::Grant(grant)
    }

    /// The owner's denial on this custodian ("Deny", or "Deny and revoke"
    /// with `revoked`).
    pub fn deny(revoked: bool) -> AnswerBody {
        let denied = Denied::new(DeniedCode::OwnerDenied, "the owner denied it").unwrap();
        AnswerBody::Denied(if revoked {
            denied.with_revoked(true)
        } else {
            denied
        })
    }

    /// An automatic refusal with `code`.
    pub fn refuse(code: DeniedCode) -> AnswerBody {
        AnswerBody::Denied(Denied::new(code, "refused by the custodian's checks").unwrap())
    }
}

// ── The unlock's binary tests' rig (custody_unlock_binary, r9_push_binary) ──

/// The host's unlock-auth seed (tests/support/custody.rs's: its copies
/// name its public half).
pub fn unlock_seed() -> [u8; 32] {
    secret(&format!("{HOST} unlock auth"))
}

/// A custody host after its first rotation (a copy for the Mac and each of
/// `managers` at the Station), its cred agent then locked; the files `atem
/// cred unlock` reads written (the home Astation recorded, the unlock-auth
/// key on disk). With `link`, the paired Astation pins the Mac's key: it is
/// a custodian, so the command asks it on its link too. A lock statement (the
/// Mac's, counter 1) switched the host's automatic unlock off: it asks for
/// none by itself.
pub fn locked_host(managers: Vec<&'static str>, link: bool) -> Rig {
    let mut rig = Rig::start(Setup {
        managers,
        ..Setup::custody(Via::Astation)
    });
    rig.prove(&[]);
    rig.heads();
    rig.until_complete(1);
    let cred = rig.sandbox.config().join("cred");
    let off = rig.log.host_lock(MAC, HOST, 1, (false, false));
    private(
        &cred.join("host_lock.json"),
        &json!({"lock": off.to_json(), "applied_at": wall_ms()}).to_string(),
    );
    rig.stop_agent();
    let path = cred.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["home_astation"] = json!(ASTATION);
    if link {
        let mac = atem_client::KeyProvider::public_key(&rig.log.keys, &auth(MAC)).unwrap();
        state["astations"][ASTATION]["astation_sign_pub"] = json!(STANDARD.encode(mac.as_bytes()));
    }
    std::fs::write(&path, state.to_string()).unwrap();
    std::fs::write(
        cred.join("unlock_auth_key"),
        json!({"version": 1, "unlock_auth": STANDARD.encode(unlock_seed())}).to_string(),
    )
    .unwrap();
    for file in ["state.json", "unlock_auth_key"] {
        std::fs::set_permissions(
            cred.join(file),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
    }
    rig.start_agent();
    rig
}

/// [`locked_host`], its automatic unlock allowed (no lock statement), as it
/// starts: the runtime just did.
pub fn host_that_asks(managers: Vec<&'static str>) -> Rig {
    let mut rig = locked_host(managers, false);
    rig.stop_runtime();
    std::fs::remove_file(rig.sandbox.config().join("cred/host_lock.json")).unwrap();
    rig.start_runtime();
    rig
}

/// `atem cred unlock` running, as the owner runs it.
pub struct Cli {
    child: Child,
}

impl Cli {
    pub fn start(rig: &Rig) -> Cli {
        let child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .args(["cred", "unlock"])
            .env_clear()
            .envs(rig.sandbox.env())
            .current_dir(&rig.sandbox.home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Cli { child }
    }

    /// Waits for its end, the Station served meanwhile: its success and
    /// what it printed.
    #[track_caller]
    pub fn end(mut self, rig: &Rig) -> (bool, String) {
        let mut status = None;
        rig.serve_until("atem cred unlock's end", |_| {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        let mut out = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        (status.unwrap().success(), out)
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the host sent on its link besides channel frames, as the
/// custodians and the paired Astation see it: the `unlock_requested` and
/// the `cred_requested` hints (each verified as an app does) and the link's
/// `unlockRequest`s.
#[derive(Default)]
pub struct Link {
    pub hints: Vec<UnlockHint>,
    pub cred_requests: Vec<CredRequestHint>,
    pub requests: Vec<Value>,
}

impl Link {
    /// Reads what came for up to `wait`.
    pub fn pump(&mut self, router: &mut Router, rig: &Rig, wait: Duration) {
        let deadline = Instant::now() + wait;
        while let Some(message) =
            router.other_within(deadline.saturating_duration_since(Instant::now()))
        {
            if message["type"] == "unlockRequest" {
                self.requests.push(message["data"].clone());
            }
            self.hints
                .extend(Custodian::unlock_hints(&message, &rig.log, wall_ms()));
            self.cred_requests
                .extend(Custodian::hints(&message, &rig.log, wall_ms()));
        }
    }

    /// Waits until `found` gives something, reading the link meanwhile.
    #[track_caller]
    pub fn until<T>(
        &mut self,
        router: &mut Router,
        rig: &Rig,
        what: &str,
        mut found: impl FnMut(&Link) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(t) = found(self) {
                return t;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            rig.station().serve(rig.link);
            self.pump(router, rig, Duration::from_millis(100));
        }
    }

    /// The open hint for `device` of an unlock not `skip`ped.
    #[track_caller]
    pub fn open_for(
        &mut self,
        router: &mut Router,
        rig: &Rig,
        device: &str,
        skip: &[&str],
    ) -> UnlockHint {
        let custodian = Custodian::new(device);
        self.until(router, rig, &format!("{device}'s hint"), |link| {
            link.hints
                .iter()
                .find(|h| custodian.is_mine(h) && !skip.contains(&h.key().id.as_str()))
                .cloned()
        })
    }

    /// The resolved hint of `unlock_id`: its reason.
    #[track_caller]
    pub fn resolved(&mut self, router: &mut Router, rig: &Rig, unlock_id: &str) -> UnlockReason {
        self.until(router, rig, &format!("{unlock_id} resolved"), |link| {
            link.hints.iter().find_map(|h| match h.state() {
                UnlockHintState::Resolved { reason, .. } if h.key().id == unlock_id => {
                    Some(*reason)
                }
                _ => None,
            })
        })
    }

    /// The devices open hints of `unlock_id` went to.
    pub fn recipients(&self, unlock_id: &str) -> Vec<String> {
        let mut devices: Vec<String> = self
            .hints
            .iter()
            .filter(|h| h.key().id == unlock_id)
            .filter_map(|h| match h.state() {
                UnlockHintState::Open { device_id, .. } => Some(device_id.clone()),
                UnlockHintState::Resolved { .. } => None,
            })
            .collect();
        devices.sort();
        devices.dedup();
        devices
    }
}

/// A custodian's channel to the host: its handle and attachment, and the
/// host's lock state as it last heard it.
pub struct Channel {
    pub handle: String,
    pub attached: Attached,
    pub custodian: Custodian,
    pub cred: Option<CredState>,
}

impl Channel {
    /// Opens `device`'s channel (one `init` a second per link: §R9.7a's
    /// limit, so a second channel right after another waits its turn).
    #[track_caller]
    pub fn open(router: &mut Router, rig: &Rig, device: &str) -> Channel {
        let mut tries = 0;
        loop {
            let handle = format!("ch-{device}-{}", uuid::Uuid::new_v4());
            match router.connect_via(
                &handle,
                "direct",
                &rig.log,
                HOST,
                &Identity::native(device, auth(device)),
            ) {
                Ok(attached) => {
                    return Channel {
                        cred: attached.welcome().cred.clone(),
                        handle,
                        attached,
                        custodian: Custodian::new(device),
                    };
                }
                Err((code, _)) if code == "busy" && tries < 5 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(1_100));
                }
                Err(e) => panic!("{device}'s channel: {e:?}"),
            }
        }
    }

    /// What the host said next on the channel, its lock state kept.
    fn events(&mut self, router: &mut Router) -> Vec<CEvent> {
        let events = router
            .events(&self.handle, &mut self.attached)
            .expect("the channel stays open");
        for event in &events {
            if let CEvent::CredChanged(cred) = event {
                self.cred = Some((**cred).clone());
            }
        }
        events
    }

    /// The host's next answer on the channel: a session message's `data`
    /// (`unlock_pending`, `unlock_result`) or an error's `{op, code}`.
    pub fn reply(&mut self, router: &mut Router, frame: &[u8]) -> Value {
        router.frame(&self.handle, frame);
        loop {
            let answer = self.events(router).into_iter().find_map(|e| match e {
                CEvent::Family(f) if f.family == "session" => f.data,
                CEvent::Error(e) => Some(json!({"op": "error", "code": e.code})),
                _ => None,
            });
            if let Some(answer) = answer {
                return answer;
            }
        }
    }

    /// The host's lock state once `want` holds of it.
    #[track_caller]
    pub fn cred_when(
        &mut self,
        router: &mut Router,
        want: impl Fn(&CredState) -> bool,
    ) -> CredState {
        loop {
            if let Some(cred) = self.cred.as_ref().filter(|cred| want(cred)) {
                return cred.clone();
            }
            self.events(router);
        }
    }

    /// `unlock_begin`: the unlock's request, or the error's code.
    pub fn unlock_begin(&mut self, router: &mut Router) -> Result<UnlockPending, String> {
        let (_, frame) = self.attached.send_unlock_begin(client_ms()).unwrap();
        let reply = self.reply(router, &frame);
        UnlockPending::from_data(&reply)
            .map_err(|_| reply["code"].as_str().unwrap_or_default().to_string())
    }

    /// `host_lock` with `lock`: the counter of the newest statement the host
    /// applied.
    pub fn host_lock(&mut self, router: &mut Router, lock: &SignedStatement) -> u64 {
        let (_, frame) = self.attached.send_host_lock(lock, client_ms()).unwrap();
        let reply = self.reply(router, &frame);
        HostLockResult::from_data(&reply)
            .unwrap_or_else(|e| panic!("{e}: {reply}"))
            .counter
    }

    /// `cred_requests`: the access requests open on the host.
    pub fn cred_requests(&mut self, router: &mut Router) -> Vec<CredRequest> {
        let (_, frame) = self.attached.send_cred_requests(client_ms()).unwrap();
        let reply = self.reply(router, &frame);
        CredRequestsResult::from_data(&reply)
            .unwrap_or_else(|e| panic!("{e}: {reply}"))
            .requests
    }

    /// `cred_answer` to the access request `request_id`: its outcome.
    pub fn cred_answer(
        &mut self,
        router: &mut Router,
        request_id: &str,
        answer: CredAnswer,
    ) -> CredAnswerOutcome {
        let sent = self
            .attached
            .send_cred_answer(request_id, answer, client_ms());
        let reply = self.reply(router, &sent.unwrap().1);
        CredAnswerResult::from_data(&reply)
            .unwrap_or_else(|e| panic!("{e}: {reply}"))
            .outcome
    }

    /// `unlock_get` for the unlock its hint named.
    pub fn get(&mut self, router: &mut Router, rig: &Rig, hint: &UnlockHint) -> Value {
        let plain = self.custodian.open(hint, &rig.log);
        let (_, frame) = self
            .attached
            .send_unlock_get(&hint.key().id, &plain, client_ms())
            .unwrap();
        self.reply(router, &frame)
    }

    /// `unlock_answer` with `body`: the outcome, or the error's code.
    pub fn answer(&mut self, router: &mut Router, unlock_id: &str, body: &AnswerBody) -> String {
        let (_, frame) = self
            .attached
            .send_unlock_answer(unlock_id, body, client_ms())
            .unwrap();
        let reply = self.reply(router, &frame);
        match UnlockResult::from_data(&reply) {
            Ok(result) => result.outcome.as_str().to_string(),
            Err(_) => reply["code"].as_str().unwrap_or_default().to_string(),
        }
    }

    /// Fetches the hinted request and answers it as its checks say, holding
    /// its copy at the Station: the outcome.
    pub fn fetch_and_answer(
        &mut self,
        router: &mut Router,
        rig: &Rig,
        hint: &UnlockHint,
    ) -> String {
        let pending =
            UnlockPending::from_data(&self.get(router, rig, hint)).expect("unlock_pending");
        let copy = rig.station().custody_slot(HOST, &self.custodian.device_id);
        let body = self
            .custodian
            .answer(&pending, copy.as_deref(), &rig.log, wall_ms());
        self.answer(router, &hint.key().id, &body)
    }
}

impl Cli {
    /// Whether it still runs (not exited, nor a zombie).
    pub fn running(cli: &Cli) -> bool {
        // A `&Cli` can't wait: the pid is still ours and not reaped.
        std::path::Path::new(&format!("/proc/{}", cli.child.id())).exists()
            && !std::fs::read_to_string(format!("/proc/{}/stat", cli.child.id()))
                .unwrap_or_default()
                .contains(") Z ")
    }
}

// ------------------------------------ K rotation v2 (`host.keys`)

/// The host as a grant names it, from what its `key_info` said.
fn host_of(info: &KeyInfo) -> HostKeyIdentity {
    HostKeyIdentity {
        account_id: ACCOUNT.into(),
        device_id: info.device_id.clone(),
        device_pub: info.device_pub,
    }
}

/// `signer`'s state of `kid` with `mode`, at its view of the list (`rig.log`).
pub fn state(rig: &Rig, signer: &str, mode: KeyMode, kid: &str) -> SignedStatement {
    let request = key_state_request(&rig.log.log, signer, mode, kid).unwrap();
    match sign_key_statement(&rig.log.keys, &auth(signer), &request).unwrap() {
        KeySigned::State(signed) => signed,
        KeySigned::Grant(_) => unreachable!("a state request"),
    }
}

/// `signer`'s grant of `key` under `kid` to the host `info` describes.
pub fn grant(rig: &Rig, signer: &str, info: &KeyInfo, kid: &str, key: &[u8; 32]) -> KGrantWire {
    let request = key_grant_request(&rig.log.log, signer, &host_of(info), kid, key).unwrap();
    match sign_key_statement(&rig.log.keys, &auth(signer), &request).unwrap() {
        KeySigned::Grant(grant) => grant,
        KeySigned::State(_) => unreachable!("a grant request"),
    }
}

/// The host's answer to the request `id` sent as `frame` on `channel`: its
/// session message's `data`, or an error's `{op, code}` (what else comes
/// first, a `membership_head` after a carriage, skipped).
pub fn answer(router: &mut Router, channel: &mut Channel, frame: &[u8], id: &str) -> Value {
    router.frame(&channel.handle, frame);
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < deadline, "no answer to {id}");
        let events = router
            .events(&channel.handle, &mut channel.attached)
            .expect("the channel stays open");
        for event in events {
            match event {
                CEvent::Family(f) if f.family == "session" => {
                    if let Some(data) = f.data.filter(|d| d["re"] == id) {
                        return data;
                    }
                }
                CEvent::Error(e) if e.re.as_deref() == Some(id) => {
                    return json!({"op": "error", "code": e.code});
                }
                _ => {}
            }
        }
    }
}

/// `key_get` over `channel`: the host's `key_info`.
pub fn key_get(router: &mut Router, channel: &mut Channel) -> KeyInfo {
    let (id, frame) = channel.attached.send_key_get(client_ms()).unwrap();
    let reply = answer(router, channel, &frame, &id);
    KeyInfo::from_data(&reply).unwrap_or_else(|e| panic!("{e}: {reply}"))
}

/// `key_put` over `channel`: the host's `key_put_result`.
pub fn key_put(
    router: &mut Router,
    channel: &mut Channel,
    state: Option<&SignedStatement>,
    grants: &[KGrantWire],
) -> KeyPutResult {
    let (id, frame) = channel
        .attached
        .send_key_put(state, grants, client_ms())
        .unwrap();
    let reply = answer(router, channel, &frame, &id);
    KeyPutResult::from_data(&reply).unwrap_or_else(|e| panic!("{e}: {reply}"))
}
