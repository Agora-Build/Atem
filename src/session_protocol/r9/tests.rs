//! r9 admission end to end in process: the engine with the real device
//! list on a temp profile, the real session host over a `FileJournal`, and
//! clients that are `atem_client::connect` (the shared core) driven over
//! the channel envelope, several at once on one link.
use super::envelope::{self, Event, Transport};
use super::*;
use crate::session_protocol::fake_runtime::FakeRuntime;
use crate::session_protocol::file_journal::FileJournal;
use crate::session_protocol::host::HostConfig;
use crate::session_protocol::membership::r9log::{self, TestLog, secret};
use crate::session_protocol::membership::{HostPin, store};
use atem_client::connect::{AwaitWelcome, Connecting, Connector, Event as CEvent, Identity};
use atem_client::membership::Membership;
use serde_json::json;

pub(super) const HOST: &str = "host-r9";
pub(super) const ACCOUNT: &str = "acct-r9";
pub(super) const SID: &str = "ses-aaaaaaaaaaaa";
pub(super) const SID_B: &str = "ses-bbbbbbbbbbbb";
pub(super) const PGEN: &str = "22222222-2222-4222-8222-222222222222";
pub(super) const PGEN_B: &str = "33333333-3333-4333-8333-333333333333";

/// A client's side of one channel.
pub(super) enum Client {
    Connecting(Connecting),
    Welcoming(AwaitWelcome),
    Attached(Box<atem_client::connect::Attached>, Vec<CEvent>),
    /// Refused (the error code, and the detail) or closed by Atem.
    Refused(String, Option<String>),
    /// Atem's clear error frame before the channel opened.
    Clear(String),
}

/// The runtime's r9 side, one link, and the clients on it.
pub(super) struct Rig {
    /// Keeps the temp profile alive.
    #[allow(dead_code)]
    pub dir: tempfile::TempDir,
    pub pairing: crate::paths::PairingPaths,
    pub journal: std::path::PathBuf,
    pub log: TestLog,
    pub rt: FakeRuntime<FileJournal>,
    pub m: Option<MembershipHost>,
    pub failed: Option<String>,
    pub key: HostKey,
    pub engine: R9Host,
    pub now: Now,
    pub clients: BTreeMap<String, Client>,
    /// Atem's envelopes that weren't a client's frame (closes).
    pub closes: Vec<(String, Option<String>)>,
    /// The link takes nothing (output builds up in the engine).
    pub stalled: bool,
    pub link_gen: u64,
    pub host_id: String,
    /// The runtime's project scopes, whose hashes a test hands to the
    /// session host as the runtime's pass does (none: a rig that needs no
    /// cred agent).
    pub projects: Option<crate::runtime::project_scope::ProjectScopes>,
    /// What Atem sent the relay (§R9.9), in order, not taken yet.
    pub relay: std::collections::VecDeque<Value>,
    /// A local link waits to close (a paired host is relay only): as the
    /// runtime's pass, the engine refuses new channels while it does.
    pub local_closing: bool,
    /// The relay takes nothing (its messages are lost).
    pub relay_down: bool,
    /// The next step each refused client's connection gives
    /// (`ConnectError::Refused`).
    pub next_steps: BTreeMap<String, atem_client::connect::NextStep>,
}

/// The hook's wait the rig's approvals get (Claude's, 600 s).
pub(super) const WAIT_MS: u64 = 600_000;

pub(super) fn now_at(wall: u64, mono: u64) -> Now {
    Now {
        mono,
        host: HostNow {
            wall_ms: wall,
            mono_ms: mono,
            boot_id: "boot-1".into(),
        },
    }
}

impl Rig {
    /// An account (the Mac genesis), this host added at trust generation 1,
    /// a phone (control), a bot (prompt and view on `SID` only, an hour
    /// left), pinned; two sessions.
    pub fn new() -> Rig {
        Self::with(|_| {})
    }

    pub fn with(more: impl FnOnce(&mut TestLog)) -> Rig {
        let sessions = json!([{"session_id": SID, "process_gen": PGEN, "chat": true},
                              {"session_id": SID_B, "process_gen": PGEN_B, "chat": true}]);
        Self::with_sessions(more, sessions)
    }

    /// [`Rig::with`] running `sessions` (`[{session_id, process_gen,
    /// chat}]`) instead of the two.
    pub fn with_sessions(more: impl FnOnce(&mut TestLog), sessions: Value) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let profile = crate::paths::ProfilePaths::in_dir(dir.path());
        let journal = dir.path().join("runtime").join("journal");
        store::private_dir(&journal).unwrap();
        let host_seed = secret("host seed");
        let mut log = TestLog::genesis(ACCOUNT, &secret("astation"));
        log.add_host(HOST, 1, &host_seed);
        log.add_native("dev-phone", &["control", "view"]);
        log.add_service(
            "svc-bot",
            &[HOST],
            Some(&[SID]),
            &["prompt", "view"],
            r9log::host_now().wall_ms + 3_600_000,
        );
        more(&mut log);
        drop(profile);
        Self::build(dir, log, HOST, 1, host_seed, sessions)
    }

    /// A rig whose device list is `log`, pinned for `host_id` at
    /// `host_trust_gen` with `host_seed`, and these sessions. Its clock
    /// starts at the real wall time read after the pin: the pin seeds the
    /// revoked grants' high-water mark from the real wall clock (§R9.6),
    /// and an engine over the journal reads a rig clock below it as a host
    /// clock that went back (browsers refused until the rig catches up).
    pub fn build(
        dir: tempfile::TempDir,
        log: TestLog,
        host_id: &str,
        host_trust_gen: u64,
        host_seed: [u8; 32],
        sessions: Value,
    ) -> Rig {
        Self::build_with(
            dir,
            log,
            host_id,
            host_trust_gen,
            host_seed,
            sessions,
            || now_at(r9log::host_now().wall_ms, 1_000),
        )
    }

    /// [`Rig::build`] with its clock at `now` (a `now` before the pin's
    /// real wall time leaves the seeded high-water mark ahead of the rig:
    /// an engine over the journal would refuse browsers).
    pub fn build_at(
        dir: tempfile::TempDir,
        log: TestLog,
        host_id: &str,
        host_trust_gen: u64,
        host_seed: [u8; 32],
        sessions: Value,
        now: Now,
    ) -> Rig {
        Self::build_with(
            dir,
            log,
            host_id,
            host_trust_gen,
            host_seed,
            sessions,
            move || now,
        )
    }

    /// [`Rig::build`] with its clock from `now`, read once the list is
    /// pinned.
    fn build_with(
        dir: tempfile::TempDir,
        log: TestLog,
        host_id: &str,
        host_trust_gen: u64,
        host_seed: [u8; 32],
        sessions: Value,
        now: impl FnOnce() -> Now,
    ) -> Rig {
        let profile = crate::paths::ProfilePaths::in_dir(dir.path());
        let journal = dir.path().join("runtime").join("journal");
        store::private_dir(&journal).unwrap();
        let pin = HostPin {
            host_id: host_id.into(),
            host_trust_gen,
        };
        // A list that stops at an entry deferred behind a pending
        // `recovery_add` is pinned as a pairing during the account's
        // recovery pins it (#234 item 2): up to the recovery, the rest held.
        let verified = Membership::verify_chain(
            &log.account,
            &log.genesis_hash(),
            &log.entries,
            &r9log::host_now(),
        )
        .unwrap();
        match verified.deferred {
            Some((index, on)) => {
                let held = atem_client::membership::HeldTail {
                    on,
                    entries: log.entries[index..].to_vec(),
                };
                verified
                    .membership
                    .check_held(&held, &r9log::host_now())
                    .unwrap();
                MembershipHost::pin_locked(
                    &profile.pairing,
                    &journal,
                    &pin,
                    &verified.membership,
                    Some(&held),
                    &host_seed,
                    None,
                )
                .unwrap();
            }
            None => {
                MembershipHost::pin(&profile.pairing, &journal, &pin, &log.log, &host_seed).unwrap()
            }
        }
        let now = now();
        let setup = json!({
            "host": {"account_id": log.account, "atem_device_id": host_id,
                     "host_trust_gen": host_trust_gen,
                     "runtime_gen": "11111111-1111-4111-8111-111111111111", "runtime_epoch": 1},
            "sessions": sessions,
            "clients": [],
        });
        let file_journal = FileJournal::open(&journal).unwrap();
        let mut rt = FakeRuntime::from_json_with(setup, HostConfig::default(), file_journal);
        rt.set_now(now.mono);
        let mut fences = HostFences::new(&mut rt.host);
        let opened = MembershipHost::open(&profile.pairing, &journal, 1, &now.host, &mut fences)
            .unwrap()
            .map(|(m, _)| m);
        Rig {
            dir,
            pairing: profile.pairing,
            journal,
            log,
            rt,
            m: opened,
            failed: None,
            key: HostKey::new(&host_seed),
            engine: R9Host::new(Limits::default(), None),
            now,
            clients: BTreeMap::new(),
            closes: Vec::new(),
            stalled: false,
            link_gen: 0,
            host_id: host_id.to_string(),
            projects: None,
            relay: Default::default(),
            relay_down: false,
            local_closing: false,
            next_steps: BTreeMap::new(),
        }
    }

    /// Runs `f` on the engine with this rig's parts, then performs the
    /// effects (r9 attachments' messages back to the engine).
    pub fn run<T>(
        &mut self,
        f: impl FnOnce(&mut R9Host, &mut Parts<'_, FileJournal>) -> (T, Vec<Effect>),
    ) -> T {
        let (out, effects) = self.with_parts(f);
        self.rt.apply(effects);
        self.route();
        self.engine.end_pass();
        self.engine.set_refuse_opens(self.local_closing);
        out
    }

    /// Runs `f` on the engine with this rig's parts (nothing else).
    pub fn with_parts<T>(
        &mut self,
        f: impl FnOnce(&mut R9Host, &mut Parts<'_, FileJournal>) -> T,
    ) -> T {
        let list = match (&mut self.m, &self.failed) {
            (_, Some(why)) => DeviceList::Failed(why),
            (Some(m), None) => DeviceList::Open { m, key: &self.key },
            (None, None) => DeviceList::None,
        };
        let mut parts = Parts {
            host: &mut self.rt.host,
            list,
            now: self.now.clone(),
        };
        f(&mut self.engine, &mut parts)
    }

    /// The session host's messages and closes for r9 attachments.
    pub fn route(&mut self) {
        loop {
            let foreign = std::mem::take(&mut self.rt.foreign);
            if foreign.is_empty() {
                break;
            }
            for effect in foreign {
                match effect {
                    Effect::Send {
                        attachment,
                        message,
                    } => self.engine.deliver(
                        &attachment,
                        &message,
                        // As the runtime's bridge: the session host's own
                        // copy of the launch projects.
                        &HostProjects(&self.rt.host),
                        &self.host_id,
                        self.now.host.mono_ms,
                    ),
                    Effect::Close { attachment } => self
                        .engine
                        .close_attachment(&attachment, self.now.host.mono_ms),
                    // §R9.9, as the runtime's bridge does.
                    Effect::PushApproval { request } => {
                        self.with_parts(|e, p| e.approval_opened(&request, WAIT_MS, p))
                    }
                    Effect::PushResolved {
                        approval_id,
                        reason,
                    } => self.with_parts(|e, p| e.approval_resolved(&approval_id, reason, p)),
                    _ => {}
                }
            }
        }
    }

    /// What Atem sent the relay since the last call (the link takes it
    /// unless `relay_down`).
    pub fn relay_out(&mut self) -> Vec<Value> {
        self.pump();
        std::mem::take(&mut self.relay).into_iter().collect()
    }

    /// The relay acknowledges.
    pub fn relay_in(&mut self, message: &Value) {
        let text = message.to_string();
        self.engine.relay_message(&text);
        self.pump();
    }

    pub fn link_up(&mut self) {
        self.link_gen += 1;
        let link = self.link_gen;
        self.run(|e, p| ((), e.link_up(link, p)));
    }

    pub fn link_down(&mut self) {
        self.run(|e, p| ((), e.link_down(p)));
        self.clients.clear();
    }

    pub fn envelope_in(&mut self, text: &str) {
        let text = text.to_string();
        self.run(|e, p| ((), e.on_envelope(&text, p)));
        self.pump();
    }

    pub fn advance(&mut self, ms: u64) {
        self.now.mono += ms;
        self.now.host.mono_ms += ms;
        self.now.host.wall_ms += ms;
        self.rt.set_now(self.now.mono);
        self.route();
        self.run(|e, p| ((), e.tick(p)));
        self.pump();
    }

    /// Delivers what Atem sent to the clients.
    pub fn pump(&mut self) {
        // As the runtime's pass: channels closed on Atem's side (overflow)
        // leave the session host.
        self.run(|e, p| ((), e.reap(p)));
        let mut relay = Vec::new();
        let down = self.relay_down;
        self.engine.flush_relay(&mut |text| {
            if !down {
                relay.push(serde_json::from_str::<Value>(&text).unwrap());
            }
            true
        });
        self.relay.extend(relay);
        if self.stalled {
            return;
        }
        let mut sent = Vec::new();
        self.engine.flush(&mut |text| {
            sent.push(text);
            true
        });
        for text in sent {
            match envelope::parse(&text).expect("Atem sends valid envelopes") {
                Event::Frame { channel, frame } => self.deliver_to_client(&channel, &frame),
                Event::Close { channel, reason } => {
                    if let Some(Client::Attached(..)) = self.clients.get(&channel) {
                        self.clients.insert(
                            channel.clone(),
                            Client::Refused("closed".into(), reason.clone()),
                        );
                    }
                    self.closes.push((channel, reason));
                }
                Event::Open { .. } => panic!("Atem never opens"),
            }
        }
    }

    fn deliver_to_client(&mut self, handle: &str, frame: &[u8]) {
        let Some(client) = self.clients.remove(handle) else {
            return;
        };
        let mono = self.now.host.mono_ms;
        let next = match client {
            Client::Connecting(c) => {
                if let Ok(Frame::Error { code }) = chwire::parse_frame(frame) {
                    Client::Clear(code)
                } else {
                    let identity = self.identity_of(handle);
                    match c.on_accept(frame, &self.log.log, &self.log.keys, &identity, mono) {
                        Ok((await_welcome, finish)) => {
                            self.clients
                                .insert(handle.to_string(), Client::Welcoming(await_welcome));
                            self.send_frame(handle, &finish);
                            return;
                        }
                        Err(e) => Client::Refused(format!("{e:?}"), None),
                    }
                }
            }
            Client::Welcoming(w) => {
                if let Ok(Frame::Error { code }) = chwire::parse_frame(frame) {
                    Client::Clear(code)
                } else {
                    match w.on_frame(frame, &self.log.log, mono) {
                        Ok(attached) => Client::Attached(Box::new(attached), Vec::new()),
                        Err(atem_client::connect::ConnectError::Refused { error, next }) => {
                            self.next_steps.insert(handle.to_string(), next);
                            Client::Refused(error.code.clone(), error.detail.clone())
                        }
                        Err(e) => Client::Refused(format!("{e:?}"), None),
                    }
                }
            }
            Client::Attached(mut a, mut events) => match a.on_frame(frame, mono) {
                Ok(new) => {
                    events.extend(new);
                    Client::Attached(a, events)
                }
                Err(e) => Client::Refused(format!("{e:?}"), None),
            },
            other => other,
        };
        self.clients.insert(handle.to_string(), next);
    }

    fn identity_of(&self, handle: &str) -> Identity {
        IDS.with(|ids| ids.borrow().get(handle).cloned().expect("an identity"))
    }

    pub fn send_frame_raw(&mut self, handle: &str, frame: &[u8]) {
        self.send_frame(handle, frame);
    }

    pub fn send_frame(&mut self, handle: &str, frame: &[u8]) {
        let text = envelope::frame(handle, frame);
        self.run(|e, p| ((), e.on_envelope(&text, p)));
        self.pump();
    }

    /// Opens `handle` and runs a full handshake for `identity`.
    pub fn connect(&mut self, handle: &str, identity: Identity) {
        self.connect_with(handle, identity, None);
    }

    /// As [`Rig::connect`], with `log` as the client's verified log.
    pub fn connect_with(&mut self, handle: &str, identity: Identity, log: Option<&Membership>) {
        self.connect_full(handle, identity, log, Transport::Relay);
    }

    /// As [`Rig::connect`], opened with `transport`.
    pub fn connect_via(&mut self, handle: &str, identity: Identity, transport: Transport) {
        self.connect_full(handle, identity, None, transport);
    }

    fn connect_full(
        &mut self,
        handle: &str,
        identity: Identity,
        log: Option<&Membership>,
        transport: Transport,
    ) {
        IDS.with(|ids| ids.borrow_mut().insert(handle.to_string(), identity));
        self.envelope_in(&envelope::open(handle, transport));
        let log = log.unwrap_or(&self.log.log).clone();
        let (connecting, init) = Connector::new(&self.host_id)
            .start(&log, self.now.host.mono_ms)
            .unwrap();
        self.clients
            .insert(handle.to_string(), Client::Connecting(connecting));
        self.send_frame(handle, &init);
    }

    pub fn attached(&mut self, handle: &str) -> &mut atem_client::connect::Attached {
        match self.clients.get_mut(handle) {
            Some(Client::Attached(a, _)) => a,
            Some(Client::Refused(c, d)) => panic!("{handle} refused: {c} {d:?}"),
            Some(Client::Clear(c)) => panic!("{handle} got clear {c}"),
            _ => panic!("{handle} not attached"),
        }
    }

    pub fn refused(&self, handle: &str) -> (String, Option<String>) {
        match self.clients.get(handle) {
            Some(Client::Refused(c, d)) => (c.clone(), d.clone()),
            Some(Client::Clear(c)) => (c.clone(), None),
            _ => panic!("{handle} not refused"),
        }
    }

    /// The events `handle` received since the last call.
    pub fn events(&mut self, handle: &str) -> Vec<CEvent> {
        match self.clients.get_mut(handle) {
            Some(Client::Attached(_, events)) => std::mem::take(events),
            _ => Vec::new(),
        }
    }

    /// `handle` sends `message` (a session-family JSON value).
    pub fn send(&mut self, handle: &str, message: &Value) {
        let mono = self.now.host.mono_ms;
        let frame = self.attached(handle).send(message, mono).unwrap();
        self.send_frame(handle, &frame);
    }

    pub fn list(&mut self, handle: &str) -> Vec<String> {
        let mono = self.now.host.mono_ms;
        let (_, frame) = self.attached(handle).list(mono).unwrap();
        self.send_frame(handle, &frame);
        self.events(handle)
            .into_iter()
            .find_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::Sessions { sessions, .. } => {
                        Some(sessions.into_iter().map(|d| d.session_id).collect())
                    }
                    _ => None,
                },
                _ => None,
            })
            .expect("a sessions reply")
    }

    /// The last error `handle` got (`code`, `detail`).
    pub fn last_error(events: &[CEvent]) -> Option<(String, Option<String>)> {
        events.iter().rev().find_map(|e| match e {
            CEvent::Error(e) | CEvent::Fenced(e) => Some((e.code.clone(), e.detail.clone())),
            CEvent::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "error")
                .map(|d| (d["code"].as_str().unwrap_or_default().to_string(), None)),
            _ => None,
        })
    }

    pub fn binding(&mut self, handle: &str, sid: &str) -> Value {
        // The client learns targets from the registry.
        self.list(handle);
        let mono = self.now.host.mono_ms;
        serde_json::to_value(self.attached(handle).binding(sid, mono).unwrap()).unwrap()
    }
}

thread_local! {
    static IDS: std::cell::RefCell<BTreeMap<String, Identity>> = Default::default();
}

pub(super) fn phone() -> Identity {
    Identity::native("dev-phone", r9log::auth("dev-phone"))
}

pub(super) fn bot() -> Identity {
    Identity::service("svc-bot", r9log::auth("svc-bot"))
}

fn welcome(rig: &mut Rig, handle: &str) -> Welcome {
    rig.attached(handle).welcome().clone()
}

// ── Admission ──

/// The r9 attachment `principal` speaks for.
fn attachment_of(rig: &Rig, principal: &str) -> String {
    rig.engine
        .attachments()
        .into_iter()
        .find(|(_, p)| p == principal)
        .map(|(a, _)| a)
        .unwrap()
}

/// The session host's `sees_session`, `scoped`'s rule for one session,
/// with the authority r9 admission gave each attachment: a native sees
/// every session, a service scoped to `SID` only that one, an attachment
/// that isn't there none.
#[test]
fn an_attachment_sees_only_the_sessions_its_scope_covers() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let phone = attachment_of(&rig, "member:dev-phone");
    let bot = attachment_of(&rig, "service:svc-bot");
    for sid in [SID, SID_B] {
        assert!(rig.rt.host.sees_session(&phone, sid), "{sid}");
    }
    assert!(rig.rt.host.sees_session(&bot, SID));
    assert!(!rig.rt.host.sees_session(&bot, SID_B));
    assert!(!rig.rt.host.sees_session("no-such-attachment", SID));
}

/// Every `session_changed` the host makes (an activity, a model, a lease)
/// goes only to the subscribed attachments whose scope covers the session
/// (§4: `seq` counts what this attachment received, so changes to
/// sessions it can't see never create gaps): the bot, scoped to `SID`,
/// spends no `seq` on `SID_B`'s, and gets `SID`'s next change at its
/// snapshot's `seq` + 1; the phone, which sees both, gets each once.
#[test]
fn host_changes_spend_no_seq_of_an_attachment_out_of_scope() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let snapshot = |rig: &mut Rig, handle: &str| -> u64 {
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached(handle).list(mono).unwrap();
        rig.send_frame(handle, &frame);
        rig.events(handle)
            .into_iter()
            .find_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::Sessions { seq, .. } => Some(seq),
                    _ => None,
                },
                _ => None,
            })
            .expect("a sessions reply")
    };
    let changes = |rig: &mut Rig, handle: &str| -> Vec<(String, u64)> {
        rig.pump();
        rig.events(handle)
            .into_iter()
            .filter_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::SessionChanged {
                        seq, descriptor, ..
                    } => Some((descriptor.session_id, seq)),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };
    let phone_seq = snapshot(&mut rig, "ch-phone");
    let bot_seq = snapshot(&mut rig, "ch-bot");
    let wall = rig.now.host.wall_ms;

    // `SID_B`'s activity, then its model: the phone gets each, the bot
    // nothing.
    let fx = rig
        .rt
        .host
        .set_activity(SID_B, r8::Activity::Working, wall)
        .unwrap();
    rig.run(|_, _| ((), fx));
    let fx = rig
        .rt
        .host
        .set_model_state(SID_B, Some("sonnet".into()), false);
    rig.run(|_, _| ((), fx));
    assert_eq!(
        changes(&mut rig, "ch-phone"),
        vec![
            (SID_B.to_string(), phone_seq + 1),
            (SID_B.to_string(), phone_seq + 2)
        ]
    );
    assert_eq!(changes(&mut rig, "ch-bot"), vec![]);

    // `SID`'s: exactly one update each, in each one's own sequence.
    let fx = rig
        .rt
        .host
        .set_activity(SID, r8::Activity::Working, wall)
        .unwrap();
    rig.run(|_, _| ((), fx));
    assert_eq!(
        changes(&mut rig, "ch-phone"),
        vec![(SID.to_string(), phone_seq + 3)]
    );
    assert_eq!(
        changes(&mut rig, "ch-bot"),
        vec![(SID.to_string(), bot_seq + 1)]
    );
    // The phone takes `SID_B`'s lease: a lease change the bot never hears
    // of either.
    let binding = rig.binding("ch-phone", SID_B);
    let phone_seq = snapshot(&mut rig, "ch-phone");
    rig.send(
        "ch-phone",
        &json!({"type": "session", "data": {"v": 1, "op": "acquire",
            "id": uuid::Uuid::new_v4().to_string(), "binding": binding, "takeover": false}}),
    );
    assert_eq!(
        changes(&mut rig, "ch-phone"),
        vec![(SID_B.to_string(), phone_seq + 1)]
    );
    assert_eq!(snapshot(&mut rig, "ch-bot"), bot_seq + 2);
    assert_eq!(changes(&mut rig, "ch-bot"), vec![]);
}

/// A phone (native, P-256), a bot (service, scoped, expiring) and a
/// browser (a phone-issued grant) are each admitted on their own channel
/// of one link, at once, with the welcome §R9.8 names.
#[test]
fn a_phone_a_bot_and_a_browser_are_admitted_on_one_link() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    let w = welcome(&mut rig, "ch-phone");
    assert_eq!(w.principal, "member:dev-phone");
    assert_eq!(w.client_kind, ClientKind::Native);
    assert_eq!(w.permissions, vec![Permission::Control, Permission::View]);
    assert!(w.scope.is_none());
    assert_eq!(w.head, rig.log.log.head());
    assert!(w.pending_recovery.is_empty());
    assert_eq!(w.revision, 9);
    assert!(w.features.iter().any(|f| f == "membership.carry"));
    assert_eq!(w.atem_device_id, HOST);
    assert!(w.authorization_ms_left <= 86_400_000 && w.authorization_ms_left > 86_000_000);
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let w = welcome(&mut rig, "ch-bot");
    assert_eq!(w.principal, "service:svc-bot");
    assert_eq!(w.client_kind, ClientKind::Service);
    let scope = w.scope.clone().unwrap();
    assert_eq!(scope.sessions, Some(vec![SID.to_string()]));
    assert!(
        w.authorization_ms_left <= 3_600_000,
        "{}",
        w.authorization_ms_left
    );
    rig.advance(1000);
    let wall = rig.now.host.wall_ms;
    let grant_id = "aaaaaaaa-1111-4111-8111-000000000001";
    let (grant, key) = rig.log.grant(
        "dev-phone",
        grant_id,
        HOST,
        1,
        Some(SID),
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.connect("ch-browser", Identity::browser(grant, key).unwrap());
    let w = welcome(&mut rig, "ch-browser");
    assert_eq!(w.principal, format!("browser:{grant_id}"));
    assert_eq!(w.client_kind, ClientKind::Browser);
    assert_eq!(w.permissions, vec![Permission::View]);
    assert!(w.authorization_ms_left <= 600_000);
    // Three channels, three attachments, distinct channel ids.
    assert_eq!(rig.engine.status().attachments, 3);
    assert_eq!(rig.rt.host.welcomed_attachments(), 3);
    let ids: HashSet<String> = ["ch-phone", "ch-bot", "ch-browser"]
        .iter()
        .map(|h| rig.attached(h).channel_id().to_string())
        .collect();
    assert_eq!(ids.len(), 3);
    // Each sees what its scope covers.
    assert_eq!(
        rig.list("ch-phone"),
        vec![SID.to_string(), SID_B.to_string()]
    );
    assert_eq!(rig.list("ch-bot"), vec![SID.to_string()]);
    assert_eq!(rig.list("ch-browser"), vec![SID.to_string()]);
}

/// Every welcome names the host's device-list verifier (R9.2 "How a
/// verifier reports itself", R9.8; Atem's proposal, for Astation's
/// agreement): its
/// version and the actions it knows, the shared core's own, for a native
/// member, a service and a browser alike. It is no feature: the features
/// are what they were.
#[test]
fn welcome_names_the_verifier_inventory() {
    use atem_client::membership::{VERIFIER_VERSION, VerifierInventory, known_actions};
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    rig.advance(1000);
    let wall = rig.now.host.wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-1111-4111-8111-000000000002",
        HOST,
        1,
        Some(SID),
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.connect("ch-browser", Identity::browser(grant, key).unwrap());
    for handle in ["ch-phone", "ch-bot", "ch-browser"] {
        let w = welcome(&mut rig, handle);
        let verifier = w
            .verifier()
            .unwrap_or_else(|| panic!("{handle}: no verifier"));
        assert_eq!(verifier, &VerifierInventory::ours(), "{handle}");
        assert_eq!(verifier.version(), VERIFIER_VERSION);
        assert_eq!(verifier.version(), 2);
        assert_eq!(verifier.actions(), known_actions());
        assert!(
            !w.features.iter().any(|f| f.contains("verifier")),
            "{handle}"
        );
        assert_eq!(w.to_json()["data"]["verifier"], verifier.to_json());
    }
}

/// A native member's welcome names the host as a person calls it, any
/// script, once the runtime set it (designs/atem-identity.md; Atem's
/// proposal, for Astation's agreement): none before, the new one in the
/// welcomes after a change, a channel already welcomed keeping what it was
/// told. Only to native members: by default the name is the machine's full
/// hostname, so a scoped service or a browser grant gets none. It is no
/// feature.
#[test]
fn welcome_names_the_display_name_to_native_members() {
    use atem_client::identity::DisplayName;
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    let w = welcome(&mut rig, "ch-phone");
    assert_eq!(w.display_name, None);
    assert!(w.to_json()["data"].get("display_name").is_none());
    rig.engine
        .set_display_name(Some(DisplayName::new("私のパソコン 👨\u{200d}💻").unwrap()));
    rig.advance(1000);
    rig.connect("ch-phone-2", phone());
    let w = welcome(&mut rig, "ch-phone-2");
    assert_eq!(
        w.display_name.as_ref().map(DisplayName::as_str),
        Some("私のパソコン 👨\u{200d}💻")
    );
    assert_eq!(
        w.to_json()["data"]["display_name"],
        "私のパソコン 👨\u{200d}💻"
    );
    assert!(!w.features.iter().any(|f| f.contains("display")));
    assert_eq!(
        welcome(&mut rig, "ch-phone").display_name,
        None,
        "told before"
    );
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    assert_eq!(welcome(&mut rig, "ch-bot").display_name, None, "a service");
    let wall = rig.now.host.wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-1111-4111-8111-000000000003",
        HOST,
        1,
        Some(SID),
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.advance(1000);
    rig.connect("ch-browser", Identity::browser(grant, key).unwrap());
    assert_eq!(
        welcome(&mut rig, "ch-browser").display_name,
        None,
        "a browser grant"
    );
}

/// Step 3 teaches the host the new device-list entries (project grants,
/// host-sender revocation, host encryption keys) and advertises nothing: a
/// welcome after the host carried them lists the features it listed before,
/// none of `host.delegated`, `host.alerts` or `host.senders`, and nobody is
/// fenced (a host principal has no attachments; the host-work effects come
/// in step 4, design II.3.1 "Crash safety").
#[test]
fn welcome_features_unchanged() {
    const NEVER: [&str; 3] = ["host.delegated", "host.alerts", "host.senders"];
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let before = welcome(&mut rig, "ch-phone").features;
    // This host's session features (r8's nine, then session.model) come
    // first, in order, then r9's.
    let r8 = crate::session_protocol::revision::FEATURES;
    assert_eq!(&before[..r8.len()], r8);
    assert!(before.iter().any(|f| f == "membership.carry"));
    for feature in NEVER {
        assert!(!before.iter().any(|f| f == feature), "{feature}");
    }
    assert_eq!(welcome(&mut rig, "ch-bot").features, before);
    // The Mac connects with the new entries in its hello.
    let host_head = rig.log.log.head();
    let signed_at = r9log::host_now().wall_ms;
    let genesis = rig.log.genesis_hash();
    for action in r9log::delegated_actions(
        ACCOUNT,
        &genesis,
        HOST,
        1,
        &secret("host seed"),
        "host-other",
        signed_at,
    ) {
        rig.log.append(r9log::MAC, action);
    }
    let client_log = rig.log.log.clone();
    assert_eq!(client_log.head().seq, host_head.seq + 7);
    rig.advance(1000);
    rig.connect_with(
        "ch-mac",
        Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
        Some(&client_log),
    );
    let after = welcome(&mut rig, "ch-mac");
    assert_eq!(after.head, client_log.head());
    assert_eq!(rig.m.as_ref().unwrap().head(), client_log.head());
    assert_eq!(after.features, before);
    for feature in NEVER {
        assert!(!after.features.iter().any(|f| f == feature), "{feature}");
    }
    // Nobody was fenced: the phone and the bot are attached as before.
    assert_eq!(rig.engine.status().attachments, 3);
    assert_eq!(rig.rt.host.welcomed_attachments(), 3);
    assert_eq!(welcome(&mut rig, "ch-phone").features, before);
    assert_eq!(
        rig.list("ch-phone"),
        vec![SID.to_string(), SID_B.to_string()]
    );
    assert_eq!(rig.list("ch-bot"), vec![SID.to_string()]);
}

/// The host policy (session-v1 §R9.8a) is removed: no welcome lists
/// `host.policy`, and a native manager's `host_policy_get` or
/// `host_policy_set` is an op this host doesn't know (`invalid_request`,
/// as any unknown op), with no effect.
#[test]
fn the_removed_host_policy_ops_are_unknown() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect(
        "ch-mac",
        Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
    );
    let features = welcome(&mut rig, "ch-mac").features;
    assert!(!features.iter().any(|f| f == "host.policy"), "{features:?}");
    let get = json!({"type": "session", "data": {"v": 1, "op": "host_policy_get",
        "id": "aaaaaaaa-0000-4000-8000-0000000000b1"}});
    let set = json!({"type": "session", "data": {"v": 1, "op": "host_policy_set",
        "id": "aaaaaaaa-0000-4000-8000-0000000000b2",
        "request_id": "aaaaaaaa-0000-4000-8000-0000000000b3",
        "relay_only": true, "expected_revision": 0}});
    for request in [get, set] {
        let mono = rig.now.host.mono_ms;
        let frame = rig
            .attached("ch-mac")
            .seal_unchecked(&request, mono)
            .unwrap();
        rig.send_frame("ch-mac", &frame);
        let codes: Vec<String> = rig
            .events("ch-mac")
            .into_iter()
            .filter_map(|e| match e {
                CEvent::Error(e) => Some(e.code),
                _ => None,
            })
            .collect();
        assert_eq!(codes, ["invalid_request"], "{request}");
    }
    assert!(!rig.pairing.dir().join("host_policy.json").exists());
}

/// While the local link waits to close (a paired host is relay only), new
/// channels are refused with `close{closed}`; once it no longer waits,
/// they are admitted again.
#[test]
fn new_channels_are_refused_while_the_local_link_closes() {
    let mac = || Identity::native(r9log::MAC, r9log::auth(r9log::MAC));
    let mut rig = Rig::new();
    rig.link_up();
    rig.local_closing = true;
    rig.advance(1000);
    rig.connect("ch-new", mac());
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "ch-new" && r.as_deref() == Some("closed")),
        "{:?}",
        rig.closes
    );
    rig.local_closing = false;
    rig.advance(1000);
    rig.connect("ch-new-2", mac());
    rig.attached("ch-new-2");
}

/// Out of scope and nonexistent are both `unknown_session`; an op outside
/// the ops is `forbidden`.
#[test]
fn scope_and_ops_are_checked_on_every_request() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-bot", bot());
    let b = rig.binding("ch-bot", SID);
    let mut other = b.clone();
    other["target"]["session_id"] = json!(SID_B);
    let mut missing = b.clone();
    missing["target"]["session_id"] = json!("ses-zzzzzzzzzzzz");
    for binding in [other, missing] {
        rig.send(
            "ch-bot",
            &json!({"type": "agentChat", "data": {"v": 1, "op": "open",
                "conversationId": "cccccccc-0000-4000-8000-000000000001",
                "agentId": binding["target"]["session_id"], "binding": binding}}),
        );
        let events = rig.events("ch-bot");
        assert_eq!(
            Rig::last_error(&events).map(|e| e.0),
            Some("unknown_session".into()),
            "{events:?}"
        );
    }
    // Terminal input is outside the bot's ops (prompt, view).
    rig.send(
        "ch-bot",
        &json!({"type": "terminal", "data": {"v": 1, "op": "input", "terminal_id": SID,
            "generation": PGEN, "stream_id": "dddddddd-0000-4000-8000-000000000001",
            "sequence": 0, "bytes": "eA==", "binding": b}}),
    );
    let events = rig.events("ch-bot");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("forbidden".into())
    );
    // A second hello inside the channel is not a request.
    rig.send(
        "ch-bot",
        &json!({"type": "session", "data": {"v": 1, "op": "hello",
            "id": "aaaaaaaa-0000-4000-8000-000000000009", "revision": 8}}),
    );
    let events = rig.events("ch-bot");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("invalid_request".into())
    );
    // In scope, it may prompt with a Send acquire.
    let b = rig.binding("ch-bot", SID);
    rig.send(
        "ch-bot",
        &json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": "aaaaaaaa-0000-4000-8000-000000000010", "binding": b,
            "kind": "prompt", "request_id": "bbbbbbbb-0000-4000-8000-000000000010",
            "acquire": true, "payload": {"text": "status?"}}}),
    );
    let events = rig.events("ch-bot");
    assert!(
        events.iter().any(|e| matches!(e, CEvent::Session(m) if matches!(&m.op, R8Op::Receipt(r) if r.lease.is_some()))),
        "{events:?}"
    );
}

/// Each principal kind is refused when expired, out of scope, or with a
/// tampered proof; a non-member and a revoked grant are refused too.
#[test]
fn expired_out_of_scope_and_tampered_principals_are_refused() {
    let wall = r9log::host_now().wall_ms;
    let mut rig = Rig::with(|log| {
        log.add_service("svc-old", &[HOST], None, &["view"], wall + 1_000);
        log.add_service(
            "svc-elsewhere",
            &["host-other"],
            None,
            &["view"],
            wall + 3_600_000,
        );
    });
    rig.link_up();
    rig.advance(2_000);
    rig.connect("c1", Identity::service("svc-old", r9log::auth("svc-old")));
    assert_eq!(
        rig.refused("c1"),
        ("unauthorized".into(), Some("expired".into()))
    );
    rig.advance(1_000);
    rig.connect(
        "c2",
        Identity::service("svc-elsewhere", r9log::auth("svc-elsewhere")),
    );
    assert_eq!(
        rig.refused("c2"),
        ("unauthorized".into(), Some("out of scope".into()))
    );
    rig.advance(1_000);
    // A native proof signed with another key.
    rig.connect("c3", Identity::native("dev-phone", r9log::auth("svc-bot")));
    assert_eq!(rig.refused("c3").0, "handshake_failed");
    rig.advance(1_000);
    // A device that isn't a member.
    rig.log
        .keys
        .insert_p256(r9log::auth("dev-evil"), &secret("dev-evil"))
        .unwrap();
    rig.connect("c4", Identity::native("dev-evil", r9log::auth("dev-evil")));
    assert_eq!(
        rig.refused("c4"),
        ("unauthorized".into(), Some("not a member".into()))
    );
    rig.advance(1_000);
    // A grant that expired, and one whose body was changed after signing.
    let now = rig.now.host.wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-1111-4111-8111-000000000002",
        HOST,
        1,
        None,
        &["view"],
        now - 3_000_000,
        now - 1,
    );
    rig.connect("c5", Identity::browser(grant, key).unwrap());
    assert_eq!(
        rig.refused("c5"),
        ("unauthorized".into(), Some("expired".into()))
    );
    rig.advance(1_000);
    let now = rig.now.host.wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-1111-4111-8111-000000000003",
        HOST,
        1,
        None,
        &["view"],
        now,
        now + 600_000,
    );
    let mut tampered = grant.to_json();
    tampered["body"]["ops"] = json!(["prompt", "view"]);
    let tampered = atem_client::SignedObject::parse(tampered.to_string().as_bytes()).unwrap();
    rig.connect("c6", Identity::browser(tampered, key).unwrap());
    let (code, detail) = rig.refused("c6");
    assert!(
        code == "handshake_failed" || detail.as_deref() == Some("invalid grant"),
        "{code} {detail:?}"
    );
    // Nothing was admitted.
    assert_eq!(rig.rt.host.welcomed_attachments(), 0);
}

/// A removal carried on an open channel fences the removed bot's live
/// attachment at once (its error, then its channel closes); the carrier
/// gets `membership_head`; other channels stay.
#[test]
fn a_carried_removal_fences_a_live_attachment() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    rig.advance(1000);
    rig.connect(
        "ch-mac",
        Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
    );
    let removal = rig.log.remove("svc-bot");
    let mono = rig.now.host.mono_ms;
    let entry = atem_client::SignedObject::parse(removal.to_string().as_bytes()).unwrap();
    let (_, frame) = rig
        .attached("ch-phone")
        .send_membership(&[entry], mono)
        .unwrap();
    rig.send_frame("ch-phone", &frame);
    let events = rig.events("ch-phone");
    assert!(
        events.iter().any(|e| matches!(e, CEvent::MembershipHead { re: Some(_), head, .. } if *head == rig.log.log.head())),
        "{events:?}"
    );
    assert_eq!(
        rig.refused("ch-bot"),
        ("closed".into(), Some("closed".into()))
    );
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "ch-bot" && r.as_deref() == Some("closed"))
    );
    // The Mac heard the head move.
    let events = rig.events("ch-mac");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::MembershipHead { re: None, .. })),
        "{events:?}"
    );
    assert_eq!(rig.engine.status().attachments, 2);
    assert_eq!(rig.rt.host.control_gen("service:svc-bot"), 2);
    // The bot can't come back.
    rig.advance(1000);
    rig.connect("ch-bot-2", bot());
    assert_eq!(
        rig.refused("ch-bot-2"),
        ("unauthorized".into(), Some("removed".into()))
    );
}

/// The removal arrives in a new client's hello instead (carry before
/// admission): the bot's live channel is fenced before the carrier is
/// judged.
#[test]
fn a_removal_carried_in_a_hello_fences_before_admission() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-bot", bot());
    let host_log = rig.log.log.clone();
    rig.log.remove("svc-bot");
    rig.advance(1000);
    let client_log = rig.log.log.clone();
    rig.connect_with("ch-phone", phone(), Some(&client_log));
    let w = welcome(&mut rig, "ch-phone");
    assert_eq!(w.head, client_log.head());
    assert_ne!(host_log.head(), client_log.head());
    let events = rig.events("ch-bot");
    let _ = events;
    assert_eq!(rig.refused("ch-bot").0, "closed");
    assert_eq!(rig.m.as_ref().unwrap().head(), client_log.head());
}

// ── Refused device lists ──

/// No device list: `stale_target` (nothing of this host is pinned); a list
/// that failed to open: `busy`; both clear, before any key work.
#[test]
fn no_list_or_a_failed_one_refuses_r9() {
    let mut rig = Rig::new();
    rig.link_up();
    let m = rig.m.take();
    rig.connect("c1", phone());
    assert_eq!(rig.refused("c1").0, "stale_target");
    rig.m = m;
    rig.failed = Some("membership.json is damaged".into());
    rig.advance(1000);
    rig.connect("c2", phone());
    assert_eq!(rig.refused("c2").0, "busy");
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "c2" && r.as_deref() == Some("busy"))
    );
}

/// A held host refuses everyone but a managing device at its head
/// (`busy` "device list not reconciled"); a frozen one refuses at `init`
/// (`account_frozen`, clear).
#[test]
fn held_and_frozen_lists_refuse_r9() {
    let mut rig = Rig::new();
    // A recorded fault: the next start is held.
    std::fs::write(
        &rig.pairing.fault,
        br#"{"v":1,"runtime_epoch":1,"file":"membership.json","at":1}"#,
    )
    .unwrap();
    let mut fences = HostFences::new(&mut rig.rt.host);
    let (m, _) = MembershipHost::open(&rig.pairing, &rig.journal, 2, &rig.now.host, &mut fences)
        .unwrap()
        .unwrap();
    assert!(m.held().is_some());
    rig.m = Some(m);
    rig.link_up();
    rig.connect("c1", phone());
    assert_eq!(
        rig.refused("c1"),
        ("busy".into(), Some("device list not reconciled".into()))
    );
    // The Mac (a manager at the host's head) reconciles.
    rig.advance(1000);
    rig.connect("c2", Identity::native(r9log::MAC, r9log::auth(r9log::MAC)));
    rig.attached("c2");
    assert!(rig.m.as_ref().unwrap().held().is_none());
    // A conflicting entry by a current manager freezes the host.
    let conflict = rig.log.conflicting_add("dev-x");
    rig.advance(1000);
    let mono = rig.now.host.mono_ms;
    let entry = atem_client::SignedObject::parse(conflict.to_string().as_bytes()).unwrap();
    let (_, frame) = rig.attached("c2").send_membership(&[entry], mono).unwrap();
    rig.send_frame("c2", &frame);
    assert!(rig.m.as_ref().unwrap().is_frozen());
    rig.advance(1000);
    rig.connect("c3", phone());
    assert_eq!(rig.refused("c3").0, "account_frozen");
}

/// A held host and a `finish` naming a manager at the host's head whose
/// `sig_c` is forged (another key): `handshake_failed`, and the host stays
/// held with `membership.fault` on disk (reconciliation only after the
/// proof is verified, §R9.3 "Held", §R9.7 step 6). The real manager then
/// reconciles.
#[test]
fn a_forged_finish_never_lifts_a_hold() {
    let mut rig = Rig::new();
    std::fs::write(
        &rig.pairing.fault,
        br#"{"v":1,"runtime_epoch":1,"file":"membership.json","at":1}"#,
    )
    .unwrap();
    let mut fences = HostFences::new(&mut rig.rt.host);
    let (m, _) = MembershipHost::open(&rig.pairing, &rig.journal, 2, &rig.now.host, &mut fences)
        .unwrap()
        .unwrap();
    rig.m = Some(m);
    rig.link_up();
    // The Mac's device id (public in the log), a proof under another key.
    rig.connect(
        "forged",
        Identity::native(r9log::MAC, r9log::auth("svc-bot")),
    );
    assert_eq!(rig.refused("forged").0, "handshake_failed");
    assert!(rig.m.as_ref().unwrap().held().is_some());
    assert!(rig.pairing.fault.exists());
    // Still held for everyone else.
    rig.advance(1000);
    rig.connect("c1", phone());
    assert_eq!(
        rig.refused("c1"),
        ("busy".into(), Some("device list not reconciled".into()))
    );
    assert!(rig.pairing.fault.exists());
    // The manager's own proof reconciles.
    rig.advance(1000);
    rig.connect("mac", Identity::native(r9log::MAC, r9log::auth(r9log::MAC)));
    rig.attached("mac");
    assert!(rig.m.as_ref().unwrap().held().is_none());
    assert!(!rig.pairing.fault.exists());
}

/// A pending recovery shows in every welcome (and its subject is refused
/// `recovery_pending` until the wait ends).
#[test]
fn a_pending_recovery_is_shown_in_the_welcome() {
    let mut rig = Rig::new();
    let entry = rig.log.recovery_add("dev-newmac");
    rig.link_up();
    rig.connect("c1", phone());
    let mono = rig.now.host.mono_ms;
    let entry = atem_client::SignedObject::parse(entry.to_string().as_bytes()).unwrap();
    let (_, frame) = rig.attached("c1").send_membership(&[entry], mono).unwrap();
    rig.send_frame("c1", &frame);
    let events = rig.events("c1");
    assert!(
        events.iter().any(|e| matches!(e, CEvent::MembershipHead { pending_recovery, .. } if pending_recovery.len() == 1)),
        "{events:?}"
    );
    rig.advance(1000);
    rig.connect("c2", phone());
    let w = welcome(&mut rig, "c2");
    assert_eq!(w.pending_recovery.len(), 1);
    assert_eq!(w.pending_recovery[0].subject, "dev-newmac");
    assert!(w.pending_recovery[0].effective_at >= rig.now.host.wall_ms + 86_000_000);
    rig.advance(1000);
    rig.connect(
        "c3",
        Identity::native("dev-newmac", r9log::auth("dev-newmac")),
    );
    assert_eq!(rig.refused("c3").0, "recovery_pending");
}

// ── Fences per attachment and per principal ──

/// One principal with two attachments: closing one channel leaves the
/// other; a principal fence (expiry) closes both.
#[test]
fn attachments_are_fenced_alone_and_a_principal_together() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("bot-1", bot());
    rig.advance(1000);
    rig.connect("bot-2", bot());
    rig.advance(1000);
    rig.connect("phone", phone());
    rig.envelope_in(&envelope::close("bot-1", Some("client_gone")));
    assert_eq!(rig.engine.status().attachments, 2);
    assert_eq!(rig.list("bot-2"), vec![SID.to_string()]);
    // The bot's expiry passes: both of its attachments (one left) go, the
    // phone stays.
    rig.advance(3_600_000);
    assert_eq!(
        rig.refused("bot-2"),
        ("closed".into(), Some("expired".into()))
    );
    assert_eq!(rig.engine.status().attachments, 1);
    assert!(rig.rt.host.control_gen("service:svc-bot") >= 2);
    assert_eq!(rig.list("phone").len(), 2);
}

/// The built-in Station closing every channel routed to a host whose
/// account's service it suspended (the delegated host-work design III.5:
/// `close{reason:"service_suspended"}`, R9.7a's router reasons; Atem's
/// proposal, #120 7207832274, agreed with Astation, #120 7212501350 and
/// 7213560895): as any router close, only that channel's attachment is
/// fenced, with one runtime.log line naming the reason; the other channel
/// and the host's state stay.
#[test]
fn a_router_close_for_a_suspended_service_fences_only_its_channel() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    rig.advance(1000);
    rig.connect("bot-1", bot());
    let lines = rig.engine.input_lines_written();
    let gens = rig.rt.host.control_gens();
    rig.envelope_in(&envelope::close(
        "phone",
        Some(envelope::reason::SERVICE_SUSPENDED),
    ));
    assert_eq!(rig.engine.status().attachments, 1);
    assert_eq!(rig.list("bot-1"), vec![SID.to_string()]);
    assert_eq!(rig.engine.input_lines_written(), lines + 1);
    // Nothing else moved: no principal fenced.
    assert_eq!(rig.rt.host.control_gens(), gens);
    rig.advance(1000);
    rig.connect("phone-2", phone());
    assert_eq!(rig.list("phone-2").len(), 2);
    // A plain router close names nothing (no line).
    rig.envelope_in(&envelope::close("phone-2", Some("client_gone")));
    assert_eq!(rig.engine.input_lines_written(), lines + 1);
}

/// A service a control record revoked (delegated host-work design I.5.5
/// step 2, the runtime's `effects`): its attachments are fenced through §H
/// (`control_gen` raised, each closed after `unauthorized`, `revoked`), its
/// later `hello`s refused the same way, while another principal stays; with
/// nothing revoked (`set_revoked_services` empty, a new identity), it is
/// admitted again.
#[test]
fn a_service_a_control_record_revoked_is_fenced_and_refused() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("bot-1", bot());
    rig.advance(1000);
    rig.connect("phone", phone());
    rig.attached("bot-1");
    rig.attached("phone");
    let before = rig.rt.host.control_gen("service:svc-bot");
    rig.run(|e, p| ((), e.fence_revoked("service:svc-bot", p)));
    rig.pump();
    assert_eq!(rig.refused("bot-1").0, "closed");
    assert!(rig.rt.host.control_gen("service:svc-bot") > before);
    assert_eq!(rig.engine.status().attachments, 1, "the phone stays");
    rig.advance(1000);
    rig.connect("bot-2", bot());
    assert_eq!(
        rig.refused("bot-2"),
        ("unauthorized".into(), Some(DETAIL_REVOKED.into()))
    );
    rig.engine.set_revoked_services(HashSet::new());
    rig.advance(1000);
    rig.connect("bot-3", bot());
    rig.attached("bot-3");
}

/// Ruling T35c: while the runtime's control state can't be checked, every
/// service's `hello` is refused `busy` (`revocations not yet checked`) and
/// entering that state fences every live service attachment through §H;
/// a native member is untouched. Leaving it admits services again.
#[test]
fn services_are_busy_while_the_control_state_is_unchecked() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("bot-1", bot());
    rig.advance(1000);
    rig.connect("phone", phone());
    rig.attached("bot-1");
    rig.attached("phone");
    let before = rig.rt.host.control_gen("service:svc-bot");
    rig.run(|e, p| ((), e.set_services_unchecked(true, p)));
    rig.pump();
    assert_eq!(rig.refused("bot-1").0, "closed");
    assert!(rig.rt.host.control_gen("service:svc-bot") > before);
    assert_eq!(rig.engine.status().attachments, 1, "the phone stays");
    // Staying unchecked fences nothing more.
    let fenced = rig.rt.host.control_gen("service:svc-bot");
    rig.run(|e, p| ((), e.set_services_unchecked(true, p)));
    assert_eq!(rig.rt.host.control_gen("service:svc-bot"), fenced);
    rig.advance(1000);
    rig.connect("bot-2", bot());
    assert_eq!(
        rig.refused("bot-2"),
        ("busy".into(), Some(DETAIL_UNCHECKED.into()))
    );
    rig.advance(1000);
    rig.connect("phone-2", phone());
    rig.attached("phone-2");
    rig.run(|e, p| ((), e.set_services_unchecked(false, p)));
    rig.advance(1000);
    rig.connect("bot-3", bot());
    rig.attached("bot-3");
}

/// Review N1 (ruling T35d): while the control state is unchecked, the
/// device list still decides first: an expired service gets its final
/// `unauthorized`, never the retryable `busy`; a service the list admits
/// gets `busy`. A revoked one gets its final `revoked` before the `busy`
/// too.
#[test]
fn the_device_lists_refusal_comes_before_the_unchecked_busy() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.engine.start_services_unchecked(true);
    rig.connect("bot-1", bot());
    assert_eq!(
        rig.refused("bot-1"),
        ("busy".into(), Some(DETAIL_UNCHECKED.into()))
    );
    rig.engine
        .set_revoked_services(HashSet::from(["service:svc-bot".to_string()]));
    rig.advance(1000);
    rig.connect("bot-2", bot());
    assert_eq!(
        rig.refused("bot-2"),
        ("unauthorized".into(), Some(DETAIL_REVOKED.into()))
    );
    rig.engine.set_revoked_services(HashSet::new());
    // The bot's grant expires: its own final refusal.
    rig.advance(3_600_000);
    rig.connect("bot-3", bot());
    assert_eq!(
        rig.refused("bot-3"),
        ("unauthorized".into(), Some("expired".into()))
    );
}

/// Astation's condition on #120 (its final answers, item 1, 2026-11-14):
/// a service's `hello` refusals sent before its `sig_c` is verified
/// (`unauthorized` `revoked`, `busy` `revocations not yet checked`, `busy`
/// `paused`) come only once the channel's account and the principal's
/// membership are resolved, so they never answer for a principal of
/// another account (no cross-account revocation oracle). The control
/// state's sets here name services another account's list holds, as a
/// stale state of another account's would, and this list's `svc-bot`:
/// - a client of another account names its own list's genesis at `init`
///   and is refused there, `stale_target` (clear): no `hello` is read, for
///   a service only its list holds or one with this list's service id;
/// - a `hello` on this host's target naming a service this list doesn't
///   hold gets the device list's own `unauthorized`, `not a member`, never
///   `revoked` or `paused`, and never `busy` while the control state is
///   unchecked;
/// - the sets do act on this list's own service: `svc-bot` is `revoked`.
#[test]
fn a_hello_for_another_accounts_service_learns_no_revocation_or_hold() {
    let wall = r9log::host_now().wall_ms;
    let mut other = TestLog::genesis("acct-other", &secret("other astation"));
    other.add_host(HOST, 1, &secret("other host seed"));
    for id in ["svc-other", "svc-held", "svc-bot"] {
        other.add_service(id, &[HOST], None, &["prompt", "view"], wall + 3_600_000);
    }
    let mut rig = Rig::new();
    for id in ["svc-other", "svc-held"] {
        rig.log
            .keys
            .insert_ed25519(r9log::auth(id), &secret(&format!("{id} auth")));
    }
    let service = |id: &str| Identity::service(id, r9log::auth(id));
    rig.link_up();
    rig.engine.set_revoked_services(HashSet::from([
        "service:svc-other".to_string(),
        "service:svc-bot".to_string(),
    ]));
    let held = HashSet::from(["service:svc-held".to_string()]);
    rig.run(|e, p| ((), e.set_held_services(held, p)));
    // Another account's clients: refused at their target.
    for (handle, id) in [
        ("o-other", "svc-other"),
        ("o-held", "svc-held"),
        ("o-bot", "svc-bot"),
    ] {
        rig.advance(1000);
        rig.connect_with(handle, service(id), Some(&other.log));
        assert_eq!(rig.refused(handle), ("stale_target".into(), None), "{id}");
    }
    // On this host's target: the device list decides first.
    let not_a_member = ("unauthorized".to_string(), Some("not a member".to_string()));
    for (handle, id) in [("t-other", "svc-other"), ("t-held", "svc-held")] {
        rig.advance(1000);
        rig.connect(handle, service(id));
        assert_eq!(rig.refused(handle), not_a_member, "{id}");
    }
    rig.engine.start_services_unchecked(true);
    rig.advance(1000);
    rig.connect("t-unchecked", service("svc-other"));
    assert_eq!(rig.refused("t-unchecked"), not_a_member);
    rig.engine.start_services_unchecked(false);
    // This list's own service, named in the same set.
    rig.advance(1000);
    rig.connect("t-bot", bot());
    assert_eq!(
        rig.refused("t-bot"),
        ("unauthorized".into(), Some(DETAIL_REVOKED.into()))
    );
    assert_eq!(rig.rt.host.welcomed_attachments(), 0);
}

/// `revoke_grant` from the issuer: the browser is fenced ("grant revoked")
/// and can't come back with that grant.
#[test]
fn a_revoked_grant_fences_its_browser() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    rig.advance(1000);
    let wall = rig.now.host.wall_ms;
    let grant_id = "aaaaaaaa-1111-4111-8111-000000000009";
    let (grant, key) = rig.log.grant(
        "dev-phone",
        grant_id,
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.connect(
        "browser",
        Identity::browser(grant.clone(), key.clone()).unwrap(),
    );
    rig.attached("browser");
    let mono = rig.now.host.mono_ms;
    let (_, frame) = rig.attached("phone").revoke_grant(grant_id, mono).unwrap();
    rig.send_frame("phone", &frame);
    let events = rig.events("phone");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    assert_eq!(rig.refused("browser").0, "closed");
    rig.advance(1000);
    rig.connect("browser-2", Identity::browser(grant, key).unwrap());
    assert_eq!(
        rig.refused("browser-2"),
        ("unauthorized".into(), Some("grant revoked".into()))
    );
}

// ── The envelope ──

/// Unknown handles get one close; a duplicate open is ignored; the
/// router's close is never answered; one init a second per link.
#[test]
fn the_envelope_lifecycle_rules_hold() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-1", phone());
    let ghost = envelope::frame(
        "ghost",
        br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    );
    rig.envelope_in(&ghost);
    rig.envelope_in(&ghost);
    let ghosts: Vec<_> = rig.closes.iter().filter(|(h, _)| h == "ghost").collect();
    assert_eq!(ghosts.len(), 1);
    assert_eq!(ghosts[0].1.as_deref(), Some("unknown_channel"));
    rig.envelope_in(&envelope::close("ghost", Some("unknown_channel")));
    rig.envelope_in(&envelope::open("ch-1", Transport::Direct));
    assert_eq!(
        rig.closes.len(),
        1,
        "nothing answers a close or a duplicate open"
    );
    assert_eq!(rig.list("ch-1").len(), 2, "the live channel is untouched");
    // A second init within the second: busy, that channel only.
    rig.advance(1000);
    rig.connect("ch-2", phone());
    rig.connect("ch-3", phone());
    assert_eq!(rig.refused("ch-3").0, "busy");
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "ch-3" && r.as_deref() == Some("busy"))
    );
    rig.attached("ch-2");
    // A failed record closes only its channel.
    let mono = rig.now.host.mono_ms;
    let (_, mut frame) = rig.attached("ch-2").list(mono).unwrap();
    let n = frame.len();
    frame[n - 4] ^= 1;
    rig.send_frame("ch-2", &frame);
    assert!(rig.closes.iter().any(|(h, _)| h == "ch-2"));
    assert_eq!(rig.list("ch-1").len(), 2);
    // Link loss closes everything; an old handle is unknown afterwards.
    rig.link_down();
    assert_eq!(rig.engine.status().attachments, 0);
    assert_eq!(rig.rt.host.welcomed_attachments(), 0);
    rig.link_up();
    rig.closes.clear();
    rig.envelope_in(&envelope::frame(
        "ch-1",
        br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    ));
    assert_eq!(
        rig.closes,
        vec![("ch-1".to_string(), Some("unknown_channel".into()))]
    );
}

/// A channel whose queued output passes its bound is closed (`busy`)
/// explicitly; another channel keeps working.
#[test]
fn a_channel_that_falls_behind_is_closed_alone() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(
        Limits {
            queued_bytes: 8 * 1024,
            ..Limits::default()
        },
        None,
    );
    rig.link_up();
    rig.connect("slow", phone());
    rig.advance(1000);
    rig.connect("fast", phone());
    rig.stalled = true;
    for _ in 0..40 {
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("slow").list(mono).unwrap();
        let text = envelope::frame("slow", &frame);
        rig.run(|e, p| ((), e.on_envelope(&text, p)));
    }
    rig.stalled = false;
    rig.pump();
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "slow" && r.as_deref() == Some("busy"))
    );
    rig.advance(10);
    assert_eq!(rig.list("fast").len(), 2);
    assert_eq!(rig.engine.status().attachments, 1);
}

/// `approval_seen`: `seen` for a pending approval of the exact session and
/// process, `stale_target` otherwise; services need the `approval` op.
#[test]
fn approval_seen_is_answered_on_the_host_side() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    let info = crate::session_protocol::host::ApprovalInfo {
        tool: "Bash".into(),
        summary: "ls".into(),
        always_rules: Vec::new(),
    };
    let (opened, fx) =
        rig.rt
            .host
            .open_approval_at(SID, PGEN, info, rig.now.mono, rig.now.host.wall_ms);
    rig.rt.apply(fx);
    rig.route();
    let approval = opened.unwrap();
    rig.pump();
    rig.events("phone");
    let b = rig.binding("phone", SID);
    let seen = |rig: &mut Rig, b: &Value| {
        rig.send(
            "phone",
            &json!({"type": "session", "data": {"v": 1, "op": "approval_seen",
                "id": uuid::Uuid::new_v4().to_string(), "binding": b, "approval_id": approval}}),
        );
        rig.events("phone")
    };
    let events = seen(&mut rig, &b);
    assert!(
        events.iter().any(|e| matches!(e, CEvent::Seen { .. })),
        "{events:?}"
    );
    let events = seen(&mut rig, &b);
    assert!(
        events.iter().any(|e| matches!(e, CEvent::Seen { .. })),
        "a repeat is seen too"
    );
    let mut other = b.clone();
    other["target"]["process_gen"] = json!(PGEN_B);
    let events = seen(&mut rig, &other);
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("stale_target".into())
    );
    // The bot (no `approval` op) is forbidden.
    rig.advance(1000);
    rig.connect("bot", bot());
    let b = rig.binding("bot", SID);
    rig.send(
        "bot",
        &json!({"type": "session", "data": {"v": 1, "op": "approval_seen",
            "id": "aaaaaaaa-0000-4000-8000-000000000077", "binding": b, "approval_id": approval}}),
    );
    let events = rig.events("bot");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("forbidden".into())
    );
}

// ── Review round 1 ──

/// A flood of refused opens (over the channel bounds, the link stalled)
/// never grows the close queue past its rate and cap; the rest is dropped
/// and counted (§R9.7a "Bounds").
#[test]
fn a_flood_of_refused_opens_cant_grow_the_close_queue() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(
        Limits {
            open_channels: 2,
            global_closes: 40,
            ..Limits::default()
        },
        None,
    );
    rig.link_up();
    rig.stalled = true;
    for second in 0..10 {
        for i in 0..500 {
            rig.envelope_in(&envelope::open(
                &format!("f-{second}-{i}"),
                Transport::Relay,
            ));
        }
        let queued = rig.engine.queued_closes();
        assert!(
            queued <= (second + 1) * 16 + 2 && queued <= 40,
            "{queued} closes queued after {second} s"
        );
        rig.advance(1000);
    }
    assert_eq!(rig.engine.queued_closes(), 40, "capped");
    // Unknown handles beyond the remembered ones are dropped, never answered.
    let mut rig = Rig::new();
    rig.engine = R9Host::new(
        Limits {
            unknown_handles: 3,
            ..Limits::default()
        },
        None,
    );
    rig.link_up();
    for i in 0..10 {
        rig.envelope_in(&envelope::frame(
            &format!("ghost-{i}"),
            br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
        ));
    }
    assert_eq!(rig.closes.len(), 3);
}

/// An inner frame over the bound closes its channel `too_large`, before
/// any key work; a frame at the bound is the channel's to judge.
#[test]
fn an_oversize_inner_frame_is_too_large() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("big", phone());
    let ct = atem_client::encoding::b64u(&vec![0u8; (1 << 20) + 17]);
    let frame = json!({"ch": "atem-ch1", "op": "rec", "ct": ct}).to_string();
    assert_eq!(frame.len(), 1_398_160, "a ct one character over");
    rig.send_frame_raw("big", frame.as_bytes());
    assert!(
        rig.closes
            .iter()
            .any(|(h, r)| h == "big" && r.as_deref() == Some("too_large"))
    );
    assert_eq!(rig.engine.status().attachments, 0);
}

/// Restarting the channels on a live socket (a re-pin, an unpair, a
/// re-authentication under another host identity) gives each live handle
/// a close{closed}.
#[test]
fn a_restart_closes_every_live_handle() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("a", phone());
    rig.advance(1000);
    rig.connect("b", bot());
    rig.envelope_in(&envelope::open("c", Transport::Relay));
    // A close already queued outside a channel (an unknown handle) stays.
    rig.stalled = true;
    rig.envelope_in(&envelope::frame(
        "ghost",
        br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    ));
    rig.closes.clear();
    let link = rig.link_gen;
    rig.run(|e, p| {
        let mut fx = e.restart(p);
        fx.extend(e.link_up(link, p));
        ((), fx)
    });
    rig.stalled = false;
    rig.pump();
    let mut handles: Vec<String> = rig
        .closes
        .iter()
        .map(|(h, r)| {
            let want = if h == "ghost" {
                "unknown_channel"
            } else {
                "closed"
            };
            assert_eq!(r.as_deref(), Some(want), "{h}");
            h.clone()
        })
        .collect();
    handles.sort();
    assert_eq!(handles, ["a", "b", "c", "ghost"]);
    assert_eq!(rig.rt.host.welcomed_attachments(), 0);
}

/// N9: a new link generation on a live socket hands the old generation's
/// closes to the socket first; what a backed-up writer doesn't take is
/// dropped and counted, never sent on the new generation (a handle is
/// scoped to its generation).
#[test]
fn closes_never_cross_a_link_generation() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("a", phone());
    rig.advance(1000);
    rig.connect("b", bot());
    rig.stalled = true;
    rig.envelope_in(&envelope::frame(
        "ghost",
        br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    ));
    rig.closes.clear();
    // The writer takes one envelope, then is backed up.
    let mut sent = Vec::new();
    rig.run(|e, p| {
        let fx = e.end_generation(p, &mut |text| {
            if sent.is_empty() {
                sent.push(text);
                true
            } else {
                false
            }
        });
        ((), fx)
    });
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].contains("ghost") && sent[0].contains("unknown_channel"));
    assert_eq!(rig.engine.queued_closes(), 0, "the rest was dropped");
    assert_eq!(rig.rt.host.welcomed_attachments(), 0);
    // The new generation: a client reuses handle "a"; nothing of the old
    // one reaches it.
    rig.stalled = false;
    rig.link_up();
    rig.connect("a", phone());
    rig.pump();
    assert!(
        rig.closes.iter().all(|(h, _)| h != "a" && h != "b"),
        "{:?}",
        rig.closes
    );
    assert!(!rig.list("a").is_empty());
    // An idle writer takes every close before the new generation.
    rig.closes.clear();
    let mut all = Vec::new();
    rig.run(|e, p| {
        let fx = e.end_generation(p, &mut |text| {
            all.push(text);
            true
        });
        ((), fx)
    });
    assert_eq!(all.len(), 1);
    assert!(all[0].contains("\"a\"") && all[0].contains("closed"));
}

/// `approval_closed` reaches a scoped service only for an approval of a
/// session in its scope (and only with the `approval` op).
#[test]
fn approval_closed_is_scope_checked() {
    let wall = r9log::host_now().wall_ms;
    let mut rig = Rig::with(|log| {
        log.add_service(
            "svc-ap",
            &[HOST],
            Some(&[SID]),
            &["approval", "view"],
            wall + 3_600_000,
        );
    });
    rig.link_up();
    rig.connect("ap", Identity::service("svc-ap", r9log::auth("svc-ap")));
    rig.list("ap");
    let info = || crate::session_protocol::host::ApprovalInfo {
        tool: "Bash".into(),
        summary: "ls".into(),
        always_rules: Vec::new(),
    };
    let mut ids = Vec::new();
    for (sid, pgen) in [(SID, PGEN), (SID_B, PGEN_B)] {
        let (opened, fx) =
            rig.rt
                .host
                .open_approval_at(sid, pgen, info(), rig.now.mono, rig.now.host.wall_ms);
        rig.rt.apply(fx);
        ids.push(opened.unwrap());
    }
    for id in &ids {
        let fx = rig
            .rt
            .host
            .close_approval(id, r8::ApprovalCloseReason::Released);
        rig.rt.apply(fx);
    }
    rig.run(|_, _| ((), Vec::new()));
    rig.pump();
    let closed: Vec<String> = rig
        .events("ap")
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Session(m) => match m.op {
                R8Op::ApprovalClosed { approval_id, .. } => Some(approval_id),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![ids[0].clone()], "only its own session's");
}

/// Astation's overload case: the 16 handshake slots are full, output is
/// blocked, and opens and frames for unknown handles keep coming for
/// minutes. The closes queued outside a channel stay within 16 a second
/// and 1024 in all; the rest is dropped and counted.
#[test]
fn opens_and_unknown_frames_flooding_with_output_blocked_stay_bounded() {
    let mut rig = Rig::new();
    rig.link_up();
    for i in 0..16 {
        rig.envelope_in(&envelope::open(&format!("pending-{i}"), Transport::Relay));
    }
    rig.stalled = true;
    let ghost = br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    for second in 0..120u64 {
        for i in 0..50 {
            rig.envelope_in(&envelope::open(
                &format!("x-{second}-{i}"),
                Transport::Relay,
            ));
            rig.envelope_in(&envelope::frame(&format!("u-{second}-{i}"), ghost));
        }
        let queued = rig.engine.queued_closes();
        assert!(
            queued <= 1024 && queued as u64 <= (second + 1) * 16,
            "{queued} after {second} s"
        );
        // Keep the handshakes pending (their 10 s step not reached).
        rig.now.mono += 1000;
        rig.now.host.mono_ms += 1000;
        rig.now.host.wall_ms += 1000;
    }
    assert_eq!(rig.engine.queued_closes(), 1024);
}

/// Astation's review of 66ea556: repeated restarts on a live socket with
/// output blocked never grow the queue past a fixed ceiling. A restart's
/// `close{closed}` holds its channel's slot until the link takes it, so
/// opens are refused while 64 are pending; when the link takes again the
/// refusals queued first go first, then every restarted handle's close,
/// once each, in restart order.
#[test]
fn repeated_restarts_with_output_blocked_keep_a_fixed_ceiling() {
    let mut rig = Rig::new();
    rig.link_up();
    let link = rig.link_gen;
    rig.stalled = true;
    let ghost = br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    // The refusal queue full (1024 at 16 a second).
    for second in 0..64u64 {
        for i in 0..16 {
            rig.envelope_in(&envelope::frame(&format!("u-{second}-{i}"), ghost));
        }
        rig.now.mono += 1000;
        rig.now.host.mono_ms += 1000;
        rig.now.host.wall_ms += 1000;
    }
    assert_eq!(rig.engine.queued_closes(), 1024);
    let widest = envelope::close(&"x".repeat(64), Some("unknown_channel")).len();
    let mut restarted: Vec<String> = Vec::new();
    for cycle in 0..12 {
        for i in 0..16 {
            rig.envelope_in(&envelope::open(&format!("c{cycle}-{i}"), Transport::Relay));
        }
        let live: Vec<String> = (0..16)
            .map(|i| format!("c{cycle}-{i}"))
            .filter(|h| rig.engine.chans.contains_key(h))
            .collect();
        restarted.extend(live);
        rig.run(|e, p| {
            let mut fx = e.restart(p);
            fx.extend(e.link_up(link, p));
            ((), fx)
        });
        let queued = rig.engine.queued_closes();
        assert!(queued <= 1024 + 64, "cycle {cycle}: {queued} queued");
        assert!(rig.engine.pending_lifecycle_closes() <= 64);
        assert!(rig.engine.queued_close_bytes() <= (1024 + 64) * widest);
    }
    assert_eq!(
        restarted.len(),
        64,
        "four cycles fill the slots, then opens wait"
    );
    assert_eq!(rig.engine.queued_closes(), 1024 + 64);
    rig.closes.clear();
    rig.stalled = false;
    rig.pump();
    let (refusals, lifecycle) = rig.closes.split_at(1024);
    assert!(
        refusals
            .iter()
            .all(|(h, r)| h.starts_with("u-") && r.as_deref() == Some("unknown_channel"))
    );
    let closed: Vec<String> = lifecycle
        .iter()
        .map(|(h, r)| {
            assert_eq!(r.as_deref(), Some("closed"), "{h}");
            h.clone()
        })
        .collect();
    let mut want = restarted.clone();
    want.sort_by_key(|h| {
        let (c, i) = h[1..].split_once('-').unwrap();
        (c.parse::<u32>().unwrap(), i.parse::<u32>().unwrap())
    });
    let mut got = closed.clone();
    got.sort_by_key(|h| {
        let (c, i) = h[1..].split_once('-').unwrap();
        (c.parse::<u32>().unwrap(), i.parse::<u32>().unwrap())
    });
    assert_eq!(got, want, "every restarted handle closed once");
    // In restart order: a cycle's closes before the next cycle's.
    let cycles: Vec<u32> = closed
        .iter()
        .map(|h| h[1..].split_once('-').unwrap().0.parse().unwrap())
        .collect();
    assert!(cycles.windows(2).all(|w| w[0] <= w[1]), "{cycles:?}");
    assert_eq!(rig.engine.pending_lifecycle_closes(), 0);
    // The slots are free again.
    rig.connect("p", phone());
    assert!(!rig.list("p").is_empty());
}

/// One `unknown_channel` per handle per link generation, then drop: the
/// 1025th handle gets nothing, and the first, replayed in a later rate
/// window, gets nothing either.
#[test]
fn unknown_handles_get_one_close_each_and_the_1025th_none() {
    let mut rig = Rig::new();
    rig.link_up();
    let ghost = br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    for i in 0..1025 {
        if i % 16 == 0 {
            rig.advance(1000);
        }
        rig.envelope_in(&envelope::frame(&format!("ghost-{i}"), ghost));
    }
    let unknown = |rig: &Rig| {
        rig.closes
            .iter()
            .filter(|(_, r)| r.as_deref() == Some("unknown_channel"))
            .count()
    };
    assert_eq!(unknown(&rig), 1024);
    assert!(!rig.closes.iter().any(|(h, _)| h == "ghost-1024"));
    rig.advance(5000);
    rig.envelope_in(&envelope::frame("ghost-0", ghost));
    rig.envelope_in(&envelope::frame("ghost-1024", ghost));
    assert_eq!(unknown(&rig), 1024, "no second close, no eviction");
}

/// Fair service with output backed up: a channel with a long queue
/// doesn't hold another's records back; each round gives every channel
/// one message, starting after the one the link last refused.
#[test]
fn a_backed_up_link_serves_the_channels_in_turn() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("a-busy", phone());
    rig.advance(1000);
    rig.connect("b-quiet", phone());
    rig.stalled = true;
    for _ in 0..20 {
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("a-busy").list(mono).unwrap();
        let text = envelope::frame("a-busy", &frame);
        rig.run(|e, p| ((), e.on_envelope(&text, p)));
    }
    let mono = rig.now.host.mono_ms;
    let (_, frame) = rig.attached("b-quiet").list(mono).unwrap();
    let text = envelope::frame("b-quiet", &frame);
    rig.run(|e, p| ((), e.on_envelope(&text, p)));
    // The link takes three messages: the quiet channel's reply is among
    // them, not behind the busy one's twenty.
    let mut taken = Vec::new();
    let mut budget = 3;
    rig.engine.flush(&mut |t| {
        if budget == 0 {
            return false;
        }
        budget -= 1;
        taken.push(t);
        true
    });
    let channels: Vec<String> = taken
        .iter()
        .map(|t| envelope::parse(t).unwrap().channel().to_string())
        .collect();
    assert!(channels.contains(&"b-quiet".to_string()), "{channels:?}");
}

/// N1: the outside-channel rate is one window on one clock, whatever the
/// session clock says: refused opens and unknown frames alternating in
/// one second queue at most 16.
#[test]
fn the_refusal_rate_uses_one_clock() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(
        Limits {
            open_channels: 1,
            ..Limits::default()
        },
        None,
    );
    rig.link_up();
    rig.envelope_in(&envelope::open("held", Transport::Relay));
    rig.stalled = true;
    // The session clock far from the host clock (different origins).
    rig.now.mono = 7;
    rig.now.host.mono_ms = 9_000_000_000;
    let ghost = br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    for i in 0..50 {
        rig.envelope_in(&envelope::open(&format!("o-{i}"), Transport::Relay));
        rig.envelope_in(&envelope::frame(&format!("u-{i}"), ghost));
    }
    assert_eq!(rig.engine.queued_closes(), 16);
}

/// N2: with more backed-up channels than the link takes per pass, every
/// channel gets about an equal share (the round resumes at the channel the
/// link refused).
#[test]
fn backed_up_channels_share_the_link_equally() {
    for (channels, per_pass) in [(2usize, 1usize), (3, 2)] {
        let mut rig = Rig::new();
        rig.link_up();
        let names: Vec<String> = (0..channels).map(|i| format!("ch-{i}")).collect();
        for name in &names {
            rig.connect(name, phone());
            rig.advance(1000);
        }
        rig.stalled = true;
        for name in &names {
            for _ in 0..30 {
                let mono = rig.now.host.mono_ms;
                let (_, frame) = rig.attached(name).list(mono).unwrap();
                let text = envelope::frame(name, &frame);
                rig.run(|e, p| ((), e.on_envelope(&text, p)));
            }
        }
        let mut served: BTreeMap<String, usize> = BTreeMap::new();
        for _ in 0..(9 * channels / per_pass) {
            let mut budget = per_pass;
            rig.engine.flush(&mut |t| {
                if budget == 0 {
                    return false;
                }
                budget -= 1;
                *served
                    .entry(envelope::parse(&t).unwrap().channel().to_string())
                    .or_default() += 1;
                true
            });
        }
        let counts: Vec<usize> = names
            .iter()
            .map(|n| served.get(n).copied().unwrap_or(0))
            .collect();
        let (min, max) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(
            max - min <= 1,
            "{channels} channels at {per_pass} a pass: {counts:?}"
        );
    }
}

/// R9.10 with the PTY-write fence: a native phone holds the lease, its
/// terminal input waits at the writer, and the Mac carries the phone's
/// removal: the phone's attachment is fenced at once ("removed", then
/// Atem's close), the Mac hears the lease revoked, and the queued bytes are
/// dropped at the write boundary, never written.
#[test]
fn a_removed_phones_queued_terminal_input_is_dropped_at_the_write_boundary() {
    use crate::session_protocol::fixtures::{HostEvent, HostUnderTest};
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect(
        "ch-mac",
        Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
    );
    rig.list("ch-mac");
    let read = rig.binding("ch-phone", SID);
    rig.send(
        "ch-phone",
        &json!({"type": "session", "data": {"v": 1, "op": "acquire",
            "id": "aaaaaaaa-0000-4000-8000-0000000000c1", "binding": read, "takeover": false}}),
    );
    assert_eq!(rig.rt.host.lease_epoch(SID), Some(1));
    rig.send(
        "ch-phone",
        &json!({"type": "terminal", "data": {"v": 1, "op": "subscribe", "terminal_id": SID,
            "generation": PGEN, "binding": read}}),
    );
    let stream = rig
        .events("ch-phone")
        .into_iter()
        .find_map(|e| match e {
            CEvent::Family(f) => f
                .data
                .filter(|d| d["op"] == "attached")
                .map(|d| d["stream_id"].clone()),
            _ => None,
        })
        .expect("subscribed");
    let now = rig.rt.now();
    rig.rt.event(&HostEvent::HoldPtyWrites, now).unwrap();
    let mut lease = read.clone();
    lease["lease_epoch"] = json!(1);
    rig.send(
        "ch-phone",
        &json!({"type": "terminal", "data": {"v": 1, "op": "input", "terminal_id": SID,
            "generation": PGEN, "stream_id": stream, "sequence": 0, "bytes": "eA==",
            "binding": lease}}),
    );
    rig.events("ch-mac");
    // The Mac carries the phone's removal.
    let removal = rig.log.remove("dev-phone");
    let mono = rig.now.host.mono_ms;
    let entry = atem_client::SignedObject::parse(removal.to_string().as_bytes()).unwrap();
    let (_, frame) = rig
        .attached("ch-mac")
        .send_membership(&[entry], mono)
        .unwrap();
    rig.send_frame("ch-mac", &frame);
    assert_eq!(
        rig.refused("ch-phone"),
        ("closed".into(), Some("closed".into()))
    );
    let events = rig.events("ch-mac");
    assert!(
        events.iter().any(|e| matches!(e, CEvent::Session(m)
            if matches!(&m.op, R8Op::LeaseChanged { reason, .. }
                if format!("{reason:?}").to_lowercase().contains("revoked")))),
        "{events:?}"
    );
    let now = rig.rt.now();
    rig.rt.event(&HostEvent::FlushPtyWrites, now).unwrap();
    assert_eq!(rig.rt.counter("pty_writes_dropped").unwrap(), json!(1));
    assert_eq!(rig.rt.counter("pty_writes_remote").unwrap(), json!(0));
    assert_eq!(rig.rt.host.lease_holder(SID), None);
    assert_eq!(rig.rt.host.control_gen("member:dev-phone"), 2);
}

/// §R9.6 project scopes on the real path (`ProjectScopes` asking a cred
/// agent through `Crypt`, here a table agent): a project-scoped bot sees
/// nothing while the agent is locked (pending, out of scope), and once an
/// unlock makes the hashes known it gets `session_changed` for its
/// project's session only; its `list` then shows exactly that session.
#[test]
fn a_project_scoped_bot_sees_its_projects_sessions_only_after_an_unlock() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes, TableAgent};
    let wall = r9log::host_now().wall_ms;
    let mine = "h1.0a0b0c0d.1111111111111111111111111111111111111111111111111111111111111111";
    let mut rig = Rig::with(|log| {
        log.add_service_projects(
            "svc-proj",
            &[HOST],
            Some(&[mine]),
            None,
            &["prompt", "view"],
            wall + 3_600_000,
        );
    });
    let agent = TableAgent::new(false);
    {
        let mut t = agent.table.lock().unwrap();
        t.insert(
            ("github.com/agora/mine".into(), "0a0b0c0d".into()),
            mine.into(),
        );
        t.insert(
            ("github.com/agora/other".into(), "0a0b0c0d".into()),
            "h1.0a0b0c0d.2222222222222222222222222222222222222222222222222222222222222222".into(),
        );
    }
    let mut scopes = ProjectScopes::new(std::sync::Arc::new(CredAgentHasher {
        agent: agent.clone(),
        astation_id: "astation-1".into(),
    }));
    scopes.session(SID, Some("github.com/agora/mine".into()));
    scopes.session(SID_B, Some("github.com/agora/other".into()));
    rig.projects = Some(scopes);
    let settle = |rig: &mut Rig| -> Vec<String> {
        let kids = rig.engine.scope_project_kids();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let fresh = rig
                .projects
                .as_mut()
                .unwrap()
                .pass(&kids, std::time::Instant::now());
            if !fresh.is_empty() {
                return fresh;
            }
            if std::time::Instant::now() > deadline {
                return Vec::new();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };
    rig.link_up();
    rig.connect(
        "ch-proj",
        Identity::service("svc-proj", r9log::auth("svc-proj")),
    );
    assert_eq!(rig.engine.scope_project_kids().len(), 1);
    // Locked: nothing is in scope.
    assert!(settle(&mut rig).is_empty());
    assert!(*agent.requests.lock().unwrap() >= 1, "the agent was asked");
    assert!(rig.list("ch-proj").is_empty());
    // Unlocked: the hashes come, the descriptors go out again.
    *agent.unlocked.lock().unwrap() = true;
    let mut fresh = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fresh.is_empty() && std::time::Instant::now() < deadline {
        // The retry after a locked answer is RETRY later.
        let kids = rig.engine.scope_project_kids();
        fresh = rig.projects.as_mut().unwrap().pass(
            &kids,
            std::time::Instant::now() + crate::runtime::project_scope::RETRY,
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    fresh.sort();
    assert_eq!(fresh, vec![SID.to_string(), SID_B.to_string()]);
    for sid in fresh {
        let hashes = rig.projects.as_ref().unwrap().hashes_of(&sid);
        rig.rt.host.registry_rescope(&sid, hashes);
        let effects = rig.rt.host.take_effects();
        rig.run(|_, _| ((), effects));
    }
    rig.pump();
    let changed: Vec<String> = rig
        .events("ch-proj")
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Session(m) => match m.op {
                R8Op::SessionChanged { descriptor, .. } => Some(descriptor.session_id),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(changed, vec![SID.to_string()], "only its project's session");
    assert_eq!(rig.list("ch-proj"), vec![SID.to_string()]);
}

/// Several sessions' launch-project hashes handed to the session host at
/// once (`registry_rescope_all`, as the runtime's project pass does; §4,
/// §R9.6): a bot whose `projects` scope lost one of them and gained
/// another is sent one `sessions` snapshot, unsolicited (no `re`), at its
/// next `seq`, listing what it sees now, the gained one included with no
/// change of its own (agreed with Astation, #120 7689564172); the phone,
/// which sees every session, is sent nothing. A change that only brings a
/// session into its scope sends that session's descriptor; one that
/// changes nothing it sees sends nothing. Its registry client takes each
/// in sequence and never wants a list.
#[test]
fn a_scope_change_of_several_sessions_sends_one_snapshot() {
    let hash = |digit: char| format!("h1.0a0b0c0d.{}", digit.to_string().repeat(64));
    let (h1, h2, h3) = (hash('1'), hash('2'), hash('3'));
    let wall = r9log::host_now().wall_ms;
    let mut rig = Rig::with(|log| {
        log.add_service_projects(
            "svc-proj",
            &[HOST],
            Some(&[h1.as_str(), h2.as_str()]),
            None,
            &["prompt", "view"],
            wall + 3_600_000,
        );
    });
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect(
        "ch-proj",
        Identity::service("svc-proj", r9log::auth("svc-proj")),
    );
    let set = |h: &str| std::collections::BTreeSet::from([h.to_string()]);
    let rescope = |rig: &mut Rig, changes: Vec<(&str, &str)>| {
        let changes = changes
            .into_iter()
            .map(|(sid, h)| (sid.to_string(), set(h)))
            .collect();
        rig.rt.host.registry_rescope_all(changes);
        let effects = rig.rt.host.take_effects();
        rig.run(|_, _| ((), effects));
        rig.pump();
    };
    // What `handle` was sent: (op, `re`, `seq`, the sessions it names).
    type Sent = (&'static str, Option<String>, u64, Vec<String>);
    let sent = |rig: &mut Rig, handle: &str| -> Vec<Sent> {
        rig.events(handle)
            .into_iter()
            .filter_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::Sessions { seq, sessions, .. } => Some((
                        "sessions",
                        m.re,
                        seq,
                        sessions.into_iter().map(|d| d.session_id).collect(),
                    )),
                    R8Op::SessionChanged {
                        seq, descriptor, ..
                    } => Some(("session_changed", m.re, seq, vec![descriptor.session_id])),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };
    rescope(&mut rig, vec![(SID, &h1)]);
    assert_eq!(rig.list("ch-proj"), vec![SID.to_string()]);
    assert_eq!(
        rig.list("ch-phone"),
        vec![SID.to_string(), SID_B.to_string()]
    );
    let seq = rig.attached("ch-proj").registry().seq().unwrap();

    // `SID` leaves its scope (a hash it doesn't name) as `SID_B` comes in:
    // one snapshot, listing `SID_B`.
    rescope(&mut rig, vec![(SID, &h3), (SID_B, &h2)]);
    assert_eq!(
        sent(&mut rig, "ch-proj"),
        vec![("sessions", None, seq + 1, vec![SID_B.to_string()])]
    );
    assert_eq!(sent(&mut rig, "ch-phone"), vec![]);

    // `SID` only comes back: its descriptor.
    rescope(&mut rig, vec![(SID, &h1)]);
    assert_eq!(
        sent(&mut rig, "ch-proj"),
        vec![("session_changed", None, seq + 2, vec![SID.to_string()])]
    );
    // `SID_B` stays in scope by another hash: nothing.
    rescope(&mut rig, vec![(SID_B, &h1)]);
    assert_eq!(sent(&mut rig, "ch-proj"), vec![]);
    assert_eq!(sent(&mut rig, "ch-phone"), vec![]);

    let registry = rig.attached("ch-proj").registry();
    assert_eq!(
        (
            registry.session_ids(),
            registry.seq(),
            registry.lists_requested()
        ),
        (vec![SID.to_string(), SID_B.to_string()], Some(seq + 2), 0)
    );
}

/// A session that leaves a `projects` scope and comes back brings back
/// its pending approvals and session rules (§4 "Scope gap"; a regression of
/// the unsolicited snapshot, whose client drops a session's approvals with
/// it, where the gap's `list` caught them up). A service holding
/// `approval`, `prompt` and `view`:
/// 1. holds `SID`'s open approval in its registry;
/// 2. `SID` leaves its scope: the snapshot leaves `SID` out, and the shared
///    core drops the approval with it;
/// 3. `SID` comes back: its descriptor, then its approval and its rules, so
///    the core holds the approval pending again, as the host does, and
///    wants no list.
///
/// Then one pass loses `SID` and brings `SID_B` in: one snapshot, then
/// `SID_B`'s approval, which the service was never sent while out of
/// scope.
#[test]
fn a_session_back_in_sight_brings_back_its_pending_approvals() {
    let hash = |digit: char| format!("h1.0a0b0c0d.{}", digit.to_string().repeat(64));
    let (h1, h3) = (hash('1'), hash('3'));
    let wall = r9log::host_now().wall_ms;
    let mut rig = Rig::with(|log| {
        log.add_service_projects(
            "svc-appr",
            &[HOST],
            Some(&[h1.as_str()]),
            None,
            &["approval", "prompt", "view"],
            wall + 3_600_000,
        );
    });
    rig.link_up();
    rig.connect(
        "ch-appr",
        Identity::service("svc-appr", r9log::auth("svc-appr")),
    );
    let set = |h: &str| std::collections::BTreeSet::from([h.to_string()]);
    let rescope = |rig: &mut Rig, changes: Vec<(&str, &str)>| {
        let changes = changes
            .into_iter()
            .map(|(sid, h)| (sid.to_string(), set(h)))
            .collect();
        rig.rt.host.registry_rescope_all(changes);
        let effects = rig.rt.host.take_effects();
        rig.run(|_, _| ((), effects));
        rig.pump();
    };
    // What the service was sent: each registry or approval message's op
    // and the session it names.
    let sent = |rig: &mut Rig| -> Vec<(&'static str, String)> {
        rig.events("ch-appr")
            .into_iter()
            .filter_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::Sessions { sessions, .. } => Some((
                        "sessions",
                        sessions
                            .into_iter()
                            .map(|d| d.session_id)
                            .collect::<Vec<_>>()
                            .join(","),
                    )),
                    R8Op::SessionChanged { descriptor, .. } => {
                        Some(("session_changed", descriptor.session_id))
                    }
                    R8Op::ApprovalRequest(r) => Some(("approval_request", r.session_id)),
                    R8Op::ApprovalRules { session_id, .. } => Some(("approval_rules", session_id)),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };
    let open = |rig: &mut Rig, sid: &str, pgen: &str| -> String {
        let info = crate::session_protocol::host::ApprovalInfo {
            tool: "Bash".into(),
            summary: "rm -rf build".into(),
            always_rules: Vec::new(),
        };
        let (opened, fx) =
            rig.rt
                .host
                .open_approval_at(sid, pgen, info, rig.now.mono, rig.now.host.wall_ms);
        rig.rt.apply(fx);
        rig.route();
        rig.pump();
        opened.unwrap()
    };
    let pending = |rig: &mut Rig| -> Vec<String> {
        rig.attached("ch-appr")
            .registry()
            .pending_approvals()
            .map(|a| a.approval_id.clone())
            .collect()
    };
    rescope(&mut rig, vec![(SID, &h1)]);
    assert_eq!(rig.list("ch-appr"), vec![SID.to_string()]);

    // 1. Its approval and a session rule: in the service's registry.
    let approval = open(&mut rig, SID, PGEN);
    let rule = r8::AlwaysRule {
        rule_id: "s-0123456789abcdef".into(),
        label: "Always allow `cargo test` in Atem for this session".into(),
        scope: "session".into(),
    };
    let fx = rig
        .rt
        .host
        .set_approval_rules(SID, PGEN, vec![rule])
        .unwrap();
    rig.run(|_, _| ((), fx));
    rig.pump();
    assert_eq!(
        sent(&mut rig),
        vec![
            ("approval_request", SID.into()),
            ("approval_rules", SID.into())
        ]
    );
    assert_eq!(pending(&mut rig), vec![approval.clone()]);

    // 2. Out of its scope: the snapshot, the approval dropped with `SID`.
    rescope(&mut rig, vec![(SID, &h3)]);
    assert_eq!(sent(&mut rig), vec![("sessions", String::new())]);
    assert!(rig.attached("ch-appr").registry().session(SID).is_none());
    assert_eq!(pending(&mut rig), Vec::<String>::new());

    // 3. Back: the descriptor, then the approval and the rules again.
    rescope(&mut rig, vec![(SID, &h1)]);
    assert_eq!(
        sent(&mut rig),
        vec![
            ("session_changed", SID.into()),
            ("approval_request", SID.into()),
            ("approval_rules", SID.into()),
        ]
    );
    assert!(rig.attached("ch-appr").registry().session(SID).is_some());
    assert_eq!(pending(&mut rig), vec![approval.clone()]);
    assert_eq!(rig.rt.host.pending_approvals(SID), vec![approval]);
    assert_eq!(rig.attached("ch-appr").registry().lists_requested(), 0);

    // One pass losing `SID` and bringing `SID_B` in: one snapshot, then
    // `SID_B`'s approval (opened while out of scope, never sent).
    let other = open(&mut rig, SID_B, PGEN_B);
    assert_eq!(sent(&mut rig), vec![]);
    rescope(&mut rig, vec![(SID, &h3), (SID_B, &h1)]);
    assert_eq!(
        sent(&mut rig),
        vec![
            ("sessions", SID_B.into()),
            ("approval_request", SID_B.into()),
        ]
    );
    let registry = rig.attached("ch-appr").registry();
    assert_eq!(registry.session_ids(), vec![SID_B.to_string()]);
    assert_eq!(registry.lists_requested(), 0);
    assert_eq!(pending(&mut rig), vec![other]);
}

/// A `projects` scope and the registry's `seq` (§4, §R9.6) on the real
/// path (`ProjectScopes` asking a table agent, the hashes handed to the
/// session host as the bridge's pass does; r9's filter reads the session
/// host's copy): the bot's scope names `SID`'s project under one kid and
/// `SID_B`'s under another.
/// - While the hashes are pending (locked), the sessions' changes spend no
///   `seq` of the bot's.
/// - Once each kid's hashes are known, the bot gets each session once, as
///   it comes into scope (a kid that changes nothing for it sends
///   nothing); the first change after its next snapshot lands at that
///   snapshot's `seq` + 1.
/// - The agent no longer retains the first kid (`NOT_RETAINED` at the
///   retention check): `SID` leaves the bot's scope, and the bot is sent
///   one unsolicited `sessions` snapshot (no `re`) at its next `seq`,
///   which leaves `SID` out: its registry client takes it with no list
///   wanted, and its next change applies (agreed with Astation, #120
///   7689564172). The phone, which sees every session, is sent nothing.
/// - `SID_B`'s removal reaches it at its next `seq`, before the runtime
///   forgets the session's hashes.
#[test]
fn a_projects_scope_spends_no_seq_out_of_scope_and_a_session_it_loses_leaves_its_list() {
    use crate::runtime::project_scope::{
        CredAgentHasher, ProjectScopes, RETRY, REVALIDATE, TableAgent,
    };
    use std::time::Instant;
    const KID_A: &str = "0a0b0c0d";
    const KID_B: &str = "0e0f1011";
    let hash = |kid: &str, digit: char| format!("h1.{kid}.{}", digit.to_string().repeat(64));
    let (mine_a, other_a) = (hash(KID_A, '1'), hash(KID_A, '2'));
    let (mine_b, other_b) = (hash(KID_B, '3'), hash(KID_B, '4'));
    let wall = r9log::host_now().wall_ms;
    let mut rig = Rig::with(|log| {
        log.add_service_projects(
            "svc-proj",
            &[HOST],
            Some(&[mine_a.as_str(), other_b.as_str()]),
            None,
            &["prompt", "view"],
            wall + 3_600_000,
        );
    });
    let (mine, other) = ("github.com/agora/mine", "github.com/agora/other");
    let agent = TableAgent::new(false);
    agent.table.lock().unwrap().extend([
        ((mine.into(), KID_A.into()), mine_a.clone()),
        ((other.into(), KID_A.into()), other_a),
        ((mine.into(), KID_B.into()), mine_b),
        ((other.into(), KID_B.into()), other_b),
    ]);
    let mut scopes = ProjectScopes::new(std::sync::Arc::new(CredAgentHasher {
        agent: agent.clone(),
        astation_id: "astation-1".into(),
    }));
    scopes.session(SID, Some(mine.into()));
    scopes.session(SID_B, Some(other.into()));
    rig.projects = Some(scopes);
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect(
        "ch-proj",
        Identity::service("svc-proj", r9log::auth("svc-proj")),
    );
    // The phone sees every session.
    assert_eq!(
        rig.list("ch-phone"),
        vec![SID.to_string(), SID_B.to_string()]
    );
    // The project pass, as the bridge's (its clock `ahead` of now), until
    // `done`: every session whose hashes changed handed to the session
    // host at once.
    let pass_until =
        |rig: &mut Rig, ahead: std::time::Duration, done: &dyn Fn(&ProjectScopes) -> bool| {
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let kids = rig.engine.scope_project_kids();
                let at = Instant::now() + ahead;
                let fresh = rig.projects.as_mut().unwrap().pass(&kids, at);
                if !fresh.is_empty() {
                    let projects = rig.projects.as_ref().unwrap();
                    let changes = fresh
                        .into_iter()
                        .map(|sid| {
                            let hashes = projects.hashes_of(&sid);
                            (sid, hashes)
                        })
                        .collect();
                    rig.rt.host.registry_rescope_all(changes);
                    let effects = rig.rt.host.take_effects();
                    rig.run(|_, _| ((), effects));
                }
                if done(rig.projects.as_ref().unwrap()) {
                    return;
                }
                assert!(Instant::now() < deadline, "the project pass");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
    let snapshot = |rig: &mut Rig| -> (u64, Vec<String>) {
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("ch-proj").list(mono).unwrap();
        rig.send_frame("ch-proj", &frame);
        rig.events("ch-proj")
            .into_iter()
            .find_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::Sessions { seq, sessions, .. } => {
                        Some((seq, sessions.into_iter().map(|d| d.session_id).collect()))
                    }
                    _ => None,
                },
                _ => None,
            })
            .expect("a sessions reply")
    };
    let changes = |rig: &mut Rig| -> Vec<(String, u64)> {
        rig.pump();
        rig.events("ch-proj")
            .into_iter()
            .filter_map(|e| match e {
                CEvent::Session(m) => match m.op {
                    R8Op::SessionChanged {
                        seq, descriptor, ..
                    } => Some((descriptor.session_id, seq)),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };
    let activity = |rig: &mut Rig, sid: &str, a: r8::Activity| {
        let wall = rig.now.host.wall_ms;
        let fx = rig.rt.host.set_activity(sid, a, wall).unwrap();
        rig.run(|_, _| ((), fx));
    };
    let kids: std::collections::BTreeSet<String> = [KID_A, KID_B].map(String::from).into();

    // Locked: pending, so out of scope; the sessions' changes spend nothing.
    pass_until(&mut rig, std::time::Duration::ZERO, &|p| {
        p.failure_of(KID_A).is_some() && p.failure_of(KID_B).is_some()
    });
    let (s0, listed) = snapshot(&mut rig);
    assert!(listed.is_empty());
    activity(&mut rig, SID, r8::Activity::Working);
    let fx = rig
        .rt
        .host
        .set_model_state(SID_B, Some("sonnet".into()), false);
    rig.run(|_, _| ((), fx));
    assert_eq!(changes(&mut rig), vec![]);
    assert_eq!(snapshot(&mut rig), (s0 + 1, vec![]));

    // Unlocked: each session once, as it comes into scope.
    *agent.unlocked.lock().unwrap() = true;
    pass_until(&mut rig, RETRY, &|p| p.idle(&kids));
    assert_eq!(
        changes(&mut rig),
        vec![(SID.to_string(), s0 + 2), (SID_B.to_string(), s0 + 3)]
    );
    let (s1, listed) = snapshot(&mut rig);
    assert_eq!(
        (s1, listed),
        (s0 + 4, vec![SID.to_string(), SID_B.to_string()])
    );
    activity(&mut rig, SID_B, r8::Activity::Ready);
    assert_eq!(changes(&mut rig), vec![(SID_B.to_string(), s1 + 1)]);

    // The first kid no longer retained: `SID` leaves the scope. The bot is
    // sent one snapshot, unsolicited, at its next `seq`, without `SID`;
    // `SID_B`, still in scope by the other kid, gets no change of its own,
    // and the phone nothing.
    rig.pump();
    rig.events("ch-phone");
    {
        let mut table = agent.table.lock().unwrap();
        table.remove(&(mine.to_string(), KID_A.to_string()));
        table.remove(&(other.to_string(), KID_A.to_string()));
    }
    let lists = rig.attached("ch-proj").registry().lists_requested();
    pass_until(&mut rig, REVALIDATE + RETRY, &|p| {
        p.hashes_of(SID).iter().all(|h| !h.contains(KID_A))
    });
    assert_eq!(rig.rt.host.launch_projects_of(SID).unwrap().len(), 1);
    assert!(
        !rig.rt
            .host
            .sees_session(&attachment_of(&rig, "service:svc-proj"), SID)
    );
    rig.pump();
    let got: Vec<(Option<String>, u64, Vec<String>)> = rig
        .events("ch-proj")
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Session(m) => match m.op {
                R8Op::Sessions { seq, sessions, .. } => Some((
                    m.re,
                    seq,
                    sessions.into_iter().map(|d| d.session_id).collect(),
                )),
                R8Op::SessionChanged { seq, .. } => panic!("a change at {seq}"),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(got, vec![(None, s1 + 2, vec![SID_B.to_string()])]);
    let registry = rig.attached("ch-proj").registry();
    assert_eq!(registry.session_ids(), vec![SID_B.to_string()]);
    assert_eq!(registry.seq(), Some(s1 + 2));
    assert_eq!(registry.lists_requested(), lists, "no gap: no list wanted");
    rig.pump();
    let phone: Vec<CEvent> = rig.events("ch-phone");
    assert!(phone.is_empty(), "{phone:?}");
    activity(&mut rig, SID_B, r8::Activity::Working);
    assert_eq!(changes(&mut rig), vec![(SID_B.to_string(), s1 + 3)]);
    let registry = rig.attached("ch-proj").registry();
    assert_eq!(
        (registry.seq(), registry.lists_requested()),
        (Some(s1 + 3), lists),
        "applied in sequence"
    );
    // A list of its own still works.
    let (s2, listed) = snapshot(&mut rig);
    assert_eq!((s2, listed), (s1 + 4, vec![SID_B.to_string()]));

    // `SID_B` removed: at the bot's next `seq`, then its hashes forgotten.
    let fx = rig.rt.host.remove_session(SID_B);
    rig.run(|_, _| ((), fx));
    rig.rt.host.forget_projects(SID_B);
    rig.pump();
    let removed: Vec<(String, u64, r8::SessionState)> = rig
        .events("ch-proj")
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Session(m) => match m.op {
                R8Op::SessionChanged {
                    seq, descriptor, ..
                } => Some((descriptor.session_id, seq, descriptor.state)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        removed,
        vec![(SID_B.to_string(), s2 + 1, r8::SessionState::Removed)]
    );
    assert_eq!(rig.rt.host.launch_projects_of(SID_B), None);
}

/// §R9.6 "fenced when the issuer is removed or loses `control`", with the
/// change carried in a new client's `hello` (§R9.3: the main route a
/// removal reaches a host): the browser the phone issued holds the lease
/// with terminal input queued at the writer; the Mac connects carrying
/// `change`; the browser is fenced at once (its channel closes, its lease
/// is revoked, its queued bytes are dropped at the write boundary), and it
/// can't come back. (Its raised control state is then pruned at the Mac's
/// own control write: nothing of it is left to order, see
/// `SessionHost::prune_principals`.)
fn a_carried_issuer_change_fences_its_browser(change: impl FnOnce(&mut TestLog)) {
    use crate::session_protocol::fixtures::{HostEvent, HostUnderTest};
    let mut rig = Rig::new();
    rig.link_up();
    let wall = rig.now.host.wall_ms;
    let grant_id = "aaaaaaaa-1111-4111-8111-0000000000c2";
    let (grant, key) = rig.log.grant(
        "dev-phone",
        grant_id,
        HOST,
        1,
        Some(SID),
        &["view", "terminal", "prompt"],
        wall,
        wall + 600_000,
    );
    rig.connect(
        "browser",
        Identity::browser(grant.clone(), key.clone()).unwrap(),
    );
    let read = rig.binding("browser", SID);
    rig.send(
        "browser",
        &json!({"type": "session", "data": {"v": 1, "op": "acquire",
            "id": "aaaaaaaa-0000-4000-8000-0000000000c3", "binding": read, "takeover": false}}),
    );
    assert_eq!(rig.rt.host.lease_epoch(SID), Some(1));
    rig.send(
        "browser",
        &json!({"type": "terminal", "data": {"v": 1, "op": "subscribe", "terminal_id": SID,
            "generation": PGEN, "binding": read}}),
    );
    let stream = rig
        .events("browser")
        .into_iter()
        .find_map(|e| match e {
            CEvent::Family(f) => f
                .data
                .filter(|d| d["op"] == "attached")
                .map(|d| d["stream_id"].clone()),
            _ => None,
        })
        .expect("subscribed");
    let now = rig.rt.now();
    rig.rt.event(&HostEvent::HoldPtyWrites, now).unwrap();
    let mut lease = read.clone();
    lease["lease_epoch"] = json!(1);
    rig.send(
        "browser",
        &json!({"type": "terminal", "data": {"v": 1, "op": "input", "terminal_id": SID,
            "generation": PGEN, "stream_id": stream, "sequence": 0, "bytes": "eA==",
            "binding": lease}}),
    );
    // The Mac connects with the change in its hello.
    change(&mut rig.log);
    let client_log = rig.log.log.clone();
    rig.advance(1000);
    rig.connect_with(
        "mac",
        Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
        Some(&client_log),
    );
    rig.attached("mac");
    assert_eq!(rig.m.as_ref().unwrap().head(), client_log.head());
    assert_eq!(rig.refused("browser").0, "closed");
    assert_eq!(rig.rt.host.lease_holder(SID), None);
    let now = rig.rt.now();
    rig.rt.event(&HostEvent::FlushPtyWrites, now).unwrap();
    assert_eq!(rig.rt.counter("pty_writes_dropped").unwrap(), json!(1));
    assert_eq!(rig.rt.counter("pty_writes_remote").unwrap(), json!(0));
    // The grant can't come back.
    rig.advance(1000);
    rig.connect("browser-2", Identity::browser(grant, key).unwrap());
    assert_eq!(rig.refused("browser-2").0, "unauthorized");
}

#[test]
fn an_issuers_removal_carried_in_a_hello_fences_its_browser() {
    a_carried_issuer_change_fences_its_browser(|log| {
        log.remove("dev-phone");
    });
}

#[test]
fn an_issuers_demotion_carried_in_a_hello_fences_its_browser() {
    a_carried_issuer_change_fences_its_browser(|log| {
        log.set_native_roles("dev-phone", &["view"]);
    });
}

/// The rig's clock starts no earlier than the revoked grants' high-water
/// mark its pin seeded from the real wall clock (§R9.6): an engine over
/// the journal reads a rig clock below it as a host clock that went back
/// and refuses browsers until the rig catches up, which failed the
/// revoked-grants tests whenever the pin's writes took over a second (a
/// loaded machine).
#[test]
fn the_rigs_clock_starts_at_or_after_the_pins_seed() {
    let mut rig = Rig::new();
    let seeded = bound_in(&rig.journal.join(revoked::SIDECAR_FILE));
    assert!(
        seeded.high_water <= rig.now.host.wall_ms,
        "seeded {seeded:?}, the rig's wall clock {}",
        rig.now.host.wall_ms
    );
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    let b = browser_of(&mut rig, 1);
    rig.connect("b1", b);
    rig.attached("b1");
}

/// A damaged `revoked_grants` file fails closed: a revocation it held
/// can't be told from none, so every browser grant is refused (`busy`)
/// until any grant it could name has expired (grant lifetime + issue
/// slack after the start); members are unaffected; after that window
/// browsers are admitted again.
#[test]
fn a_damaged_revoked_grants_file_refuses_browsers_until_any_grant_expired() {
    let mut rig = Rig::new();
    std::fs::write(rig.journal.join(REVOKED_GRANTS_FILE), b"{not json").unwrap();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    let grant = |rig: &mut Rig, n: u32| {
        let wall = rig.now.host.wall_ms;
        rig.log.grant(
            "dev-phone",
            &format!("aaaaaaaa-1111-4111-8111-0000000000{n:02}"),
            HOST,
            1,
            None,
            &["view"],
            wall,
            wall + 600_000,
        )
    };
    let (g, k) = grant(&mut rig, 1);
    rig.connect("b1", Identity::browser(g, k).unwrap());
    assert_eq!(rig.refused("b1").0, "busy");
    rig.advance(1000);
    rig.connect("ph", phone());
    rig.attached("ph");
    rig.advance(GRANT_MAX_LIFETIME_MS + GRANT_ISSUED_AHEAD_MS - 60_000);
    let (g, k) = grant(&mut rig, 2);
    rig.connect("b2", Identity::browser(g, k).unwrap());
    assert_eq!(rig.refused("b2").0, "busy");
    rig.advance(61_000);
    let (g, k) = grant(&mut rig, 3);
    rig.connect("b3", Identity::browser(g, k).unwrap());
    rig.attached("b3");
}

/// A restart of the engine over the same journal (the session host stays).
fn restart_engine(rig: &mut Rig) {
    rig.link_down();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
}

fn revoked_grant_id(n: u32) -> String {
    format!("aaaaaaaa-1111-4111-8111-0000000000{n:02}")
}

/// A browser grant from the phone, issued now, 50 min long.
pub(super) fn browser_of(rig: &mut Rig, n: u32) -> Identity {
    let wall = rig.now.host.wall_ms;
    let (g, k) = rig.log.grant(
        "dev-phone",
        &revoked_grant_id(n),
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 50 * 60_000,
    );
    Identity::browser(g, k).unwrap()
}

fn revoke_from(rig: &mut Rig, phone: &str, grant_id: &str) -> Vec<CEvent> {
    let mono = rig.now.host.mono_ms;
    let (_, frame) = rig.attached(phone).revoke_grant(grant_id, mono).unwrap();
    rig.send_frame(phone, &frame);
    rig.events(phone)
}

fn assert_quarantined(rig: &mut Rig, handle: &str, identity: Identity) {
    rig.advance(1000);
    rig.connect(handle, identity);
    assert_eq!(
        rig.refused(handle),
        ("busy".into(), Some("revoked grants unreadable".into())),
        "{handle}"
    );
}

/// Astation's finding: A revoked and still valid; the file damaged; a
/// restart quarantines; a native revocation of B during the quarantine
/// rewrites the file; a restart before A expires must still refuse A (and
/// every browser grant): the rewrite carries the quarantine record, and the
/// damaged bytes are kept aside.
#[test]
fn a_revocation_during_the_quarantine_keeps_it_across_a_restart() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let a = browser_of(&mut rig, 1);
    rig.connect("a1", a.clone());
    rig.attached("a1");
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. }))
    );
    let file = rig.journal.join(REVOKED_GRANTS_FILE);
    std::fs::write(&file, b"{not json").unwrap();

    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "a2", a.clone());
    let events = revoke_from(&mut rig, "ph2", &revoked_grant_id(2));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "a revocation succeeds during the quarantine: {events:?}"
    );
    let aside: Vec<_> = std::fs::read_dir(&rig.journal)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("revoked_grants.damaged-")
        })
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(std::fs::read(aside[0].path()).unwrap(), b"{not json");

    restart_engine(&mut rig);
    assert_quarantined(&mut rig, "a3", a.clone());
    // Most of the window later, another restart: still refused.
    rig.advance(revoked::SAFE_WINDOW_MS - 5 * 60_000);
    restart_engine(&mut rig);
    assert_quarantined(&mut rig, "a4", a.clone());
    // The wall clock passed the end, but this engine hasn't seen the
    // window on its monotonic clock.
    rig.advance(10 * 60_000);
    let fresh = browser_of(&mut rig, 3);
    assert_quarantined(&mut rig, "c1", fresh);
    rig.advance(revoked::SAFE_WINDOW_MS);
    let fresh = browser_of(&mut rig, 4);
    rig.advance(1000);
    rig.connect("c2", fresh);
    rig.attached("c2");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains("quarantine"), "{text}");
    assert!(text.contains(&revoked_grant_id(2)), "{text}");
}

/// Interrupted persistence: a crash after each step of the write that
/// first records the quarantine (keeping the damaged file aside), and of a
/// later revocation's write over a recorded file, comes back quarantined.
#[test]
fn a_crash_at_any_step_of_the_quarantine_writes_comes_back_quarantined() {
    use revoked::Step;
    for step in [
        Step::Aside,
        Step::SidecarWritten,
        Step::TempWritten,
        Step::Renamed,
    ] {
        // The first write (at the first pass after the damage was found).
        let mut rig = Rig::new();
        let file = rig.journal.join(REVOKED_GRANTS_FILE);
        std::fs::write(&file, b"{not json").unwrap();
        rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
        rig.engine.revoked_crash = Some(step);
        rig.link_up();
        rig.advance(100);
        // "Crash": a new engine over what is on disk.
        restart_engine(&mut rig);
        rig.connect("ph", phone());
        rig.attached("ph");
        let b = browser_of(&mut rig, 1);
        assert_quarantined(&mut rig, "b1", b);
        let kept = std::fs::read_dir(&rig.journal)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("revoked_grants.damaged-")
            })
            .count();
        assert!(kept >= 1, "{step:?}: the damaged file is kept aside");

        // A later revocation's write, over a recorded file (the damaged
        // file is aside by then: that write has no `Aside` step).
        rig.advance(100);
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        assert!(text.contains("quarantine"), "{step:?}: {text}");
        if step == Step::Aside {
            continue;
        }
        rig.engine.revoked_crash = Some(step);
        let events = revoke_from(&mut rig, "ph", &revoked_grant_id(9));
        assert_eq!(
            Rig::last_error(&events),
            Some(("busy".into(), Some("revocation not recorded".into()))),
            "{step:?}"
        );
        restart_engine(&mut rig);
        let b = browser_of(&mut rig, 2);
        assert_quarantined(&mut rig, "b2", b);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("quarantine"), "{step:?}: {text}");
    }
}

fn aside_count(rig: &Rig, prefix: &str) -> usize {
    std::fs::read_dir(&rig.journal)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .count()
}

/// The quarantine's sidecar (`revoked_quarantine`) unreadable fails
/// closed: browser grants are refused `busy` "revoked grants unreadable"
/// (the bound rebuilt from the journal's newest write time, at least the
/// window on both clocks); the damaged sidecar is kept aside and a readable
/// one written; a missing sidecar with a damaged file kept aside is the
/// same. Members and native revocations are unaffected.
#[test]
fn an_unreadable_quarantine_sidecar_fails_closed() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. }))
    );
    let sidecar = rig.journal.join("revoked_quarantine");
    assert!(sidecar.exists(), "a revocation writes the sidecar first");
    std::fs::write(&sidecar, b"{\"v\":1,\"until\":").unwrap();

    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    let b = browser_of(&mut rig, 2);
    assert_quarantined(&mut rig, "b1", b);
    let events = revoke_from(&mut rig, "ph2", &revoked_grant_id(3));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    assert_eq!(aside_count(&rig, "revoked_quarantine.damaged-"), 1);
    let text = std::fs::read_to_string(&sidecar).unwrap();
    let bound: Value = serde_json::from_str(&text).unwrap();
    assert!(
        bound["until"].as_u64().unwrap() >= rig.now.host.wall_ms,
        "{text}"
    );
    // Still refused after a restart late in the window.
    rig.advance(revoked::SAFE_WINDOW_MS - 60_000);
    restart_engine(&mut rig);
    let b = browser_of(&mut rig, 4);
    assert_quarantined(&mut rig, "b2", b);
    // The window on both clocks of this engine: admitted again.
    rig.advance(revoked::SAFE_WINDOW_MS + 1000);
    let b = browser_of(&mut rig, 5);
    rig.advance(1000);
    rig.connect("b3", b);
    rig.attached("b3");

    // A missing sidecar while a damaged file is kept aside: the same.
    std::fs::remove_file(&sidecar).unwrap();
    restart_engine(&mut rig);
    let b = browser_of(&mut rig, 6);
    assert_quarantined(&mut rig, "b4", b);
}

/// The wall clock below the high-water mark the revoked grants were
/// written at (it went back): browser grants are refused `busy` "host
/// clock went back" until it catches up, across a restart too; a live
/// browser is still fenced by a native revocation meanwhile.
#[test]
fn a_wall_clock_below_the_high_water_mark_refuses_browsers() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let live = browser_of(&mut rig, 1);
    rig.connect("live", live);
    rig.attached("live");
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(9));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. }))
    );
    let high_water = rig.now.host.wall_ms;

    // Ten minutes back, in this process.
    rig.now.host.wall_ms -= 10 * 60_000;
    rig.advance(1000);
    let b = browser_of(&mut rig, 2);
    rig.connect("b1", b);
    assert_eq!(
        rig.refused("b1"),
        ("busy".into(), Some("host clock went back".into()))
    );
    // A native revocation still fences the live browser.
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    assert_eq!(rig.refused("live").0, "closed");

    // Across a restart.
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    rig.advance(1000);
    let b = browser_of(&mut rig, 3);
    rig.connect("b2", b);
    assert_eq!(
        rig.refused("b2"),
        ("busy".into(), Some("host clock went back".into()))
    );
    // Caught up: admitted.
    let left = high_water - rig.now.host.wall_ms;
    rig.advance(left + 1000);
    let b = browser_of(&mut rig, 4);
    rig.advance(1000);
    rig.connect("b3", b);
    rig.attached("b3");
}

/// The hard link that keeps a damaged file aside fails (EPERM): the
/// damaged file is never replaced, a revocation is answered `busy`
/// "revocation not recorded", and a restart is quarantined again.
#[test]
fn a_failing_hard_link_never_replaces_the_damaged_file() {
    let mut rig = Rig::new();
    let file = rig.journal.join(REVOKED_GRANTS_FILE);
    std::fs::write(&file, b"{not json").unwrap();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.engine.revoked_crash = Some(revoked::Step::Link);
    rig.link_up();
    rig.connect("ph", phone());
    rig.attached("ph");
    let b = browser_of(&mut rig, 1);
    assert_quarantined(&mut rig, "b1", b);
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(2));
    assert_eq!(
        Rig::last_error(&events),
        Some(("busy".into(), Some("revocation not recorded".into())))
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"{not json");
    assert_eq!(aside_count(&rig, "revoked_grants.damaged-"), 0);
    restart_engine(&mut rig);
    let b = browser_of(&mut rig, 3);
    assert_quarantined(&mut rig, "b2", b);
}

/// A persistent failure after the aside link (its directory fsync): the
/// retries (once a second, and each revocation) reuse the one aside link
/// instead of making one per retry.
#[test]
fn a_persistent_failure_after_the_aside_link_reuses_it() {
    let mut rig = Rig::new();
    let file = rig.journal.join(REVOKED_GRANTS_FILE);
    std::fs::write(&file, b"{not json").unwrap();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.engine.revoked_crash = Some(revoked::Step::Aside);
    rig.link_up();
    rig.connect("ph", phone());
    rig.attached("ph");
    for _ in 0..10 {
        rig.advance(1100);
    }
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(2));
    assert_eq!(aside_count(&rig, "revoked_grants.damaged-"), 1);
    assert_eq!(std::fs::read(&file).unwrap(), b"{not json");
    // Once it works, the same aside is kept and the record written.
    rig.engine.revoked_crash = None;
    rig.advance(1100);
    assert_eq!(aside_count(&rig, "revoked_grants.damaged-"), 1);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("quarantine"), "{text}");
}

/// The revoked grants journal full (256 junk ids): a real revocation is
/// still in effect for the live browser (fenced at once, fail closed),
/// though answered `busy` "revoked grants journal full".
#[test]
fn a_full_revoked_grants_journal_still_fences_the_live_browser() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    rig.advance(1000);
    let wall = rig.now.host.wall_ms;
    let grant_id = "aaaaaaaa-1111-4111-8111-0000000000f1";
    let (grant, key) = rig.log.grant(
        "dev-phone",
        grant_id,
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.connect("browser", Identity::browser(grant, key).unwrap());
    rig.attached("browser");
    for n in 0..256u32 {
        let junk = format!("eeeeeeee-0000-4000-8000-{n:012}");
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("phone").revoke_grant(&junk, mono).unwrap();
        rig.send_frame("phone", &frame);
    }
    rig.events("phone");
    let mono = rig.now.host.mono_ms;
    let (_, frame) = rig.attached("phone").revoke_grant(grant_id, mono).unwrap();
    rig.send_frame("phone", &frame);
    let events = rig.events("phone");
    assert_eq!(
        Rig::last_error(&events),
        Some(("busy".into(), Some("revoked grants journal full".into())))
    );
    assert_eq!(rig.refused("browser").0, "closed");
}

/// runtime.log lines the router's input drives (refused envelopes,
/// duplicate opens, unmatched acknowledgments) are rate-limited like
/// refusal lines: a flood writes at most 20 a window plus one summary.
#[test]
fn router_driven_log_lines_are_rate_limited() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ph", phone());
    let before = rig.engine.input_lines_written();
    for _ in 0..500 {
        rig.envelope_in("{\"not\":\"an envelope\"}");
        rig.envelope_in(&envelope::open("ph", Transport::Relay));
        rig.relay_in(&json!({"type": "relay", "op": "push_ack", "acks": []}));
    }
    assert!(
        rig.engine.input_lines_written() - before <= 20,
        "{}",
        rig.engine.input_lines_written() - before
    );
    rig.advance(10_000);
    rig.envelope_in("{\"not\":\"an envelope\"}");
    // The next window: the summary and the line.
    assert!(rig.engine.input_lines_written() - before <= 22);
}

/// The `membership` op judges the record's own bytes strictly, as the
/// `hello` route does: an entry with a duplicate key (a garbage `sig`
/// before the real one) is `invalid_request`, never re-serialized into a
/// valid entry (last key wins) and applied.
#[test]
fn a_membership_op_with_a_duplicate_key_is_refused() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ph", phone());
    let removal = rig.log.remove("svc-bot").to_string();
    assert!(removal.contains("\"sig\":"));
    let dup = removal.replacen("\"sig\":", "\"sig\":\"AAAA\",\"sig\":", 1);
    let plain = format!(
        r#"{{"type":"session","data":{{"v":1,"op":"membership","id":"aaaaaaaa-0000-4000-8000-0000000000d1","entries":[{dup}]}}}}"#
    );
    let head = rig.m.as_ref().unwrap().head();
    let (att, authority) = match &rig.engine.chans["ph"].phase {
        Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
        _ => panic!("open"),
    };
    rig.run(|e, p| ((), e.on_record(&att, &authority, plain.as_bytes(), p)));
    rig.pump();
    let events = rig.events("ph");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("invalid_request".into()),
        "{events:?}"
    );
    assert_eq!(rig.m.as_ref().unwrap().head(), head);
}

/// §R9.3 step 5 for a browser: its issuer is only in a later window of the
/// client's carriage (`more`), so the hello is `membership_incomplete`
/// (reconnect with the next window), not "invalid grant"; with the whole
/// log carried, the browser is admitted.
#[test]
fn a_browser_whose_issuer_is_in_a_later_window_is_membership_incomplete() {
    let mut rig = Rig::new();
    rig.link_up();
    for n in 0..65 {
        rig.log
            .add_native(&format!("dev-n{n:02}"), &["control", "view"]);
    }
    let wall = rig.now.host.wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-n64",
        "aaaaaaaa-1111-4111-8111-0000000000e1",
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 600_000,
    );
    let client_log = rig.log.log.clone();
    rig.connect_with(
        "b1",
        Identity::browser(grant.clone(), key.clone()).unwrap(),
        Some(&client_log),
    );
    assert_eq!(rig.refused("b1").0, "membership_incomplete");
    // The first window was committed; the next hello carries the rest.
    rig.advance(1000);
    rig.connect_with(
        "b2",
        Identity::browser(grant, key).unwrap(),
        Some(&client_log),
    );
    rig.attached("b2");
    assert_eq!(rig.m.as_ref().unwrap().head(), client_log.head());
}

/// Design I.5.8 ("Native senders"), VII.A test 20: a native member holds
/// a caught-up channel while its `hello` carriage left this host holding
/// the native's own head (the host there already, or brought there), and
/// only on that open channel, with its own key: a service never counts, a
/// carriage the window cut short (`more`) doesn't, and a closed channel
/// stops counting.
#[test]
fn a_native_is_caught_up_while_its_channel_carried_the_host_to_its_head() {
    let mut rig = Rig::new();
    rig.link_up();
    let key = |rig: &Rig, id: &str| {
        rig.log
            .log
            .member(id)
            .unwrap()
            .member
            .auth_key
            .as_bytes()
            .to_vec()
    };
    let phone_key = key(&rig, "dev-phone");
    assert!(!rig.engine.native_caught_up("member:dev-phone", &phone_key));
    // Its head is the host's.
    rig.connect("ph", phone());
    rig.attached("ph");
    assert!(rig.engine.native_caught_up("member:dev-phone", &phone_key));
    assert!(
        !rig.engine
            .native_caught_up("member:dev-phone", b"another key")
    );
    assert_eq!(
        rig.engine.caught_up_natives(),
        vec![("member:dev-phone".to_string(), phone_key.clone())]
    );
    // A service is no native, whatever its carriage (one `init` a second).
    rig.advance(1000);
    rig.connect("bot", bot());
    rig.attached("bot");
    assert!(
        !rig.engine
            .native_caught_up("service:svc-bot", &key(&rig, "svc-bot"))
    );
    // The channel closes: no longer.
    rig.envelope_in(&envelope::close("ph", None));
    assert!(!rig.engine.native_caught_up("member:dev-phone", &phone_key));
    // A phone 65 entries ahead: its first carriage brings the host 64 of
    // them (`more`), not to its head; the next one does.
    for n in 0..65 {
        rig.log
            .add_native(&format!("dev-n{n:02}"), &["control", "view"]);
    }
    let client_log = rig.log.log.clone();
    rig.advance(1000);
    rig.connect_with("ph2", phone(), Some(&client_log));
    rig.attached("ph2");
    assert_ne!(rig.m.as_ref().unwrap().head(), client_log.head());
    assert!(!rig.engine.native_caught_up("member:dev-phone", &phone_key));
    rig.advance(1000);
    rig.connect_with("ph3", phone(), Some(&client_log));
    rig.attached("ph3");
    assert_eq!(rig.m.as_ref().unwrap().head(), client_log.head());
    assert!(rig.engine.native_caught_up("member:dev-phone", &phone_key));
}

/// Design I.5.8 ("whose carriage"), Task 19 review M2: a native's
/// `membership` op updates its channel's caught-up standing as its `hello`
/// did. Its carriage stops at a deferred entry: not caught up (the host
/// doesn't hold what it carried last), and still not after the wait ends
/// by another carrier's approval; once it carries the head the host holds,
/// caught up again. An empty carriage changes nothing.
#[test]
fn a_membership_op_updates_the_natives_caught_up_standing() {
    let mut rig = Rig::new();
    rig.link_up();
    let phone_key = rig
        .log
        .log
        .member("dev-phone")
        .unwrap()
        .member
        .auth_key
        .as_bytes()
        .to_vec();
    let caught_up = |rig: &Rig| rig.engine.native_caught_up("member:dev-phone", &phone_key);
    rig.connect("ph", phone());
    rig.attached("ph");
    assert!(caught_up(&rig));
    let op = |entries: Vec<Value>| {
        json!({"type": "session", "data": {"v": 1, "op": "membership",
            "id": new_id(), "entries": entries}})
    };
    // A pending `recovery_add`, and an entry its subject signed: deferred.
    let recovery = rig.log.recovery_add("dev-new");
    let recovery_hash = rig.log.entries.last().unwrap().hash();
    let body = rig.log.log.draft(
        "dev-new",
        rig.now.host.wall_ms,
        &atem_client::membership::entry::Action::Remove {
            device_id: "dev-phone".into(),
        },
    );
    let deferred =
        atem_client::membership::sign_entry(&rig.log.keys, &r9log::auth("dev-new"), body)
            .unwrap()
            .object()
            .to_json();
    rig.send("ph", &op(vec![recovery, deferred]));
    assert!(rig.m.as_ref().unwrap().deferred_stop().is_some());
    assert!(
        !caught_up(&rig),
        "the host doesn't hold what it carried last"
    );
    // An empty carriage changes nothing.
    rig.send("ph", &op(vec![]));
    assert!(!caught_up(&rig));
    // The wait ends by the Mac's approval, carried by another device: the
    // phone carried nothing since, so it stays not caught up.
    let approve = rig.log.append(
        r9log::MAC,
        atem_client::membership::entry::Action::RecoveryApprove {
            target: recovery_hash,
        },
    );
    let entry = StrictValue::parse(approve.to_string().as_bytes(), usize::MAX).unwrap();
    {
        let now = rig.now.host.clone();
        let m = rig.m.as_mut().unwrap();
        let mut fences = HostFences::new(&mut rig.rt.host);
        m.apply_carriage(&[entry], &now, &mut fences);
    }
    assert_eq!(rig.m.as_ref().unwrap().deferred_stop(), None);
    assert!(!caught_up(&rig), "no re-carry, no standing");
    // It carries the head the host holds now: caught up again.
    rig.send("ph", &op(vec![approve]));
    assert!(caught_up(&rig));
}

/// Re-review N1a: a grant revoked while it isn't live and the wall clock
/// is behind the high-water mark is kept for the window after the host's
/// trusted time (`max(wall, high_water)`), not after the rolled-back wall
/// time: when the clock returns, the grant is still refused.
#[test]
fn a_revocation_while_the_clock_is_behind_outlives_the_rollback() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    // W: A issued, 50 min; another revocation sets the high-water mark.
    let a = browser_of(&mut rig, 1);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(9));
    // Two hours back; A (not live) revoked.
    rig.now.host.wall_ms -= 120 * 60_000;
    rig.advance(1000);
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    // 70 min later on both clocks, then the wall clock is back (W + 11).
    rig.advance(70 * 60_000);
    rig.now.host.wall_ms += 60 * 60_000;
    rig.advance(1000);
    rig.connect("a1", a);
    assert_eq!(rig.refused("a1").0, "unauthorized");
}

/// Re-review N1b: a live browser admitted at a later wall time than its
/// revocation (the clock went back in between) is kept until its expiry;
/// the high-water mark covers that entry, so a quarantine after one damage
/// lasts until the grant's true end. A is issued 20 min after the rig's
/// start, past the window after the high-water mark the pin seeded: that
/// mark alone ends a quarantine before A does.
#[test]
fn a_live_revocation_during_a_rollback_outlives_one_damage() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(20 * 60_000);
    let a = browser_of(&mut rig, 1); // W: until W + 50; the seed + 65 is W + 45
    rig.connect("a1", a.clone());
    rig.attached("a1");
    rig.now.host.wall_ms -= 120 * 60_000;
    rig.advance(1000);
    let events = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    let file = rig.journal.join(REVOKED_GRANTS_FILE);
    std::fs::write(&file, b"{not json").unwrap();
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "a2", a.clone());
    rig.advance(revoked::SAFE_WINDOW_MS + 2000);
    // W + 47: past the window on both clocks and past the seed's floor
    // (W + 45); A is still valid.
    rig.now.host.wall_ms += 102 * 60_000;
    rig.advance(1000);
    assert_quarantined(&mut rig, "a3", a);
}

/// Re-review N2a (Astation's comment 6308222846): `revoked_grants` missing
/// next to its sidecar is lost, not fresh: browsers are quarantined, the
/// phone and native revocations keep working.
#[test]
fn a_missing_revoked_grants_next_to_its_sidecar_is_quarantined() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let a = browser_of(&mut rig, 1);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    assert!(rig.journal.join(revoked::SIDECAR_FILE).exists());
    std::fs::remove_file(rig.journal.join(REVOKED_GRANTS_FILE)).unwrap();
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "a1", a);
    let events = revoke_from(&mut rig, "ph2", &revoked_grant_id(2));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CEvent::GrantRevoked { .. })),
        "{events:?}"
    );
    let text = std::fs::read_to_string(rig.journal.join(REVOKED_GRANTS_FILE)).unwrap();
    assert!(
        text.contains("quarantine") && text.contains(&revoked_grant_id(2)),
        "{text}"
    );
}

/// Re-review N2a during an active quarantine: the main file lost keeps the
/// earlier end and covers a revocation made during it (kept past that
/// end).
#[test]
fn a_missing_revoked_grants_during_a_quarantine_keeps_its_end() {
    let mut rig = Rig::new();
    std::fs::write(rig.journal.join(REVOKED_GRANTS_FILE), b"{not json").unwrap();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.attached("ph");
    rig.advance(30 * 60_000); // the quarantine ends at about T + 65
    let c = browser_of(&mut rig, 1); // issued T + 30, valid until T + 80
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1)); // kept until T + 95
    std::fs::remove_file(rig.journal.join(REVOKED_GRANTS_FILE)).unwrap();
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "c1", c.clone());
    rig.advance(37 * 60_000); // T + 67: past the old end, C still valid
    assert_quarantined(&mut rig, "c2", c);
}

/// Re-review N2b: `revoked_grants` damaged while the sidecar is missing
/// and nothing is kept aside yet (after the wall clock went back) is not a
/// fresh profile: the bound is rebuilt (here from the journal's write
/// times) and A stays refused when the clock returns.
#[test]
fn a_damaged_file_with_a_missing_sidecar_after_a_rollback_is_quarantined() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let a = browser_of(&mut rig, 1);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1)); // until W + 65
    let written = rig.now.host.wall_ms;
    rig.now.host.wall_ms -= 120 * 60_000;
    std::fs::write(rig.journal.join(REVOKED_GRANTS_FILE), b"{not json").unwrap();
    std::fs::remove_file(rig.journal.join(revoked::SIDECAR_FILE)).unwrap();
    set_journal_mtimes(&rig.journal, written);
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "a2", a.clone());
    rig.advance(revoked::SAFE_WINDOW_MS + 2000);
    rig.now.host.wall_ms += 60 * 60_000;
    rig.advance(1000);
    assert_quarantined(&mut rig, "a3", a);
}

/// Re-review L4: the modification-time floor decides. The journal was
/// last written 40 min after the last revocation (the session journal),
/// then the wall clock went back; the revoked grants and the sidecar are
/// lost. The quarantine lasts until that write time + the window, past
/// every other floor (now + window, the entries' window).
#[test]
fn the_journal_write_time_floor_decides_a_lost_bound() {
    let mut rig = Rig::new();
    rig.engine = R9Host::new(Limits::default(), Some(&rig.journal));
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1)); // until W + 65
    let w = rig.now.host.wall_ms;
    std::fs::write(rig.journal.join(REVOKED_GRANTS_FILE), b"{not json").unwrap();
    std::fs::remove_file(rig.journal.join(revoked::SIDECAR_FILE)).unwrap();
    set_journal_mtimes(&rig.journal, w + 40 * 60_000);
    restart_engine(&mut rig);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    let b = browser_of(&mut rig, 2);
    assert_quarantined(&mut rig, "b1", b);
    // W + 67, on both clocks: every other floor has passed.
    rig.advance(revoked::SAFE_WINDOW_MS + 2000);
    let b = browser_of(&mut rig, 3);
    assert_quarantined(&mut rig, "b2", b);
    // Past W + 105: admitted.
    rig.advance(40 * 60_000);
    let b = browser_of(&mut rig, 4);
    rig.advance(1000);
    rig.connect("b3", b);
    rig.attached("b3");
}

/// Sets the modification time of the journal directory, its entries and
/// those one level down to `wall_ms` (never through a symlink).
fn set_journal_mtimes(dir: &std::path::Path, wall_ms: u64) {
    use std::os::unix::ffi::OsStrExt;
    fn set(path: &std::path::Path, wall_ms: u64) {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let t = libc::timespec {
            tv_sec: (wall_ms / 1000) as libc::time_t,
            tv_nsec: ((wall_ms % 1000) * 1_000_000) as libc::c_long,
        };
        let times = [t, t];
        // SAFETY: a valid C path and two timespecs for the call.
        let r = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(r, 0, "{}", path.display());
    }
    for e in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        if e.file_type().unwrap().is_dir() {
            for f in std::fs::read_dir(e.path()).unwrap().filter_map(Result::ok) {
                set(&f.path(), wall_ms);
            }
        }
        set(&e.path(), wall_ms);
    }
    set(dir, wall_ms);
}

/// Re-review F1: a pinned host with none of the revoked grants' files lost
/// them (the pin seeds them): quarantined from the pinned list's floor,
/// never fresh. A host without a pinned list and no files is fresh.
#[test]
fn a_pinned_host_without_revoked_grants_files_is_quarantined() {
    let lose = |rig: &Rig| {
        for f in [REVOKED_GRANTS_FILE, revoked::SIDECAR_FILE] {
            std::fs::remove_file(rig.journal.join(f)).unwrap();
        }
    };
    let mut rig = Rig::new();
    lose(&rig);
    let floor = rig.now.host.wall_ms + 30 * 60_000;
    rig.engine = R9Host::with_pairing(
        Limits::default(),
        Some(&rig.journal),
        Some(PairingVouch {
            copy: rig.pairing.revoked_floor.clone(),
            pin_floor: Some(floor),
        }),
    );
    rig.link_up();
    rig.connect("ph", phone());
    rig.attached("ph");
    let b = browser_of(&mut rig, 1);
    assert_quarantined(&mut rig, "b1", b);
    // Past now + window on both clocks, below the floor + window.
    rig.advance(revoked::SAFE_WINDOW_MS + 2000);
    let b = browser_of(&mut rig, 2);
    assert_quarantined(&mut rig, "b2", b);
    rig.advance(30 * 60_000);
    let b = browser_of(&mut rig, 3);
    rig.advance(1000);
    rig.connect("b3", b);
    rig.attached("b3");

    // No pinned list: fresh.
    let mut rig = Rig::new();
    lose(&rig);
    rig.engine = R9Host::with_pairing(Limits::default(), Some(&rig.journal), None);
    rig.link_up();
    rig.advance(1000);
    let b = browser_of(&mut rig, 4);
    rig.connect("b4", b);
    rig.attached("b4");
}

/// Re-review F1: the pin seeds the revoked grants' files (sidecar, then an
/// empty `revoked_grants`), and keeps files a host already has.
#[test]
fn the_pin_seeds_the_revoked_grants_files() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("revoked_floor");
    super::seed_revoked_journal(dir.path(), &copy, 1234).unwrap();
    let floor: Value = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
    assert_eq!(floor, json!({"v": 1, "until": 0, "high_water": 1234}));
    let side: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(revoked::SIDECAR_FILE)).unwrap())
            .unwrap();
    assert_eq!(side, json!({"v": 1, "until": 0, "high_water": 1234}));
    let main = dir.path().join(REVOKED_GRANTS_FILE);
    assert!(
        matches!(revoked::load(&main), revoked::Loaded::Read { ref revoked, quarantine: None } if revoked.is_empty())
    );
    std::fs::write(&main, b"{not json").unwrap();
    super::seed_revoked_journal(dir.path(), &copy, 9999).unwrap();
    assert_eq!(std::fs::read(&main).unwrap(), b"{not json", "kept as it is");
    // The copy only rises.
    super::seed_revoked_journal(dir.path(), &copy, 5).unwrap();
    let floor: Value = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
    assert_eq!(floor, json!({"v": 1, "until": 0, "high_water": 9999}));
}

/// Re-review R1: the revoked grants' bound has a copy in `pairing/`
/// (`revoked_floor`), written before the journal's sidecar, only ever
/// raised. A journal restored from before a revocation (its sidecar below
/// the copy) can't be vouched for: quarantined, and A stays refused.
#[test]
fn a_journal_behind_the_pairing_copy_is_quarantined() {
    let vouched = |rig: &Rig| {
        R9Host::with_pairing(
            Limits::default(),
            Some(&rig.journal),
            Some(PairingVouch {
                copy: rig.pairing.revoked_floor.clone(),
                pin_floor: Some(1),
            }),
        )
    };
    let mut rig = Rig::new();
    rig.engine = vouched(&rig);
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let files = [REVOKED_GRANTS_FILE, revoked::SIDECAR_FILE];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(rig.journal.join(f)).unwrap())
        .collect();
    rig.advance(60_000);
    let a = browser_of(&mut rig, 1);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    let copy: Value =
        serde_json::from_slice(&std::fs::read(&rig.pairing.revoked_floor).unwrap()).unwrap();
    assert!(
        copy["high_water"].as_u64().unwrap() >= rig.now.host.wall_ms,
        "{copy}"
    );
    // The journal's files restored from before the revocation.
    for (f, bytes) in files.iter().zip(before) {
        std::fs::write(rig.journal.join(f), bytes).unwrap();
    }
    rig.link_down();
    rig.engine = vouched(&rig);
    rig.link_up();
    rig.connect("ph2", phone());
    rig.attached("ph2");
    assert_quarantined(&mut rig, "a1", a);
}

/// The engine as `atem runtime` builds it: the pairing's copy of the
/// bound, and the pinned list's floor.
fn vouched_engine(rig: &Rig) -> R9Host {
    R9Host::with_pairing(
        Limits::default(),
        Some(&rig.journal),
        Some(PairingVouch {
            copy: rig.pairing.revoked_floor.clone(),
            pin_floor: crate::session_protocol::membership::pin_wall_floor(&rig.pairing),
        }),
    )
}

/// `atem unpair`, then `atem pair` again (the same list): the journal is
/// kept, the pin seeds over it.
fn repin(rig: &Rig) {
    crate::session_protocol::membership::forget_on_unpair(&rig.pairing).unwrap();
    let pin = HostPin {
        host_id: HOST.into(),
        host_trust_gen: 1,
    };
    crate::session_protocol::membership::MembershipHost::pin(
        &rig.pairing,
        &rig.journal,
        &pin,
        &rig.log.log,
        &secret("host seed"),
    )
    .unwrap();
}

fn bound_in(path: &std::path::Path) -> revoked::Bound {
    match revoked::load_sidecar(path) {
        revoked::SidecarLoaded::Read(b) => b,
        other => panic!("{}: {other:?}", path.display()),
    }
}

/// Re-review N1: a re-pin over an existing journal (unpair, then pair,
/// then a restart) raises the journal's sidecar with the pairing's copy,
/// so the restart is neither quarantined nor read as a journal rolled
/// back; a revoked grant stays refused, a fresh one is admitted. A real
/// rollback of the journal afterwards still fails closed.
#[test]
fn a_repin_over_the_journal_is_no_rollback() {
    let mut rig = Rig::new();
    rig.engine = vouched_engine(&rig);
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let a = browser_of(&mut rig, 1);
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    // The pin comes later on the host's clock than every write so far.
    let written = bound_in(&rig.journal.join(revoked::SIDECAR_FILE)).high_water;
    while r9log::host_now().wall_ms <= written + 10 {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    rig.link_down();
    repin(&rig);
    let copy = bound_in(&rig.pairing.revoked_floor);
    let side = bound_in(&rig.journal.join(revoked::SIDECAR_FILE));
    assert!(copy.high_water > written, "the pin raised the copy");
    // The restart.
    rig.engine = vouched_engine(&rig);
    rig.link_up();
    rig.now.host.wall_ms = rig.now.host.wall_ms.max(copy.high_water) + 1000;
    rig.advance(1000);
    rig.connect("ph2", phone());
    rig.attached("ph2");
    rig.advance(1000);
    let b = browser_of(&mut rig, 2);
    rig.connect("b1", b);
    rig.attached("b1");
    assert_eq!(side, copy, "the pin raised the sidecar with the copy");
    rig.advance(1000);
    rig.connect("a1", a);
    assert_eq!(rig.refused("a1").0, "unauthorized");

    // A real rollback: the journal restored from before a revocation.
    let files = [REVOKED_GRANTS_FILE, revoked::SIDECAR_FILE];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(rig.journal.join(f)).unwrap())
        .collect();
    rig.advance(60_000);
    let c = browser_of(&mut rig, 3);
    let _ = revoke_from(&mut rig, "ph2", &revoked_grant_id(3));
    for (f, bytes) in files.iter().zip(before) {
        std::fs::write(rig.journal.join(f), bytes).unwrap();
    }
    rig.link_down();
    rig.engine = vouched_engine(&rig);
    rig.link_up();
    rig.connect("ph3", phone());
    rig.attached("ph3");
    assert_quarantined(&mut rig, "c1", c);
}

/// Re-review N2: a pin while the engine runs raises the pairing's copy on
/// disk; the engine's next write never lowers it (it reads the file each
/// time) and raises the sidecar with it.
#[test]
fn the_pairing_copy_is_never_lowered_by_a_running_engine() {
    let mut rig = Rig::new();
    rig.engine = vouched_engine(&rig);
    rig.link_up();
    rig.connect("ph", phone());
    rig.advance(1000);
    let far = rig.now.host.wall_ms + 10 * 3_600_000;
    super::seed_revoked_journal(&rig.journal, &rig.pairing.revoked_floor, far).unwrap();
    let _ = revoke_from(&mut rig, "ph", &revoked_grant_id(1));
    let copy = bound_in(&rig.pairing.revoked_floor);
    assert!(copy.high_water >= far, "never lowered: {copy:?}");
    let side = bound_in(&rig.journal.join(revoked::SIDECAR_FILE));
    assert!(
        side.high_water >= copy.high_water,
        "the sidecar is level: {side:?}"
    );
}

/// `control_records` (delegated host-work design II.3.1, plan Task 12) is
/// the op of `host.senders`, which no host advertises in step 3: an op of
/// an unadvertised feature is `unsupported_version` (session-v1 §A), and
/// nothing is applied, answered or fenced.
mod control_records {
    use super::*;
    use atem_client::control::{ApplicationResult, ControlRecord, EffectKind, EffectResult};
    use atem_client::session::host_work::{ALERTS_FEATURE, DELEGATED_FEATURE, SENDERS_FEATURE};
    use atem_client::session::r9::{ControlRecordsResult, RecordResult, control_records_op};

    const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000c1";

    /// A host principal's `interrupt_running`: the right shape, a
    /// signature that nothing verifies (the host refuses before reading it).
    fn record(n: u64) -> ControlRecord {
        let body = json!({
            "type": "atem-host-work-control", "v": 1,
            "account_id": ACCOUNT, "genesis_hash": "11".repeat(32),
            "principal": "host:host-other", "signer": "member:dev-mac",
            "action": "interrupt_running", "revoke_seq": 7,
            "record_id": format!("0b9a8c7d-6e5f-4a3b-9c2d-{n:012x}"),
            "issued_at": 1_793_620_800_000u64,
            "about": {"by": "owner"},
        });
        ControlRecord::parse(
            json!({"body": body, "sig": atem_client::encoding::b64u(&[7u8; 64])})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    /// What `handle` got back for a `control_records` the host was handed:
    /// exactly one message, an error naming the request.
    fn refusal(rig: &mut Rig, handle: &str) -> (String, Option<String>) {
        let sent = control_records_op(ID, &[record(1), record(2)]).unwrap();
        // The client core never sends it to a host that didn't advertise
        // `host.senders`: the host is handed the record directly, as a
        // misbehaving or newer client's would arrive.
        let (att, authority) = match &rig.engine.chans[handle].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("{handle} is open"),
        };
        let plain = sent.to_string().into_bytes();
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        rig.pump();
        let events = rig.events(handle);
        assert_eq!(events.len(), 1, "{events:?}");
        let CEvent::Error(e) = &events[0] else {
            panic!("an error: {events:?}");
        };
        assert_eq!(e.re.as_deref(), Some(ID));
        (e.code.clone(), e.detail.clone())
    }

    #[test]
    fn host_refuses_unadvertised() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        for handle in ["ch-phone", "ch-bot"] {
            for feature in [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE] {
                assert!(
                    !welcome(&mut rig, handle)
                        .features
                        .iter()
                        .any(|f| f == feature),
                    "{feature}"
                );
            }
        }
        // A native: the op is the feature's, so it is not supported here.
        assert_eq!(
            refusal(&mut rig, "ch-phone"),
            (
                "unsupported_version".into(),
                Some("host.senders is not advertised".into())
            )
        );
        // A service has no right to it either way (a native's op).
        assert_eq!(refusal(&mut rig, "ch-bot").0, "forbidden");
        // The channels are as they were: still attached, still served, and
        // no host-work request, relay message or fence came of it.
        assert_eq!(rig.engine.status().attachments, 2);
        assert_eq!(
            rig.list("ch-phone"),
            vec![SID.to_string(), SID_B.to_string()]
        );
        assert_eq!(rig.list("ch-bot"), vec![SID.to_string()]);
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }

    /// Hosting on changes nothing: the host-work features are advertised,
    /// the three delegated ones still are not, and the op is still refused
    /// the same way.
    #[test]
    fn control_records_refused_until_advertised() {
        let mut rig = Rig::new();
        rig.engine.enable_host_work(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            features.iter().any(|f| f == "host.work"),
            "hosting is on: {features:?}"
        );
        for feature in [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE] {
            assert!(!features.iter().any(|f| f == feature), "{feature}");
        }
        assert_eq!(
            refusal(&mut rig, "ch-phone"),
            (
                "unsupported_version".into(),
                Some("host.senders is not advertised".into())
            )
        );
        // Asked again, the same; never a host-work request.
        assert_eq!(refusal(&mut rig, "ch-phone").0, "unsupported_version");
        assert!(rig.engine.take_host_work().is_empty());
    }

    /// The rig with hosting on and the hook's `host.delegated` and
    /// `host.senders`: the phone and the bot connected.
    fn senders_rig() -> Rig {
        let mut rig = Rig::new();
        rig.engine.enable_host_work(true);
        rig.engine.set_delegated_features(true, false);
        rig.engine.set_senders_feature(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        rig
    }

    /// `plain` handed to the host on `handle`'s attachment as a client of
    /// any build would send it (the client core builds no such message).
    fn send_plain(rig: &mut Rig, handle: &str, plain: &Value) -> Vec<CEvent> {
        let (att, authority) = match &rig.engine.chans[handle].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("{handle} is open"),
        };
        let plain = plain.to_string().into_bytes();
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        rig.pump();
        rig.events(handle)
    }

    /// The results a runtime answers for `records`: each `pending`.
    fn pending(records: &[ControlRecord]) -> Vec<RecordResult> {
        records
            .iter()
            .map(|r| RecordResult {
                record_id: r.record_id().into(),
                result: ApplicationResult::Pending,
                effects: vec![EffectResult {
                    effect: EffectKind::Interrupt,
                    result: ApplicationResult::Pending,
                    why: None,
                }],
            })
            .collect()
    }

    /// `host.senders` on (the debug hook, with `host.delegated`, hosting
    /// on): the welcome lists it, and a native's `control_records` is served
    /// (host-work-v1 §11.1, "Carriage"; design II.3.1): read strictly and
    /// handed to the runtime, which holds the control state, with the
    /// carrier's principal (no authority from carrying). Nothing is answered
    /// until the runtime replies: its `control_records_result` (one result
    /// per record), or its refusal naming the request. A service still gets
    /// `forbidden`, and nothing of it reaches the runtime.
    #[test]
    fn control_records_is_handed_to_the_runtime_with_host_senders_on() {
        let mut rig = senders_rig();
        for handle in ["ch-phone", "ch-bot"] {
            let features = welcome(&mut rig, handle).features;
            assert!(
                features.iter().any(|f| f == SENDERS_FEATURE),
                "{features:?}"
            );
        }
        let records = [record(1), record(2)];
        let mono = rig.now.host.mono_ms;
        let (id, frame) = rig
            .attached("ch-phone")
            .send_control_records(&records, mono)
            .unwrap();
        rig.send_frame("ch-phone", &frame);
        assert!(rig.events("ch-phone").is_empty(), "the runtime answers");
        let calls = rig.engine.take_control_records();
        let [call] = calls.as_slice() else {
            panic!("one call: {}", calls.len());
        };
        assert_eq!(
            (call.carrier.as_str(), call.request.id.as_str()),
            ("member:dev-phone", id.as_str())
        );
        assert_eq!(call.request.records, records);
        let results = pending(&records);
        rig.engine
            .control_records_reply(&call.attachment, &id, Ok(results.clone()), mono);
        rig.pump();
        let events = rig.events("ch-phone");
        let [CEvent::Family(message)] = events.as_slice() else {
            panic!("one result: {events:?}");
        };
        let result = ControlRecordsResult::from_data(message.data.as_ref().unwrap()).unwrap();
        assert_eq!((result.re.as_str(), result.results), (id.as_str(), results));
        // The runtime's refusal names the request.
        let (id, frame) = rig
            .attached("ch-phone")
            .send_control_records(&records[..1], mono)
            .unwrap();
        rig.send_frame("ch-phone", &frame);
        let calls = rig.engine.take_control_records();
        rig.engine.control_records_reply(
            &calls[0].attachment,
            &id,
            Err(HostWorkError {
                code: code::BUSY,
                detail: Some("device list not serving".into()),
            }),
            mono,
        );
        rig.pump();
        let events = rig.events("ch-phone");
        let [CEvent::Error(e)] = events.as_slice() else {
            panic!("an error: {events:?}");
        };
        assert_eq!(
            (e.code.as_str(), e.re.as_deref(), e.detail.as_deref()),
            ("busy", Some(id.as_str()), Some("device list not serving"))
        );
        // A service: a native's op.
        assert_eq!(refusal(&mut rig, "ch-bot").0, "forbidden");
        assert!(rig.engine.take_control_records().is_empty());
        assert_eq!(rig.engine.status().attachments, 2);
        assert!(rig.engine.take_host_work().is_empty());
    }

    /// A stop always wins (as `work_interrupt`'s ruling T27a): while hosting
    /// is paused, `control_records` is still taken and handed to the
    /// runtime, but only while the runtime says it can serve stops
    /// (`enable_host_work_stops`), and only from a channel whose welcome
    /// listed `host.senders` (one welcomed before the pause). A channel
    /// welcomed during the pause lists no more and is refused as before;
    /// so is everyone with the stops off, or with the hook's `host.senders`
    /// off.
    #[test]
    fn control_records_is_taken_while_hosting_is_paused() {
        let mut rig = senders_rig();
        let records = [record(1)];
        let send = |rig: &mut Rig, handle: &str| {
            let message = control_records_op(ID, &records).unwrap();
            send_plain(rig, handle, &message)
        };
        let not_advertised = || {
            Some((
                "unsupported_version".to_string(),
                Some("host.senders is not advertised".to_string()),
            ))
        };
        rig.engine.enable_host_work(false);
        // Paused, the runtime unable to serve a stop: refused as before.
        assert_eq!(
            Rig::last_error(&send(&mut rig, "ch-phone")),
            not_advertised()
        );
        assert!(rig.engine.take_control_records().is_empty());
        // It can serve it: handed to the runtime, unanswered until it
        // answers.
        rig.engine.enable_host_work_stops(true);
        assert!(send(&mut rig, "ch-phone").is_empty(), "the runtime answers");
        let calls = rig.engine.take_control_records();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].request.records, records);
        // A service: a native's op, as ever.
        assert_eq!(refusal(&mut rig, "ch-bot").0, "forbidden");
        // A channel welcomed during the pause lists no `host.senders`, so
        // its `control_records` is refused, the stops on or not.
        rig.advance(1000);
        rig.connect("ch-new", phone());
        let features = welcome(&mut rig, "ch-new").features;
        assert!(
            !features.iter().any(|f| f == SENDERS_FEATURE),
            "{features:?}"
        );
        assert_eq!(Rig::last_error(&send(&mut rig, "ch-new")), not_advertised());
        assert!(rig.engine.take_control_records().is_empty());
        // The hook's `host.senders` off: nothing is taken.
        rig.engine.set_senders_feature(false);
        assert_eq!(
            Rig::last_error(&send(&mut rig, "ch-phone")),
            not_advertised()
        );
        assert!(rig.engine.take_control_records().is_empty());
        assert!(rig.relay.is_empty());
    }

    /// Host-work-v1 §11.1, "Carriage": a service's record travels only in
    /// its Station's feed, so a message holding one (alone or beside a host
    /// principal's) is refused whole, `invalid_request`; so is one holding a
    /// record that doesn't parse. Nothing of either reaches the runtime.
    #[test]
    fn a_service_record_or_an_unparsed_one_spoils_the_message() {
        let mut rig = senders_rig();
        let mut service = record(3).object().to_json();
        service["body"]["principal"] = json!("service:svc-bot");
        service["body"]["signer"] = json!("service:svc-bot");
        service["body"]["action"] = json!("revoke");
        service["body"]["interrupt_running"] = json!(false);
        service["body"]
            .as_object_mut()
            .unwrap()
            .remove("revoke_seq");
        service["body"]["origin"] = json!("https://station-dev.agora.build");
        service["body"]["feed_id"] = json!("0b9a8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d");
        service["body"]["principal_key"] = json!("ab".repeat(32));
        service["body"]["about"]["integration_id"] = json!("i-bot");
        assert!(ControlRecord::parse(service.to_string().as_bytes()).is_ok());
        let mut unparsed = record(4).object().to_json();
        unparsed["body"]
            .as_object_mut()
            .unwrap()
            .remove("record_id");
        for (records, detail) in [
            (vec![service.clone()], "not a host principal's record"),
            (
                vec![record(1).object().to_json(), service],
                "not a host principal's record",
            ),
            (
                vec![record(1).object().to_json(), unparsed],
                "not a control record",
            ),
        ] {
            let message = json!({"type": "session", "data": {"v": 1, "op": "control_records",
                "id": ID, "records": records}});
            let events = send_plain(&mut rig, "ch-phone", &message);
            assert_eq!(
                Rig::last_error(&events),
                Some(("invalid_request".into(), Some(detail.into())))
            );
            assert!(rig.engine.take_control_records().is_empty(), "{detail}");
        }
        assert_eq!(rig.engine.status().attachments, 2);
    }
}

/// `work_interrupt` and `work_resolve` (delegated host-work design I.4.5,
/// plan Task 17) are host-work ops of `host.delegated`, and `alert_list`
/// (I.4.6, plan Task 18) of `host.alerts`; no host advertises either feature
/// in step 3: refused as any host-work op of a feature the host doesn't list
/// is (`busy`, host-work-v1 §1 and §7, here with the feature named), after
/// the channel's own authority check and before anything is decoded, so
/// nothing reaches the runtime's host-work queue.
mod delegated_work_ops {
    use super::*;
    use atem_client::session::host_work::{ALERTS_FEATURE, DELEGATED_FEATURE, SENDERS_FEATURE};

    const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d1";
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000d2";
    const OPS: [&str; 3] = ["work_interrupt", "work_resolve", "alert_list"];

    /// The request a newer client would send (the client core never sends
    /// either to a host that didn't advertise the feature), built from the
    /// channel's welcome.
    fn message(rig: &mut Rig, handle: &str, op: &str) -> Vec<u8> {
        let w = welcome(rig, handle);
        let mut data = json!({
            "v": 1, "id": ID, "op": op,
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        if op != "alert_list" {
            data["task_id"] = json!(TASK);
        }
        if op == "work_resolve" {
            data["resolution"] = json!({"kind": "failed", "detail": "agent exited"});
        }
        json!({"type": "session", "data": data})
            .to_string()
            .into_bytes()
    }

    /// What `handle` got back for `op` handed to the host: exactly one
    /// message, an error naming the request.
    fn refusal(rig: &mut Rig, handle: &str, op: &str) -> (String, Option<String>) {
        let plain = message(rig, handle, op);
        let (att, authority) = match &rig.engine.chans[handle].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("{handle} is open"),
        };
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        rig.pump();
        let events = rig.events(handle);
        assert_eq!(events.len(), 1, "{op}: {events:?}");
        let CEvent::Error(e) = &events[0] else {
            panic!("an error: {events:?}");
        };
        assert_eq!(e.re.as_deref(), Some(ID), "{op}");
        (e.code.clone(), e.detail.clone())
    }

    /// The refusal of `op`: `busy`, naming the feature the op belongs to.
    fn not_advertised(op: &str) -> (String, Option<String>) {
        let feature = if op == "alert_list" {
            ALERTS_FEATURE
        } else {
            DELEGATED_FEATURE
        };
        ("busy".into(), Some(format!("{feature} is not advertised")))
    }

    #[test]
    fn host_refuses_unadvertised() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        for handle in ["ch-phone", "ch-bot"] {
            for feature in [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE] {
                assert!(
                    !welcome(&mut rig, handle)
                        .features
                        .iter()
                        .any(|f| f == feature),
                    "{feature}"
                );
            }
        }
        for op in OPS {
            // A native member holding `control` has the right to a
            // directed-work op, and the feature isn't there.
            assert_eq!(
                refusal(&mut rig, "ch-phone", op),
                not_advertised(op),
                "{op}"
            );
            // A service without `notify` has no right to it either way
            // (`alert_list` is for native members: a service never has it).
            assert_eq!(refusal(&mut rig, "ch-bot", op).0, "forbidden", "{op}");
        }
        // The channels are as they were, and no host-work request, relay
        // message or fence came of it.
        assert_eq!(rig.engine.status().attachments, 2);
        assert_eq!(
            rig.list("ch-phone"),
            vec![SID.to_string(), SID_B.to_string()]
        );
        assert_eq!(rig.list("ch-bot"), vec![SID.to_string()]);
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }

    /// Hosting on changes nothing: the host-work features are advertised,
    /// `host.delegated` still is not, and neither op is queued for the
    /// runtime, however often it is asked.
    #[test]
    fn delegated_ops_refused_with_hosting_on_until_advertised() {
        let mut rig = Rig::new();
        rig.engine.enable_host_work(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            features.iter().any(|f| f == "host.work"),
            "hosting is on: {features:?}"
        );
        assert!(!features.iter().any(|f| f == DELEGATED_FEATURE));
        for _ in 0..2 {
            for op in OPS {
                assert_eq!(
                    refusal(&mut rig, "ch-phone", op),
                    not_advertised(op),
                    "{op}"
                );
            }
        }
        assert!(rig.engine.take_host_work().is_empty());
        // A host-work op of an advertised feature is still queued, so the
        // refusal is the feature's, not a change to the others.
        let plain = {
            let w = welcome(&mut rig, "ch-phone");
            json!({"type": "session", "data": {
                "v": 1, "id": ID, "op": "work_query", "task_id": TASK,
                "host": {
                    "account_id": w.account_id,
                    "atem_device_id": w.atem_device_id,
                    "host_trust_gen": w.host_trust_gen,
                },
            }})
            .to_string()
            .into_bytes()
        };
        let (att, authority) = match &rig.engine.chans["ch-phone"].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("open"),
        };
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        assert_eq!(rig.engine.take_host_work().len(), 1);
    }

    /// Ruling T27a: `work_interrupt` is a stop, so while hosting is paused
    /// (host work off) the engine still takes it and queues it for the
    /// runtime, but only while the runtime says it can serve it
    /// (`enable_host_work_stops`: the hook on, its store recovered, no
    /// receipt-database fault). So is `work_cancel` (the ruling of
    /// 2026-12-18, Atem's reading for Astation's agreement). Nothing else
    /// is taken (`work_resolve`, `alert_list`, `work_complete`,
    /// `work_query` stay `busy`), and no welcome lists more. With the hook
    /// off, the stops change nothing.
    #[test]
    fn work_interrupt_is_taken_while_hosting_is_paused() {
        let take = |rig: &mut Rig, handle: &str, op: &str| {
            let plain = message(rig, handle, op);
            let (att, authority) = match &rig.engine.chans[handle].phase {
                Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
                _ => panic!("open"),
            };
            rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
            rig.pump();
        };
        let mut rig = Rig::new();
        rig.engine.set_delegated_features(true, true);
        rig.engine.enable_host_work(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        // Paused, the runtime unable to serve a stop: refused as before.
        rig.engine.enable_host_work(false);
        assert_eq!(
            refusal(&mut rig, "ch-phone", "work_interrupt"),
            not_advertised("work_interrupt")
        );
        // It can serve it: queued, unanswered until it answers.
        rig.engine.enable_host_work_stops(true);
        take(&mut rig, "ch-phone", "work_interrupt");
        assert!(rig.events("ch-phone").is_empty(), "queued, not answered");
        let queued: Vec<_> = rig
            .engine
            .take_host_work()
            .into_iter()
            .map(|q| {
                matches!(
                    q.request,
                    atem_client::session::host_work::Request::WorkInterrupt { .. }
                )
            })
            .collect();
        assert_eq!(queued, [true], "work_interrupt, once");
        // `work_cancel`, a stop that starts nothing (the ruling of
        // 2026-12-18, Atem's reading for Astation's agreement): taken too.
        take(&mut rig, "ch-phone", "work_cancel");
        let queued: Vec<_> = rig
            .engine
            .take_host_work()
            .into_iter()
            .map(|q| {
                matches!(
                    q.request,
                    atem_client::session::host_work::Request::Cancel { .. }
                )
            })
            .collect();
        assert_eq!(queued, [true], "work_cancel, once");
        for op in ["work_resolve", "alert_list"] {
            assert_eq!(
                refusal(&mut rig, "ch-phone", op),
                not_advertised(op),
                "{op}"
            );
        }
        // Every other host-work request `busy`, `work_complete` included.
        let disabled = || {
            (
                "busy".to_string(),
                Some("agent hosting is disabled or busy".to_string()),
            )
        };
        for op in ["work_complete", "work_query"] {
            assert_eq!(refusal(&mut rig, "ch-phone", op), disabled(), "{op}");
        }
        assert!(rig.engine.take_host_work().is_empty());
        // A new channel's welcome lists no host-work feature meanwhile.
        rig.advance(1000);
        rig.connect("ch-new", phone());
        let features = welcome(&mut rig, "ch-new").features;
        for feature in ["host.work", DELEGATED_FEATURE, ALERTS_FEATURE] {
            assert!(!features.iter().any(|f| f == feature), "{feature}");
        }
        // Task 27 review I1: that channel wasn't offered `host.delegated`,
        // so its `work_interrupt` (sent raw, as a client ignoring its
        // welcome would) is refused, the stops on or not; the channel
        // welcomed before the pause still gets its own taken.
        assert_eq!(
            refusal(&mut rig, "ch-new", "work_interrupt"),
            not_advertised("work_interrupt")
        );
        assert_eq!(
            refusal(&mut rig, "ch-new", "work_cancel"),
            (
                "busy".to_string(),
                Some("agent hosting is disabled or busy".to_string())
            )
        );
        assert!(rig.engine.take_host_work().is_empty());
        take(&mut rig, "ch-phone", "work_interrupt");
        assert_eq!(rig.engine.take_host_work().len(), 1);
        // The hook off: nothing is taken, whatever the runtime says.
        rig.engine.set_delegated_features(false, false);
        assert_eq!(
            refusal(&mut rig, "ch-phone", "work_interrupt"),
            not_advertised("work_interrupt")
        );
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }

    /// Step 4, Decision 10: the runtime hands the engine the hook's
    /// features (`HostFeatures`, read once when it starts). `host.delegated`,
    /// `host.alerts` and `host.senders` are listed only when the hook turns
    /// them on (the last two only with `host.delegated`), and only while
    /// hosting is on (they are host-work features: a host lists those only
    /// then, §1). Listed, `host.delegated`'s and `host.alerts`' ops are
    /// taken: decoded, queued for the runtime, and answered with what it
    /// says (`host.delegated`'s `busy` until their handlers exist, with its
    /// detail; `alert_list` here with `delegated::request`'s plain `busy`:
    /// the bridge serves it, and its tests are the bridge's).
    #[test]
    fn welcome_lists_delegated_and_alerts_only_with_the_hook() {
        use crate::runtime::test_hooks::HostFeatures;
        fn lists(rig: &mut Rig, handle: &str) -> [bool; 3] {
            let features = welcome(rig, handle).features;
            let listed = [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE]
                .map(|feature| features.iter().any(|f| f == feature));
            // `host.native_mail` beside `host.delegated`
            // (designs/offline-tasks.md §3.1), whichever turned it on.
            assert_eq!(
                features
                    .iter()
                    .any(|f| f == atem_client::session::host_work::NATIVE_MAIL_FEATURE),
                listed[0],
                "{features:?}"
            );
            // `work_interrupt`'s `rollback` wherever `work_interrupt` is
            // served (owner decision 2026-12-15).
            assert_eq!(
                features
                    .iter()
                    .any(|f| f == atem_client::session::host_work::INTERRUPT_ROLLBACK_FEATURE),
                listed[0],
                "{features:?}"
            );
            listed
        }
        let both = HostFeatures::parse("host.delegated,host.alerts").unwrap();
        let mut rig = Rig::new();
        rig.link_up();
        let cases = [
            (None, true, [false, false, false]),
            (Some("host.delegated"), true, [true, false, false]),
            (
                Some("host.delegated,host.alerts"),
                true,
                [true, true, false],
            ),
            (
                Some("host.delegated,host.alerts"),
                false,
                [false, false, false],
            ),
            (
                Some("host.delegated,host.senders"),
                true,
                [true, false, true],
            ),
            (
                Some("host.delegated,host.alerts,host.senders"),
                true,
                [true, true, true],
            ),
            (
                Some("host.delegated,host.alerts,host.senders"),
                false,
                [false, false, false],
            ),
            // Ignored without `host.delegated` (the hook turns nothing on).
            (Some("host.senders"), true, [false, false, false]),
        ];
        for (n, (hook, hosting, listed)) in cases.into_iter().enumerate() {
            let features =
                hook.map_or_else(HostFeatures::default, |v| HostFeatures::parse(v).unwrap());
            rig.engine
                .set_delegated_features(features.delegated, features.alerts);
            rig.engine.set_senders_feature(features.senders);
            rig.engine.set_native_mail_feature(features.native_mail);
            rig.engine.enable_host_work(hosting);
            let handle = format!("ch-{n}");
            rig.advance(1000);
            rig.connect(&handle, phone());
            assert_eq!(
                lists(&mut rig, &handle),
                listed,
                "hook {hook:?}, hosting {hosting}"
            );
            assert_eq!(
                welcome(&mut rig, &handle)
                    .features
                    .iter()
                    .any(|f| f == "host.work"),
                hosting
            );
        }
        // The hook on, hosting on: each op is queued for the runtime, and
        // nothing is answered before it answers.
        rig.engine
            .set_delegated_features(both.delegated, both.alerts);
        rig.engine.set_senders_feature(false);
        rig.engine.enable_host_work(true);
        for op in OPS {
            let plain = message(&mut rig, "ch-2", op);
            let (att, authority) = match &rig.engine.chans["ch-2"].phase {
                Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
                _ => panic!("open"),
            };
            rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        }
        rig.pump();
        assert!(rig.events("ch-2").is_empty(), "queued, not answered");
        let queued = rig.engine.take_host_work();
        assert_eq!(
            queued
                .iter()
                .map(|q| q.request.feature())
                .collect::<Vec<_>>(),
            [DELEGATED_FEATURE, DELEGATED_FEATURE, ALERTS_FEATURE]
        );
        for q in queued {
            let reply = crate::runtime::delegated::request(both, &q.request);
            let mono = rig.now.mono;
            rig.engine
                .host_work_reply(&q.attachment, &q.request, reply, mono);
            rig.pump();
            let events = rig.events("ch-2");
            let detail = (q.request.feature() == DELEGATED_FEATURE)
                .then(|| format!("{} is not served yet", q.request.feature()));
            assert_eq!(
                Rig::last_error(&events),
                Some(("busy".into(), detail)),
                "{events:?}"
            );
        }
        assert!(rig.relay.is_empty());
    }

    /// designs/offline-tasks.md §3.1: the welcome lists `host.native_mail`
    /// beside `host.delegated`, only with hosting on and only while the
    /// runtime runs it (the debug hook's `-host.native_mail` turns it off;
    /// an engine handed it without `host.delegated` lists nothing of it).
    /// `host_senders_status` stays about host senders: `disabled` with
    /// native mail alone.
    #[test]
    fn welcome_lists_native_mail_beside_delegated() {
        use crate::runtime::test_hooks::HostFeatures;
        use atem_client::session::host_work::NATIVE_MAIL_FEATURE;
        let mut rig = Rig::new();
        rig.link_up();
        let cases = [
            ("host.delegated", true, true),
            ("host.delegated", false, false),
            ("host.delegated,host.senders", true, true),
            ("host.delegated,-host.native_mail", true, false),
            ("host.delegated,host.senders,-host.native_mail", true, false),
        ];
        for (n, (hook, hosting, listed)) in cases.into_iter().enumerate() {
            let features = HostFeatures::parse(hook).unwrap();
            rig.engine
                .set_delegated_features(features.delegated, features.alerts);
            rig.engine.set_senders_feature(features.senders);
            rig.engine.set_native_mail_feature(features.native_mail);
            rig.engine.enable_host_work(hosting);
            let handle = format!("ch-nm-{n}");
            rig.advance(1000);
            rig.connect(&handle, phone());
            let features = welcome(&mut rig, &handle).features;
            assert_eq!(
                features.iter().any(|f| f == NATIVE_MAIL_FEATURE),
                listed,
                "{hook} hosting {hosting}: {features:?}"
            );
        }
        // Native mail alone, hosting on: a manager's `host_senders_status`
        // still reads `disabled`.
        rig.engine.set_delegated_features(true, false);
        rig.engine.set_senders_feature(false);
        rig.engine.set_native_mail_feature(true);
        rig.engine.enable_host_work(true);
        rig.advance(1000);
        rig.connect(
            "ch-nm-mac",
            Identity::native(r9log::MAC, r9log::auth(r9log::MAC)),
        );
        assert!(
            welcome(&mut rig, "ch-nm-mac")
                .features
                .iter()
                .any(|f| f == NATIVE_MAIL_FEATURE)
        );
        let mono = rig.now.host.mono_ms;
        let (id, request) = rig.attached("ch-nm-mac").host_senders_status(mono).unwrap();
        rig.send_frame("ch-nm-mac", &request);
        assert!(matches!(
            &rig.events("ch-nm-mac")[..],
            [CEvent::HostSendersStatus(result)]
                if result.re == id
                    && result.state == atem_client::session::host_senders_status::State::Disabled
        ));
        // Handed native mail without `host.delegated`: not listed.
        rig.engine.set_delegated_features(false, false);
        rig.engine.set_senders_feature(false);
        rig.engine.set_native_mail_feature(true);
        rig.engine.enable_host_work(true);
        rig.advance(1000);
        rig.connect("ch-nm-alone", phone());
        let features = welcome(&mut rig, "ch-nm-alone").features;
        assert!(
            !features.iter().any(|f| f == NATIVE_MAIL_FEATURE),
            "{features:?}"
        );
        assert!(rig.relay.is_empty());
    }

    /// `host.alerts` or `host.senders` without `host.delegated` is ignored
    /// (Decision 10): the hook's value turns nothing on, and an engine
    /// handed them anyway lists none of the features and takes none of the
    /// ops.
    #[test]
    fn host_alerts_without_host_delegated_is_ignored() {
        use crate::runtime::test_hooks::HostFeatures;
        assert_eq!(
            HostFeatures::parse("host.alerts"),
            Ok(HostFeatures::default())
        );
        assert_eq!(
            HostFeatures::parse("host.alerts,host.senders"),
            Ok(HostFeatures::default())
        );
        let mut rig = Rig::new();
        rig.engine.enable_host_work(true);
        rig.engine.set_delegated_features(false, true);
        rig.engine.set_senders_feature(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            features.iter().any(|f| f == "host.work"),
            "hosting is on: {features:?}"
        );
        for feature in [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE] {
            assert!(!features.iter().any(|f| f == feature), "{feature}");
        }
        for op in OPS {
            assert_eq!(
                refusal(&mut rig, "ch-phone", op),
                not_advertised(op),
                "{op}"
            );
        }
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }
}

/// `host_enc_key_get` (delegated host-work design II.4.1, feature
/// `host.senders`): refused like `control_records` until the host
/// advertises the feature (served: `host_enc_tests`).
mod host_enc_key_get {
    use super::*;
    use atem_client::session::host_work::SENDERS_FEATURE;
    use atem_client::session::r9::host_enc_key_get;

    const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";

    /// What `handle` got back for a `host_enc_key_get` the host was handed
    /// (as a misbehaving or newer client's would arrive: the client core
    /// never sends it to a host that didn't advertise `host.senders`):
    /// exactly one message, an error naming the request.
    fn refusal(rig: &mut Rig, handle: &str) -> (String, Option<String>) {
        let (att, authority) = match &rig.engine.chans[handle].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("{handle} is open"),
        };
        let plain = host_enc_key_get(ID).to_string().into_bytes();
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        rig.pump();
        let events = rig.events(handle);
        assert_eq!(events.len(), 1, "{events:?}");
        let CEvent::Error(e) = &events[0] else {
            panic!("an error: {events:?}");
        };
        assert_eq!(e.re.as_deref(), Some(ID));
        (e.code.clone(), e.detail.clone())
    }

    #[test]
    fn host_refuses_unadvertised() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        rig.advance(1000);
        let browser = browser_of(&mut rig, 1);
        rig.connect("ch-browser", browser);
        for handle in ["ch-phone", "ch-bot", "ch-browser"] {
            assert!(
                !welcome(&mut rig, handle)
                    .features
                    .iter()
                    .any(|f| f == SENDERS_FEATURE),
                "{handle}"
            );
        }
        // A native member: the op is the feature's, so it is not supported
        // here (whether it holds `manage` is the handler's question, which
        // this host never reaches).
        assert_eq!(
            refusal(&mut rig, "ch-phone"),
            (
                "unsupported_version".into(),
                Some("host.senders is not advertised".into())
            )
        );
        // A service or a browser has no right to it either way.
        assert_eq!(refusal(&mut rig, "ch-bot").0, "forbidden");
        assert_eq!(refusal(&mut rig, "ch-browser").0, "forbidden");
        // With hosting on, the same: the feature is still not advertised.
        rig.engine.enable_host_work(true);
        assert_eq!(refusal(&mut rig, "ch-phone").0, "unsupported_version");
        // The channels are as they were, and nothing else came of it.
        assert_eq!(rig.engine.status().attachments, 3);
        assert_eq!(
            rig.list("ch-phone"),
            vec![SID.to_string(), SID_B.to_string()]
        );
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }

    /// `host.senders` on (with `host.delegated`, hosting on): listed, and
    /// the op is the host's to answer (`host_enc_tests`): a native member
    /// without `manage` is `forbidden` there, a service already at the
    /// channel's authority check.
    #[test]
    fn listed_with_host_senders_on() {
        let mut rig = Rig::new();
        rig.engine.enable_host_work(true);
        rig.engine.set_delegated_features(true, false);
        rig.engine.set_senders_feature(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            features.iter().any(|f| f == SENDERS_FEATURE),
            "{features:?}"
        );
        assert_eq!(refusal(&mut rig, "ch-phone"), ("forbidden".into(), None));
        assert_eq!(refusal(&mut rig, "ch-bot").0, "forbidden");
        assert!(rig.engine.take_host_work().is_empty());
        assert!(rig.relay.is_empty());
    }
}

/// How a channel ends (§R9.7a Atem's `close` reasons): `expired` when its
/// lifetime ended (the 24 h or the principal's expiry, or a record or byte
/// limit, §R9.7 "Limits"), `closed` for a fence that isn't an expiry or a
/// failed record, `busy` for a queue past its bound.
mod channel_end {
    use super::*;
    use atem_client::channel::{MAX_DIRECTION_BYTES, MAX_RECORDS};

    const DAY: u64 = 24 * 60 * 60 * 1000;

    fn attachment_of(rig: &Rig, handle: &str) -> String {
        match &rig.engine.chans[handle].phase {
            Phase::Open(a) => a.attachment.clone(),
            _ => panic!("{handle} is open"),
        }
    }

    /// The reason of Atem's one `close` of `handle`.
    fn closed_with(rig: &Rig, handle: &str) -> Option<String> {
        let all: Vec<_> = rig.closes.iter().filter(|(h, _)| h == handle).collect();
        assert_eq!(all.len(), 1, "{handle}: {:?}", rig.closes);
        all[0].1.clone()
    }

    /// The clocks move on with no pass in between (a record or a message
    /// arrives as a lifetime ends, before the next 100 ms pass).
    fn skip(rig: &mut Rig, ms: u64) {
        rig.now.mono += ms;
        rig.now.host.mono_ms += ms;
        rig.now.host.wall_ms += ms;
        rig.rt.set_now(rig.now.mono);
    }

    /// Atem has a message for `handle`'s client (a session-family record).
    fn message_for(rig: &mut Rig, handle: &str, text: &str) {
        let att = attachment_of(rig, handle);
        let mono = rig.now.host.mono_ms;
        rig.engine
            .deliver_family(&att, SID, text, &NoProjects, HOST, mono);
        rig.pump();
    }

    /// A phone's channel with a request sealed in time, not yet sent.
    fn phone_with_a_request(rig: &mut Rig) -> Vec<u8> {
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("ch-phone").list(mono).unwrap();
        frame
    }

    #[test]
    fn an_inbound_record_at_the_channel_deadline_closes_expired() {
        let mut rig = Rig::new();
        let frame = phone_with_a_request(&mut rig);
        // The record was sealed in time and reaches Atem as the lifetime
        // ends: the channel's own check refuses it.
        skip(&mut rig, DAY);
        rig.send_frame("ch-phone", &frame);
        assert_eq!(closed_with(&rig, "ch-phone").as_deref(), Some("expired"));
        assert_eq!(rig.engine.status().attachments, 0);
    }

    #[test]
    fn an_outbound_record_at_the_channel_deadline_closes_expired() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        // A second channel: it keeps going, the first one's lifetime ends
        // while Atem has something to send on it.
        rig.connect("ch-other", phone());
        skip(&mut rig, DAY - 1000);
        message_for(&mut rig, "ch-phone", "{}");
        assert_eq!(closed_with(&rig, "ch-phone").as_deref(), Some("expired"));
        assert_eq!(rig.engine.status().attachments, 1);
        assert!(!rig.closes.iter().any(|(h, _)| h == "ch-other"));
    }

    /// A service's channel ends at its expiry (the principal's, wall and
    /// monotonic): the close is `expired` for every attachment of the
    /// principal; a browser grant the same; the phone stays. The rig's
    /// clocks move in lockstep, so the channel's own deadline
    /// (`mono + (expires_at - wall)`) is reached with the wall expiry and
    /// its `unauthorized`/`expired` fence record can't be sealed: only
    /// `close{expired}` goes out. The record is sent only when the wall
    /// clock passes the expiry before the monotonic deadline (as the shared
    /// fixture `r9-service-scope-and-expiry` steps it).
    #[test]
    fn a_service_channel_at_its_expiry_closes_expired() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("bot-1", bot());
        rig.advance(1000);
        rig.connect("bot-2", bot());
        rig.advance(1000);
        let browser = browser_of(&mut rig, 7);
        rig.connect("ch-browser", browser);
        rig.advance(1000);
        // The grant's 50 minutes pass.
        rig.advance(50 * 60_000);
        assert_eq!(closed_with(&rig, "ch-browser").as_deref(), Some("expired"));
        assert!(!rig.closes.iter().any(|(h, _)| h.starts_with("bot")));
        // The service's hour passes (it was issued an hour from the rig's
        // start).
        rig.advance(3_600_000);
        for bot in ["bot-1", "bot-2"] {
            assert_eq!(closed_with(&rig, bot).as_deref(), Some("expired"), "{bot}");
        }
        assert_eq!(rig.engine.status().attachments, 1);
        assert!(!rig.closes.iter().any(|(h, _)| h == "ch-phone"));
        assert_eq!(rig.list("ch-phone").len(), 2);
    }

    /// A channel's record and byte limits (§R9.7 "Limits"), either way:
    /// the side that reaches one sends nothing more and closes `expired`.
    #[test]
    fn the_record_and_byte_limits_close_expired() {
        type Position = ((u64, u64), (u64, u64));
        // (what the host channel has sent, what it has received).
        let cases: [(&str, Position, bool); 4] = [
            ("sent records", ((MAX_RECORDS, 0), (0, 0)), false),
            ("sent bytes", ((0, MAX_DIRECTION_BYTES - 1), (0, 0)), false),
            ("received records", ((0, 0), (MAX_RECORDS, 0)), true),
            (
                "received bytes",
                ((0, 0), (0, MAX_DIRECTION_BYTES - 1)),
                true,
            ),
        ];
        for (name, (sent, received), inbound) in cases {
            let mut rig = Rig::new();
            let frame = phone_with_a_request(&mut rig);
            let Phase::Open(a) = &mut rig.engine.chans.get_mut("ch-phone").unwrap().phase else {
                panic!("open");
            };
            a.channel.set_position_for_test(sent, received);
            if inbound {
                rig.send_frame("ch-phone", &frame);
            } else {
                message_for(&mut rig, "ch-phone", "{}");
            }
            assert_eq!(
                closed_with(&rig, "ch-phone").as_deref(),
                Some("expired"),
                "{name}"
            );
            assert_eq!(rig.engine.status().attachments, 0, "{name}");
        }
    }

    /// A removal, a revoked grant and a failed record are not a lifetime
    /// ending: they still close `closed`.
    #[test]
    fn a_fence_that_is_not_an_expiry_still_closes_closed() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        rig.advance(1000);
        let browser = browser_of(&mut rig, 8);
        rig.connect("ch-browser", browser);
        rig.advance(1000);
        // The bot is removed by a carried entry.
        let removal = rig.log.remove("svc-bot");
        let mono = rig.now.host.mono_ms;
        let entry = atem_client::SignedObject::parse(removal.to_string().as_bytes()).unwrap();
        let (_, frame) = rig
            .attached("ch-phone")
            .send_membership(&[entry], mono)
            .unwrap();
        rig.send_frame("ch-phone", &frame);
        assert_eq!(closed_with(&rig, "ch-bot").as_deref(), Some("closed"));
        // The browser's grant is revoked.
        revoke_from(&mut rig, "ch-phone", &revoked_grant_id(8));
        assert_eq!(closed_with(&rig, "ch-browser").as_deref(), Some("closed"));
        assert_eq!(rig.engine.status().attachments, 1);
        // The phone's own channel went on, and a record that fails (a
        // replay) closes it `closed` too, never `expired`.
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig.attached("ch-phone").list(mono).unwrap();
        rig.send_frame("ch-phone", &frame);
        rig.events("ch-phone");
        rig.send_frame("ch-phone", &frame);
        assert_eq!(closed_with(&rig, "ch-phone").as_deref(), Some("closed"));
    }

    /// A queue past its bound, and a record Atem can't seal for another
    /// reason than a limit, still close `busy`.
    #[test]
    fn a_channel_queue_past_its_bound_still_closes_busy() {
        let mut rig = Rig::new();
        rig.engine = R9Host::new(
            Limits {
                queued_bytes: 8 * 1024,
                ..Limits::default()
            },
            None,
        );
        rig.link_up();
        rig.connect("slow", phone());
        rig.advance(1000);
        rig.stalled = true;
        for _ in 0..40 {
            let mono = rig.now.host.mono_ms;
            let (_, frame) = rig.attached("slow").list(mono).unwrap();
            let text = envelope::frame("slow", &frame);
            rig.run(|e, p| ((), e.on_envelope(&text, p)));
        }
        rig.stalled = false;
        rig.pump();
        assert_eq!(closed_with(&rig, "slow").as_deref(), Some("busy"));
        // A message over the record bound can't be sealed (not a limit).
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        let big = "x".repeat(atem_client::channel::MAX_PLAINTEXT + 1);
        message_for(&mut rig, "ch-phone", &big);
        assert_eq!(closed_with(&rig, "ch-phone").as_deref(), Some("busy"));
    }

    /// An idle native channel reaches its 24 h (monotonic only) at a pass:
    /// the pass closes it `expired`, with no record first, and nothing else
    /// goes.
    #[test]
    fn an_idle_native_channel_at_24_hours_closes_expired_at_the_pass() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-other", phone());
        // The first channel's day ends (the second's, a second later, not).
        rig.advance(DAY - 1000);
        assert_eq!(closed_with(&rig, "ch-phone").as_deref(), Some("expired"));
        assert!(!rig.closes.iter().any(|(h, _)| h == "ch-other"));
        assert_eq!(rig.engine.status().attachments, 1);
        assert_eq!(rig.list("ch-other").len(), 2);
    }

    /// When a principal's expiry and a fence that isn't an expiry meet in
    /// one runtime pass, the first fence to close the attachment decides
    /// the reason. The pass commits the device list (`membership_pass`)
    /// before `r9.tick`, so a removal carried in the same pass as the
    /// expiry closes `closed`; `expired` is noted only by `tick`, right
    /// before its own fence, so a removal never inherits it.
    #[test]
    fn a_removal_in_the_pass_of_an_expiry_closes_closed() {
        let mut rig = Rig::new();
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        rig.advance(1000);
        // The bot's hour is over, but no pass ran yet.
        skip(&mut rig, 3_600_000);
        let removal = rig.log.remove("svc-bot");
        let entry = atem_client::SignedObject::parse(removal.to_string().as_bytes()).unwrap();
        // The phone sealed the carriage in time (its day goes on).
        let mono = rig.now.host.mono_ms;
        let (_, frame) = rig
            .attached("ch-phone")
            .send_membership(&[entry], mono)
            .unwrap();
        rig.send_frame("ch-phone", &frame);
        assert_eq!(closed_with(&rig, "ch-bot").as_deref(), Some("closed"));
        // The pass that follows finds the bot gone: no second close.
        rig.advance(1);
        assert_eq!(closed_with(&rig, "ch-bot").as_deref(), Some("closed"));
        assert_eq!(rig.engine.status().attachments, 1);
    }

    /// `close_reason` is what the inbound record and the welcome seal call:
    /// every limit is a lifetime end; no other failure is.
    #[test]
    fn close_reason_maps_only_the_limits_to_expired() {
        use atem_client::channel::Limit;
        for limit in [Limit::Records, Limit::Bytes, Limit::Lifetime] {
            assert_eq!(close_reason(&ChannelError::Limit(limit)), "expired");
        }
        for other in [
            ChannelError::RecordRejected,
            ChannelError::Closed,
            ChannelError::TooLarge,
            ChannelError::Busy,
            ChannelError::StaleTarget,
        ] {
            assert_eq!(close_reason(&other), "closed", "{other:?}");
        }
    }
}

/// host-work-v1 §11.4: a Station's messages to this host go to the Station
/// link as received, in order, and never to the push engine; a `push_ack`
/// still goes to the push engine; anything else is neither.
#[test]
fn a_stations_messages_go_to_the_station_link() {
    let mut rig = Rig::new();
    rig.link_up();
    let station = [
        r#"{"type":"relay","op":"heads","feeds":[],"membership":{"seq":3,"hash":"ab"}}"#,
        r#"{ "type": "relay", "op": "membership_fetch_result", "head": {}, "entries": [] }"#,
        r#"{"type":"relay","op":"control_sync_result"}"#,
        r#"{"type":"relay","op":"control_sync_refused","code":"forbidden"}"#,
        r#"{"type":"relay","op":"membership_fetch_refused","code":"forbidden"}"#,
        r#"{"type":"relay","op":"control_ack_refused","code":"forbidden"}"#,
    ];
    for text in station {
        rig.engine.relay_message(text);
    }
    // The host's own calls, a push_ack and other relay messages: not the
    // Station's to this host.
    for text in [
        r#"{"type":"relay","op":"membership_fetch","after":3}"#,
        r#"{"type":"relay","op":"push_ack","acks":[]}"#,
        r#"{"type":"relay","op":"host_route_ok"}"#,
    ] {
        rig.engine.relay_message(text);
    }
    assert_eq!(rig.engine.take_station_messages(), station);
    assert!(rig.engine.take_station_messages().is_empty());
}

/// Task 30 review 5: the `op` is peeked without a whole-value parse, so a
/// Station page that isn't strict JSON elsewhere (a lone surrogate, a
/// fraction, a duplicate key) still reaches the Station link, whose strict
/// reader refuses it as a Station fault (host-work-v1 §11.4) rather than
/// dropped unseen here.
#[test]
fn a_station_page_that_isnt_strict_still_reaches_the_station_link() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.engine.set_delegated_features(true, false);
    let pages = [
        r#"{"type":"relay","op":"control_sync_result","feed_id":"\ud800","records":[]}"#,
        r#"{"type":"relay","op":"control_sync_result","head":0.5}"#,
        r#"{"type":"relay","op":"control_sync_result","head":1,"head":2}"#,
    ];
    for text in pages {
        rig.engine.relay_message(text);
    }
    assert_eq!(rig.engine.take_station_messages(), pages);
    // Task 33 review m2: nesting past serde's depth, and a duplicate `op`
    // key, reach it too.
    let deep = format!(
        r#"{{"type":"relay","op":"control_sync_result","records":[{{"record":{}1{}}}]}}"#,
        "[".repeat(300),
        "]".repeat(300)
    );
    let twice = r#"{"type":"relay","op":"push_ack","op":"control_sync_result"}"#;
    rig.engine.relay_message(&deep);
    rig.engine.relay_message(twice);
    assert_eq!(rig.engine.take_station_messages(), [deep.as_str(), twice]);
}

/// host-work-v1 §11.5: the Station's mailbox messages to this host (a
/// page that isn't strict JSON included) go to the Station link only while
/// a mailbox of the host's own runs: `host.senders`, or `host.native_mail`
/// alone (designs/offline-tasks.md §2.4), with `host.delegated`; with
/// neither, they don't (as on main). The host's own calls never do.
#[test]
fn mailbox_messages_go_to_the_station_link_only_with_a_mailbox() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.engine.set_delegated_features(true, false);
    let mailbox = [
        r#"{"type":"relay","op":"mailbox_sync_result","objects":[]}"#,
        r#"{"type":"relay","op":"mailbox_done_result"}"#,
        r#"{"type":"relay","op":"mailbox_stored"}"#,
        r#"{"type":"relay","op":"mailbox_put_refused"}"#,
        r#"{"type":"relay","op":"mailbox_sync_refused","code":"forbidden"}"#,
        r#"{"type":"relay","op":"mailbox_done_refused","code":"forbidden"}"#,
        r#"{"type":"relay","op":"mailbox_sync_result","mailbox_id":"\ud800"}"#,
    ];
    for text in mailbox {
        rig.engine.relay_message(text);
    }
    assert!(rig.engine.take_station_messages().is_empty());
    let calls = [
        r#"{"type":"relay","op":"mailbox_sync","after":0}"#,
        r#"{"type":"relay","op":"mailbox_done","position":1}"#,
        r#"{"type":"relay","op":"mailbox_put"}"#,
    ];
    for (senders, native_mail) in [(true, false), (false, true), (true, true)] {
        rig.engine.set_senders_feature(senders);
        rig.engine.set_native_mail_feature(native_mail);
        for text in mailbox.iter().chain(&calls) {
            rig.engine.relay_message(text);
        }
        assert_eq!(
            rig.engine.take_station_messages(),
            mailbox,
            "senders {senders}, native mail {native_mail}"
        );
    }
}

/// Unlock custody (#234, the custody plan's row 7 and its fix list; in
/// every build since the cutover): the Station's answer to a custody put
/// (`custody_put_result`, a page that isn't strict JSON included) goes to
/// the Station link, with or without the control feeds or
/// `host.delegated`. The host's own put never does.
#[test]
fn custody_answers_go_to_the_station_link() {
    let mut rig = Rig::new();
    rig.link_up();
    let answers = [
        r#"{"type":"relay","op":"custody_put_result","request_id":"r","outcome":"stored"}"#,
        r#"{"type":"relay","op":"custody_put_result","stored":{"a":1,"a":2}}"#,
    ];
    let put = r#"{"type":"relay","op":"custody_put","request_id":"r","object":{}}"#;
    for (station, delegated) in [(false, false), (true, false), (true, true)] {
        rig.engine.set_delegated_features(delegated, false);
        rig.engine.set_station_feature(station);
        for text in answers.iter().chain([&put]) {
            rig.engine.relay_message(text);
        }
        assert_eq!(
            rig.engine.take_station_messages(),
            answers,
            "station {station}, delegated {delegated}"
        );
    }
}

/// Ruling T33c, N1, since unlock custody's cutover (#234): the host's
/// Station link runs in every build, so relay messages are always peeked
/// by their `op`, the control feeds on or not: a Station page with a
/// duplicate `op` whose first is the Station's, or that no parse takes (a
/// lone surrogate), goes to the Station link.
#[test]
fn relay_messages_are_peeked_by_their_op() {
    let mut rig = Rig::new();
    rig.link_up();
    let twice = r#"{"type":"relay","op":"heads","op":"push_ack","acks":[]}"#;
    let surrogate = r#"{"type":"relay","op":"control_sync_result","feed_id":"\ud800"}"#;
    let before = rig.engine.input_lines_written();
    rig.engine.relay_message(twice);
    rig.engine.relay_message(surrogate);
    assert_eq!(rig.engine.input_lines_written(), before);
    assert_eq!(rig.engine.take_station_messages(), [twice, surrogate]);
}

/// `host_routes` (`host.routes`, agreed with Astation, #120 comment
/// 7370905131) on the channel: listed with the host-work features whenever
/// hosting is on (never with it off; no delegated feature needed), taken
/// under the `notify` op (a native holding `control`, a service with
/// `notify`; one without it `forbidden`), read strictly and queued for the
/// runtime, which judges the session it names (the channel checks none:
/// the request names no binding); with hosting off `busy`, as
/// `host_profiles`.
mod host_routes {
    use super::*;
    use atem_client::session::host_work::{
        ALERTS_FEATURE, DELEGATED_FEATURE, ROUTES_FEATURE, Request, SENDERS_FEATURE,
    };

    const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000f1";

    /// A rig with hosting `on` (no delegated feature) before anyone
    /// connects: the phone, the bot (no `notify`) and `svc-notify`
    /// (`notify`, `prompt` and `view`, scoped to `SID_B`).
    fn rig(on: bool) -> Rig {
        let mut rig = Rig::with(|log| {
            log.add_service(
                "svc-notify",
                &[HOST],
                Some(&[SID_B]),
                &["notify", "prompt", "view"],
                r9log::host_now().wall_ms + 3_600_000,
            );
        });
        rig.engine.enable_host_work(on);
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect("ch-bot", bot());
        rig.advance(1000);
        rig.connect(
            "ch-notify",
            Identity::service("svc-notify", r9log::auth("svc-notify")),
        );
        rig
    }

    /// `handle`'s `op` with `fields` beside its `v`, `id`, `op` and `host`,
    /// handed to the host as its channel would: what `handle` got back.
    fn ask(rig: &mut Rig, handle: &str, op: &str, fields: Value) -> Vec<CEvent> {
        let w = welcome(rig, handle);
        let mut data = json!({
            "v": 1, "id": ID, "op": op,
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        for (k, v) in fields.as_object().unwrap() {
            data[k] = v.clone();
        }
        let plain = json!({"type": "session", "data": data})
            .to_string()
            .into_bytes();
        let (att, authority) = match &rig.engine.chans[handle].phase {
            Phase::Open(a) => (a.attachment.clone(), a.authority.clone()),
            _ => panic!("{handle} is open"),
        };
        rig.run(|e, p| ((), e.on_record(&att, &authority, &plain, p)));
        rig.pump();
        rig.events(handle)
    }

    /// The one error `events` hold, naming the request.
    fn refused(events: &[CEvent]) -> (String, Option<String>) {
        assert_eq!(events.len(), 1, "{events:?}");
        let CEvent::Error(e) = &events[0] else {
            panic!("an error: {events:?}");
        };
        assert_eq!(e.re.as_deref(), Some(ID));
        (e.code.clone(), e.detail.clone())
    }

    #[test]
    fn listed_and_taken_with_hosting_on() {
        let mut rig = rig(true);
        let features = welcome(&mut rig, "ch-phone").features;
        for feature in ["host.work", ROUTES_FEATURE] {
            assert!(features.iter().any(|f| f == feature), "{features:?}");
        }
        for feature in [DELEGATED_FEATURE, ALERTS_FEATURE, SENDERS_FEATURE] {
            assert!(!features.iter().any(|f| f == feature), "{feature}");
        }
        // A native holding `control`: both forms queued, as decoded.
        assert!(ask(&mut rig, "ch-phone", "host_routes", json!({})).is_empty());
        let session = json!({"session_id": SID, "process_gen": PGEN});
        assert!(ask(&mut rig, "ch-phone", "host_routes", session.clone()).is_empty());
        // A service with `notify` naming a session outside its scope: the
        // channel doesn't judge it (the runtime answers `forbidden`).
        assert!(ask(&mut rig, "ch-notify", "host_routes", session).is_empty());
        let queued: Vec<_> = rig
            .engine
            .take_host_work()
            .into_iter()
            .map(|q| match q.request {
                Request::HostRoutes {
                    session_id,
                    process_gen,
                    ..
                } => (session_id, process_gen),
                other => panic!("host_routes: {other:?}"),
            })
            .collect();
        let named = (Some(SID.to_string()), Some(PGEN.to_string()));
        assert_eq!(queued, [(None, None), named.clone(), named]);
        // A service without `notify`: `forbidden`, nothing queued.
        assert_eq!(
            refused(&ask(&mut rig, "ch-bot", "host_routes", json!({}))),
            ("forbidden".into(), None)
        );
        // One of the session's ids without the other, or a null: refused
        // as read, nothing queued.
        for fields in [
            json!({"session_id": SID}),
            json!({"process_gen": PGEN}),
            json!({"session_id": SID, "process_gen": null}),
        ] {
            assert_eq!(
                refused(&ask(&mut rig, "ch-phone", "host_routes", fields.clone())).0,
                "invalid_request",
                "{fields}"
            );
        }
        assert!(rig.engine.take_host_work().is_empty());
    }

    /// `session.model` is listed (designs/agent-auth.md §5).
    #[test]
    fn session_model_is_listed() {
        use atem_client::session::revision::SESSION_MODEL;
        let mut rig = rig(true);
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(features.iter().any(|f| f == SESSION_MODEL));
    }

    /// `host.turn_results` (designs/task-results.md §1.2, §1.10): listed
    /// with the other host-work features, hosting on, never off; it names
    /// no op.
    #[test]
    fn turn_results_is_listed_with_hosting_on() {
        use atem_client::session::host_work::TURN_RESULTS_FEATURE;
        let features = welcome(&mut rig(false), "ch-phone").features;
        assert!(!features.iter().any(|f| f == TURN_RESULTS_FEATURE));
        let features = welcome(&mut rig(true), "ch-phone").features;
        assert_eq!(
            features
                .iter()
                .filter(|f| *f == TURN_RESULTS_FEATURE)
                .count(),
            1
        );
    }

    /// `host.agent_options` (designs/agent-auth.md §3): listed with hosting
    /// on, never off; its ops taken under `launch` (a principal without it
    /// `forbidden`), read strictly and queued for the runtime, a launch
    /// with `auth` or `model` too.
    #[test]
    fn agent_options_ops_are_taken_with_hosting_on() {
        use atem_client::session::host_work::AGENT_OPTIONS_FEATURE;
        let features = welcome(&mut rig(false), "ch-phone").features;
        assert!(!features.iter().any(|f| f == AGENT_OPTIONS_FEATURE));
        let mut rig = rig(true);
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(features.iter().any(|f| f == AGENT_OPTIONS_FEATURE));
        let request = json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f2"});
        let sign_in = json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f2",
            "action": "start", "kind": "claudeai"});
        for (op, fields) in [
            ("host_agent_options", json!({})),
            ("host_launch_report", request),
            ("host_launch_sign_in", sign_in),
        ] {
            assert_eq!(
                refused(&ask(&mut rig, "ch-bot", op, fields.clone())),
                ("forbidden".into(), None),
                "{op}"
            );
            assert!(ask(&mut rig, "ch-phone", op, fields).is_empty(), "{op}");
            let queued = rig.engine.take_host_work();
            assert_eq!(queued.len(), 1, "{op}");
            assert_eq!(queued[0].request.feature(), AGENT_OPTIONS_FEATURE);
        }
        // Read strictly: a code with a space, `null` for an absent field.
        for (op, fields) in [
            (
                "host_launch_sign_in",
                json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f2",
                    "action": "code", "code": "a b"}),
            ),
            (
                "host_launch_sign_in",
                json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f2",
                    "action": "cancel", "kind": null}),
            ),
        ] {
            assert_eq!(
                refused(&ask(&mut rig, "ch-phone", op, fields.clone())).0,
                "invalid_request",
                "{fields}"
            );
        }
        assert!(rig.engine.take_host_work().is_empty());
        let launch = json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f3",
            "profile_id": "p", "profile_revision": 1, "expires_at": 1_793_620_800_000u64,
            "workspace": {"id": "ws-abcdefgh2345"}, "auth": "oauth", "model": "sonnet"});
        assert!(ask(&mut rig, "ch-phone", "host_launch", launch).is_empty());
        let queued = rig.engine.take_host_work();
        assert_eq!(queued.len(), 1);
        assert!(queued[0].request.asks_launch_options());
    }

    /// `host_launch_sign_in`'s other caller (designs/agent-auth.md §3): a
    /// native manager of the account, as the device list's head says now.
    #[test]
    fn a_native_manager_is_told_by_the_device_list() {
        let mut rig = Rig::with(|log| {
            log.add_native("dev-admin", &["control", "manage", "view"]);
        });
        rig.engine.enable_host_work(true);
        rig.link_up();
        rig.connect("ch-phone", phone());
        rig.advance(1000);
        rig.connect(
            "ch-admin",
            Identity::native("dev-admin", r9log::auth("dev-admin")),
        );
        rig.advance(1000);
        let authority = |rig: &Rig, handle: &str| match &rig.engine.chans[handle].phase {
            Phase::Open(a) => a.authority.clone(),
            _ => panic!("{handle} is open"),
        };
        let (admin, phone) = (authority(&rig, "ch-admin"), authority(&rig, "ch-phone"));
        assert!(rig.with_parts(|_, parts| super::super::native_manager(parts, &admin)));
        assert!(!rig.with_parts(|_, parts| super::super::native_manager(parts, &phone)));
        // Another key under the manager's name isn't the manager.
        let mut other = admin.clone();
        other.key = phone.key.clone();
        assert!(!rig.with_parts(|_, parts| super::super::native_manager(parts, &other)));
    }

    /// `host.workspaces` (designs/agent-workspaces.md §4): listed with
    /// hosting on; `workspace_list` and `workspace_browse` taken under
    /// `launch` (a native holding `control`; a service without it
    /// `forbidden`), `workspace_delete` under `view`, each read strictly
    /// and queued for the runtime.
    #[test]
    fn workspace_requests_are_taken_with_hosting_on() {
        use atem_client::session::workspace::WORKSPACES_FEATURE;
        let mut rig = rig(true);
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            features.iter().any(|f| f == WORKSPACES_FEATURE),
            "{features:?}"
        );
        let delete = json!({"request_id": "aaaaaaaa-0000-4000-8000-0000000000f2",
            "workspace_id": "ws-abcdefgh2345"});
        let browse = json!({"root": "/r", "path": ""});
        for (op, fields) in [
            ("workspace_list", json!({})),
            (
                "workspace_list",
                json!({"root": "/r", "project": "local:x"}),
            ),
            ("workspace_browse", browse.clone()),
            ("workspace_delete", delete.clone()),
        ] {
            assert!(ask(&mut rig, "ch-phone", op, fields).is_empty(), "{op}");
        }
        let kinds = |rig: &mut Rig| -> Vec<&'static str> {
            rig.engine
                .take_host_work()
                .into_iter()
                .map(|q| match q.request {
                    Request::WorkspaceList { .. } => "workspace_list",
                    Request::WorkspaceBrowse { .. } => "workspace_browse",
                    Request::WorkspaceDelete { .. } => "workspace_delete",
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(
            kinds(&mut rig),
            [
                "workspace_list",
                "workspace_list",
                "workspace_browse",
                "workspace_delete"
            ]
        );
        // The bot (`prompt`, `view`): no `launch`; `view` deletes.
        for (op, fields) in [("workspace_list", json!({})), ("workspace_browse", browse)] {
            assert_eq!(
                refused(&ask(&mut rig, "ch-bot", op, fields)),
                ("forbidden".into(), None),
                "{op}"
            );
        }
        assert!(ask(&mut rig, "ch-bot", "workspace_delete", delete.clone()).is_empty());
        assert_eq!(kinds(&mut rig), ["workspace_delete"]);
        // Read strictly: a hidden path, `discard: false`.
        assert_eq!(
            refused(&ask(
                &mut rig,
                "ch-phone",
                "workspace_browse",
                json!({"root": "/r", "path": ".git"})
            ))
            .0,
            "invalid_request"
        );
        let mut keep = delete;
        keep["discard"] = json!(false);
        assert_eq!(
            refused(&ask(&mut rig, "ch-phone", "workspace_delete", keep)).0,
            "invalid_request"
        );
        assert!(rig.engine.take_host_work().is_empty());
        // `host_routes`' workspace form: `true` queued, `false` no request.
        assert!(
            ask(
                &mut rig,
                "ch-phone",
                "host_routes",
                json!({"include_workspace": true})
            )
            .is_empty()
        );
        assert!(matches!(
            rig.engine.take_host_work()[..],
            [HostWorkRequest {
                request: Request::HostRoutes {
                    include_workspace: Some(true),
                    ..
                },
                ..
            }]
        ));
        assert_eq!(
            refused(&ask(
                &mut rig,
                "ch-phone",
                "host_routes",
                json!({"include_workspace": false})
            ))
            .0,
            "invalid_request"
        );
    }

    #[test]
    fn busy_with_hosting_off_as_host_profiles() {
        let mut rig = rig(false);
        let features = welcome(&mut rig, "ch-phone").features;
        assert!(
            !features
                .iter()
                .any(|f| f == ROUTES_FEATURE
                    || f == atem_client::session::workspace::WORKSPACES_FEATURE),
            "{features:?}"
        );
        for op in [
            "host_routes",
            "host_profiles",
            "workspace_list",
            "workspace_browse",
            "workspace_delete",
        ] {
            assert_eq!(
                refused(&ask(&mut rig, "ch-phone", op, json!({}))),
                (
                    "busy".into(),
                    Some("agent hosting is disabled or busy".into())
                ),
                "{op}"
            );
        }
        assert!(rig.engine.take_host_work().is_empty());
    }
}
