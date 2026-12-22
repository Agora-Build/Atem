//! K rotation v2 in the real runtime and cred agent (#234;
//! e2e-encryption.md "K rotation v2 (#234)"): a verified host with a pinned
//! device list (tests/support/custody.rs's rig: the real cred agent,
//! unlocked; the relay identity room with Astation in it), its account's
//! key made by the Mac's `k_backup`, and custodians that are the shared core
//! alone: each opens its `key_needed` hint from the relay messages on the
//! link with its own `enc_key`, reads what counts on the host over its own
//! r9 channel (`key_get`), and puts a state and a grant it signs at its own
//! view of the list (`key_put`). Covered: a host lacking the key asks every
//! custodian at its head and a custodian's grant installs it (the hint
//! resolved `applied`, `atem status` following each step); a rotation
//! (a new `k_backup`, `enabling` and its grant, then `on`) retires the older
//! kid for good (its `K` wiped, kept retired outside the key book); a
//! locked host keeps a grant pending until its unlock; a manager removed
//! between its signing and the put is refused. Not here (no relay data in
//! the fake relay): the migration pass itself, covered in process
//! (`memory::e2e_tests`, `runtime::ops_tests`).
#![cfg(target_os = "linux")]
mod support;

use atem_client::SignedObject;
use atem_client::account_key::{
    HostKeyIdentity, KGrantWire, KeyMode, KeyNeed, KeySigned, SignedStatement, key_grant_request,
    key_state_request, sign_key_statement,
};
use atem_client::connect::Event as CEvent;
use atem_client::push::{KeyHint, KeyHintState, KeyPlain, KeyReason, Verifier};
use atem_client::session::keys::{ItemOutcome, KeyInfo, KeyPutResult};
use serde_json::Value;
use std::time::{Duration, Instant};
use support::custodian::{Channel, wall_ms};
use support::custody::{ACCOUNT, HOST, Rig, Setup, Via};
use support::r9::{Router, client_ms};
use support::r9log::{MAC, auth, enc};

/// A second custodian (a P-256 native manager besides the Mac).
const KEEPER: &str = "dev-keeper";
/// The account's first key, and the one a rotation makes.
const KID: &str = "7a3c9e10";
const NEW_KID: &str = "5c6d7e8f";
const KEY: [u8; 32] = [0x41; 32];
const NEW_KEY: [u8; 32] = [0x42; 32];
/// The longest a wait here waits (a passing run never gets near it).
const WAIT: Duration = Duration::from_secs(60);

/// A host with the keeper a custodian beside the Mac, its agent unlocked
/// (`agent`) or not started.
fn host(agent: bool) -> Rig {
    Rig::start(Setup {
        managers: vec![KEEPER],
        agent,
        ..Setup::custody(Via::Astation)
    })
}

/// `atem status`'s `Memory key:` value.
fn memory_key(rig: &Rig) -> String {
    let (out, err, _) = rig.sandbox.atem(&["status"]);
    out.lines()
        .find_map(|l| l.strip_prefix("Memory key:"))
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| panic!("no Memory key line: {out}{err}"))
}

/// `atem status`'s `Memory key:` once it satisfies `want`, waited for (a
/// passive look at a busy runtime may miss its 500 ms, and the runtime reads
/// the agent off its pass).
#[track_caller]
fn memory_key_until(rig: &Rig, what: &str, want: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        let line = memory_key(rig);
        if want(&line) {
            return line;
        }
        assert!(Instant::now() < deadline, "{what}: {line}");
        rig.serve_for(200);
    }
}

/// The `key_needed` hints the host sent on its link, each verified as a
/// custodian's app does (an approval's or an unlock's are left out).
#[derive(Default)]
struct Hints(Vec<KeyHint>);

impl Hints {
    fn pump(&mut self, router: &mut Router, rig: &Rig, wait: Duration) {
        let deadline = Instant::now() + wait;
        while let Some(message) =
            router.other_within(deadline.saturating_duration_since(Instant::now()))
        {
            if message["op"] != "push_hint" {
                continue;
            }
            for hint in message["hints"].as_array().into_iter().flatten() {
                let Ok(object) = SignedObject::parse(hint.to_string().as_bytes()) else {
                    continue;
                };
                if let Ok(hint) =
                    KeyHint::verify(&object, &rig.log.log, wall_ms(), Verifier::Client)
                {
                    self.0.push(hint);
                }
            }
        }
    }

    #[track_caller]
    fn until<T>(
        &mut self,
        router: &mut Router,
        rig: &Rig,
        what: &str,
        mut found: impl FnMut(&Hints) -> Option<T>,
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

    /// The open hint for `device` of an episode not `skip`ped, opened with its
    /// own `enc_key`: its episode and what it asks for.
    #[track_caller]
    fn open_for(
        &mut self,
        router: &mut Router,
        rig: &Rig,
        device: &str,
        skip: &[&str],
    ) -> (String, KeyPlain) {
        let hint = self.until(router, rig, &format!("{device}'s key hint"), |hints| {
            hints
                .0
                .iter()
                .rev()
                .find(|h| {
                    !skip.contains(&h.key().need_id.as_str())
                        && matches!(h.state(), KeyHintState::Open { device_id, .. } if device_id == device)
                })
                .cloned()
        });
        let plain = hint.open(&rig.log.keys, &enc(device), device).unwrap();
        (hint.key().need_id.clone(), plain)
    }

    /// The resolved hint of episode `need_id`: its reason.
    #[track_caller]
    fn resolved(&mut self, router: &mut Router, rig: &Rig, need_id: &str) -> KeyReason {
        self.until(router, rig, &format!("{need_id} resolved"), |hints| {
            hints.0.iter().find_map(|h| match h.state() {
                KeyHintState::Resolved { reason, .. } if h.key().need_id == need_id => {
                    Some(*reason)
                }
                _ => None,
            })
        })
    }
}

/// The host as a grant names it, from what its `key_info` said.
fn host_of(info: &KeyInfo) -> HostKeyIdentity {
    HostKeyIdentity {
        account_id: ACCOUNT.into(),
        device_id: info.device_id.clone(),
        device_pub: info.device_pub,
    }
}

/// `signer`'s state of `kid` with `mode`, at its view of the list (`rig.log`).
fn state(rig: &Rig, signer: &str, mode: KeyMode, kid: &str) -> SignedStatement {
    let request = key_state_request(&rig.log.log, signer, mode, kid).unwrap();
    match sign_key_statement(&rig.log.keys, &auth(signer), &request).unwrap() {
        KeySigned::State(signed) => signed,
        KeySigned::Grant(_) => unreachable!("a state request"),
    }
}

/// `signer`'s grant of `key` under `kid` to the host `info` describes.
fn grant(rig: &Rig, signer: &str, info: &KeyInfo, kid: &str, key: &[u8; 32]) -> KGrantWire {
    let request = key_grant_request(&rig.log.log, signer, &host_of(info), kid, key).unwrap();
    match sign_key_statement(&rig.log.keys, &auth(signer), &request).unwrap() {
        KeySigned::Grant(grant) => grant,
        KeySigned::State(_) => unreachable!("a grant request"),
    }
}

/// The host's answer to the request `id` sent as `frame` on `channel`: its
/// session message's `data`, or an error's `{op, code}` (what else comes
/// first, a `membership_head` after a carriage, skipped).
fn answer(router: &mut Router, channel: &mut Channel, frame: &[u8], id: &str) -> Value {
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
                    return serde_json::json!({"op": "error", "code": e.code});
                }
                _ => {}
            }
        }
    }
}

/// `key_get` over `channel`: the host's `key_info`.
fn key_get(router: &mut Router, channel: &mut Channel) -> KeyInfo {
    let (id, frame) = channel.attached.send_key_get(client_ms()).unwrap();
    let reply = answer(router, channel, &frame, &id);
    KeyInfo::from_data(&reply).unwrap_or_else(|e| panic!("{e}: {reply}"))
}

/// `key_put` over `channel`: the host's `key_put_result`.
fn key_put(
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

/// The outcomes of a put: its state's, then each grant's.
fn outcomes(result: &KeyPutResult) -> (Option<ItemOutcome>, Vec<ItemOutcome>) {
    (
        result.state.as_ref().map(|r| r.outcome),
        result.grants.iter().map(|r| r.outcome).collect(),
    )
}

/// The cred agent's retired kids kept outside its key book.
fn retired_floor(rig: &Rig) -> Value {
    let path = rig.sandbox.config().join("cred").join("retired_kids.json");
    std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .map(|file| file["accounts"][ACCOUNT].clone())
        .unwrap_or(Value::Null)
}

/// A host lacking the account's key asks every custodian at its committed
/// head (the Mac and the keeper, one episode), each hint opening only with
/// its own `enc_key` to the kid and the need; the keeper reads what counts
/// over its channel and puts its state and grant, which the agent judges
/// at the committed list and installs; the episode is resolved `applied`;
/// `atem status` says each step. A rotation then: the Mac's new `k_backup`
/// (the new kid current, the old one listed after it), its `enabling` and
/// grant, then its `on`: the old kid is retired for good, its `K` wiped and
/// kept retired outside the key book.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS carriage hook"
)]
fn a_host_lacking_the_key_asks_and_a_custodians_grant_installs_it() {
    let mut rig = host(true);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut hints = Hints::default();
    memory_key_until(&rig, "no key yet", |l| l.starts_with("none yet"));

    // The Mac makes the account's key: a `k_backup` naming it.
    let entry = rig.log.k_backup(&[KID]);
    rig.carry(vec![entry]);
    let (need_id, plain) = hints.open_for(&mut router, &rig, KEEPER, &[]);
    assert_eq!(
        plain,
        KeyPlain {
            kid: KID.into(),
            need: KeyNeed::Grant
        }
    );
    let (mac_need, _) = hints.open_for(&mut router, &rig, MAC, &[]);
    assert_eq!(mac_need, need_id, "one episode for every custodian");
    memory_key_until(&rig, "waiting for a manager", |l| {
        l == format!("waiting for a manager (this host lacks key {KID}; 2 managers asked)")
    });

    // The keeper answers over its own channel.
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    assert!(
        keeper
            .attached
            .welcome()
            .features
            .iter()
            .any(|f| f == "host.keys")
    );
    let info = key_get(&mut router, &mut keeper);
    assert_eq!(info.device_id, HOST);
    assert_eq!(info.current_kid.as_deref(), Some(KID));
    assert_eq!(info.need, Some(KeyNeed::Grant));
    assert!(info.held.is_empty() && !info.locked);
    let on = state(&rig, KEEPER, KeyMode::On, KID);
    let granted = grant(&rig, KEEPER, &info, KID, &KEY);
    let result = key_put(
        &mut router,
        &mut keeper,
        Some(&on),
        std::slice::from_ref(&granted),
    );
    assert_eq!(
        outcomes(&result),
        (Some(ItemOutcome::Applied), vec![ItemOutcome::Applied])
    );
    // A resend is judged again: nothing new.
    let again = key_put(&mut router, &mut keeper, Some(&on), &[granted]);
    assert_eq!(
        outcomes(&again),
        (Some(ItemOutcome::Duplicate), vec![ItemOutcome::Duplicate])
    );
    let info = key_get(&mut router, &mut keeper);
    assert_eq!(info.held, [KID]);
    assert_eq!(info.need, None);
    assert_eq!(
        hints.resolved(&mut router, &rig, &need_id),
        KeyReason::Applied
    );
    memory_key_until(&rig, "on", |l| l == format!("{KID} (on)"));

    // A rotation: the new kid current, the old one listed after it.
    let entry = rig.log.k_backup(&[NEW_KID, KID]);
    rig.carry(vec![entry]);
    let (_, plain) = hints.open_for(&mut router, &rig, MAC, &[&need_id]);
    assert_eq!(
        plain,
        KeyPlain {
            kid: NEW_KID.into(),
            need: KeyNeed::Grant
        }
    );
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let info = key_get(&mut router, &mut mac);
    let enabling = state(&rig, MAC, KeyMode::Enabling, NEW_KID);
    let granted = grant(&rig, MAC, &info, NEW_KID, &NEW_KEY);
    let result = key_put(&mut router, &mut mac, Some(&enabling), &[granted]);
    assert_eq!(
        outcomes(&result),
        (Some(ItemOutcome::Applied), vec![ItemOutcome::Applied])
    );
    let info = key_get(&mut router, &mut mac);
    assert_eq!(
        info.held,
        [NEW_KID, KID],
        "the old key still opens: migrating"
    );
    assert_eq!(retired_floor(&rig), Value::Null, "nothing retired yet");
    // The Mac's `on` (it judges the migration by every host's report;
    // this host's pass needs relay data the fake relay doesn't serve).
    let on = state(&rig, MAC, KeyMode::On, NEW_KID);
    let result = key_put(&mut router, &mut mac, Some(&on), &[]);
    assert_eq!(outcomes(&result), (Some(ItemOutcome::Applied), vec![]));
    let info = key_get(&mut router, &mut mac);
    assert_eq!(info.held, [NEW_KID], "the retired key's K is wiped");
    assert_eq!(retired_floor(&rig), serde_json::json!([KID]));
    memory_key_until(&rig, "on under the new key", |l| {
        l == format!("{NEW_KID} (on)")
    });
}

/// A locked host keeps a grant pending (it can't open it) and installs it
/// at its unlock; before the agent runs, a custodian's ops are `busy`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS carriage hook"
)]
fn a_locked_hosts_grant_is_applied_at_its_unlock() {
    let mut rig = host(false);
    let entry = rig.log.k_backup(&[KID]);
    rig.carry(vec![entry]);
    memory_key_until(&rig, "no agent", |l| l.starts_with("unknown"));
    {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut keeper = Channel::open(&mut router, &rig, KEEPER);
        let (id, frame) = keeper.attached.send_key_get(client_ms()).unwrap();
        let reply = answer(&mut router, &mut keeper, &frame, &id);
        assert_eq!(reply["code"], "busy", "{reply}");
    }
    rig.start_agent();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let info = key_get(&mut router, &mut keeper);
    assert!(info.locked);
    assert_eq!(info.need, None, "the unlock comes first");
    let on = state(&rig, KEEPER, KeyMode::On, KID);
    let granted = grant(&rig, KEEPER, &info, KID, &KEY);
    let result = key_put(&mut router, &mut keeper, Some(&on), &[granted]);
    assert_eq!(
        outcomes(&result),
        (Some(ItemOutcome::Applied), vec![ItemOutcome::Pending])
    );
    memory_key_until(&rig, "locked", |l| l.contains("locked"));
    rig.unlock();
    let deadline = Instant::now() + WAIT;
    let info = loop {
        let info = key_get(&mut router, &mut keeper);
        if !info.held.is_empty() || Instant::now() > deadline {
            break info;
        }
        rig.serve_for(200);
    };
    assert_eq!(info.held, [KID], "installed at the unlock");
    assert_eq!(info.pending, 0);
    memory_key_until(&rig, "on", |l| l == format!("{KID} (on)"));
}

/// The host judges at its committed head, never at the signer's: the
/// keeper signs a state and a grant, the Mac removes it from the list, and
/// the items it signed, put over the Mac's channel, are refused; the Mac's
/// own are taken.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS carriage hook"
)]
fn a_manager_removed_between_its_signing_and_the_put_is_refused() {
    let mut rig = host(true);
    let mut router = Router::on(&rig.astation, rig.link);
    let entry = rig.log.k_backup(&[KID]);
    rig.carry(vec![entry]);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let info = key_get(&mut router, &mut mac);
    let on = state(&rig, KEEPER, KeyMode::On, KID);
    let granted = grant(&rig, KEEPER, &info, KID, &KEY);
    let removal = rig.log.remove(KEEPER);
    rig.carry(vec![removal]);
    let result = key_put(&mut router, &mut mac, Some(&on), &[granted]);
    assert_eq!(
        outcomes(&result),
        (Some(ItemOutcome::Refused), vec![ItemOutcome::Refused])
    );
    let info = key_get(&mut router, &mut mac);
    assert!(info.held.is_empty() && info.state.is_none());
    assert_eq!(info.need, Some(KeyNeed::Grant));
    // The Mac's own items are taken.
    let on = state(&rig, MAC, KeyMode::On, KID);
    let granted = grant(&rig, MAC, &info, KID, &KEY);
    let result = key_put(&mut router, &mut mac, Some(&on), &[granted]);
    assert_eq!(
        outcomes(&result),
        (Some(ItemOutcome::Applied), vec![ItemOutcome::Applied])
    );
}
