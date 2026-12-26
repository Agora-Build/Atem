//! The start check: `may_start`'s conditions and their order, and
//! `DelegatedStart` in the session host's `accepted` → `executing` step.
use super::*;
use crate::runtime::delegated::FeedRef;
use crate::runtime::delegated::fetch::{
    HEADS_PACE_MS as HEADS_PACE, STALL_PAUSE_MS as STALL_PAUSE,
};
use crate::session_protocol::fake_runtime::{AUTHORIZATION_MS, FakeRuntime};
use crate::session_protocol::host::{DETAIL_WITHDRAWN_BY_HOST, DispatchReport, Effect, HostConfig};
use crate::session_protocol::journal::Provenance;
use crate::session_protocol::membership::DeferredStop;
use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
use crate::session_protocol::wire::{self, Permission, ReceiptState};
use serde_json::json;
use std::collections::BTreeSet;

const HOST: &str = "host-a";
const S1: &str = "ses-aaaaaaaaaaaa";
const P1: &str = "22222222-2222-4222-8222-222222222222";
const TASK: &str = "5ba7b810-9dad-41d1-80b4-00c04fd430c8";
const HW: &str = "abababab-abab-4bab-8bab-abababababab";
const PHONE: &str = "member:dev-phone";
const BOT: &str = "service:svc-bot";
const ORIGIN: &str = "https://station-dev.agora.build";

/// The list: the Mac, this host, the phone (`control`) and a bot; `change`
/// edits it after (a removal, a demotion).
fn log_with(change: impl FnOnce(&mut TestLog)) -> TestLog {
    log_of(&["notify", "prompt", "view"], change)
}

/// [`log_with`], the bot holding `bot_ops`.
fn log_of(bot_ops: &[&str], change: impl FnOnce(&mut TestLog)) -> TestLog {
    let mut log = TestLog::genesis("account-a", &secret("start astation"));
    log.add_host(HOST, 1, &secret("start host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_service(
        "svc-bot",
        &[HOST],
        None,
        bot_ops,
        host_now().wall_ms + 3_600_000,
    );
    change(&mut log);
    log
}

fn state(log: &TestLog) -> ListState {
    ListState {
        membership: Arc::new(log.log.clone()),
        frozen: false,
        held: false,
        faulted: false,
        unpaired: false,
        deferred: None,
        needs_update: false,
    }
}

fn config() -> Config {
    Config::parsed(
        r#"
folders = ["/tmp/start-check"]
[[profiles]]
id = "p"
revision = 1
label = "p"
provider = "claude"
"#,
    )
}

/// The workspace a launch of the tests runs in (`local:project`).
fn workspace() -> crate::runtime::workspace_launch::ResolvedWorkspace {
    crate::runtime::workspace_launch::ResolvedWorkspace {
        id: "ws-aaaaaaaaaaaa".into(),
        dir: "/tmp/start-check/project".into(),
        project: Some("local:project".into()),
        no_repo_config: false,
        root: "/tmp/start-check".into(),
        path: "project".into(),
        dir_id: crate::runtime::workspaces::DirId {
            dev: 1,
            ino: 2,
            born: None,
        },
        repos_dir: "/tmp/start-check/runtime/repos".into(),
    }
}

fn feed() -> FeedRef {
    FeedRef {
        origin: ORIGIN.into(),
        feed_id: "feed-1".into(),
    }
}

/// `principal`'s task, admitted on `log`'s head.
fn task(log: &TestLog, principal: &str, deadline: u64) -> StartTask {
    let who = match principal.strip_prefix("member:") {
        Some(id) => Principal::Native {
            device_id: id.into(),
        },
        None => Principal::Service {
            device_id: principal.strip_prefix("service:").unwrap().into(),
        },
    };
    let mut now = host_now();
    now.wall_ms = 0;
    let authority = Authority::resolve(&log.log, &who, None, HOST, 1, &now, &|_| false).unwrap();
    task_of(Admission::freeze(&authority, &log.log).unwrap(), deadline)
}

/// `admission`'s task for S1.
fn task_of(admission: Admission, deadline: u64) -> StartTask {
    StartTask {
        task_id: TASK.into(),
        admission,
        deadline,
        address: None,
        agent: Some(Target {
            account_id: "account-a".into(),
            atem_device_id: HOST.into(),
            host_trust_gen: 1,
            session_id: S1.into(),
            process_gen: P1.into(),
        }),
        repo_key: "local:project".into(),
        named: None,
        ending: None,
    }
}

/// A view where the phone's and the bot's tasks may start: the list as
/// `log` is, the phone's channel caught up, the bot covered by an open Station gate.
fn view(log: &TestLog) -> StartView {
    let mut view = StartView::new(HOST);
    view.list = Some(state(log));
    view.config = config();
    view.gates
        .set_caught_up(BTreeSet::from([PHONE.to_string()]));
    view.gates.open_own_station(ORIGIN);
    view.standings.insert(
        BOT.into(),
        SenderStanding {
            coverage: Some(feed()),
            ..SenderStanding::default()
        },
    );
    view.now_d_ms = Some(0);
    view
}

const LATER: u64 = u64::MAX / 2;

/// Condition 2a (design I.4.3): under a frozen, held or faulted device list
/// (or none) a task waits, `host not ready`, before anything else is asked
/// (here the phone is also held).
#[test]
fn a_task_waits_under_a_frozen_held_or_faulted_list() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    assert_eq!(may_start(&view(&log), &phone, Some(0)), Ok(()));
    type Break = (&'static str, fn(&mut ListState));
    let breaks: [Break; 4] = [
        ("frozen", |l| l.frozen = true),
        ("held", |l| l.held = true),
        ("faulted", |l| l.faulted = true),
        ("unpaired", |l| l.unpaired = true),
    ];
    for (what, make) in breaks {
        let mut v = view(&log);
        make(v.list.as_mut().unwrap());
        v.standings.insert(
            PHONE.into(),
            SenderStanding {
                held: true,
                ..SenderStanding::default()
            },
        );
        assert_eq!(
            may_start(&v, &phone, Some(0)),
            Err(Reason::HostNotReady),
            "{what}"
        );
    }
    let mut none = view(&log);
    none.list = None;
    assert_eq!(may_start(&none, &phone, Some(0)), Err(Reason::HostNotReady));
}

/// Condition 2a: a halted session journal makes the task wait until the
/// restart.
#[test]
fn a_task_waits_while_the_journal_is_halted() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    let mut v = view(&log);
    v.halted = true;
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Reason::HostNotReady));
}

/// designs/messages-and-tasks.md §6: what stops a sender's work says whether
/// its task waits or ends.
#[test]
fn an_events_reason_says_whether_the_task_waits_or_ends() {
    for (event, reason) in [
        (Event::Held, Reason::SenderOnHold),
        (Event::GateClosed, Reason::HostNotReady),
        (Event::Deferred, Reason::HostNotReady),
        (Event::EffectsPending, Reason::HostNotReady),
        (Event::Halted, Reason::HostNotReady),
        (Event::AuthorityChanged, Reason::HostNotReady),
        (Event::Revoked, Reason::SenderRemoved),
        (Event::Removed, Reason::SenderRemoved),
        (Event::Narrowed, Reason::SenderRemoved),
        (Event::ProfileChanged, Reason::SenderRemoved),
        (Event::Expired, Reason::Expired),
    ] {
        assert_eq!(event.reason(), reason, "{event:?}");
    }
}

/// designs/projects.md §4 and §7: a service whose scope has `projects`
/// reaches a session only when that session belongs to a listed project,
/// judged by the repo key its record holds, the documents held and the
/// project its launch named: else its task is narrowed. The same service
/// without `projects` starts.
#[test]
fn a_service_scoped_to_projects_reaches_its_projects_sessions() {
    use crate::session_protocol::membership::r9log::project_id;
    use atem_client::membership::ServiceScope;
    let log = log_with(|_| {});
    let mut bot = task(&log, BOT, LATER);
    assert_eq!(may_start(&view(&log), &bot, Some(0)), Ok(()));
    const ATEM: &str = "github.com/agora-build/atem";
    let document = |address: &str| {
        atem_client::project_repos::ReposDocument::build(&project_id(address), &[ATEM]).unwrap()
    };
    let (build, other) = (document("build"), document("other"));
    let scoped = log_with(|log| {
        let project = log.set_project_repos("build", &[HOST], false, Some(build.repos_hash()));
        assert_eq!(project, project_id("build"));
        log.set_project_repos("other", &[HOST], false, Some(other.repos_hash()));
        log.set_service(
            "svc-bot",
            &ServiceScope::new([HOST])
                .projects(Some([project]))
                .ops(["notify", "prompt", "view"]),
            host_now().wall_ms + 3_600_000,
        );
    });
    let mut v = view(&scoped);
    // No document held: a session with no repo key is in no project; any
    // other's can't be told, so its task waits, by its deadline.
    bot.repo_key.clear();
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::SenderRemoved));
    bot.repo_key = ATEM.into();
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    assert_eq!(may_start(&v, &bot, Some(LATER)), Err(Reason::Expired));
    // `other`'s held, not in the scope: its session, unless the launch
    // named `build`, whose document is still to come.
    v.repos = Arc::new([other.clone()].into_iter().collect());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::SenderRemoved));
    bot.named = Some(project_id("build"));
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    bot.named = None;
    // `build`'s document held: the one match.
    v.repos = Arc::new([build.clone()].into_iter().collect());
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    bot.repo_key = "github.com/agora-build/other".into();
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::SenderRemoved));
    // Two match: the one its launch named, else none.
    bot.repo_key = ATEM.into();
    v.repos = Arc::new([build, other].into_iter().collect());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::SenderRemoved));
    bot.named = Some(project_id("build"));
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    bot.named = Some(project_id("other"));
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::SenderRemoved));
}

/// The deadline is compared with the delegated clock's `D` only (§11.6,
/// "Deadline comparisons"): at or past it the task expires, and
/// without a reading it isn't compared (the dispatch waits for one).
#[test]
fn the_check_compares_the_deadline_with_d() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, 1_000);
    let v = view(&log);
    assert_eq!(may_start(&v, &phone, Some(999)), Ok(()));
    assert_eq!(may_start(&v, &phone, Some(1_000)), Err(Reason::Expired));
    assert_eq!(may_start(&v, &phone, None), Ok(()));
}

/// designs/offline-tasks.md §3.7: a native's task waits, `host not ready`,
/// while the native mailbox's part is closed or its own inbox row waits,
/// whatever its Station's gate and its own caught-up channel are. Another
/// native's rows, services and host senders never wait for it; what ends the
/// task, and a hold, come first.
#[test]
fn a_natives_task_waits_for_the_native_mailbox() {
    use crate::runtime::delegated::gate::NativeMail;
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    let bot = task(&log, BOT, LATER);
    let with = |part: NativeMail, undecided: &[&str]| {
        let mut v = view(&log);
        v.gates
            .set_native_mail(part, undecided.iter().map(|s| s.to_string()).collect());
        v
    };
    for part in [NativeMail::NotAnnounced, NativeMail::Open] {
        assert_eq!(
            may_start(&with(part, &[]), &phone, Some(0)),
            Ok(()),
            "{part:?}"
        );
    }
    // The part closed, the Station's gate and the channel open.
    let closed = with(NativeMail::Closed, &[]);
    assert_eq!(
        may_start(&closed, &phone, Some(0)),
        Err(Reason::HostNotReady)
    );
    assert_eq!(may_start(&closed, &bot, Some(0)), Ok(()), "a service");
    // Behind its caught-up channel alone (the Station's gate closed): only
    // the mailbox holds it.
    let mut channel = with(NativeMail::Closed, &[]);
    channel.gates.close_stations();
    channel
        .gates
        .set_native_mail(NativeMail::Closed, BTreeSet::new());
    assert_eq!(
        may_start(&channel, &phone, Some(0)),
        Err(Reason::HostNotReady)
    );
    // Its own inbox row, the part open or none announced; another
    // native's rows hold nothing of it.
    for part in [NativeMail::NotAnnounced, NativeMail::Open] {
        assert_eq!(
            may_start(&with(part, &["dev-phone"]), &phone, Some(0)),
            Err(Reason::HostNotReady),
            "{part:?}"
        );
        assert_eq!(
            may_start(&with(part, &["dev-tablet"]), &phone, Some(0)),
            Ok(()),
            "{part:?}"
        );
    }
    // A hold and every ending event come first.
    let mut held = with(NativeMail::Closed, &["dev-phone"]);
    held.standings.insert(
        PHONE.into(),
        SenderStanding {
            held: true,
            ..SenderStanding::default()
        },
    );
    assert_eq!(may_start(&held, &phone, Some(0)), Err(Reason::SenderOnHold));
    assert_eq!(
        may_start(&closed, &phone, Some(LATER)),
        Err(Reason::Expired)
    );
    let removed = log_with(|log| {
        log.remove("dev-phone");
    });
    let mut gone = view(&removed);
    gone.gates
        .set_native_mail(NativeMail::Closed, BTreeSet::new());
    assert_eq!(
        may_start(&gone, &phone, Some(0)),
        Err(Reason::SenderRemoved)
    );
    // Host senders keep theirs.
    let host_log = host_log(|_| {});
    let host = host_task(&host_log, LATER);
    let mut v = host_view(&host_log);
    v.gates
        .set_native_mail(NativeMail::Closed, BTreeSet::from(["host-b".to_string()]));
    assert_eq!(may_start(&v, &host, Some(0)), Ok(()));
    v.gates.set_mailbox(false);
    assert_eq!(may_start(&v, &host, Some(0)), Err(Reason::HostNotReady));
}

/// designs/offline-tasks.md §3.7 is about a native's tasks: no native
/// mailbox object names a launch (§1.5's kinds), so a native's `host_launch`
/// at the spawn boundary doesn't wait for the native mailbox's part or its
/// own inbox rows (Atem's reading); its Station's gate or caught-up channel
/// still holds it as before.
#[test]
fn a_natives_launch_doesnt_wait_for_the_native_mailbox() {
    use crate::runtime::delegated::details;
    use crate::runtime::delegated::gate::NativeMail;
    let log = log_of(&["launch", "notify", "prompt", "view"], |_| {});
    let launch = StartLaunch {
        named: None,
        admission: task(&log, PHONE, LATER).admission,
        profile: config().profile("p").unwrap().clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let mut v = view(&log);
    v.gates.set_native_mail(
        NativeMail::Closed,
        BTreeSet::from(["dev-phone".to_string()]),
    );
    assert_eq!(launch_check(&v, &launch, 0), LaunchVerdict::Go);
    v.gates.close_stations();
    v.gates.set_caught_up(BTreeSet::new());
    assert_eq!(
        launch_check(&v, &launch, 0),
        LaunchVerdict::Wait(details::REVOCATIONS_NOT_YET_CHECKED)
    );
}

/// With its session's profile edited a task starts: only its sender's
/// standing stops it (a demoted phone's and a removed one's).
#[test]
fn a_task_is_judged_by_its_senders_standing_not_by_its_profile() {
    let log = log_with(|_| {});
    let removed = log_with(|log| {
        log.remove("dev-phone");
    });
    let demoted = log_with(|log| {
        log.set_native_roles("dev-phone", &["view"]);
    });
    let edited = |log: &TestLog| {
        let mut v = view(log);
        v.config.profile_mut("p").revision = 2;
        v
    };
    let phone = task(&log, PHONE, LATER);
    let bot = task(&log, BOT, LATER);
    for t in [&phone, &bot] {
        assert_eq!(may_start(&edited(&log), t, Some(0)), Ok(()));
    }
    for log in [&demoted, &removed] {
        assert_eq!(
            may_start(&edited(log), &phone, Some(0)),
            Err(Reason::SenderRemoved)
        );
    }
}

/// Design I.5.8 ("the gate, per origin"), I.4.3: a Station's gate opens
/// only with its device-list part, besides its feed part: the host's fetch
/// on its link reached the head that Station announced last (the list holds
/// that very entry, `(seq, hash)`: the same `seq` with another hash is a
/// list that differs from the Station's), or stopped at a deferred entry
/// the list still defers, under that same announced head. A result's lower
/// head never stands for the announced one; a list ahead of the Station
/// holding its head passes. The part is the link's Station's only, and a
/// native's own caught-up channel needs no Station part.
#[test]
fn gate_device_list_part_needs_the_announced_head_or_a_deferred_stop() {
    use crate::runtime::delegated::fetch::{DeviceListFetch, FetchApply};
    use atem_client::control::{MembershipFetch, MembershipFetchResult};
    use atem_client::encoding::Hash32;
    use atem_client::membership::Head;
    let log = log_with(|_| {});
    let bot = task(&log, BOT, LATER);
    let phone = task(&log, PHONE, LATER);
    let head = log.log.head();
    let mut v = view(&log);
    // The feed part alone (the sync's), no device-list part: closed.
    v.gates = Gates::default();
    v.gates.open_feed(ORIGIN);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Reason::HostNotReady));
    let on_link = |v: &mut StartView, f: &DeviceListFetch| {
        v.fetch = Some(StationFetch {
            origin: Some(ORIGIN.into()),
            part: f.part(),
        });
    };
    let list = |v: &StartView| v.list.clone().unwrap();
    // A link, nothing announced yet: closed.
    let mut f = DeviceListFetch::default();
    on_link(&mut v, &f);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    // The Station announces the list's own head: fetched up to it.
    assert_eq!(f.on_heads(&head, &head, None), None);
    on_link(&mut v, &f);
    assert_eq!(v.fetched(&list(&v)), Some(ORIGIN));
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    assert_eq!(may_start(&v, &phone, Some(0)), Ok(()), "the own Station's");
    // Another Station's: the feed part open there, the part this link's.
    v.fetch.as_mut().unwrap().origin = Some("https://other.example".into());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    on_link(&mut v, &f);

    // A head beyond the list: behind it; the result's lower head, carried
    // with nothing moved, doesn't stand for the announced one.
    let beyond = Head {
        seq: head.seq + 2,
        hash: Hash32([9; 32]),
    };
    assert_eq!(
        f.on_heads(&beyond, &head, None),
        Some(MembershipFetch { after: head.seq })
    );
    let result = MembershipFetchResult {
        head,
        entries: Vec::new(),
    };
    assert!(matches!(f.on_result(result), FetchApply::Carry(_)));
    assert_eq!(f.carried(&head, &head, None), None);
    on_link(&mut v, &f);
    assert_eq!(v.fetched(&list(&v)), None);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    // The same seq with another hash: the Station's list differs; closed.
    let other = Head {
        seq: head.seq,
        hash: Hash32([7; 32]),
    };
    f.on_heads(&other, &head, None);
    on_link(&mut v, &f);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    // A Station behind the host, its head an entry the list holds: open.
    let earlier = log.log.entry(head.seq - 1).unwrap();
    let earlier = Head {
        seq: earlier.seq,
        hash: earlier.hash(),
    };
    f.on_heads(&earlier, &head, None);
    on_link(&mut v, &f);
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));

    // The fetch for `beyond` stops at a deferred entry: the part holds
    // while the list defers it (every delegated remote task waits anyway).
    f.tick(STALL_PAUSE + HEADS_PACE, Some(&head), None);
    assert_eq!(
        f.on_heads(&beyond, &head, None),
        Some(MembershipFetch { after: head.seq })
    );
    let result = MembershipFetchResult {
        head: beyond,
        entries: Vec::new(),
    };
    assert!(matches!(f.on_result(result), FetchApply::Carry(_)));
    assert_eq!(f.carried(&head, &head, Some(head.seq + 1)), None);
    on_link(&mut v, &f);
    let deferral = |seq| DeferredStop {
        seq,
        until_ms: 0,
        on: None,
    };
    v.list.as_mut().unwrap().deferred = Some(deferral(head.seq + 1));
    assert_eq!(v.fetched(&list(&v)), Some(ORIGIN));
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    // A deferral elsewhere isn't the fetch's stop.
    v.list.as_mut().unwrap().deferred = Some(deferral(head.seq + 2));
    assert_eq!(v.fetched(&list(&v)), None);
    // The deferral ends: the list is behind the announced head again.
    v.list.as_mut().unwrap().deferred = None;
    assert_eq!(v.fetched(&list(&v)), None);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Reason::HostNotReady));
    // The phone's own caught-up channel: no Station part needed.
    v.gates.set_caught_up(BTreeSet::from([PHONE.to_string()]));
    assert_eq!(may_start(&v, &phone, Some(0)), Ok(()));
    // No link: no part.
    v.fetch = None;
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Reason::HostNotReady));
}

// ── At the start (the session host's `accepted` → `executing` step) ──

fn rid(n: u64) -> String {
    format!("44444444-4444-4444-8444-{n:012}")
}

fn setup() -> FakeRuntime {
    let setup = json!({
        "host": {"account_id": "account-a", "atem_device_id": HOST, "host_trust_gen": 1,
                 "runtime_gen": "55555555-5555-4555-8555-555555555555", "runtime_epoch": 7},
        "sessions": [{"session_id": S1, "process_gen": P1, "chat": true}],
        "clients": [],
    });
    let mut rt = FakeRuntime::from_json(setup, HostConfig::default());
    rt.connect_welcomed(
        wire::HOST_WORK_PRINCIPAL,
        HW,
        vec![Permission::View, Permission::Control],
        AUTHORIZATION_MS,
    );
    rt
}

/// Host-work submits attempt `n` of the phone's task (registered first, as
/// the dispatch does after the attempt's row committed).
fn submit(rt: &mut FakeRuntime, view: &Arc<Mutex<StartView>>, t: &StartTask, n: u64) {
    view.lock().unwrap().register(&rid(n), t.clone());
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": {"target": serde_json::to_value(t.agent.as_ref().unwrap()).unwrap(), "attachment_gen": HW},
        "request_id": rid(n), "kind": "prompt", "payload": {"text": "run the tests"},
        "acquire": true});
    let fx = rt.host.submit_host_work(
        HW,
        data,
        Provenance {
            task_id: t.task_id.clone(),
            sender: t.admission.principal.clone(),
        },
    );
    rt.apply(fx);
}

fn state_of(rt: &FakeRuntime, n: u64) -> (ReceiptState, Option<String>) {
    let r = rt.host.receipt(&rid(n)).unwrap();
    (r.state, r.detail)
}

fn done() -> DispatchReport {
    DispatchReport::Completed {
        detail: Some("done".into()),
        turn_id: Some("turn-1".into()),
        user_message_id: Some("turn-1-u".into()),
    }
}

/// Design I.4.3 ("The same check runs at the start"), session-v1 R9.14
/// item 3, VII.A test 6: an attempt that waits `accepted` behind another
/// turn is checked again in the step that would make it `executing`, against
/// the view as it is then. Each change of conditions 2 to 5 (and 2a's
/// freeze) made while it waits withdraws it (`rejected`, `withdrawn by the
/// host`) before any effect, and the check keeps the reason, which the task
/// then takes. Unchanged, it starts.
#[test]
fn conditions_2_to_5_withdraw_at_executing() {
    let log = log_with(|_| {});
    let removed = log_with(|log| {
        log.remove("dev-phone");
    });
    let demoted = log_with(|log| {
        log.set_native_roles("dev-phone", &["view"]);
    });
    let phone = task(&log, PHONE, LATER);
    type Change = Box<dyn Fn(&mut StartView)>;
    let cases: Vec<(&str, Change, Reason)> = vec![
        (
            "a revoke record (2)",
            Box::new(|v| {
                v.standings.insert(
                    PHONE.into(),
                    SenderStanding {
                        revoked: Some("rec-1".into()),
                        ..SenderStanding::default()
                    },
                );
            }),
            Reason::SenderRemoved,
        ),
        (
            "an R9 removal (2)",
            Box::new(move |v| v.list = Some(state(&removed))),
            Reason::SenderRemoved,
        ),
        (
            "a hold (2)",
            Box::new(|v| {
                v.standings.insert(
                    PHONE.into(),
                    SenderStanding {
                        held: true,
                        ..SenderStanding::default()
                    },
                );
            }),
            Reason::SenderOnHold,
        ),
        (
            "a deferred entry (2)",
            Box::new(|v| {
                v.list.as_mut().unwrap().deferred = Some(DeferredStop {
                    seq: 9,
                    until_ms: LATER,
                    on: None,
                });
            }),
            Reason::HostNotReady,
        ),
        (
            "a freeze (2a)",
            Box::new(|v| v.list.as_mut().unwrap().frozen = true),
            Reason::HostNotReady,
        ),
        (
            "a narrowing (3)",
            Box::new(move |v| v.list = Some(state(&demoted))),
            Reason::SenderRemoved,
        ),
        (
            "the gate closed (5)",
            // The phone's channel closed, no Station gate open (this
            // version's gates).
            Box::new(|v| v.gates = Gates::default()),
            Reason::HostNotReady,
        ),
        (
            "the native mailbox's part closed (5, offline-tasks.md §3.7)",
            Box::new(|v| {
                v.gates.set_native_mail(
                    crate::runtime::delegated::gate::NativeMail::Closed,
                    BTreeSet::new(),
                )
            }),
            Reason::HostNotReady,
        ),
        (
            "the phone's own native inbox row (5, offline-tasks.md §3.7)",
            Box::new(|v| {
                v.gates.set_native_mail(
                    crate::runtime::delegated::gate::NativeMail::Open,
                    BTreeSet::from(["dev-phone".to_string()]),
                )
            }),
            Reason::HostNotReady,
        ),
    ];
    let mut rt = setup();
    let shared = Arc::new(Mutex::new(view(&log)));
    rt.host
        .set_start_check(Box::new(DelegatedStart(shared.clone())));
    let mut n = 0;
    for (what, change, reason) in &cases {
        // A turn runs: its attempt started, the view as at dispatch.
        *shared.lock().unwrap() = view(&log);
        n += 1;
        let running = n;
        submit(&mut rt, &shared, &phone, running);
        assert_eq!(state_of(&rt, running).0, ReceiptState::Executing, "{what}");
        // The next attempt waits `accepted` behind it.
        n += 1;
        submit(&mut rt, &shared, &phone, n);
        assert_eq!(state_of(&rt, n).0, ReceiptState::Accepted, "{what}");
        change(&mut shared.lock().unwrap());
        let fx = rt.host.dispatch_report(&rid(running), done());
        assert!(
            !fx.iter()
                .any(|e| matches!(e, Effect::Dispatch { request_id, .. } if *request_id == rid(n))),
            "{what}: nothing dispatched"
        );
        rt.apply(fx);
        assert_eq!(
            state_of(&rt, n),
            (
                ReceiptState::Rejected,
                Some(DETAIL_WITHDRAWN_BY_HOST.to_string())
            ),
            "{what}"
        );
        assert_eq!(
            shared.lock().unwrap().refused(&rid(n)),
            Some(reason.clone()),
            "{what}"
        );
    }
    // Unchanged, the waiting attempt starts in that step.
    *shared.lock().unwrap() = view(&log);
    n += 1;
    let running = n;
    submit(&mut rt, &shared, &phone, running);
    n += 1;
    submit(&mut rt, &shared, &phone, n);
    let fx = rt.host.dispatch_report(&rid(running), done());
    rt.apply(fx);
    assert_eq!(state_of(&rt, n).0, ReceiptState::Executing);
    assert_eq!(shared.lock().unwrap().refused(&rid(n)), None);
    // An attempt the view doesn't know (or another task's) never starts.
    let fx = rt.host.dispatch_report(&rid(n), done());
    rt.apply(fx);
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": {"target": serde_json::to_value(phone.agent.as_ref().unwrap()).unwrap(), "attachment_gen": HW},
        "request_id": rid(99), "kind": "prompt", "payload": {"text": "unknown"},
        "acquire": true});
    let fx = rt.host.submit_host_work(
        HW,
        data,
        Provenance {
            task_id: TASK.into(),
            sender: PHONE.into(),
        },
    );
    rt.apply(fx);
    assert_eq!(
        state_of(&rt, 99),
        (
            ReceiptState::Rejected,
            Some(DETAIL_WITHDRAWN_BY_HOST.to_string())
        )
    );
    assert_eq!(shared.lock().unwrap().refused(&rid(99)), None);
}

/// Task 19 review M3: without a reading of the delegated clock the start
/// check can't compare the deadline, so it withdraws the attempt (fail
/// closed), naming no reason; with one, the same attempt starts.
#[test]
fn the_start_check_withdraws_without_a_reading() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    let mut rt = setup();
    let shared = Arc::new(Mutex::new(view(&log)));
    shared.lock().unwrap().now_d_ms = None;
    rt.host
        .set_start_check(Box::new(DelegatedStart(shared.clone())));
    submit(&mut rt, &shared, &phone, 1);
    assert_eq!(
        state_of(&rt, 1),
        (
            ReceiptState::Rejected,
            Some(DETAIL_WITHDRAWN_BY_HOST.to_string())
        )
    );
    assert_eq!(shared.lock().unwrap().refused(&rid(1)), None);
    shared.lock().unwrap().now_d_ms = Some(0);
    submit(&mut rt, &shared, &phone, 2);
    assert_eq!(state_of(&rt, 2).0, ReceiptState::Executing);
}

/// Design I.4.3, "Launches": the spawn-boundary check of a launch is
/// [`may_start`]'s conditions in their order, with `launch` for `notify` and
/// `prompt`, the profile as condition 4 and the launch's expiry for the
/// deadline: what ends the sender's work fails the launch with the event's
/// detail, as an unusable device list does, what makes it wait makes the
/// launch wait, and an expiry passed is `expired before
/// the spawn`. A service whose scope has `projects` launches only where one
/// of them holds the workspace's repo (designs/projects.md §4).
#[test]
fn the_launch_check_gives_may_starts_events_for_a_launch() {
    use crate::runtime::delegated::details;
    let log = log_of(&["launch", "notify", "prompt", "view"], |_| {});
    let profile = config().profile("p").unwrap().clone();
    let launch = |principal: &str| StartLaunch {
        named: None,
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let ready = || view(&log);
    let v = ready();
    assert_eq!(launch_check(&v, &phone, 0), LaunchVerdict::Go);
    assert_eq!(launch_check(&v, &bot, 999), LaunchVerdict::Go);
    assert_eq!(
        launch_check(&v, &bot, 1_000),
        LaunchVerdict::Fail(details::EXPIRED_BEFORE_THE_SPAWN)
    );
    // A scope with `projects`: narrowed.
    let scoped = log_of(&["launch", "notify", "prompt", "view"], |log| {
        let project = log.set_project("build", &[HOST], false);
        log.set_service(
            "svc-bot",
            &atem_client::membership::ServiceScope::new([HOST])
                .projects(Some([project]))
                .ops(["launch", "notify", "prompt", "view"]),
            host_now().wall_ms + 3_600_000,
        );
    });
    assert_eq!(
        launch_check(&view(&scoped), &bot, 0),
        LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED)
    );
    // Its project's document not held: the launch waits, by its expiry;
    // held with the workspace's repo it goes, held without it it fails.
    let mut checkout = workspace();
    checkout.project = Some("github.com/agora-build/atem".into());
    let bot = StartLaunch {
        workspace: checkout,
        ..bot
    };
    for (repo, verdict) in [
        ("github.com/agora-build/atem", LaunchVerdict::Go),
        (
            "github.com/a/b",
            LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED),
        ),
    ] {
        let id = crate::session_protocol::membership::r9log::project_id("build");
        let document = atem_client::project_repos::ReposDocument::build(&id, &[repo]).unwrap();
        let named = log_of(&["launch", "notify", "prompt", "view"], |log| {
            log.set_project_repos("build", &[HOST], false, Some(document.repos_hash()));
            log.set_service(
                "svc-bot",
                &atem_client::membership::ServiceScope::new([HOST])
                    .projects(Some([id.clone()]))
                    .ops(["launch", "notify", "prompt", "view"]),
                host_now().wall_ms + 3_600_000,
            );
        });
        let mut v = view(&named);
        assert_eq!(
            launch_check(&v, &bot, 0),
            LaunchVerdict::Wait(details::DEVICE_LIST_UPDATE_PENDING)
        );
        assert_eq!(
            launch_check(&v, &bot, 1_000),
            LaunchVerdict::Fail(details::EXPIRED_BEFORE_THE_SPAWN)
        );
        v.repos = Arc::new([document].into_iter().collect());
        assert_eq!(launch_check(&v, &bot, 0), verdict, "{repo}");
    }
    // A grant without `launch` (the bot of `log_with`) is narrowed.
    let no_launch = log_with(|_| {});
    let v = view(&no_launch);
    let bot_without = StartLaunch {
        named: None,
        admission: task(&no_launch, BOT, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    assert_eq!(
        launch_check(&v, &bot_without, 0),
        LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED)
    );
    // The profile changed: condition 4.
    let mut v = ready();
    v.config.profile_mut("p").revision = 2;
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Fail(details::PROFILE_CHANGED)
    );
    // Settling events first: held and revoked is revoked; held, frozen.
    let mut v = ready();
    v.standings.insert(
        PHONE.into(),
        SenderStanding {
            held: true,
            ..SenderStanding::default()
        },
    );
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Wait(details::PAUSED)
    );
    v.list.as_mut().unwrap().frozen = true;
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Fail(details::AUTHORITY_CHANGED)
    );
    v.list.as_mut().unwrap().frozen = false;
    v.standings.get_mut(PHONE).unwrap().revoked = Some("rec-1".into());
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Fail(details::SENDER_REVOKED)
    );
    // The journal halted alone: the check says wait (its callers fence a
    // launch on a halt first, hosting §5); beside a faulted list, failed.
    let mut v = ready();
    v.halted = true;
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Wait(details::JOURNAL_HALTED)
    );
    v.list.as_mut().unwrap().faulted = true;
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Fail(details::AUTHORITY_CHANGED)
    );
    // The gate closed and a deferred entry wait.
    let mut v = ready();
    v.gates.set_caught_up(BTreeSet::new());
    v.gates.close_stations();
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Wait(details::REVOCATIONS_NOT_YET_CHECKED)
    );
    let mut v = ready();
    v.list.as_mut().unwrap().deferred = Some(DeferredStop {
        seq: 9,
        until_ms: u64::MAX,
        on: None,
    });
    assert_eq!(
        launch_check(&v, &bot, 0),
        LaunchVerdict::Wait(details::DEVICE_LIST_UPDATE_PENDING)
    );
}

/// Ruling T35a (PR 11 setup review m1): a control state that doesn't read
/// makes a service's launch wait at the spawn boundary (`revocations not
/// yet checked`: its revocation and hold can't be checked), never a
/// native's, whose authority is the device list's. Tasks are unchanged:
/// every delegated task, a native's included, waits on it.
#[test]
fn a_damaged_control_state_holds_a_services_launch_not_a_natives() {
    use crate::runtime::delegated::details;
    let log = log_of(&["launch", "notify", "prompt", "view"], |_| {});
    let profile = config().profile("p").unwrap().clone();
    let launch = |principal: &str| StartLaunch {
        named: None,
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let mut v = view(&log);
    assert_eq!(launch_check(&v, &phone, 0), LaunchVerdict::Go);
    assert_eq!(launch_check(&v, &bot, 0), LaunchVerdict::Go);
    v.controls_damaged = true;
    assert_eq!(launch_check(&v, &phone, 0), LaunchVerdict::Go);
    assert_eq!(
        launch_check(&v, &bot, 0),
        LaunchVerdict::Wait(details::REVOCATIONS_NOT_YET_CHECKED)
    );
    for principal in [PHONE, BOT] {
        assert_eq!(
            may_start(&v, &task(&log, principal, LATER), Some(0)),
            Err(Reason::HostNotReady),
            "{principal}'s task"
        );
    }
}

/// Design I.4.3 "Launches" with I.5.8: a launch's spawn-boundary check
/// reads the same gate as a task's start, its device-list part included.
/// With only a Station's feed part open, a launch covered by that Station
/// (the bot's) or the host's own (the phone's, no caught-up channel) waits;
/// once the host's own fetch on its link holds the head that Station
/// announced, both may be spawned.
#[test]
fn a_launch_waits_for_the_gates_device_list_part_too() {
    use crate::runtime::delegated::details;
    use crate::runtime::delegated::fetch::DeviceListFetch;
    let log = log_of(&["launch", "notify", "prompt", "view"], |_| {});
    let profile = config().profile("p").unwrap().clone();
    let launch = |principal: &str| StartLaunch {
        named: None,
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let mut v = view(&log);
    // The feed part alone (the sync's), no device-list part, and no
    // caught-up channel: closed.
    v.gates = Gates::default();
    v.gates.open_feed(ORIGIN);
    for l in [&phone, &bot] {
        assert_eq!(
            launch_check(&v, l, 0),
            LaunchVerdict::Wait(details::REVOCATIONS_NOT_YET_CHECKED)
        );
    }
    // The host's own fetch: the Station announces the list's own head.
    let head = log.log.head();
    let mut f = DeviceListFetch::default();
    assert_eq!(f.on_heads(&head, &head, None), None);
    v.fetch = Some(StationFetch {
        origin: Some(ORIGIN.into()),
        part: f.part(),
    });
    for l in [&phone, &bot] {
        assert_eq!(launch_check(&v, l, 0), LaunchVerdict::Go);
    }
}

/// The list of [`log_with`], with host B and a project `build` holding this
/// host and B with messaging on; `change` edits it after.
fn host_log(change: impl FnOnce(&mut TestLog)) -> TestLog {
    log_with(|log| {
        log.add_host("host-b", 1, &secret("start host b"));
        log.set_project("build", &[HOST, "host-b"], true);
        change(log);
    })
}

/// Host B's task, sent under `build` and admitted on `log`'s head, on S1.
fn host_task(log: &TestLog, deadline: u64) -> StartTask {
    use crate::runtime::delegated::host_senders::host_sender_permits;
    let build = crate::session_protocol::membership::r9log::project_id("build");
    let epoch = host_sender_permits(&log.log, HOST, "host-b", &build, None).unwrap();
    let admission = Admission::for_host(&log.log, "host-b", epoch).unwrap();
    StartTask {
        address: Some(AddressedTo {
            project_id: build,
            session: None,
        }),
        ..task_of(admission, deadline)
    }
}

/// [`view`], host-work's device-list effects written up to `log`'s head.
fn host_view(log: &TestLog) -> StartView {
    let mut v = view(log);
    v.host_applied = Some((log.log.genesis_hash(), log.log.head().seq));
    v
}

/// designs/projects.md §6 in the start check (conditions 2 and 3): a host
/// sender's task starts while its sender is a current host at the epoch
/// its admission recorded and the project it was sent under is live, its
/// `messaging` `true`, and holds the two hosts; a re-verification (a newer `add_host`) changes
/// nothing. A removal (and a re-add after it) ends it, `sender removed`; so
/// do the sender or this host leaving the project, `messaging` turned off and
/// the project's removal, each for its own reason, whatever other messaging
/// project holds both.
#[test]
fn the_start_check_refuses_a_removed_host_sender_and_one_no_project_holds() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::entry::Action;
    let start = |change: &dyn Fn(&mut TestLog)| {
        let mut log = host_log(|_| {});
        let task = host_task(&log, LATER);
        change(&mut log);
        may_start(&host_view(&log), &task, Some(0))
    };
    assert_eq!(start(&|_| {}), Ok(()));
    assert_eq!(
        start(&|log| {
            log.add_host("host-b", 2, &secret("start host b 2"));
        }),
        Ok(()),
        "a new key changes nothing"
    );
    let remove = |log: &mut TestLog| {
        log.append(
            MAC,
            Action::RemoveHost {
                host_id: "host-b".into(),
            },
        );
    };
    assert_eq!(start(&remove), Err(Reason::SenderRemoved));
    assert_eq!(
        start(&|log| {
            remove(log);
            log.add_host("host-b", 3, &secret("start host b 3"));
            log.set_project("build", &[HOST, "host-b"], true);
        }),
        Err(Reason::SenderRemoved),
        "a new epoch: never started after a re-add"
    );
    assert_eq!(
        start(&|log| {
            log.set_project("build", &[HOST], true);
        }),
        Err(Reason::SenderLeftTheProject),
        "the sender left the project"
    );
    assert_eq!(
        start(&|log| {
            log.set_project("build", &["host-b"], true);
        }),
        Err(Reason::SenderLeftTheProject),
        "this host left the project"
    );
    assert_eq!(
        start(&|log| {
            log.set_project("build", &[HOST, "host-b"], false);
        }),
        Err(Reason::MessagingOff),
        "messaging turned off"
    );
    assert_eq!(
        start(&|log| {
            log.remove_project("build");
        }),
        Err(Reason::MessagingOff)
    );
    assert_eq!(
        start(&|log| {
            log.set_project("docs", &[HOST, "host-b"], true);
            log.remove_project("build");
        }),
        Err(Reason::MessagingOff),
        "another messaging project holds both"
    );
}

/// Condition 2a and the waits for a host sender's task (design I.4.3, II.5):
/// it waits under a frozen list, for the
/// journal, a deferred entry, a list held at an unknown action, and the
/// host's own Station's gate (which a caught-up native's channel doesn't
/// open). A host sender is never held: a `hold` standing for its principal
/// is ignored.
#[test]
fn a_host_senders_task_follows_the_own_stations_gate() {
    let log = host_log(|_| {});
    let task = host_task(&log, LATER);
    let ok = |v: &StartView| may_start(v, &task, Some(0));
    assert_eq!(ok(&host_view(&log)), Ok(()));
    let mut v = host_view(&log);
    v.list.as_mut().unwrap().frozen = true;
    assert_eq!(ok(&v), Err(Reason::HostNotReady));
    let mut v = host_view(&log);
    v.halted = true;
    assert_eq!(ok(&v), Err(Reason::HostNotReady));
    assert_eq!(
        may_start(&host_view(&log), &task, Some(LATER)),
        Err(Reason::Expired)
    );
    let mut v = host_view(&log);
    v.list.as_mut().unwrap().deferred = Some(DeferredStop {
        seq: log.log.head().seq + 1,
        until_ms: 0,
        on: None,
    });
    assert_eq!(ok(&v), Err(Reason::HostNotReady));
    let mut v = host_view(&log);
    v.list.as_mut().unwrap().needs_update = true;
    assert_eq!(ok(&v), Err(Reason::HostNotReady));
    // The gate: closed, and a caught-up native's channel is no way in.
    let mut v = host_view(&log);
    v.gates = Gates::default();
    v.gates.set_caught_up(BTreeSet::from([PHONE.to_string()]));
    assert_eq!(ok(&v), Err(Reason::HostNotReady));
    // Never held.
    let mut v = host_view(&log);
    v.standings.insert(
        "host:host-b".into(),
        SenderStanding {
            held: true,
            ..SenderStanding::default()
        },
    );
    assert_eq!(ok(&v), Ok(()));
    // A record naming a host principal without a host sender's admission
    // can't be checked: fail closed.
    let mut bare = task.clone();
    bare.admission.sender = DelegatedSender::Host {
        host_id: "host-z".into(),
        epoch: 0,
    };
    assert_eq!(
        may_start(&host_view(&log), &bare, Some(0)),
        Err(Reason::SenderRemoved)
    );
}

/// Final readings item 6's proviso (#120 comment 7028723996): the start
/// check asks the gate for the task's own sender. A host sender with an
/// inbox row waiting for admission (a request or cancel
/// committed, not yet decided) waits; another host sender's rows don't hold
/// it; the mailbox part closed does.
#[test]
fn a_host_senders_task_waits_for_its_own_undecided_inbox_rows_only() {
    let log = host_log(|_| {});
    let task = host_task(&log, LATER);
    let with = |undecided: &[&str], part: bool| {
        let mut v = host_view(&log);
        v.gates
            .set_mailbox_undecided(undecided.iter().map(|s| s.to_string()).collect());
        v.gates.set_mailbox(part);
        v
    };
    assert_eq!(may_start(&with(&[], true), &task, Some(0)), Ok(()));
    let own = with(&["host-b"], true);
    assert_eq!(may_start(&own, &task, Some(0)), Err(Reason::HostNotReady));
    assert_eq!(
        may_start(&with(&["host-c"], true), &task, Some(0)),
        Ok(()),
        "another sender's rows"
    );
    assert_eq!(
        may_start(&with(&["host-c"], false), &task, Some(0)),
        Err(Reason::HostNotReady),
        "the mailbox part closed"
    );
}

/// No start crosses a missing stop (the owner's decision, 2026-11-22; design
/// II.8): while host-work's device-list effects aren't written up to the
/// committed head (none read yet, behind it, or another list's), a host
/// sender's task waits, `host not ready`, even with the head covering it, as
/// after a narrowing a later entry restored; written up to the head (or
/// beyond, never lower), it starts. What ends a task comes first: a removal
/// at the head cancels it however far the effects are.
#[test]
fn a_host_senders_task_waits_for_the_device_lists_effects() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::entry::Action;
    let log = host_log(|_| {});
    let task = host_task(&log, LATER);
    let head = log.log.head().seq;
    let genesis = log.log.genesis_hash();
    let with = |applied: Option<(atem_client::encoding::Hash32, u64)>| {
        let mut v = host_view(&log);
        v.host_applied = applied;
        may_start(&v, &task, Some(0))
    };
    assert_eq!(with(Some((genesis, head))), Ok(()));
    assert_eq!(with(Some((genesis, head + 1))), Ok(()));
    for behind in [
        None,
        Some((genesis, head - 1)),
        Some((atem_client::encoding::Hash32([7; 32]), head)),
    ] {
        assert_eq!(with(behind), Err(Reason::HostNotReady), "{behind:?}");
    }
    let mut removed = host_log(|_| {});
    removed.append(
        MAC,
        Action::RemoveHost {
            host_id: "host-b".into(),
        },
    );
    let mut v = host_view(&removed);
    v.host_applied = Some((genesis, head));
    assert_eq!(may_start(&v, &task, Some(0)), Err(Reason::SenderRemoved));
}

/// The admission record of a host sender's task (design I.4.1): its
/// principal and principal key (the hex SHA-256 of the newest `add_host`
/// key), its membership epoch, no ops (a project's `messaging` is its whole
/// grant), no scope or expiry; read back the same.
#[test]
fn a_host_senders_admission_records_its_epoch() {
    let log = host_log(|_| {});
    let task = host_task(&log, LATER);
    let a = &task.admission;
    let key = &log.log.host("host-b").unwrap().host_key;
    assert_eq!(a.principal, "host:host-b");
    assert_eq!(
        a.principal_key,
        atem_client::host_principal::host_principal_key(key).to_hex()
    );
    let added = log.log.host_membership_epoch("host-b").unwrap();
    assert_eq!(
        a.sender,
        DelegatedSender::Host {
            host_id: "host-b".into(),
            epoch: added,
        }
    );
    assert_eq!(a.host_admitted(), Some(("host-b", added)));
    assert!(a.ops_at_admission.is_empty());
    assert_eq!(
        (a.grant_expires_at, &a.scope_at_admission),
        (None, &serde_json::Value::Null)
    );
    assert_eq!(a.device_list_seq, log.log.head().seq);
    let text = serde_json::to_string(a).unwrap();
    assert_eq!(&serde_json::from_str::<Admission>(&text).unwrap(), a);
}

/// Session-v1 R9.14 item 3 for a host sender's task (design I.4.3, "The
/// same check runs at the start"): its attempt waiting `accepted` behind
/// another turn is withdrawn at `executing` when its sender was removed,
/// left the project or lost `messaging` while it waited (the device list
/// as it committed), keeping the reason; unchanged, it starts.
#[test]
fn a_host_senders_attempt_is_withdrawn_at_executing() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::entry::Action;
    let log = host_log(|_| {});
    let task = host_task(&log, LATER);
    let changed = |change: &dyn Fn(&mut TestLog)| {
        let mut log = host_log(|_| {});
        change(&mut log);
        state(&log)
    };
    let cases = [
        (
            "a remove_host",
            changed(&|log| {
                log.append(
                    MAC,
                    Action::RemoveHost {
                        host_id: "host-b".into(),
                    },
                );
            }),
            Reason::SenderRemoved,
        ),
        (
            "the sender leaving the project",
            changed(&|log| {
                log.set_project("build", &[HOST], true);
            }),
            Reason::SenderLeftTheProject,
        ),
        (
            "messaging turned off",
            changed(&|log| {
                log.set_project("build", &[HOST, "host-b"], false);
            }),
            Reason::MessagingOff,
        ),
    ];
    let mut rt = setup();
    let shared = Arc::new(Mutex::new(host_view(&log)));
    rt.host
        .set_start_check(Box::new(DelegatedStart(shared.clone())));
    let mut n = 0;
    for (what, list, reason) in cases {
        *shared.lock().unwrap() = host_view(&log);
        n += 1;
        let running = n;
        submit(&mut rt, &shared, &task, running);
        assert_eq!(state_of(&rt, running).0, ReceiptState::Executing, "{what}");
        n += 1;
        submit(&mut rt, &shared, &task, n);
        assert_eq!(state_of(&rt, n).0, ReceiptState::Accepted, "{what}");
        shared.lock().unwrap().list = Some(list);
        let fx = rt.host.dispatch_report(&rid(running), done());
        rt.apply(fx);
        assert_eq!(
            state_of(&rt, n),
            (
                ReceiptState::Rejected,
                Some(DETAIL_WITHDRAWN_BY_HOST.to_string())
            ),
            "{what}"
        );
        assert_eq!(
            shared.lock().unwrap().refused(&rid(n)),
            Some(reason),
            "{what}"
        );
    }
    *shared.lock().unwrap() = host_view(&log);
    n += 1;
    let running = n;
    submit(&mut rt, &shared, &task, running);
    n += 1;
    submit(&mut rt, &shared, &task, n);
    let fx = rt.host.dispatch_report(&rid(running), done());
    rt.apply(fx);
    assert_eq!(state_of(&rt, n).0, ReceiptState::Executing);
}

/// A browser grant's task (session-v1 R9.6) starts while the native that
/// issued the grant is in effect with `control` under the key it issued it
/// with, the grant isn't revoked and the host's own Station's gate is open
/// or the issuer's channel caught up; the native mailbox's part doesn't hold
/// it. A revocation that can't be read holds it.
#[test]
fn a_browsers_task_is_judged_by_its_grant_and_its_issuer() {
    const GRANT: &str = "aaaaaaaa-1111-4111-8111-000000000001";
    let mut log = log_with(|_| {});
    let wall = host_now().wall_ms;
    let ops = ["notify", "prompt", "view"];
    let (grant, _) = log.grant(
        "dev-phone",
        GRANT,
        HOST,
        1,
        None,
        &ops,
        wall,
        wall + 600_000,
    );
    let grant = atem_client::principal::BrowserGrant::parse(grant).unwrap();
    let browser = Authority::of_grant(&grant, &log.log, HOST, 1, wall, &|_| false).unwrap();
    let task = task_of(Admission::freeze(&browser, &log.log).unwrap(), LATER);
    let unrevoked = Some(Arc::new(RevokedGrants::new()));
    let start = |change: &dyn Fn(&mut StartView)| {
        let mut v = view(&log);
        v.gates.set_caught_up(BTreeSet::new());
        v.revoked_grants = unrevoked.clone();
        change(&mut v);
        may_start(&v, &task, Some(0))
    };
    let list_of = |change: fn(&mut TestLog)| state(&log_with(change));
    let mut other_key = TestLog::genesis("account-a", &secret("start astation"));
    other_key.add_host(HOST, 1, &secret("start host"));
    other_key.add_native_ed25519("dev-phone", &["control", "view"]);
    assert_eq!(start(&|_| {}), Ok(()));
    for (what, list) in [
        (
            "removed",
            list_of(|log| {
                log.remove("dev-phone");
            }),
        ),
        (
            "without control",
            list_of(|log| {
                log.set_native_roles("dev-phone", &["view"]);
            }),
        ),
        ("under another key", state(&other_key)),
    ] {
        assert_eq!(
            start(&|v| v.list = Some(list.clone())),
            Err(Reason::SenderRemoved),
            "{what}"
        );
    }
    let mut revoked = RevokedGrants::new();
    revoked.revoke(GRANT, wall + 600_000, wall).unwrap();
    let revoked = Some(Arc::new(revoked));
    assert_eq!(
        start(&|v| v.revoked_grants = revoked.clone()),
        Err(Reason::SenderRemoved)
    );
    assert_eq!(
        start(&|v| v.revoked_grants = None),
        Err(Reason::HostNotReady),
        "the revoked grants can't be read"
    );
    assert_eq!(
        start(&|v| v.gates.close_stations()),
        Err(Reason::HostNotReady)
    );
    assert_eq!(
        start(&|v| {
            v.gates.close_stations();
            v.gates.set_caught_up(BTreeSet::from([PHONE.to_string()]));
        }),
        Ok(()),
        "its issuer's channel, the native mailbox's part closed"
    );
}

/// This host's own task (`local`) starts while the device list is usable and
/// its deadline ahead: no gate, no control state that doesn't read, no
/// deferred entry and no action this build doesn't know holds it
/// (designs/projects.md §8, "local use goes on"). One it sent to an address
/// follows that project's own rule: live, with `messaging` on and this host
/// in it.
#[test]
fn a_local_task_needs_only_the_list_its_project_and_its_deadline() {
    let log = log_with(|log| {
        log.set_project("build", &[HOST], true);
        log.set_project("quiet", &[HOST], false);
    });
    let local = task_of(Admission::for_local(log.log.head().seq), LATER);
    let to = |address: &str| StartTask {
        address: Some(AddressedTo {
            project_id: crate::session_protocol::membership::r9log::project_id(address),
            session: None,
        }),
        ..local.clone()
    };
    let mut v = view(&log);
    v.gates.set_caught_up(BTreeSet::new());
    v.gates.close_stations();
    v.controls_damaged = true;
    let list = v.list.as_mut().unwrap();
    list.needs_update = true;
    list.deferred = Some(DeferredStop {
        seq: log.log.head().seq + 1,
        until_ms: 0,
        on: None,
    });
    for task in [&local, &to("build")] {
        assert_eq!(may_start(&v, task, Some(0)), Ok(()));
        assert_eq!(may_start(&v, task, Some(LATER)), Err(Reason::Expired));
    }
    for address in ["quiet", "gone"] {
        assert_eq!(
            may_start(&v, &to(address), Some(0)),
            Err(Reason::MessagingOff)
        );
    }
    v.list.as_mut().unwrap().frozen = true;
    assert_eq!(may_start(&v, &local, Some(0)), Err(Reason::HostNotReady));
}
