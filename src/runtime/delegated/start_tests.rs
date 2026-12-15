//! The start check: `may_start`'s conditions and their order, and
//! `DelegatedStart` in the session host's `accepted` → `executing` step.
use super::*;
use crate::runtime::delegated::fetch::{
    HEADS_PACE_MS as HEADS_PACE, STALL_PAUSE_MS as STALL_PAUSE,
};
use crate::runtime::delegated::{FeedRef, SenderClass, classify};
use crate::runtime::test_hooks::HostFeatures;
use crate::session_protocol::fake_runtime::{AUTHORIZATION_MS, FakeRuntime};
use crate::session_protocol::host::{DETAIL_WITHDRAWN_BY_HOST, DispatchReport, Effect, HostConfig};
use crate::session_protocol::journal::Provenance;
use crate::session_protocol::membership::DeferredStop;
use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
use crate::session_protocol::wire::{self, Permission, ReceiptState};
use serde_json::json;

const HOST: &str = "host-a";
const S1: &str = "ses-aaaaaaaaaaaa";
const P1: &str = "22222222-2222-4222-8222-222222222222";
const TASK: &str = "5ba7b810-9dad-41d1-80b4-00c04fd430c8";
const HW: &str = "abababab-abab-4bab-8bab-abababababab";
const PHONE: &str = "member:dev-phone";
const BOT: &str = "service:svc-bot";
const ORIGIN: &str = "https://station-dev.agora.build";
/// A project entry of the bot's scope (`h1.<kid>.<hash>`, R9.6).
const PROJECT: &str =
    "h1.0a0b0c0d.1111111111111111111111111111111111111111111111111111111111111111";
/// Its kid.
const KID: &str = "0a0b0c0d";
/// Another project under that kid.
const OTHER: &str = "h1.0a0b0c0d.2222222222222222222222222222222222222222222222222222222222222222";

/// The list: the Mac, this host, the phone (`control`) and a bot scoped to
/// projects; `change` edits it after (a removal, a demotion).
fn log_with(change: impl FnOnce(&mut TestLog)) -> TestLog {
    log_of(&["notify", "prompt", "view"], change)
}

/// [`log_with`], the bot holding `bot_ops`.
fn log_of(bot_ops: &[&str], change: impl FnOnce(&mut TestLog)) -> TestLog {
    let mut log = TestLog::genesis("account-a", &secret("start astation"));
    log.add_host(HOST, 1, &secret("start host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_service_projects(
        "svc-bot",
        &[HOST],
        Some(&[PROJECT]),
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
    }
}

fn config(route_revision: u64) -> Config {
    toml::from_str(&format!(
        r#"
version = 2
enabled = true
[workspaces]
roots = ["/tmp/start-check"]
[[profiles]]
id = "p"
revision = 1
label = "p"
provider = "claude"
principals = ["{PHONE}", "{BOT}"]
[[routes]]
id = "rm"
revision = {route_revision}
profile_id = "p"
principals = ["{PHONE}", "{BOT}"]
"#
    ))
    .unwrap()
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

/// The key a launch's `projects` scope is compared on: its workspace's
/// project's (`task_project_key`).
fn launch_key() -> String {
    crate::runtime::project_scope::task_project_key(workspace().project.as_deref().unwrap())
}

fn feed() -> FeedRef {
    FeedRef {
        origin: ORIGIN.into(),
        feed_id: "feed-1".into(),
    }
}

/// `principal`'s task, admitted on `log`'s head through route `rm`.
fn task(log: &TestLog, principal: &str, deadline: u64) -> StartTask {
    let (who, controls): (Principal, Covers) = match principal.strip_prefix("member:") {
        Some(id) => (
            Principal::Native {
                device_id: id.into(),
            },
            Covers(None),
        ),
        None => (
            Principal::Service {
                device_id: principal.strip_prefix("service:").unwrap().into(),
            },
            Covers(Some(feed())),
        ),
    };
    let mut now = host_now();
    now.wall_ms = 0;
    let authority = Authority::resolve(&log.log, &who, None, HOST, 1, &now, &|_| false).unwrap();
    let on = HostFeatures::parse("host.delegated").unwrap();
    let SenderClass::Delegated(sender) = classify(principal, &log.log, &controls, on) else {
        panic!("{principal} is delegated");
    };
    let admission = Admission::freeze(&authority, sender, "rm", 1, log.log.head().seq);
    StartTask {
        task_id: TASK.into(),
        admission,
        deadline,
        target: Target {
            account_id: "account-a".into(),
            atem_device_id: HOST.into(),
            host_trust_gen: 1,
            session_id: S1.into(),
            process_gen: P1.into(),
        },
        accepted: Accepted {
            principal: principal.into(),
            control_gen: 1,
            authorization_expires_at: None,
            route_id: "rm".into(),
            route_revision: 1,
            profile_id: "p".into(),
            profile_revision: 1,
            project: "local:project".into(),
        },
        cancelled: false,
        list_stop: None,
    }
}

/// A control view whose feed covers the bot (as PR 10's will).
struct Covers(Option<FeedRef>);

impl super::super::ControlView for Covers {
    fn standing(&self, principal: &str) -> SenderStanding {
        SenderStanding {
            coverage: (principal == BOT).then(|| self.0.clone()).flatten(),
            ..SenderStanding::default()
        }
    }
}

/// A view where the phone's and the bot's tasks may start: the list as
/// `log` is, the route at revision 1, the phone's channel caught up, the
/// bot covered by an open Station gate and its project's hash known.
fn view(log: &TestLog) -> StartView {
    let mut view = StartView::new(HOST);
    view.list = Some(state(log));
    view.config = config(1);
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
    view.scopes
        .hashes
        .insert((S1.into(), KID.into()), PROJECT.into());
    view.now_d_ms = Some(0);
    view
}

const LATER: u64 = u64::MAX / 2;

/// Condition 2a, owner-agreed Q4 (design I.4.3): a frozen, held or faulted
/// device list (or none) fails the task `sender's authority changed`, before
/// any other event (here the phone is also held and its gate closed).
#[test]
fn frozen_held_or_faulted_list_fails_sender_authority_changed() {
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
        v.gates.set_caught_up(BTreeSet::new());
        v.halted = true;
        assert_eq!(
            may_start(&v, &phone, Some(0)),
            Err(Event::AuthorityChanged),
            "{what}"
        );
    }
    let mut none = view(&log);
    none.list = None;
    assert_eq!(
        may_start(&none, &phone, Some(0)),
        Err(Event::AuthorityChanged)
    );
    assert_eq!(
        Event::AuthorityChanged.outcome(),
        (WorkState::Failed, "sender's authority changed")
    );
    assert!(Event::AuthorityChanged.holds_session());
}

/// Condition 2a: a halted session journal alone (the list usable) leaves
/// the task `blocked` until the restart, never failed; a halt beside a
/// faulted list fails it.
#[test]
fn a_halted_journal_alone_blocks_in_the_check() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    let mut v = view(&log);
    v.halted = true;
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Event::Halted));
    assert_eq!(
        Event::Halted.outcome(),
        (WorkState::Blocked, "journal halted; restart Atem")
    );
    v.list.as_mut().unwrap().faulted = true;
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Event::AuthorityChanged));
}

/// Design I.4.3, "Locked credentials": a service whose `projects` scope
/// can't be compared (the cred agent locked: no hash under the kid, which
/// `ProjectScopes::pending_for` reports) waits, `waiting for unlock`, and
/// holds its session; it is never failed as narrowed. Once the hash is
/// known it starts, or, when it doesn't match, is narrowed.
#[test]
fn locked_credentials_block_waiting_for_unlock_never_narrowed() {
    let log = log_with(|_| {});
    let bot = task(&log, BOT, LATER);
    let mut v = view(&log);
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    v.scopes.hashes.clear();
    v.scopes.pending.insert(KID.into());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::ScopePending));
    assert_eq!(
        Event::ScopePending.outcome(),
        (WorkState::Blocked, "waiting for unlock")
    );
    assert!(Event::ScopePending.holds_session());
    // A removal or a deadline still settles it while it waits.
    assert_eq!(may_start(&v, &bot, Some(LATER)), Err(Event::Expired));
    // A pending comparison never hides a narrowing of the rest: the bot's
    // ops lose `prompt`.
    let narrowed = log_of(&["notify", "view"], |_| {});
    let mut n = view(&narrowed);
    n.scopes.hashes.clear();
    n.scopes.pending.insert(KID.into());
    assert_eq!(may_start(&n, &bot, Some(0)), Err(Event::Narrowed));
    // Known, and another project: narrowed.
    v.scopes.pending.clear();
    v.scopes
        .hashes
        .insert((S1.into(), KID.into()), OTHER.into());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::Narrowed));
    // No launch project recorded for the session (nothing pending): never
    // in a `projects` scope.
    v.scopes.hashes.clear();
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::Narrowed));
}

/// The deadline is compared with the delegated clock's `D` only (§11.6,
/// "Deadline comparisons"): at or past it the task expires (v1's text), and
/// without a reading it isn't compared (the dispatch waits for one).
#[test]
fn the_check_compares_the_deadline_with_d() {
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, 1_000);
    let v = view(&log);
    assert_eq!(may_start(&v, &phone, Some(999)), Ok(()));
    assert_eq!(may_start(&v, &phone, Some(1_000)), Err(Event::Expired));
    assert_eq!(may_start(&v, &phone, None), Ok(()));
    assert_eq!(
        Event::Expired.outcome(),
        (WorkState::Expired, "expired before submission")
    );
}

/// Which waits hold their session (§11.6, "Waiting doesn't hold the
/// session"): `paused`, `revocations not yet checked`, `waiting for the
/// Station's mailbox` (designs/offline-tasks.md §3.7) and `device list
/// update pending` don't; every other event does or settles the task.
#[test]
fn only_holds_gates_and_deferrals_let_the_session_go() {
    for (event, holds) in [
        (Event::Held, false),
        (Event::GateClosed, false),
        (Event::MailboxClosed, false),
        (Event::Deferred, false),
        (Event::ScopePending, true),
        (Event::Halted, true),
    ] {
        assert_eq!(event.holds_session(), holds, "{event:?}");
        assert_eq!(event.outcome().0, WorkState::Blocked, "{event:?}");
    }
    for event in [
        Event::Revoked,
        Event::Removed,
        Event::Narrowed,
        Event::RouteChanged,
        Event::AuthorityChanged,
        Event::Expired,
    ] {
        assert!(event.outcome().0.terminal(), "{event:?}");
    }
}

/// designs/offline-tasks.md §3.7, "The wait's detail": a native's task held
/// only by the native mailbox's part (its Station's gate or its own
/// caught-up channel open, the part closed or its own inbox row waiting)
/// is `blocked`, `waiting for the Station's mailbox`, which doesn't hold
/// the session and whose withdrawal counts toward the attempt limit, as a
/// closed gate's; with the Station's part closed too (and no channel of
/// its), it keeps `revocations not yet checked`. Another native's rows,
/// services and host senders never wait for it; every settling event and
/// every earlier wait (the journal, a hold, a deferral) comes first.
#[test]
fn a_native_held_only_by_the_native_mailbox_waits_for_the_stations_mailbox() {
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
    for part in [NativeMail::Off, NativeMail::NotAnnounced, NativeMail::Open] {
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
        Err(Event::MailboxClosed)
    );
    assert_eq!(
        Event::MailboxClosed.outcome(),
        (WorkState::Blocked, "waiting for the Station's mailbox")
    );
    assert!(!Event::MailboxClosed.holds_session());
    assert!(Event::MailboxClosed.counts_withdrawal());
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
        Err(Event::MailboxClosed)
    );
    // With no channel either: the Station's part first.
    channel.gates.set_caught_up(BTreeSet::new());
    assert_eq!(may_start(&channel, &phone, Some(0)), Err(Event::GateClosed));
    // Its own inbox row, the part open or none announced; another
    // native's rows hold nothing of it.
    for part in [NativeMail::NotAnnounced, NativeMail::Open] {
        assert_eq!(
            may_start(&with(part, &["dev-phone"]), &phone, Some(0)),
            Err(Event::MailboxClosed),
            "{part:?}"
        );
        assert_eq!(
            may_start(&with(part, &["dev-tablet"]), &phone, Some(0)),
            Ok(()),
            "{part:?}"
        );
    }
    // The earlier waits and every settling event come first.
    let mut held = with(NativeMail::Closed, &["dev-phone"]);
    held.standings.insert(
        PHONE.into(),
        SenderStanding {
            held: true,
            ..SenderStanding::default()
        },
    );
    assert_eq!(may_start(&held, &phone, Some(0)), Err(Event::Held));
    let mut deferred = with(NativeMail::Closed, &[]);
    deferred.list.as_mut().unwrap().deferred = Some(DeferredStop {
        seq: 99,
        until_ms: u64::MAX,
        on: None,
    });
    assert_eq!(may_start(&deferred, &phone, Some(0)), Err(Event::Deferred));
    let mut halted = with(NativeMail::Closed, &[]);
    halted.halted = true;
    assert_eq!(may_start(&halted, &phone, Some(0)), Err(Event::Halted));
    assert_eq!(may_start(&closed, &phone, Some(LATER)), Err(Event::Expired));
    let removed = log_with(|log| {
        log.remove("dev-phone");
    });
    let mut gone = view(&removed);
    gone.gates
        .set_native_mail(NativeMail::Closed, BTreeSet::new());
    assert_eq!(may_start(&gone, &phone, Some(0)), Err(Event::Removed));
    // Host senders keep theirs.
    let host_log = host_log(|_| {});
    let host = host_task(&host_log, &["project:build"], LATER);
    let mut v = host_view(&host_log, &["project:build"]);
    v.gates
        .set_native_mail(NativeMail::Closed, BTreeSet::from(["host-b".to_string()]));
    assert_eq!(may_start(&v, &host, Some(0)), Ok(()));
    v.gates.set_mailbox(false);
    assert_eq!(may_start(&v, &host, Some(0)), Err(Event::GateClosed));
}

/// designs/offline-tasks.md §3.7, §7.3: `requests-v1.json`'s
/// `wait_details` (the contract texts clients match, case to status) are
/// the start check's, case by case and in order: each case's view gives
/// that event's state and detail, and none of them holds its session.
#[test]
fn the_wait_details_are_the_start_checks() {
    use crate::runtime::delegated::gate::NativeMail;
    let file: serde_json::Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/requests-v1.json"
    ))
    .unwrap();
    let theirs: Vec<(&str, &str, &str)> = file["wait_details"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap(),
                c["state"].as_str().unwrap(),
                c["detail"].as_str().unwrap(),
            )
        })
        .collect();
    let log = log_with(|_| {});
    let phone = task(&log, PHONE, LATER);
    let native = |part: NativeMail, undecided: &[&str], station: bool| {
        let mut v = view(&log);
        if !station {
            v.gates.close_stations();
            v.gates.set_caught_up(BTreeSet::new());
        }
        v.gates
            .set_native_mail(part, undecided.iter().map(|s| s.to_string()).collect());
        may_start(&v, &phone, Some(0)).unwrap_err()
    };
    let host_log = host_log(|_| {});
    let host = host_task(&host_log, &["project:build"], LATER);
    let mut v = host_view(&host_log, &["project:build"]);
    v.gates.set_mailbox(false);
    let host = may_start(&v, &host, Some(0)).unwrap_err();
    // Behind its own caught-up channel, the Station's parts closed (Atem's
    // reading, for Astation's agreement: the channel stands in for them).
    let native_behind_its_channel = {
        let mut v = view(&log);
        v.gates.close_stations();
        v.gates.set_native_mail(NativeMail::Closed, BTreeSet::new());
        may_start(&v, &phone, Some(0)).unwrap_err()
    };
    let ours: Vec<(&str, Event)> = vec![
        (
            "native_mailbox_part_closed",
            native(NativeMail::Closed, &[], true),
        ),
        (
            "native_own_inbox_row",
            native(NativeMail::Open, &["dev-phone"], true),
        ),
        (
            "native_station_part_closed_too",
            native(NativeMail::Closed, &[], false),
        ),
        ("host_sender_mailbox_part", host),
        (
            "native_behind_its_caught_up_channel",
            native_behind_its_channel,
        ),
    ];
    for (_, event) in &ours {
        assert!(!event.holds_session(), "{event:?}");
    }
    let ours: Vec<(&str, String, &str)> = ours
        .into_iter()
        .map(|(name, event)| {
            let (state, detail) = event.outcome();
            let state = serde_json::to_value(state).unwrap();
            (name, state.as_str().unwrap().to_owned(), detail)
        })
        .collect();
    let ours: Vec<(&str, &str, &str)> = ours
        .iter()
        .map(|(name, state, detail)| (*name, state.as_str(), *detail))
        .collect();
    assert_eq!(ours, theirs);
    // And the design's table (§7.3, "The contract text"), row by row.
    let design = include_str!("../../../designs/offline-tasks.md");
    let (_, table) = design
        .split_once("- **The contract text** (§3.7)")
        .expect("§7.3's table");
    let rows: Vec<Vec<&str>> = table
        .lines()
        .map(str::trim)
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            cells[2].split('`').skip(1).step_by(2).collect()
        })
        .collect();
    let theirs: Vec<Vec<&str>> = theirs
        .iter()
        .map(|(_, state, detail)| vec![*state, *detail])
        .collect();
    assert_eq!(rows, theirs);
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
        admission: task(&log, PHONE, LATER).admission,
        profile: config(1).profile("p").unwrap().clone(),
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

/// `t` admitted under the implied route `direct` (designs/task-results.md
/// §2.4) at `revision`: its admission and its accepted route and profile.
fn on_direct(mut t: StartTask, revision: u64) -> StartTask {
    use atem_client::session::host_work::{DIRECT_ROUTE, DIRECT_ROUTE_PROFILE_ID};
    t.admission.route_id = DIRECT_ROUTE.into();
    t.admission.route_revision = revision;
    t.accepted.route_id = DIRECT_ROUTE.into();
    t.accepted.route_revision = revision;
    t.accepted.profile_id = DIRECT_ROUTE_PROFILE_ID.into();
    t.accepted.profile_revision = 1;
    t
}

/// The start check on `direct` (designs/task-results.md §2.3, §2.4), with
/// no route in `runtime.toml`: condition 4 passes a native member's task
/// at revision 1, so a demoted phone is condition 3's (`Narrowed`) and a
/// removed one condition 2's (`Removed`); a record of a principal that
/// isn't a native member, or of another revision, fails condition 4
/// (`RouteChanged`).
#[test]
fn a_direct_task_is_judged_by_its_senders_standing_not_by_routes() {
    let log = log_with(|_| {});
    let removed = log_with(|log| {
        log.remove("dev-phone");
    });
    let demoted = log_with(|log| {
        log.set_native_roles("dev-phone", &["view"]);
    });
    let no_routes = |log: &TestLog| {
        let mut v = view(log);
        v.config.routes.clear();
        v
    };
    let phone = on_direct(task(&log, PHONE, LATER), 1);
    assert_eq!(may_start(&no_routes(&log), &phone, Some(0)), Ok(()));
    // A profile edited too changes nothing of it.
    let mut edited = no_routes(&log);
    edited.config.profiles[0].revision = 2;
    assert_eq!(may_start(&edited, &phone, Some(0)), Ok(()));
    assert_eq!(
        may_start(&no_routes(&demoted), &phone, Some(0)),
        Err(Event::Narrowed)
    );
    assert_eq!(
        may_start(&no_routes(&removed), &phone, Some(0)),
        Err(Event::Removed)
    );
    // The bot (a service) on a `direct` record, which no channel of its
    // could have made: fails closed. Through its route `rm` it starts.
    let bot = task(&log, BOT, LATER);
    assert_eq!(may_start(&view(&log), &bot, Some(0)), Ok(()));
    assert_eq!(
        may_start(&view(&log), &on_direct(bot, 1), Some(0)),
        Err(Event::RouteChanged)
    );
    assert_eq!(
        may_start(
            &no_routes(&log),
            &on_direct(task(&log, PHONE, LATER), 2),
            Some(0)
        ),
        Err(Event::RouteChanged)
    );
}

/// Task 20 review I1: a bot's task whose project matched an entry at
/// admission (frozen there) is judged by that entry: no hash (the kid
/// pending after its hashes went, or the session's project gone) starts
/// it; a grant re-scoped to another project under that kid narrows it,
/// never pending; under a kid the admission didn't see, the live comparison
/// decides (pending waits, a known hash starts it).
#[test]
fn frozen_project_entries_decide_without_a_hash() {
    use atem_client::membership::ServiceScope;
    const THIRD: &str =
        "h1.0b0b0b0b.3333333333333333333333333333333333333333333333333333333333333333";
    let rescoped = |entry: &'static str| {
        log_with(move |log| {
            log.set_service(
                "svc-bot",
                &ServiceScope::new([HOST])
                    .projects(Some([entry]))
                    .ops(["notify", "prompt"]),
                host_now().wall_ms + 3_600_000,
            );
        })
    };
    let log = log_with(|_| {});
    let mut bot = task(&log, BOT, LATER);
    bot.admission = bot.admission.clone().with_projects(vec![PROJECT.into()]);
    let mut v = view(&log);
    v.scopes.hashes.clear();
    v.scopes.pending.insert(KID.into());
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    v.scopes.pending.clear();
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    let other = rescoped(OTHER);
    let mut o = view(&other);
    o.scopes.hashes.clear();
    o.scopes.pending.insert(KID.into());
    assert_eq!(may_start(&o, &bot, Some(0)), Err(Event::Narrowed));
    let third = rescoped(THIRD);
    let mut t = view(&third);
    t.scopes.hashes.clear();
    t.scopes.pending.insert("0b0b0b0b".into());
    assert_eq!(may_start(&t, &bot, Some(0)), Err(Event::ScopePending));
    t.scopes.pending.clear();
    t.scopes
        .hashes
        .insert((S1.into(), "0b0b0b0b".into()), THIRD.into());
    assert_eq!(may_start(&t, &bot, Some(0)), Ok(()));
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
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Event::GateClosed));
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
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
    // The Station announces the list's own head: fetched up to it.
    assert_eq!(f.on_heads(&head, &head, None), None);
    on_link(&mut v, &f);
    assert_eq!(v.fetched(&list(&v)), Some(ORIGIN));
    assert_eq!(may_start(&v, &bot, Some(0)), Ok(()));
    assert_eq!(may_start(&v, &phone, Some(0)), Ok(()), "the own Station's");
    // Another Station's: the feed part open there, the part this link's.
    v.fetch.as_mut().unwrap().origin = Some("https://other.example".into());
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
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
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
    // The same seq with another hash: the Station's list differs; closed.
    let other = Head {
        seq: head.seq,
        hash: Hash32([7; 32]),
    };
    f.on_heads(&other, &head, None);
    on_link(&mut v, &f);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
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
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::Deferred));
    // A deferral elsewhere isn't the fetch's stop.
    v.list.as_mut().unwrap().deferred = Some(deferral(head.seq + 2));
    assert_eq!(v.fetched(&list(&v)), None);
    // The deferral ends: the list is behind the announced head again.
    v.list.as_mut().unwrap().deferred = None;
    assert_eq!(v.fetched(&list(&v)), None);
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
    assert_eq!(may_start(&v, &phone, Some(0)), Err(Event::GateClosed));
    // The phone's own caught-up channel: no Station part needed.
    v.gates.set_caught_up(BTreeSet::from([PHONE.to_string()]));
    assert_eq!(may_start(&v, &phone, Some(0)), Ok(()));
    // No link: no part.
    v.fetch = None;
    assert_eq!(may_start(&v, &bot, Some(0)), Err(Event::GateClosed));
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
        "binding": {"target": serde_json::to_value(&t.target).unwrap(), "attachment_gen": HW},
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
/// host`) before any effect, and the check keeps the event, which the task
/// then takes (a hold's withdrawal isn't counted). Unchanged, it starts.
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
    let cases: Vec<(&str, Change, Event)> = vec![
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
            Event::Revoked,
        ),
        (
            "an R9 removal (2)",
            Box::new(move |v| v.list = Some(state(&removed))),
            Event::Removed,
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
            Event::Held,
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
            Event::Deferred,
        ),
        (
            "a freeze (2a)",
            Box::new(|v| v.list.as_mut().unwrap().frozen = true),
            Event::AuthorityChanged,
        ),
        (
            "a narrowing (3)",
            Box::new(move |v| v.list = Some(state(&demoted))),
            Event::Narrowed,
        ),
        (
            "a route change (4)",
            Box::new(|v| v.config = config(2)),
            Event::RouteChanged,
        ),
        (
            "the gate closed (5)",
            // The phone's channel closed, no Station gate open (this
            // version's gates).
            Box::new(|v| v.gates = Gates::default()),
            Event::GateClosed,
        ),
        (
            "the native mailbox's part closed (5, offline-tasks.md §3.7)",
            Box::new(|v| {
                v.gates.set_native_mail(
                    crate::runtime::delegated::gate::NativeMail::Closed,
                    BTreeSet::new(),
                )
            }),
            Event::MailboxClosed,
        ),
        (
            "the phone's own native inbox row (5, offline-tasks.md §3.7)",
            Box::new(|v| {
                v.gates.set_native_mail(
                    crate::runtime::delegated::gate::NativeMail::Open,
                    BTreeSet::from(["dev-phone".to_string()]),
                )
            }),
            Event::MailboxClosed,
        ),
    ];
    let mut rt = setup();
    let shared = Arc::new(Mutex::new(view(&log)));
    rt.host
        .set_start_check(Box::new(DelegatedStart(shared.clone())));
    let mut n = 0;
    for (what, change, event) in &cases {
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
            Some(*event),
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
        "binding": {"target": serde_json::to_value(&phone.target).unwrap(), "attachment_gen": HW},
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
/// closed), naming no event; with one, the same attempt starts.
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
/// [`may_start`]'s events in their order, with `launch` for `notify` and
/// `prompt`, the profile for the route and the launch's expiry for the
/// deadline: what settles a task fails the launch with the event's detail,
/// what blocks one makes it wait, and an expiry passed is `expired before
/// the spawn`. A service's `projects` scope is compared on its workspace's
/// project's key: pending, it waits for unlock, never narrowed.
#[test]
fn the_launch_check_gives_may_starts_events_for_a_launch() {
    use crate::runtime::delegated::details;
    let log = log_of(&["launch", "notify", "prompt", "view"], |_| {});
    let profile = config(1).profile("p").unwrap().clone();
    let key = launch_key();
    let launch = |principal: &str| StartLaunch {
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let ready = || {
        let mut v = view(&log);
        v.scopes
            .hashes
            .insert((key.clone(), KID.into()), PROJECT.into());
        v
    };
    let v = ready();
    assert_eq!(launch_check(&v, &phone, 0), LaunchVerdict::Go);
    assert_eq!(launch_check(&v, &bot, 999), LaunchVerdict::Go);
    assert_eq!(
        launch_check(&v, &bot, 1_000),
        LaunchVerdict::Fail(details::EXPIRED_BEFORE_THE_SPAWN)
    );
    // The bot's project: pending, then another one.
    let mut v = ready();
    v.scopes.hashes.clear();
    v.scopes.pending.insert(KID.into());
    assert_eq!(
        launch_check(&v, &bot, 0),
        LaunchVerdict::Wait(details::WAITING_FOR_UNLOCK)
    );
    v.scopes.pending.clear();
    v.scopes
        .hashes
        .insert((key.clone(), KID.into()), OTHER.into());
    assert_eq!(
        launch_check(&v, &bot, 0),
        LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED)
    );
    // A grant without `launch` (the bot of `log_with`) is narrowed.
    let no_launch = log_with(|_| {});
    let mut v = view(&no_launch);
    v.scopes
        .hashes
        .insert((key.clone(), KID.into()), PROJECT.into());
    let bot_without = StartLaunch {
        admission: task(&no_launch, BOT, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    assert_eq!(
        launch_check(&v, &bot_without, 0),
        LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED)
    );
    // The profile changed: the route of condition 4.
    let mut v = ready();
    v.config.profiles[0].revision = 2;
    assert_eq!(
        launch_check(&v, &phone, 0),
        LaunchVerdict::Fail(details::ROUTE_CHANGED)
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
    let profile = config(1).profile("p").unwrap().clone();
    let key = launch_key();
    let launch = |principal: &str| StartLaunch {
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let mut v = view(&log);
    v.scopes
        .hashes
        .insert((key.clone(), KID.into()), PROJECT.into());
    v.scopes
        .hashes
        .insert((S1.into(), KID.into()), PROJECT.into());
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
            Err(Event::GateClosed),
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
    let profile = config(1).profile("p").unwrap().clone();
    let key = launch_key();
    let launch = |principal: &str| StartLaunch {
        admission: task(&log, principal, LATER).admission,
        profile: profile.clone(),
        workspace: workspace(),
        expires_at: 1_000,
    };
    let (phone, bot) = (launch(PHONE), launch(BOT));
    let mut v = view(&log);
    v.scopes
        .hashes
        .insert((key.clone(), KID.into()), PROJECT.into());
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

/// The list of [`log_with`], with host B and a project `build` listing this
/// host and B with a task's ops; `change` edits it after.
fn host_log(change: impl FnOnce(&mut TestLog)) -> TestLog {
    use atem_client::membership::{ProjectOp, project_set};
    log_with(|log| {
        log.add_host("host-b", 1, &secret("start host b"));
        log.append(
            crate::session_protocol::membership::r9log::MAC,
            project_set(
                "build",
                [HOST, "host-b"],
                [ProjectOp::Message, ProjectOp::Notify, ProjectOp::Prompt],
                0,
            )
            .unwrap(),
        );
        change(log);
    })
}

/// Host B's task, admitted on `log`'s head through route `rh`, whose
/// principals are `principals` (its consent the first that admits).
fn host_task(log: &TestLog, principals: &[&str], deadline: u64) -> StartTask {
    use crate::runtime::delegated::host_senders::{HostOp, HostSender, host_sender_permits};
    let route = crate::runtime::host_work::Route {
        id: "rh".into(),
        revision: 1,
        profile_id: "p".into(),
        principals: principals.iter().map(|p| p.to_string()).collect(),
        labels: vec![],
        paths: vec![],
        launch: Default::default(),
        results: false,
        auto_report: Default::default(),
    };
    let on = HostFeatures::parse("host.delegated,host.senders").unwrap();
    assert!(matches!(
        classify("host:host-b", &log.log, &super::super::NoFeeds, on),
        SenderClass::Delegated(DelegatedSender::Host { .. })
    ));
    let sender = HostSender {
        host_id: "host-b",
        admitted: None,
    };
    let permit = host_sender_permits(&log.log, HOST, &sender, &route, HostOp::Task).unwrap();
    let admission = Admission::for_host(&log.log, "host-b", &permit, "rh", 1).unwrap();
    StartTask {
        task_id: TASK.into(),
        admission,
        deadline,
        target: Target {
            account_id: "account-a".into(),
            atem_device_id: HOST.into(),
            host_trust_gen: 1,
            session_id: S1.into(),
            process_gen: P1.into(),
        },
        accepted: Accepted {
            principal: "host:host-b".into(),
            control_gen: 0,
            authorization_expires_at: None,
            route_id: "rh".into(),
            route_revision: 1,
            profile_id: "p".into(),
            profile_revision: 1,
            project: "local:project".into(),
        },
        cancelled: false,
        list_stop: None,
    }
}

/// [`view`], with `host.senders` on, host-work's device-list effects
/// written up to `log`'s head, and route `rh` naming `principals`.
fn host_view(log: &TestLog, principals: &[&str]) -> StartView {
    let mut v = view(log);
    v.senders = true;
    v.host_applied = Some((log.log.genesis_hash(), log.log.head().seq));
    let mut route = v.config.routes[0].clone();
    route.id = "rh".into();
    route.principals = principals.iter().map(|p| p.to_string()).collect();
    v.config.routes.push(route);
    v
}

/// Design I.4.3 for host senders (conditions 2 and 3, II.2.3, II.3.1,
/// II.2.2): a host sender's task starts while its sender is a current host
/// at the epoch its admission recorded, authorized at the recorded
/// generation, and its consent's project still lists both hosts with a
/// task's ops; a re-verification (a newer `add_host`) changes nothing. A
/// revoke (and a readmit after it) is `cancelled`, `sender revoked`; so is
/// a removal (and a re-add after it); a project narrowed or removed is
/// `failed`, narrowed.
#[test]
fn the_start_check_refuses_a_revoked_narrowed_or_removed_host_sender() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::entry::Action;
    use atem_client::membership::{
        ProjectOp, host_sender_readmit, host_sender_revoke, project_remove, project_set,
    };
    let start = |change: &dyn Fn(&mut TestLog)| {
        let mut log = host_log(|_| {});
        let task = host_task(&log, &["project:build"], LATER);
        change(&mut log);
        may_start(&host_view(&log, &["project:build"]), &task, Some(0))
    };
    assert_eq!(start(&|_| {}), Ok(()));
    assert_eq!(
        start(&|log| {
            log.add_host("host-b", 2, &secret("start host b 2"));
        }),
        Ok(()),
        "a new key changes nothing"
    );
    let revoke = |log: &mut TestLog| {
        log.append(MAC, host_sender_revoke("host-b", false, 0).unwrap());
    };
    assert_eq!(start(&revoke), Err(Event::Revoked));
    assert_eq!(
        start(&|log| {
            revoke(log);
            log.append(MAC, host_sender_readmit("host-b", 0).unwrap());
        }),
        Err(Event::Revoked),
        "a readmit admits only work signed after it"
    );
    let remove = |log: &mut TestLog| {
        log.append(
            MAC,
            Action::RemoveHost {
                host_id: "host-b".into(),
            },
        );
    };
    assert_eq!(start(&remove), Err(Event::Removed));
    assert_eq!(
        start(&|log| {
            remove(log);
            log.add_host("host-b", 3, &secret("start host b 3"));
            log.append(
                MAC,
                project_set(
                    "build",
                    [HOST, "host-b"],
                    [ProjectOp::Message, ProjectOp::Notify, ProjectOp::Prompt],
                    0,
                )
                .unwrap(),
            );
        }),
        Err(Event::Removed),
        "a new epoch: never started after a re-add"
    );
    assert_eq!(
        start(&|log| {
            log.append(
                MAC,
                project_set("build", [HOST, "host-b"], [ProjectOp::Message], 0).unwrap(),
            );
        }),
        Err(Event::Narrowed)
    );
    assert_eq!(
        start(&|log| {
            log.append(MAC, project_remove("build", 0).unwrap());
        }),
        Err(Event::Narrowed)
    );
    assert_eq!(
        Event::Revoked.outcome(),
        (WorkState::Cancelled, "sender revoked")
    );
    assert_eq!(
        Event::Narrowed.outcome(),
        (WorkState::Failed, "sender's authorization narrowed")
    );
}

/// Conditions 4, 2a and the waits for a host sender's task (design I.4.3,
/// II.5): the route must still name the entry that consented (another
/// entry that would admit it doesn't count), at its revision; a frozen list
/// fails it first; then the deadline; it waits for the journal, a deferred
/// entry, and the host's own Station's gate (which a caught-up native's
/// channel doesn't open); with `host.senders` off it waits too. A host
/// sender is never held: a `hold` standing for its principal is ignored.
#[test]
fn a_host_senders_task_follows_its_route_and_the_own_stations_gate() {
    let log = host_log(|_| {});
    assert_eq!(
        host_task(&log, &["project:build", "host:host-b"], LATER)
            .admission
            .host
            .unwrap()
            .consent,
        "host:host-b",
        "`host:` first"
    );
    let task = host_task(&log, &["local", "project:build"], LATER);
    assert_eq!(
        task.admission.host.as_ref().unwrap().consent,
        "project:build"
    );
    let ok = |v: &StartView| may_start(v, &task, Some(0));
    assert_eq!(ok(&host_view(&log, &["project:build"])), Ok(()));
    assert_eq!(
        ok(&host_view(&log, &["host:host-b"])),
        Err(Event::RouteChanged),
        "its consent, not another entry"
    );
    let mut v = host_view(&log, &["project:build"]);
    v.config.routes[1].revision = 2;
    assert_eq!(ok(&v), Err(Event::RouteChanged));
    let mut v = host_view(&log, &["project:build"]);
    v.list.as_mut().unwrap().frozen = true;
    assert_eq!(ok(&v), Err(Event::AuthorityChanged));
    let mut v = host_view(&log, &["project:build"]);
    v.halted = true;
    assert_eq!(ok(&v), Err(Event::Halted));
    assert_eq!(
        may_start(&host_view(&log, &["project:build"]), &task, Some(LATER)),
        Err(Event::Expired)
    );
    let mut v = host_view(&log, &["project:build"]);
    v.list.as_mut().unwrap().deferred = Some(DeferredStop {
        seq: log.log.head().seq + 1,
        until_ms: 0,
        on: None,
    });
    assert_eq!(ok(&v), Err(Event::Deferred));
    // The gate: closed, and a caught-up native's channel is no way in.
    let mut v = host_view(&log, &["project:build"]);
    v.gates = Gates::default();
    v.gates.set_caught_up(BTreeSet::from([PHONE.to_string()]));
    assert_eq!(ok(&v), Err(Event::GateClosed));
    // `host.senders` off: it waits (its stops aren't read).
    let mut v = host_view(&log, &["project:build"]);
    v.senders = false;
    assert_eq!(ok(&v), Err(Event::GateClosed));
    // Never held.
    let mut v = host_view(&log, &["project:build"]);
    v.standings.insert(
        "host:host-b".into(),
        SenderStanding {
            held: true,
            ..SenderStanding::default()
        },
    );
    assert_eq!(ok(&v), Ok(()));
    // A record without its grant can't be checked: fail closed.
    let mut bare = task.clone();
    bare.admission.host = None;
    assert_eq!(
        may_start(&host_view(&log, &["project:build"]), &bare, Some(0)),
        Err(Event::Narrowed)
    );
    // A host sender's launch comes only with a `select`'s `launch` (it
    // opens no channel), on its route, launching on message, with the
    // project's `launch` op (`HostOp::LaunchOnMessage`): a route that
    // doesn't launch on message, or a project without `launch`, fails it.
    let launch = StartLaunch {
        admission: task.admission.clone(),
        profile: v.config.profiles[0].clone(),
        workspace: workspace(),
        expires_at: LATER,
    };
    assert_eq!(
        launch_check(&host_view(&log, &["project:build"]), &launch, 0),
        LaunchVerdict::Fail(details::ROUTE_CHANGED)
    );
    let mut v = host_view(&log, &["project:build"]);
    v.config.routes[1].launch = crate::runtime::host_work::RouteLaunch::OnMessage;
    assert_eq!(
        launch_check(&v, &launch, 0),
        LaunchVerdict::Fail(details::AUTHORIZATION_NARROWED)
    );
}

/// Final readings item 6's proviso (#120 comment 7028723996): the start
/// check asks the gate for the task's own sender. A host sender with an
/// inbox row waiting for admission (a request, cancel or complete
/// committed, not yet decided) waits, `blocked` without holding its
/// session, and so does its launch at the spawn boundary; another host
/// sender's rows hold neither; the mailbox part closed holds both.
#[test]
fn a_host_senders_task_waits_for_its_own_undecided_inbox_rows_only() {
    use atem_client::membership::{ProjectOp, project_set};
    let log = host_log(|log| {
        log.append(
            crate::session_protocol::membership::r9log::MAC,
            project_set(
                "build",
                [HOST, "host-b"],
                [
                    ProjectOp::Message,
                    ProjectOp::Notify,
                    ProjectOp::Prompt,
                    ProjectOp::Launch,
                ],
                0,
            )
            .unwrap(),
        );
    });
    let task = host_task(&log, &["project:build"], LATER);
    let with = |undecided: &[&str], part: bool| {
        let mut v = host_view(&log, &["project:build"]);
        v.gates
            .set_mailbox_undecided(undecided.iter().map(|s| s.to_string()).collect());
        v.gates.set_mailbox(part);
        v
    };
    assert_eq!(may_start(&with(&[], true), &task, Some(0)), Ok(()));
    let own = with(&["host-b"], true);
    assert_eq!(may_start(&own, &task, Some(0)), Err(Event::GateClosed));
    assert!(!Event::GateClosed.holds_session());
    assert_eq!(
        may_start(&with(&["host-c"], true), &task, Some(0)),
        Ok(()),
        "another sender's rows"
    );
    assert_eq!(
        may_start(&with(&["host-c"], false), &task, Some(0)),
        Err(Event::GateClosed),
        "the mailbox part closed"
    );
    // A launch on message of the sender waits at the spawn boundary.
    let mut v = with(&["host-b"], true);
    v.config.routes[1].launch = crate::runtime::host_work::RouteLaunch::OnMessage;
    let launch = StartLaunch {
        admission: task.admission.clone(),
        profile: v.config.profiles[0].clone(),
        workspace: workspace(),
        expires_at: LATER,
    };
    assert!(matches!(
        launch_check(&v, &launch, 0),
        LaunchVerdict::Wait(_)
    ));
    v.gates.set_mailbox_undecided(BTreeSet::new());
    assert_eq!(launch_check(&v, &launch, 0), LaunchVerdict::Go);
}

/// No start crosses a missing stop (the owner's decision, 2026-11-22; design
/// II.8): while host-work's device-list effects aren't written up to the
/// committed head (none read yet, behind it, or another list's), a host
/// sender's task waits, `device list update pending` (it doesn't hold its
/// session), even with the head covering it, as after a narrowing a later
/// entry restored; written up to the head (or beyond, never lower), it
/// starts. What settles a task comes first: a revoke at the head cancels
/// it however far the effects are.
#[test]
fn a_host_senders_task_waits_for_the_device_lists_effects() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::host_sender_revoke;
    let log = host_log(|_| {});
    let task = host_task(&log, &["project:build"], LATER);
    let head = log.log.head().seq;
    let genesis = log.log.genesis_hash();
    let with = |applied: Option<(atem_client::encoding::Hash32, u64)>| {
        let mut v = host_view(&log, &["project:build"]);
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
        assert_eq!(with(behind), Err(Event::EffectsPending), "{behind:?}");
    }
    assert!(!Event::EffectsPending.holds_session());
    // Host-work's own lag: a withdrawal for it isn't counted (review L1),
    // nor a hold's; every other event's is (design I.6.4).
    assert!(!Event::EffectsPending.counts_withdrawal());
    assert!(!Event::Held.counts_withdrawal());
    assert!(Event::Deferred.counts_withdrawal() && Event::GateClosed.counts_withdrawal());
    let mut revoked = host_log(|_| {});
    revoked.append(MAC, host_sender_revoke("host-b", false, 0).unwrap());
    let mut v = host_view(&revoked, &["project:build"]);
    v.host_applied = Some((genesis, head));
    assert_eq!(may_start(&v, &task, Some(0)), Err(Event::Revoked));
}

/// The admission record of a host sender's task (design I.4.1, "Changed for
/// host senders"): its principal and principal key (the hex SHA-256 of the
/// newest `add_host` key), its generation and epoch, the consent and the
/// projects whose ops admitted it, those ops, no feed, scope or expiry;
/// read back the same.
#[test]
fn a_host_senders_admission_records_its_grant() {
    let log = host_log(|_| {});
    let task = host_task(&log, &["host:host-b"], LATER);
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
            generation: added,
            epoch: added,
        }
    );
    assert_eq!(
        a.host,
        Some(super::super::HostGrant {
            consent: "host:host-b".into(),
            projects: vec!["build".into()],
        })
    );
    assert_eq!(a.ops_at_admission, ["message", "notify", "prompt"]);
    assert_eq!(
        (a.feed.as_ref(), a.grant_expires_at, &a.scope_at_admission),
        (None, None, &serde_json::Value::Null)
    );
    assert_eq!(a.device_list_seq, log.log.head().seq);
    let text = serde_json::to_string(a).unwrap();
    assert_eq!(&serde_json::from_str::<Admission>(&text).unwrap(), a);
}

/// Session-v1 R9.14 item 3 for a host sender's task (design I.4.3, "The
/// same check runs at the start"): its attempt waiting `accepted` behind
/// another turn is withdrawn at `executing` when its sender was revoked,
/// removed or narrowed out while it waited (the device list as it
/// committed), keeping the event; unchanged, it starts.
#[test]
fn a_host_senders_attempt_is_withdrawn_at_executing() {
    use crate::session_protocol::membership::r9log::MAC;
    use atem_client::membership::entry::Action;
    use atem_client::membership::{ProjectOp, host_sender_revoke, project_set};
    let log = host_log(|_| {});
    let task = host_task(&log, &["project:build"], LATER);
    let changed = |change: &dyn Fn(&mut TestLog)| {
        let mut log = host_log(|_| {});
        change(&mut log);
        state(&log)
    };
    let cases = [
        (
            "a host_sender_revoke",
            changed(&|log| {
                log.append(MAC, host_sender_revoke("host-b", true, 0).unwrap());
            }),
            Event::Revoked,
        ),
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
            Event::Removed,
        ),
        (
            "a narrowing",
            changed(&|log| {
                log.append(
                    MAC,
                    project_set("build", [HOST, "host-b"], [ProjectOp::Message], 0).unwrap(),
                );
            }),
            Event::Narrowed,
        ),
    ];
    let mut rt = setup();
    let shared = Arc::new(Mutex::new(host_view(&log, &["project:build"])));
    rt.host
        .set_start_check(Box::new(DelegatedStart(shared.clone())));
    let mut n = 0;
    for (what, list, event) in cases {
        *shared.lock().unwrap() = host_view(&log, &["project:build"]);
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
            Some(event),
            "{what}"
        );
    }
    *shared.lock().unwrap() = host_view(&log, &["project:build"]);
    n += 1;
    let running = n;
    submit(&mut rt, &shared, &task, running);
    n += 1;
    submit(&mut rt, &shared, &task, n);
    let fx = rt.host.dispatch_report(&rid(running), done());
    rt.apply(fx);
    assert_eq!(state_of(&rt, n).0, ReceiptState::Executing);
}
