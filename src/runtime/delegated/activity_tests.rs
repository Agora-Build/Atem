// The activity list in the store (designs/messages-and-tasks.md §12): each
// writer of an item takes a number for each entry it changes and no other,
// what an entry says, pages read while items change, how long a finished
// item stays, and what a page and a change cost among thousands of items.
use super::*;
use crate::runtime::collab::{Sent, To};
use crate::runtime::delegated::{Admission, DelegatedSender};
use crate::runtime::host_work::WorkRecord;
use atem_client::host_mail::HostRef;
use atem_client::session::items::{Kind, Reason, Receipt, Status};
use rusqlite::StatementStatus;
use std::collections::BTreeMap;

const ME: &str = "host";
const T0: u64 = 1_800_000_000_000;
const PROJECT: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER_PROJECT: &str = "aaaaaaaa-0000-4000-8000-000000000002";

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    (dir, store)
}

fn host_ref(host: &str) -> HostRef {
    HostRef {
        host_id: host.into(),
        host_trust_gen: 1,
    }
}

/// An item of `kind` the phone sent to this host.
fn from_phone(kind: Kind) -> WorkRecord {
    WorkRecord::for_test(Admission {
        principal: "member:dev-phone".into(),
        principal_key: "ab".repeat(32),
        sender: DelegatedSender::Native {
            device_id: "dev-phone".into(),
        },
        ops_at_admission: vec!["notify".into(), "prompt".into()],
        scope_at_admission: serde_json::Value::Null,
        grant_expires_at: None,
        device_list_seq: 3,
        mailbox: None,
    })
    .of_kind(kind)
}

/// An item of `kind` this host sends to `to`, from its terminal.
fn sent(kind: Kind, to: To) -> Sent {
    Sent {
        kind,
        task_id: uuid::Uuid::new_v4().to_string(),
        workflow_id: uuid::Uuid::new_v4().to_string(),
        to,
        origin: None,
        reply_to: None,
        created_at: T0,
        expires_at: T0 + 3_600_000,
        text: "adapt the client".into(),
        specs: vec![],
        context: vec![],
    }
}

fn to_project(project_id: &str) -> To {
    To::Agents {
        project_id: project_id.into(),
        repo: None,
        session: None,
    }
}

const TO_ASTATION: To = To::Astation { project_id: None };

/// `sent` to `hosts`, recorded and accepted as `collab_accept` does it.
fn send(store: &Store, sent: &Sent, hosts: &[&str]) {
    let hosts: Vec<HostRef> = hosts.iter().map(|host| host_ref(host)).collect();
    let tx = store.immediate().unwrap();
    collab::record(&tx, sent, &hosts, false).unwrap();
    collab::accepted(&tx, sent, false).unwrap();
    tx.commit().unwrap();
}

/// `host`'s receipt of the item `id`: whether it was newer.
fn receipt(store: &Store, id: &str, host: &str, status: Status, n: u64) -> bool {
    received(
        store,
        host,
        &Receipt::new(id, status, None, 5, n, None).unwrap(),
    )
}

fn received(store: &Store, host: &str, receipt: &Receipt) -> bool {
    let tx = store.immediate().unwrap();
    let newer = collab::received(&tx, host, receipt).unwrap();
    tx.commit().unwrap();
    newer
}

/// The whole list, read page after page: each page's rules hold.
fn all(store: &Store, project_id: Option<&str>) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut after = 0;
    loop {
        let page = store.activity(ME, project_id, after).unwrap();
        assert!(page.follows(after, project_id));
        entries.extend_from_slice(page.entries());
        after = page.next();
        if !page.more() {
            return entries;
        }
        assert_eq!(page.entries().len(), MAX_ACTIVITY_ENTRIES);
    }
}

/// An entry's item, and the host it went to (`""`: Astation).
fn key(entry: &Entry) -> (String, String) {
    let host = match entry.to() {
        EntryTo::Host { host_id, .. } => host_id.clone(),
        EntryTo::Astation => String::new(),
    };
    (entry.id().to_owned(), host)
}

/// What `change` did to the list: how many numbers it took, and the entries
/// that have one of them, in order. Every other entry is as it was.
fn change(store: &Store, change: impl FnOnce(&Store)) -> (u64, Vec<(String, String)>) {
    let (last, before) = (store.activity_seq().unwrap(), all(store, None));
    change(store);
    let taken = store.activity_seq().unwrap() - last;
    let after = all(store, None);
    let (moved, same): (Vec<_>, Vec<_>) = after.into_iter().partition(|e| e.seq() > last);
    let moved: Vec<_> = moved.iter().map(key).collect();
    let kept: Vec<Entry> = before
        .into_iter()
        .filter(|e| !moved.contains(&key(e)))
        .collect();
    assert_eq!(kept, same);
    assert!(moved.len() as u64 <= taken);
    (taken, moved)
}

fn at(id: &str, host: &str) -> (String, String) {
    (id.to_owned(), host.to_owned())
}

const NOTHING: (u64, Vec<(String, String)>) = (0, vec![]);

/// Each writer of an item this host sent: one number for each host whose
/// status it changes, none when nothing changed or it was rolled back.
#[test]
fn each_change_of_a_sent_item_takes_the_next_number() {
    let (_dir, store) = store();
    let item = sent(Kind::Task, to_project(PROJECT));
    let id = item.task_id.as_str();
    let both = || vec![at(id, "b"), at(id, "c")];
    let relay = |online| {
        change(&store, |store| {
            let tx = store.immediate().unwrap();
            collab::relayed(&tx, id, "b", online).unwrap();
            tx.commit().unwrap();
        })
    };
    let one = |host| (1, vec![at(id, host)]);
    assert_eq!(change(&store, |s| send(s, &item, &["b", "c"])), (2, both()));
    assert_eq!(relay(false), one("b"));
    assert_eq!(relay(false), NOTHING);
    assert_eq!(relay(true), one("b"));
    // A receipt counts when it is newer than the one held.
    for (status, n, taken) in [
        (Status::Delivered, 1, one("c")),
        (Status::Delivered, 1, NOTHING),
        (Status::Working, 3, one("c")),
        (Status::Consumed, 2, NOTHING),
    ] {
        let newer = taken != NOTHING;
        let told = |s: &Store| assert_eq!(receipt(s, id, "c", status, n), newer);
        assert_eq!(change(&store, told), taken);
    }
    // Rolled back with the transaction that made it.
    let dropped = change(&store, |store| {
        let tx = store.immediate().unwrap();
        assert!(collab::cancelled(&tx, id, "b", &Reason::Expired).unwrap());
        drop(tx);
    });
    assert_eq!(dropped, NOTHING);
    let cancel = || {
        change(&store, |store| {
            let tx = store.immediate().unwrap();
            collab::cancelled(&tx, id, "b", &Reason::Expired).unwrap();
            tx.commit().unwrap();
        })
    };
    assert_eq!(cancel(), one("b"));
    assert_eq!(cancel(), NOTHING);
    // One statement, two hosts: a number for each.
    let never = sent(Kind::Task, to_project(PROJECT));
    send(&store, &never, &["b", "c"]);
    let ended = change(&store, |store| {
        let tx = store.immediate().unwrap();
        collab::never_sent(&tx, &never.task_id, &Reason::NotAccepted).unwrap();
        tx.commit().unwrap();
    });
    assert_eq!(
        ended,
        (2, vec![at(&never.task_id, "b"), at(&never.task_id, "c")])
    );
}

/// A message to the people in Astation: read by a manager, or not before its
/// expiry.
#[test]
fn a_message_to_astation_takes_a_number_when_it_is_read_or_expires() {
    let (_dir, store) = store();
    let messages: Vec<Sent> = (0..4)
        .map(|n| Sent {
            expires_at: T0 + [10, 10, 10, 50][n],
            ..sent(Kind::Message, TO_ASTATION)
        })
        .collect();
    let id = |n: usize| messages[n].task_id.as_str();
    for message in &messages {
        assert_eq!(
            change(&store, |s| send(s, message, &[])),
            (1, vec![at(&message.task_id, "")])
        );
    }
    let read = || {
        change(&store, |store| {
            collab::astation_read(store, id(0), T0).unwrap().unwrap();
        })
    };
    assert_eq!(read(), (1, vec![at(id(0), "")]));
    assert_eq!(read(), NOTHING);
    let expire = || {
        change(&store, |store| {
            collab::expire_astation(&store.db, T0 + 20).unwrap()
        })
    };
    let (taken, mut moved) = expire();
    moved.sort();
    let mut expired = vec![at(id(1), ""), at(id(2), "")];
    expired.sort();
    assert_eq!((taken, moved), (2, expired));
    assert_eq!(expire(), NOTHING);
}

/// Each writer of an item this host has: as it is stored, whenever its
/// status, its reason or the agent it runs on changes, and for nothing else.
#[test]
fn each_change_of_an_item_of_this_host_takes_the_next_number() {
    let (_dir, store) = store();
    let mut task = from_phone(Kind::Task);
    let agent = task.agent.take();
    let id = task.task.task_id.clone();
    let one = (1, vec![at(&id, ME)]);
    let first = task.clone();
    assert_eq!(change(&store, |s| assert!(s.enqueue(&first).unwrap())), one);
    assert_eq!(
        change(&store, |s| assert!(!s.enqueue(&first).unwrap())),
        NOTHING
    );
    let mut save = |edit: &dyn Fn(&mut WorkRecord)| {
        edit(&mut task);
        let taken = change(&store, |store| store.save_work(&mut task).unwrap());
        (taken, task.state.n)
    };
    assert_eq!(save(&|_| {}), (NOTHING, 1));
    // The agent alone: the entry's `to` says it, `n` counts statuses.
    assert_eq!(save(&|r| r.agent = agent.clone()), (one.clone(), 1));
    assert_eq!(
        save(&|r| r.state.set(Reason::AgentWorking)),
        (one.clone(), 2)
    );
    assert_eq!(save(&|r| r.state.set(Reason::AgentWorking)), (NOTHING, 2));
    assert_eq!(save(&|r| r.state.enter(Status::Working)), (one.clone(), 3));
    assert_eq!(save(&|r| r.turn_id = Some("turn-1".into())), (NOTHING, 3));
    assert_eq!(
        save(&|r| r.state.enter(Status::Completed)),
        (one.clone(), 4)
    );
    // Its content goes later: nothing of the entry.
    assert_eq!(
        change(&store, |store| {
            store.drop_payloads(u64::MAX >> 11).unwrap();
        }),
        NOTHING
    );
    assert!(store.work(&id).unwrap().unwrap().task.prompt.is_empty());
    // One recorded as it ends.
    let mut closed = from_phone(Kind::Task);
    closed.state.set(Reason::Expired);
    assert_eq!(
        change(&store, |s| s.insert_closed(&closed).unwrap()),
        (1, vec![at(&closed.task.task_id, ME)])
    );
    // A line of Atem's own is nobody's item.
    let line = WorkRecord {
        atem_line: true,
        ..from_phone(Kind::Task)
    };
    assert_eq!(
        change(&store, |s| assert!(s.enqueue(&line).unwrap())),
        NOTHING
    );
}

/// A message's agents have no entry: each one found or gone, and each status
/// the message gets by them, is a change of the message's. Its `to` names
/// them, and at its end the ones that took it.
#[test]
fn a_messages_agents_are_part_of_its_entry() {
    let (_dir, store) = store();
    let mut message = from_phone(Kind::Message);
    message.agent = None;
    let id = message.task.task_id.clone();
    store.enqueue(&message).unwrap();
    let (a, b, c) = ("ses-aaaaaaaaaaaa", "ses-bbbbbbbbbbbb", "ses-cccccccccccc");
    let agents: Vec<WorkRecord> = [a, b, c]
        .iter()
        .map(|session| {
            let mut row = message.for_agent();
            let mut agent = from_phone(Kind::Message).agent.unwrap();
            agent.session_id = (*session).into();
            row.agent = Some(agent);
            row
        })
        .collect();
    let of_message = vec![at(&id, ME)];
    let found = change(&store, |store| store.set_agents(&agents).unwrap());
    assert_eq!(found, (3, of_message.clone()));
    let reached = || match all(&store, None)[0].to() {
        EntryTo::Host { sessions, .. } => sessions.clone(),
        EntryTo::Astation => unreachable!(),
    };
    assert_eq!(reached(), [a, b, c]);
    let mut taking = agents[0].clone();
    taking.state.enter(Status::Consumed);
    let took = change(&store, |store| store.save_work(&mut taking).unwrap());
    assert_eq!(took, NOTHING);
    // As the agents have it, the processes of the sessions in `gone` ended.
    let mut follow = |gone: &[&str]| {
        change(&store, |store| {
            let agents = store.agents_of(&id).unwrap();
            store
                .follow_agents(&mut message, agents, |a| gone.contains(&a.session_id()))
                .unwrap();
        })
    };
    let taken_by = |n| Some(Reason::TakenBy { k: 1, n });
    assert_eq!(follow(&[]), (1, of_message.clone()));
    assert_eq!(follow(&[]), NOTHING);
    assert_eq!(all(&store, None)[0].reason(), taken_by(3).as_ref());
    // One gone before it took the message is no longer one of them; the one
    // that took it stays, gone or not.
    assert_eq!(follow(&[a, b]), (2, of_message.clone()));
    assert_eq!(all(&store, None)[0].reason(), taken_by(2).as_ref());
    assert_eq!(reached(), [a, c]);
    assert_eq!(follow(&[a, b, c]), (2, of_message));
    assert_eq!(all(&store, None)[0].status(), Status::Consumed);
    assert_eq!(reached(), [a]);
}

/// A message sent to one session names it once, when it was found there, and
/// no longer when it went before it took the message.
#[test]
fn a_message_to_one_session_names_it_once() {
    let (_dir, store) = store();
    let mut message = from_phone(Kind::Message);
    store.enqueue(&message).unwrap();
    let sessions = || match all(&store, None)[0].to() {
        EntryTo::Host { sessions, .. } => sessions.clone(),
        EntryTo::Astation => unreachable!(),
    };
    assert!(sessions().is_empty());
    let mut row = message.for_agent();
    row.agent = message.agent.clone();
    store.set_agents(&[row]).unwrap();
    assert_eq!(sessions(), ["ses-aaaaaaaaaaaa"]);
    let id = message.task.task_id.clone();
    let gone = change(&store, |store| {
        let agents = store.agents_of(&id).unwrap();
        store.follow_agents(&mut message, agents, |_| true).unwrap();
    });
    assert_eq!(gone, (2, vec![at(&id, ME)]));
    assert!(sessions().is_empty());
    let entry = all(&store, None).remove(0);
    assert_eq!(entry.reason(), Some(&Reason::NoAgentRunning));
}

/// What an entry says of its item, on either host, a target's reason outside
/// the table as it came; and an item of this host's own, sent and received,
/// is one entry.
#[test]
fn an_entry_is_its_items_own_row() {
    let (_dir, store) = store();
    let mut task = from_phone(Kind::Task);
    task.project_id = Some(PROJECT.into());
    task.created_at = 7;
    task.from_session = Some("ses-cccccccccccc".into());
    store.enqueue(&task).unwrap();
    let message = sent(Kind::Message, to_project(OTHER_PROJECT));
    send(&store, &message, &["b"]);
    let later = serde_json::json!({"kind": "receipt", "id": message.task_id,
        "status": "delivered", "reason": "waiting for a new thing", "at": 5, "n": 1});
    let later = atem_client::canonical::jcs(&later).unwrap();
    let later = Receipt::parse(later.as_bytes()).unwrap();
    assert!(received(&store, "b", &later));
    let people = sent(
        Kind::Message,
        To::Astation {
            project_id: Some(PROJECT.into()),
        },
    );
    send(&store, &people, &[]);
    let before = crate::session_protocol::membership::host_now().wall_ms;
    let entries = all(&store, None);
    let mut json: Vec<_> = entries.iter().map(Entry::to_json).collect();
    for entry in &mut json {
        let changed_at = entry.as_object_mut().unwrap().remove("changed_at").unwrap();
        let ago = before.abs_diff(changed_at.as_u64().unwrap());
        assert!(ago < 60_000, "this host's clock: {ago} ms ago");
    }
    assert_eq!(
        json,
        [
            serde_json::json!({
                "seq": 1, "id": task.task.task_id, "kind": "task", "project_id": PROJECT,
                "from": {"sender": "member:dev-phone", "session": "ses-cccccccccccc"},
                "to": {"host_id": "host", "sessions": ["ses-aaaaaaaaaaaa"]},
                "status": "delivered", "n": 1, "created_at": 7,
            }),
            serde_json::json!({
                "seq": 3, "id": message.task_id, "kind": "message",
                "project_id": OTHER_PROJECT, "from": {"sender": "host:host"},
                "to": {"host_id": "b"}, "status": "delivered",
                "reason": "waiting for a new thing", "n": 1, "created_at": T0,
            }),
            serde_json::json!({
                "seq": 4, "id": people.task_id, "kind": "message", "project_id": PROJECT,
                "from": {"sender": "host:host"}, "to": {"astation": true},
                "status": "sent", "n": 0, "created_at": T0,
            }),
        ]
    );
    // One project's: the same entries, its own alone.
    let of =
        |project: &str| -> Vec<u64> { all(&store, Some(project)).iter().map(Entry::seq).collect() };
    assert_eq!((of(PROJECT), of(OTHER_PROJECT)), (vec![1, 4], vec![3]));
    // To this host by its own name: `outbox_hosts` has it until it is
    // accepted here, `work` from then on.
    let own = sent(Kind::Task, to_project(PROJECT));
    let mut here = from_phone(Kind::Task);
    here.task.task_id = own.task_id.clone();
    let tx = store.immediate().unwrap();
    collab::record(&tx, &own, &[host_ref(ME)], true).unwrap();
    tx.commit().unwrap();
    assert_eq!(all(&store, None).last().unwrap().status(), Status::Sent);
    let accepted = change(&store, |store| {
        let tx = store.immediate().unwrap();
        store.enqueue(&here).unwrap();
        collab::accepted(&tx, &own, true).unwrap();
        tx.commit().unwrap();
    });
    assert_eq!(accepted, (1, vec![at(&own.task_id, ME)]));
    assert_eq!(all(&store, None).len(), 4);
}

/// The numbers and the entries are the store's: a restart changes neither,
/// and the next change takes the next number, whether or not the last one's
/// entry is still listed.
#[test]
fn the_numbers_survive_a_restart() {
    let (dir, store) = store();
    let item = sent(Kind::Task, to_project(PROJECT));
    send(&store, &item, &["b"]);
    let mut task = from_phone(Kind::Task);
    store.enqueue(&task).unwrap();
    task.state.enter(Status::Completed);
    store.save_work(&mut task).unwrap();
    store.unlist(u64::MAX >> 2).unwrap();
    let list = all(&store, None);
    assert_eq!(list.iter().map(Entry::seq).collect::<Vec<_>>(), [1]);
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(
        (store.activity_seq().unwrap(), all(&store, None)),
        (3, list)
    );
    assert!(receipt(&store, &item.task_id, "b", Status::Delivered, 1));
    let seqs: Vec<u64> = all(&store, None).iter().map(Entry::seq).collect();
    assert_eq!((store.activity_seq().unwrap(), seqs), (4, vec![4]));
}

/// A client that reads page after page while items change and are added has
/// every item as it is at the end, whatever changed between two pages.
#[test]
fn pages_read_while_items_change_miss_none() {
    let (_dir, store) = store();
    let mut tasks: Vec<WorkRecord> = Vec::new();
    let mut messages: Vec<Sent> = Vec::new();
    for n in 0..150 {
        let project = [PROJECT, OTHER_PROJECT][n % 2];
        let mut task = from_phone(Kind::Task);
        task.project_id = Some(project.into());
        store.enqueue(&task).unwrap();
        tasks.push(task);
        let message = sent(Kind::Message, to_project(project));
        send(&store, &message, &["b", "c"]);
        messages.push(message);
    }
    for project in [None, Some(PROJECT)] {
        let mut read: BTreeMap<(String, String), Entry> = BTreeMap::new();
        let (mut after, mut pages) = (0, 0);
        loop {
            let page = store.activity(ME, project, after).unwrap();
            assert!(page.entries().len() <= MAX_ACTIVITY_ENTRIES);
            for entry in page.entries() {
                assert!(entry.seq() > after && entry.seq() <= page.next());
                read.insert(key(entry), entry.clone());
            }
            after = page.next();
            pages += 1;
            if !page.more() {
                break;
            }
            // Items it read, items it didn't, and a new one; fewer each time,
            // so that the reader arrives.
            for n in (0..150).step_by(7 * pages) {
                let reason = match tasks[n].state.reason {
                    Some(Reason::AgentWorking) => Reason::NoAgentRunning,
                    _ => Reason::AgentWorking,
                };
                tasks[n].state.set(reason);
                store.save_work(&mut tasks[n]).unwrap();
                let id = &messages[(n + pages) % 150].task_id;
                let n = 1 + collab::sent(&store.db, id).unwrap().unwrap().hosts[1].1.n;
                assert!(receipt(&store, id, "c", Status::Delivered, n));
            }
            let mut new = from_phone(Kind::Task);
            new.project_id = Some(PROJECT.into());
            store.enqueue(&new).unwrap();
        }
        assert!(pages > 3, "{pages} pages");
        let mut read: Vec<Entry> = read.into_values().collect();
        read.sort_by_key(Entry::seq);
        assert_eq!(read, all(&store, project));
        assert!(
            store
                .activity(ME, project, after)
                .unwrap()
                .entries()
                .is_empty()
        );
    }
}

/// A finished item leaves the list 30 days after its last change, no other
/// ever does, and its row stays. A late receipt of one lists it again, under
/// the next number.
#[test]
fn a_finished_item_stays_listed_for_30_days() {
    const DAY: u64 = 24 * 3_600_000;
    let (_dir, store) = store();
    let mut finished = Vec::new();
    let mut unfinished = Vec::new();
    for (kind, status, ends) in [
        (Kind::Task, Status::Delivered, false),
        (Kind::Task, Status::Consumed, false),
        (Kind::Task, Status::Working, false),
        (Kind::Task, Status::Paused, false),
        (Kind::Task, Status::Completed, true),
        (Kind::Task, Status::Cancelled, true),
        (Kind::Message, Status::Delivered, false),
        (Kind::Message, Status::Consumed, true),
        (Kind::Message, Status::Cancelled, true),
    ] {
        let mut item = from_phone(kind);
        store.enqueue(&item).unwrap();
        match status {
            Status::Cancelled => item.state.set(Reason::Expired),
            Status::Paused => item.state.set(Reason::Interrupted),
            Status::Delivered => {}
            status => item.state.enter(status),
        }
        assert_eq!((item.state.status, item.state.finished()), (status, ends));
        store.save_work(&mut item).unwrap();
        let list = if ends { &mut finished } else { &mut unfinished };
        list.push(at(&item.task.task_id, ME));
    }
    let item = sent(Kind::Task, to_project(PROJECT));
    send(&store, &item, &["b", "c"]);
    let tx = store.immediate().unwrap();
    assert!(collab::cancelled(&tx, &item.task_id, "b", &Reason::Expired).unwrap());
    tx.commit().unwrap();
    finished.push(at(&item.task_id, "b"));
    unfinished.push(at(&item.task_id, "c"));
    let changed: Vec<u64> = all(&store, None).iter().map(Entry::changed_at).collect();
    let (first, last) = (changed[0], *changed.last().unwrap());
    let last_seq = store.activity_seq().unwrap();
    store.unlist(first + 30 * DAY - 1).unwrap();
    assert_eq!(all(&store, None).len(), finished.len() + unfinished.len());
    store.unlist(last.max(first) + 31 * DAY).unwrap();
    let mut left: Vec<_> = all(&store, None).iter().map(key).collect();
    left.sort();
    unfinished.sort();
    assert_eq!(left, unfinished);
    assert_eq!(store.activity_seq().unwrap(), last_seq);
    for (id, host) in &finished {
        match host.as_str() {
            ME => assert!(store.work(id).unwrap().is_some()),
            _ => assert!(collab::sent(&store.db, id).unwrap().is_some()),
        }
    }
    let late = change(&store, |store| {
        assert!(receipt(store, &item.task_id, "b", Status::Working, 3));
    });
    assert_eq!(late, (1, vec![at(&item.task_id, "b")]));
}

/// One damaged record stops nothing: its item is in no page, and the pages
/// go past it.
#[test]
fn an_item_whose_record_cant_be_read_is_passed_over() {
    let (_dir, store) = store();
    let task = from_phone(Kind::Task);
    let item = sent(Kind::Task, to_project(PROJECT));
    let last = from_phone(Kind::Task);
    store.enqueue(&task).unwrap();
    send(&store, &item, &["b"]);
    store.enqueue(&last).unwrap();
    for table in ["work", "outbox"] {
        store
            .db
            .execute(
                &format!("UPDATE {table} SET record='{{}}' WHERE id IN (?1,?2)"),
                [&task.task.task_id, &item.task_id],
            )
            .unwrap();
    }
    let page = store.activity(ME, None, 0).unwrap();
    let seqs: Vec<u64> = page.entries().iter().map(Entry::seq).collect();
    assert_eq!((seqs, page.next(), page.more()), (vec![3], 3, false));
    let ended = change(&store, |store| {
        store.fail_unreadable(&task.task.task_id).unwrap()
    });
    assert_eq!(ended, (1, vec![]));
}

/// The VM steps `sql` takes with `params`.
fn steps(store: &Store, sql: &str, params: impl rusqlite::Params) -> i32 {
    let mut q = store.db.prepare(sql).unwrap();
    let mut rows = q.query(params).unwrap();
    while rows.next().unwrap().is_some() {}
    drop(rows);
    q.get_status(StatementStatus::VmStep)
}

/// A page, a change, the sessions of an entry and a look for what left the
/// list cost the same among a hundred items as among thousands: each reads
/// an index from where it starts.
#[test]
fn a_page_and_a_change_cost_the_same_among_thousands_of_items() {
    let (_dir, store) = store();
    let unlisting: Vec<String> = LISTED.iter().map(|table| unlist(table)).collect();
    for sql in [PAGE, REACHED]
        .into_iter()
        .chain(unlisting.iter().map(String::as_str))
    {
        let (plan, scans) = crate::runtime::host_work::kept_table_scans(&store.db, sql);
        assert!(scans.is_empty(), "{sql}: {plan:?}");
        for step in &plan {
            // What an ORDER BY sorts is an entry's few sessions.
            assert!(
                !step.starts_with("SCAN") && (sql == REACHED || !step.contains("TEMP B-TREE")),
                "{sql}: {plan:?}"
            );
        }
    }
    let (template, message) = (
        from_phone(Kind::Task),
        sent(Kind::Task, to_project(PROJECT)),
    );
    let fill = |n: usize| {
        let tx = store.immediate().unwrap();
        for _ in 0..n {
            let mut task = template.clone();
            task.task.task_id = uuid::Uuid::new_v4().to_string();
            task.project_id = Some(PROJECT.into());
            store.insert(&task).unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO outbox(id,record,publishing,created_ms) VALUES(?1,?2,0,0)",
                params![id, serde_json::to_string(&message).unwrap()],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO outbox_hosts(id,host,host_gen,kind,status,at_ms,project_id)
                VALUES(?1,'b',1,'task','completed',0,?2)",
                params![id, PROJECT],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        id_of_last(&store)
    };
    let cost = |id: String| {
        let half = store.activity_seq().unwrap() / 2;
        let mut n = 1;
        let mut receipt = || {
            n += 1;
            steps(
                &store,
                "UPDATE outbox_hosts SET status='working',n=?2 WHERE id=?1 AND host='b'",
                params![id, n],
            )
        };
        [
            steps(&store, PAGE, params![0, None::<&str>, 65]),
            steps(&store, PAGE, params![half, None::<&str>, 65]),
            steps(&store, PAGE, params![half, PROJECT, 65]),
            steps(&store, REACHED, [&template.task.task_id]),
            steps(&store, &unlisting[1], [0]),
            receipt(),
            receipt(),
        ]
    };
    let few = cost(fill(100));
    let many = cost(fill(5_000));
    for (few, many) in few.into_iter().zip(many) {
        assert!(few > 0 && many <= few + few / 4, "{few} and {many} steps");
    }
}

/// The last item sent in the list.
fn id_of_last(store: &Store) -> String {
    let last = "SELECT id FROM outbox_hosts WHERE seq=(SELECT max(seq) FROM outbox_hosts)";
    store.db.query_row(last, [], |r| r.get(0)).unwrap()
}
