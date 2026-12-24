//! Host senders on the receiving host (designs/projects.md §6; the
//! delegated host-work design II.2, II.7, II.8; host-work-v1 §11.5, §11.6):
//! another Atem host of the account, `host:<host_id>`, sending work through
//! the Station mailbox.
//!
//! - **Who it is** ([`classify_host`]): a current host of the device list
//!   (an `add_host`, no `remove_host` since), with the membership epoch it
//!   has now, which its tasks record at admission. Otherwise refused: it
//!   has no v1 path.
//! - **What it may do** ([`host_sender_permits`], designs/projects.md §6):
//!   it may send to this host while both are current hosts in one live
//!   project whose `messaging` is `true`. Nothing else is read: no route's
//!   `principals`, no setting of this host (pairing is the host's
//!   consent). A task also needs the membership epoch its admission
//!   recorded. Mailbox admission asks it, and the start check again before
//!   every attempt.
//! - **What the device list's entries do to its tasks** ([`list_effects`]):
//!   a `remove_host` of the sender, and a `project_set` or `project_remove`
//!   after which it may no longer send to this host (it or this host left
//!   the project, the project was removed, `messaging` was turned off),
//!   stop its unstarted tasks admitted before the entry and interrupt its
//!   running ones (an interrupt intent each); per entry, on the list as of
//!   that entry, so a later entry revives none. They are written in one
//!   transaction with host-work's own applied device-list `seq`
//!   ([`applied_seq`], in `host-work.sqlite`), so a crash between an entry's
//!   commit and its effects loses none: the next pass, and the start before
//!   its recovery, replay every entry after it, keyed by the entry's `seq`.
use super::effects::{self, Followup};
use super::start::Event;
use super::{DelegatedSender, SenderClass};
use crate::runtime::host_work::{Store, WorkRecord};
use anyhow::{Result, bail};
use atem_client::encoding::Hash32;
use atem_client::host_principal::{host_principal, parse_host_principal};
use atem_client::membership::entry::Action;
use atem_client::membership::{HostRecord, ListAsOf, Membership};
use atem_client::session::wire::is_delegated_sender;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Host-work's applied device-list `seq` ("Crash safety"): one row, naming
/// the list it counts in. Made by the first pass that writes it.
const APPLIED_TABLE: &str = "CREATE TABLE IF NOT EXISTS host_senders_applied (
    id INTEGER PRIMARY KEY CHECK (id = 1), genesis TEXT NOT NULL, seq INTEGER NOT NULL)";

/// [`super::classify`] of a `host:` principal (see there).
pub fn classify_host(principal: &str, list: &Membership) -> SenderClass {
    if !is_delegated_sender(principal) {
        return SenderClass::Refused;
    }
    let Some(host_id) = parse_host_principal(principal) else {
        return SenderClass::Refused;
    };
    match host_standing(list, host_id, None) {
        Ok(epoch) => SenderClass::Delegated(DelegatedSender::Host {
            host_id: host_id.to_owned(),
            epoch,
        }),
        Err(_) => SenderClass::Refused,
    }
}

/// Whether host `sender` may send messages and tasks to `this_host` on the
/// device list `list` (designs/projects.md §6), in the start check's order:
///
/// 1. **Its standing**: a current host, else `Removed`; for a task, its
///    membership epoch the one admission recorded (`admitted`), else
///    `Removed` (a task admitted before a removal never starts after a
///    re-add). Each is `cancelled`, `sender revoked`. A new key (a newer
///    `add_host`) changes neither.
/// 2. **The project**: both hosts in one live project whose `messaging` is
///    `true`, else `Narrowed` (`failed`, `sender's authorization narrowed`
///    for a task). No host sends to itself.
///
/// Its membership epoch now. At admission any refusal is the admission's
/// own (`forbidden`); a task's takes the event's state.
pub fn host_sender_permits(
    list: &impl Grants,
    this_host: &str,
    sender: &str,
    admitted: Option<u64>,
) -> Result<u64, Event> {
    let epoch = host_standing(list, sender, admitted)?;
    if list.may_message(sender, this_host) {
        Ok(epoch)
    } else {
        Err(Event::Narrowed)
    }
}

/// What the host-sender checks read of a device list: the committed list
/// ([`Membership`]) or the list as of one of its entries ([`ListAsOf`]: a
/// project entry is judged per entry).
pub trait Grants {
    fn host(&self, host_id: &str) -> Option<&HostRecord>;
    fn host_membership_epoch(&self, host_id: &str) -> Option<u64>;
    fn may_message(&self, a: &str, b: &str) -> bool;
}

macro_rules! grants_of {
    ($list:ty) => {
        impl Grants for $list {
            fn host(&self, host_id: &str) -> Option<&HostRecord> {
                <$list>::host(self, host_id)
            }
            fn host_membership_epoch(&self, host_id: &str) -> Option<u64> {
                <$list>::host_membership_epoch(self, host_id)
            }
            fn may_message(&self, a: &str, b: &str) -> bool {
                <$list>::may_message(self, a, b)
            }
        }
    };
}
grants_of!(Membership);
grants_of!(ListAsOf);

/// The committed list as the start view shares it.
impl<L: Grants> Grants for std::sync::Arc<L> {
    fn host(&self, host_id: &str) -> Option<&HostRecord> {
        L::host(self, host_id)
    }
    fn host_membership_epoch(&self, host_id: &str) -> Option<u64> {
        L::host_membership_epoch(self, host_id)
    }
    fn may_message(&self, a: &str, b: &str) -> bool {
        L::may_message(self, a, b)
    }
}

/// `host_id`'s membership epoch on `list` while it is a current host (step
/// 1 of [`host_sender_permits`]), checked against `admitted` (a task's
/// recorded epoch) when given.
pub fn host_standing(
    list: &impl Grants,
    host_id: &str,
    admitted: Option<u64>,
) -> Result<u64, Event> {
    if list.host(host_id).is_none() {
        return Err(Event::Removed);
    }
    let epoch = list.host_membership_epoch(host_id).ok_or(Event::Removed)?;
    if admitted.is_some_and(|e| e != epoch) {
        return Err(Event::Removed);
    }
    Ok(epoch)
}

/// Host-work's applied device-list `seq` in `db` for the list whose genesis
/// is `genesis`: the last entry whose effects on host senders' tasks are
/// durable; 0 when none was written (the table not made yet). A row of
/// another list is damage (a store is one identity's, its list's): an
/// error, never a count restarted.
pub fn applied_seq(db: &Connection, genesis: &Hash32) -> Result<u64> {
    let made: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='host_senders_applied')",
        [],
        |r| r.get(0),
    )?;
    if !made {
        return Ok(0);
    }
    let row: Option<(String, u64)> = db
        .query_row(
            "SELECT genesis, seq FROM host_senders_applied WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(0),
        Some((stored, seq)) if stored == genesis.to_hex() => Ok(seq),
        Some(_) => bail!("host senders' applied device-list seq names another device list"),
    }
}

/// Writes `seq` as host-work's applied device-list `seq` for the list of
/// `genesis`, in `tx` (the effects' own transaction).
pub fn set_applied_seq(tx: &Transaction, genesis: &Hash32, seq: u64) -> Result<()> {
    tx.execute_batch(APPLIED_TABLE)?;
    tx.execute(
        "INSERT INTO host_senders_applied(id, genesis, seq) VALUES(1, ?1, ?2)
        ON CONFLICT(id) DO UPDATE SET genesis=excluded.genesis, seq=excluded.seq",
        params![genesis.to_hex(), seq],
    )?;
    Ok(())
}

/// A device-list entry's stop of a host sender's task whose attempt was
/// live when the entry reached it (`WorkRecord::list_stop`): the entry's
/// `seq` and the event, written in [`list_effects`]' transaction, the first
/// stopping entry's only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListStop {
    pub seq: u64,
    pub event: Event,
}

/// The effects on host senders' tasks of `list`'s entries after `after`
/// (host-work's applied `seq`) up to its head, in `tx`, entry by entry
/// (designs/projects.md §6); what must wait for the commit is returned. The
/// caller writes the new applied `seq` in the same transaction.
///
/// - **`remove_host`** of a sender at `seq`: its tasks admitted before it
///   (their epoch below `seq`) stop (`Removed`: unstarted ones `cancelled`,
///   `sender revoked`; a live attempt's withdrawal asked, the task settling
///   from it), and each of them whose turn may run gets an interrupt intent
///   (`effects::interrupt`, the entry's `seq` in decimal naming it). This
///   host's own removal is the device list's (every principal fenced, a new
///   identity's store).
/// - **`project_set`, `project_remove`** at `seq`, per entry: each host
///   sender's task that waits or runs, admitted on a list before `seq`
///   (`Admission::device_list_seq` below it), is judged on the list as of
///   `seq` ([`Membership::prefixes`], [`host_sender_permits`]): one whose
///   sender may no longer send to this host (it or this host left the
///   project, the project was removed, `messaging` was turned off) stops
///   with the event (`Narrowed`: `failed`, `sender's authorization
///   narrowed`), its running turn interrupted the same way, and stays
///   stopped whatever a later entry restores: a live attempt's task gets
///   the stop on its record first ([`ListStop`]), for removals too. Tasks
///   awaiting their result or of unknown outcome are kept.
/// - **`add_host`**: nothing (a new key changes nothing here).
///
/// Entries go in `seq` order, so a task two entries reach takes the first
/// one's outcome: an unstarted task is settled by it in `tx`, and of the
/// withdrawals asked for one live attempt only the first is kept.
///
/// Idempotent, keyed by the entry's `seq`: a task already in the state
/// the entry gives is left, an intent already written isn't written again,
/// so entries applied again (a replay) add nothing, and revive nothing.
pub fn list_effects(
    store: &Store,
    tx: &Transaction,
    list: &Membership,
    this_host: &str,
    after: u64,
) -> Result<Vec<Followup>> {
    let mut out = Vec::new();
    // The list as of each project entry (`ListAsOf`), read forward once
    // from the first one; host senders' tasks a project entry may stop,
    // read at the first one.
    let mut prefixes = None;
    let mut reachable: Option<Vec<WorkRecord>> = None;
    for seq in after.saturating_add(1)..=list.head().seq {
        let Some(entry) = list.entry(seq) else {
            continue;
        };
        match &entry.action {
            Action::RemoveHost { host_id } if host_id != this_host => {
                let principal = host_principal(host_id);
                let mut tasks = admitted_before(store, &principal, seq)?;
                stop(store, tx, &mut tasks, Event::Removed, seq, &mut out)?;
                effects::interrupt(store, tx, &principal, &tasks, &seq.to_string(), &mut out)?;
            }
            Action::ProjectSet { .. } | Action::ProjectRemove { .. } => {
                let walk = prefixes.get_or_insert_with(|| list.prefixes());
                let Some(then) = walk.as_of(seq) else {
                    bail!("the device list has no position {seq}");
                };
                let tasks = match &mut reachable {
                    Some(tasks) => tasks,
                    None => reachable.insert(host_senders_tasks(store)?),
                };
                narrowed(store, tx, tasks, then, seq, this_host, &mut out)?;
            }
            _ => {}
        }
    }
    first_withdrawals(&mut out);
    Ok(out)
}

/// Of the withdrawals `out` asks for one attempt, the first: a task's
/// first stop, in `seq` order, is its outcome.
fn first_withdrawals(out: &mut Vec<Followup>) {
    let mut asked = BTreeSet::new();
    out.retain(|followup| match followup {
        Followup::Withdraw { attempt_id, .. } => asked.insert(attempt_id.clone()),
        _ => true,
    });
}

/// `principal`'s (a host sender's) tasks that wait or run, each with its
/// live attempt, admitted in a membership epoch before `seq`.
fn admitted_before(store: &Store, principal: &str, seq: u64) -> Result<Vec<effects::Task>> {
    let mut tasks = effects::tasks_of(store, principal)?;
    tasks.retain(|(r, _)| {
        r.delegated
            .as_ref()
            .and_then(|a| a.host_admitted())
            .is_some_and(|(_, epoch)| epoch < seq)
    });
    Ok(tasks)
}

/// Host senders' tasks that wait or run (`queued`, `blocked`,
/// `submitting`, `submitted`): what a project entry may stop. One read of
/// the active tasks a catch-up.
fn host_senders_tasks(store: &Store) -> Result<Vec<WorkRecord>> {
    let mut tasks = store.active_tasks()?;
    tasks.retain(|r| {
        r.delegated
            .as_ref()
            .and_then(|a| a.host_admitted())
            .is_some()
    });
    Ok(tasks)
}

/// The effect of the project entry at `seq`, `then` the list as of it, on
/// `tasks` (those no entry of this catch-up reached yet): every one
/// admitted on a list before `seq` whose sender `then` no longer lets send
/// to this host is reached, and leaves `tasks`. As `tx` has it now (an
/// entry before this one, a removal, may have settled it), it stops with
/// the event [`host_sender_permits`] gives (a narrowing) if it still waits
/// or its attempt is live, and its turn, if one may run, gets an interrupt
/// intent. A task admitted at `seq` or after was judged on a list that had
/// the entry.
fn narrowed(
    store: &Store,
    tx: &Transaction,
    tasks: &mut Vec<WorkRecord>,
    then: &ListAsOf,
    seq: u64,
    this_host: &str,
    out: &mut Vec<Followup>,
) -> Result<()> {
    let mut reached = Vec::new();
    tasks.retain(|r| {
        let event = r.delegated.as_ref().and_then(|admission| {
            let (host_id, epoch) = admission.host_admitted()?;
            if admission.device_list_seq >= seq {
                return None;
            }
            host_sender_permits(then, this_host, host_id, Some(epoch)).err()
        });
        match event {
            Some(event) => {
                reached.push((r.task.task_id.clone(), event));
                false
            }
            None => true,
        }
    });
    for (task_id, event) in reached {
        let Some(r) = store.work(&task_id)? else {
            continue;
        };
        let live = store.live_attempt(&task_id)?;
        let principal = r.principal.clone();
        let mut one = [(r, live)];
        stop(store, tx, &mut one, event, seq, out)?;
        effects::interrupt(store, tx, &principal, &one, &seq.to_string(), out)?;
    }
    Ok(())
}

/// `tasks` stop for the entry at `seq` with `event` (`effects::stop`: an
/// unstarted task takes the event's state in `tx`; a live attempt's
/// withdrawal is asked). A task whose attempt is live gets the stop on its
/// record first, in `tx` (`WorkRecord::list_stop`), so it
/// outlives what the withdrawal may not (a crash after the commit, a
/// receipt-database fault, a halted journal); the first entry's stop is
/// kept, and its withdrawal settles the task with that one's event.
fn stop(
    store: &Store,
    tx: &Transaction,
    tasks: &mut [effects::Task],
    event: Event,
    seq: u64,
    out: &mut Vec<Followup>,
) -> Result<()> {
    for task in tasks.iter_mut() {
        let then = match (&task.1, task.0.list_stop) {
            (None, _) => event,
            (Some(_), Some(first)) => first.event,
            (Some(_), None) => {
                task.0.list_stop = Some(ListStop { seq, event });
                store.save_work(&task.0)?;
                event
            }
        };
        effects::stop(store, tx, std::slice::from_mut(task), then, out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
    use atem_client::membership::entry::Action;

    /// This host.
    const HOST: &str = "host-a";

    /// The list: the Mac, this host and hosts B, C and D; projects `build`
    /// (A and B, messaging on) and `notes` (A and C, messaging off). D
    /// shares none.
    fn list() -> TestLog {
        let mut log = TestLog::genesis("acct-h", &secret("hs astation"));
        log.add_host(HOST, 1, &secret("hs host a"));
        for id in ["host-b", "host-c", "host-d"] {
            log.add_host(id, 1, &secret(id));
        }
        log.set_project("build", &[HOST, "host-b"], true);
        log.set_project("notes", &[HOST, "host-c"], false);
        log
    }

    fn permits(log: &TestLog, sender: &str) -> Result<u64, Event> {
        host_sender_permits(&log.log, HOST, sender, None)
    }

    fn add_seq(log: &TestLog, host_id: &str) -> u64 {
        log.log.host_membership_epoch(host_id).unwrap()
    }

    /// designs/projects.md §6: two current hosts in one live project whose
    /// `messaging` is `true`, and nothing else.
    #[test]
    fn two_hosts_in_one_messaging_project() {
        let mut log = list();
        assert_eq!(permits(&log, "host-b"), Ok(add_seq(&log, "host-b")));
        // `notes` has messaging off; D shares no project; Z is no host.
        assert_eq!(permits(&log, "host-c"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-d"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-z"), Err(Event::Removed));
        // A project of B and C only: this host isn't in it.
        log.set_project("other", &["host-b", "host-c"], true);
        assert_eq!(permits(&log, "host-c"), Err(Event::Narrowed));
        // No host sends to itself.
        assert_eq!(permits(&log, HOST), Err(Event::Narrowed));
        // Messaging turned on lets C send; turned off again, not.
        log.set_project("notes", &[HOST, "host-c"], true);
        assert!(permits(&log, "host-c").is_ok());
        log.set_project("notes", &[HOST, "host-c"], false);
        assert_eq!(permits(&log, "host-c"), Err(Event::Narrowed));
    }

    /// A task also needs the membership epoch its admission recorded:
    /// after a removal and a re-add it is `Removed`; a re-verification (a
    /// newer `add_host`, no removal) changes nothing. Leaving the project,
    /// its removal and `messaging` off are `Narrowed`.
    #[test]
    fn standing_and_what_admission_recorded() {
        let mut log = list();
        let b = add_seq(&log, "host-b");
        let task =
            |log: &TestLog, epoch| host_sender_permits(&log.log, HOST, "host-b", Some(epoch));
        assert_eq!(task(&log, b), Ok(b));
        // Re-verification: nothing changes.
        log.add_host("host-b", 2, &secret("host-b 2"));
        assert_eq!(task(&log, b), Ok(b));
        // Messaging off, then on again.
        log.set_project("build", &[HOST, "host-b"], false);
        assert_eq!(task(&log, b), Err(Event::Narrowed));
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(task(&log, b), Ok(b));
        // B leaves the project; this host leaves it.
        log.set_project("build", &[HOST, "host-d"], true);
        assert_eq!(task(&log, b), Err(Event::Narrowed));
        log.set_project("build", &["host-b", "host-d"], true);
        assert_eq!(task(&log, b), Err(Event::Narrowed));
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(task(&log, b), Ok(b));
        // Removed, then added again: an earlier task stays out; a new one
        // needs a `project_set` listing the host again.
        log.append(
            MAC,
            Action::RemoveHost {
                host_id: "host-b".into(),
            },
        );
        assert_eq!(task(&log, b), Err(Event::Removed));
        log.add_host("host-b", 3, &secret("host-b 3"));
        let re_added = log.log.head().seq;
        assert_eq!(task(&log, b), Err(Event::Removed));
        assert_eq!(
            permits(&log, "host-b"),
            Err(Event::Narrowed),
            "no project lists it since its removal"
        );
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(permits(&log, "host-b"), Ok(re_added));
        // The project removed: narrowed.
        log.remove_project("build");
        assert_eq!(task(&log, re_added), Err(Event::Narrowed));
    }

    /// Every host id the device list allows (1 to 128 characters) is one a
    /// receipt's `sender` can name too (`is_opaque_id`, the same bound):
    /// the longest classifies; a host the list doesn't hold is refused.
    #[test]
    fn the_longest_host_id_classifies() {
        let mut log = list();
        let longest = "h".repeat(128);
        log.add_host(&longest, 1, &secret("hs longest"));
        let epoch = add_seq(&log, &longest);
        assert_eq!(
            classify_host(&host_principal(&longest), &log.log),
            SenderClass::Delegated(DelegatedSender::Host {
                host_id: longest.clone(),
                epoch,
            })
        );
        assert_eq!(
            classify_host(&host_principal("host-z"), &log.log),
            SenderClass::Refused
        );
    }
}
