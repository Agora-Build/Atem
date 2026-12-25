//! Host senders on the receiving host (designs/projects.md §6; host-work-v1
//! §11.5, §11.6): another Atem host of the account, `host:<host_id>`, sending
//! work through the Station mailbox; and what the device list's entries do to
//! the tasks they end, those of browser grants included.
//!
//! - **Who it is** ([`host_standing`]): a current host of the device list
//!   (an `add_host`, no `remove_host` since), with the membership epoch it
//!   has now, which its tasks record at admission. Otherwise refused.
//! - **What it may do** ([`host_sender_permits`], designs/projects.md §6):
//!   it may send to this host while the project it sends under is live, has
//!   `messaging` on and holds both. Nothing else is read: no setting of this
//!   host (pairing is the host's consent). A task also needs the membership epoch its admission
//!   recorded. Mailbox admission asks it, and the start check again before
//!   every attempt.
//! - **What the device list's entries do to tasks** ([`list_effects`];
//!   designs/messages-and-tasks.md §10): an entry after which the sender may
//!   no longer send to this host stops its unstarted tasks admitted before
//!   the entry and interrupts its running ones (an interrupt intent each).
//!   For a host sender: its `remove_host`, and a `project_set` or
//!   `project_remove` after which it or this host left the project, the
//!   project is gone or its `messaging` is off; for a task this host sent to
//!   an address on itself, the same project entries. For a browser grant: its
//!   issuer's `remove`, or a `set_roles` without `control`. Each entry is
//!   judged on the list as of that entry, so a later one revives nothing.
//!   They are written in one transaction with host-work's own applied
//!   device-list `seq` ([`applied_seq`], in `host-work.sqlite`), so a crash
//!   between an entry's commit and its effects loses none: the next pass,
//!   and the start before its recovery, replay every entry after it, keyed
//!   by the entry's `seq`.
use super::DelegatedSender;
use super::effects::{self, Followup};
use super::start::Event;
use crate::runtime::host_work::{Store, WorkRecord};
use anyhow::{Result, bail};
use atem_client::encoding::Hash32;
use atem_client::membership::entry::{Action, Role, RolesChange};
use atem_client::membership::projects::Project;
use atem_client::membership::{HostRecord, ListAsOf, Membership};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// Host-work's applied device-list `seq` ("Crash safety"): one row, naming
/// the list it counts in.
pub(crate) const TABLES: &str = "CREATE TABLE IF NOT EXISTS host_senders_applied (
    id INTEGER PRIMARY KEY CHECK (id = 1), genesis TEXT NOT NULL, seq INTEGER NOT NULL);";

/// Whether host `sender` may send to `this_host` under `project` on the
/// device list `list` (designs/projects.md §6), in the start check's order:
///
/// 1. **Its standing**: a current host, else `Removed`; for a task, its
///    membership epoch the one admission recorded (`admitted`), else
///    `Removed` (a task admitted before a removal never starts after a
///    re-add). Each is `cancelled`, `sender revoked`. A new key (a newer
///    `add_host`) changes neither.
/// 2. **The project** ([`messages`]), else `Narrowed` (`failed`, `sender's
///    authorization narrowed` for a task).
///
/// Its membership epoch now. At admission any refusal is the admission's
/// own (`forbidden`); a task's takes the event's state.
pub fn host_sender_permits(
    list: &impl Grants,
    this_host: &str,
    sender: &str,
    project: &str,
    admitted: Option<u64>,
) -> Result<u64, Event> {
    let epoch = host_standing(list, sender, admitted)?;
    if messages(list, project, sender, this_host) {
        Ok(epoch)
    } else {
        Err(Event::Narrowed)
    }
}

/// Whether hosts `a` and `b` may send to each other under the project
/// `project`: it is live, its `messaging` is `true` and it holds both.
pub fn messages(list: &impl Grants, project: &str, a: &str, b: &str) -> bool {
    list.project(project)
        .is_some_and(|p| p.messaging && [a, b].iter().all(|host| p.hosts.iter().any(|h| h == host)))
}

/// What the host-sender checks read of a device list: the committed list
/// ([`Membership`]) or the list as of one of its entries ([`ListAsOf`]: a
/// project entry is judged per entry).
pub trait Grants {
    fn host(&self, host_id: &str) -> Option<&HostRecord>;
    fn host_membership_epoch(&self, host_id: &str) -> Option<u64>;
    fn project(&self, project_id: &str) -> Option<&Project>;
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
            fn project(&self, project_id: &str) -> Option<&Project> {
                <$list>::project(self, project_id)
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
    fn project(&self, project_id: &str) -> Option<&Project> {
        L::project(self, project_id)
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

/// Host-work's applied device-list `seq` in `db` for the list whose genesis is
/// `genesis`: the last entry whose effects on tasks are durable; 0 when none
/// was written. A row of another list is damage (a
/// store is one identity's, its list's): an error, never a count restarted.
pub fn applied_seq(db: &Connection, genesis: &Hash32) -> Result<u64> {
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
    tx.execute(
        "INSERT INTO host_senders_applied(id, genesis, seq) VALUES(1, ?1, ?2)
        ON CONFLICT(id) DO UPDATE SET genesis=excluded.genesis, seq=excluded.seq",
        params![genesis.to_hex(), seq],
    )?;
    Ok(())
}

/// A device-list entry's stop of a task whose attempt was live when the entry
/// reached it (`WorkRecord::list_stop`): the entry's `seq` and the event,
/// written in [`list_effects`]' transaction, the first stopping entry's only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListStop {
    pub seq: u64,
    pub event: Event,
}

/// The effects on tasks of `list`'s entries after `after` (host-work's
/// applied `seq`) up to its head, in `tx`, entry by entry; what must wait
/// for the commit is returned. The caller writes the new applied `seq` in
/// the same transaction.
///
/// Each entry is judged by [`ended`], on the list as of that entry, so a
/// task it stops stays stopped whatever a later entry restores. A task it
/// reaches that waits (`queued`, `blocked`) takes the event's state; a live
/// attempt's withdrawal is asked, the task settling from it (its record
/// gets the stop first, [`ListStop`]); a turn that may run gets an interrupt
/// intent (`effects::interrupt`, the entry's `seq` in decimal naming it).
/// Tasks awaiting their result or of unknown outcome are kept.
///
/// Entries go in `seq` order, so a task two entries reach takes the first
/// one's outcome.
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
    // from the first one; the tasks an entry may stop, read once, at the
    // first entry that may stop one.
    let mut prefixes = None;
    let mut waiting: Option<Vec<WorkRecord>> = None;
    for seq in after.saturating_add(1)..=list.head().seq {
        let Some(entry) = list.entry(seq) else {
            continue;
        };
        let then = match &entry.action {
            Action::RemoveHost { host_id } if host_id != this_host => None,
            Action::Remove { .. } | Action::SetRoles { .. } => None,
            Action::ProjectSet { .. } | Action::ProjectRemove { .. } => {
                let walk = prefixes.get_or_insert_with(|| list.prefixes());
                let Some(then) = walk.as_of(seq) else {
                    bail!("the device list has no position {seq}");
                };
                Some(then)
            }
            _ => continue,
        };
        let tasks = match &mut waiting {
            Some(tasks) => tasks,
            None => waiting.insert(store.active_tasks()?),
        };
        let mut reached = Vec::new();
        tasks.retain(|r| match ended(r, &entry.action, seq, then, this_host) {
            Some(event) => {
                reached.push((r.task.task_id.clone(), event));
                false
            }
            None => true,
        });
        for (task_id, event) in reached {
            let Some(r) = store.work(&task_id)? else {
                continue;
            };
            let live = store.live_attempt(&task_id)?;
            let principal = r.principal.clone();
            let mut one = [(r, live)];
            stop(store, tx, &mut one, event, seq, &mut out)?;
            effects::interrupt(store, tx, &principal, &one, &seq.to_string(), &mut out)?;
        }
    }
    Ok(out)
}

/// Why the device-list entry `action` at `seq` ends the task `r`, if it does (designs/messages-and-tasks.md §10): after it, the
/// task's sender may not send to this host any more. `then`: the list as of
/// a project entry. A task admitted at `seq` or after was judged on a list
/// that had the entry.
///
/// - A host sender: its `remove_host` (`Removed`: the task's epoch is below
///   `seq`), or a project entry after which it may not send to this host
///   under the task's project ([`host_sender_permits`], `Narrowed`). A newer `add_host` (a new key)
///   changes nothing. This host's own removal is the device list's (every
///   principal fenced, a new identity's store).
/// - `local`'s, sent to an address: a project entry after which that project
///   has no messaging here ([`messages`], `Narrowed`), as its start check
///   asks.
/// - A browser grant: its issuer's `remove`, or its `set_roles` without
///   `control` (`Removed`).
/// - A member's own task: nothing here. The start check stops it on the
///   head, unstarted, and its running turn goes on (design I.3.3).
fn ended(
    r: &WorkRecord,
    action: &Action,
    seq: u64,
    then: Option<&ListAsOf>,
    this_host: &str,
) -> Option<Event> {
    let adm = &r.delegated;
    match (&adm.sender, action) {
        (DelegatedSender::Host { host_id, epoch }, Action::RemoveHost { host_id: removed }) => {
            (host_id == removed && *epoch < seq).then_some(Event::Removed)
        }
        (DelegatedSender::Host { host_id, epoch }, _) if adm.device_list_seq < seq => {
            let project = r.target_project().unwrap_or_default();
            host_sender_permits(then?, this_host, host_id, project, Some(*epoch)).err()
        }
        (DelegatedSender::Local, _) if adm.device_list_seq < seq => {
            let project = r.target_project()?;
            (!messages(then?, project, this_host, this_host)).then_some(Event::Narrowed)
        }
        (DelegatedSender::Browser { issuer, .. }, Action::Remove { device_id }) => {
            (issuer == device_id && adm.device_list_seq < seq).then_some(Event::Removed)
        }
        (DelegatedSender::Browser { issuer, .. }, Action::SetRoles { device_id, change }) => {
            let control =
                matches!(change, RolesChange::Native(roles) if roles.contains(&Role::Control));
            (issuer == device_id && !control && adm.device_list_seq < seq).then_some(Event::Removed)
        }
        _ => None,
    }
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
    use crate::runtime::delegated::Admission;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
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

    fn permits(log: &TestLog, sender: &str, project: &str) -> Result<u64, Event> {
        host_sender_permits(&log.log, HOST, sender, &project_id(project), None)
    }

    fn add_seq(log: &TestLog, host_id: &str) -> u64 {
        log.log.host_membership_epoch(host_id).unwrap()
    }

    /// designs/projects.md §6: two current hosts in the live project it is
    /// sent under, whose `messaging` is `true`, and nothing else: another
    /// project they share doesn't count.
    #[test]
    fn two_hosts_in_the_messaging_project_it_is_sent_under() {
        let mut log = list();
        let (b, c) = (add_seq(&log, "host-b"), add_seq(&log, "host-c"));
        assert_eq!(permits(&log, "host-b", "build"), Ok(b));
        // `notes` has messaging off and doesn't hold B; `build` holds
        // neither C nor D; no such project; Z is no host.
        assert_eq!(permits(&log, "host-c", "notes"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-b", "notes"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-c", "build"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-d", "build"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-b", "nowhere"), Err(Event::Narrowed));
        assert_eq!(permits(&log, "host-z", "build"), Err(Event::Removed));
        // A project of B and C only: this host isn't in it.
        log.set_project("other", &["host-b", "host-c"], true);
        assert_eq!(permits(&log, "host-c", "other"), Err(Event::Narrowed));
        // Messaging turned on lets C send under it; turned off again, not.
        log.set_project("notes", &[HOST, "host-c"], true);
        assert_eq!(permits(&log, "host-c", "notes"), Ok(c));
        assert_eq!(permits(&log, "host-c", "build"), Err(Event::Narrowed));
        log.set_project("notes", &[HOST, "host-c"], false);
        assert_eq!(permits(&log, "host-c", "notes"), Err(Event::Narrowed));
    }

    /// A task also needs the membership epoch its admission recorded:
    /// after a removal and a re-add it is `Removed`; a re-verification (a
    /// newer `add_host`, no removal) changes nothing. Leaving the project,
    /// its removal and `messaging` off are `Narrowed`.
    #[test]
    fn standing_and_what_admission_recorded() {
        let mut log = list();
        let b = add_seq(&log, "host-b");
        let task = |log: &TestLog, epoch| {
            host_sender_permits(&log.log, HOST, "host-b", &project_id("build"), Some(epoch))
        };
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
            permits(&log, "host-b", "build"),
            Err(Event::Narrowed),
            "no project lists it since its removal"
        );
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(permits(&log, "host-b", "build"), Ok(re_added));
        // The project removed: narrowed.
        log.remove_project("build");
        assert_eq!(task(&log, re_added), Err(Event::Narrowed));
    }

    /// Every host id the device list allows (1 to 128 characters) is one a
    /// receipt's `sender` can name too (`is_opaque_id`, the same bound): the
    /// longest gets an admission record; a host the list doesn't hold none.
    #[test]
    fn the_longest_host_id_is_admitted() {
        use atem_client::session::wire::is_delegated_sender;
        let mut log = list();
        let longest = "h".repeat(128);
        log.add_host(&longest, 1, &secret("hs longest"));
        let epoch = host_standing(&log.log, &longest, None).unwrap();
        assert_eq!(epoch, add_seq(&log, &longest));
        let a = Admission::for_host(&log.log, &longest, epoch).unwrap();
        assert!(is_delegated_sender(&a.principal));
        assert_eq!(a.host_admitted(), Some((longest.as_str(), epoch)));
        assert_eq!(host_standing(&log.log, "host-z", None), Err(Event::Removed));
        assert_eq!(Admission::for_host(&log.log, "host-z", epoch), None);
    }
}
