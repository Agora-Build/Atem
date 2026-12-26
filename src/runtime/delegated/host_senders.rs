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
//!   no longer send to this host ends every unfinished task of it admitted
//!   before the entry, its running turns interrupted ([`Store::stop_task`]).
//!   For a host sender: its `remove_host`, and a `project_set` or
//!   `project_remove` after which it or this host left the project, the
//!   project is gone or its `messaging` is off; for a task this host sent to
//!   an address on itself, the same project entries. For a member device and
//!   a service: its `remove`, or a `set_roles` that leaves it without what
//!   the task needs; for a service also a project entry after which its scope
//!   doesn't cover the task's session. For a browser grant: its issuer's
//!   `remove`, or a `set_roles` without `control`. A host sender's project
//!   entry is judged on the list as of that entry, so a later one revives
//!   nothing. They are written in one
//!   transaction with host-work's own applied device-list `seq`
//!   ([`applied_seq`], in `host-work.sqlite`), so a crash between an entry's
//!   commit and its effects loses none: the next pass, and the start before
//!   its recovery, replay every entry after it.
use super::DelegatedSender;
use super::effects::Followup;
use super::start::{Event, StartTask, covers};
use crate::runtime::host_work::{Store, WorkRecord};
use crate::runtime::session_project::Projects;
use anyhow::{Result, bail};
use atem_client::channel::Principal;
use atem_client::encoding::Hash32;
use atem_client::membership::entry::{Action, MemberKind, Role, RolesChange};
use atem_client::membership::projects::Project;
use atem_client::membership::{HostRecord, ListAsOf, Member, Membership};
use atem_client::principal::Authority;
use atem_client::session::items::Reason;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// Host-work's applied device-list `seq` ("Crash safety"): one row, naming
/// the list it counts in.
pub(crate) const TABLES: &str = "CREATE TABLE IF NOT EXISTS host_senders_applied (
    id INTEGER PRIMARY KEY CHECK (id = 1), genesis TEXT NOT NULL, seq INTEGER NOT NULL);";

/// Whether host `sender` may send to `this_host` under `project` on the
/// device list `list` (designs/projects.md §6), in the start check's order:
///
/// 1. **Its standing**: a current host and, for a task, its membership epoch
///    the one admission recorded (`admitted`): else `sender removed` (a task
///    admitted before a removal never starts after a re-add). A new key (a
///    newer `add_host`) changes neither.
/// 2. **The project** ([`Reason::of_project`]): else its reason.
///
/// Its membership epoch now.
pub fn host_sender_permits(
    list: &impl Grants,
    this_host: &str,
    sender: &str,
    project: &str,
    admitted: Option<u64>,
) -> Result<u64, Reason> {
    let epoch = host_standing(list, sender, admitted).ok_or(Reason::SenderRemoved)?;
    match Reason::of_project(list.project(project), sender, this_host) {
        Some(reason) => Err(reason),
        None => Ok(epoch),
    }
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
/// 1 of [`host_sender_permits`]) at `admitted` (a task's recorded epoch),
/// when given.
pub fn host_standing(list: &impl Grants, host_id: &str, admitted: Option<u64>) -> Option<u64> {
    list.host(host_id)?;
    list.host_membership_epoch(host_id)
        .filter(|epoch| admitted.is_none_or(|e| e == *epoch))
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

/// The effects on tasks of the entries of `list` after `after` (host-work's
/// applied `seq`) up to its head, in `tx`, entry by entry: every unfinished
/// task an entry ends ([`ended`]) is stopped for its reason
/// ([`Store::stop_task`]); what must wait for the commit is returned. The
/// caller writes the new applied `seq` in the same transaction.
///
/// Entries go in `seq` order and a stopped task keeps its first reason, so a
/// task two entries reach takes the first one's, and entries applied again
/// (a replay) add nothing and revive nothing.
pub fn list_effects(
    store: &Store,
    tx: &Transaction,
    list: &Membership,
    projects: &Projects<'_>,
    after: u64,
) -> Result<Vec<Followup>> {
    let mut out = Vec::new();
    // The list as of each project entry (`ListAsOf`), read forward once
    // from the first one; the tasks an entry may end, read once, at the
    // first entry that may end one.
    let mut prefixes = None;
    let mut unfinished: Option<Vec<WorkRecord>> = None;
    for seq in after.saturating_add(1)..=list.head().seq {
        let Some(entry) = list.entry(seq) else {
            continue;
        };
        let then = match &entry.action {
            Action::RemoveHost { host_id } if host_id != projects.host_id => None,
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
        let tasks = match &mut unfinished {
            Some(tasks) => tasks,
            None => unfinished.insert(store.unfinished(None)?),
        };
        let mut left = Vec::with_capacity(tasks.len());
        for mut r in std::mem::take(tasks) {
            let reason = match r.delegated.device_list_seq < seq {
                true => ended(&r, &entry.action, list, then, projects),
                false => None,
            };
            match reason {
                Some(reason) => out.extend(store.stop_task(tx, &mut r, reason)?),
                None => left.push(r),
            }
        }
        *tasks = left;
    }
    Ok(out)
}

/// Why the device-list entry `action` ends the task `r`, admitted before it,
/// if it does (designs/messages-and-tasks.md §10): after it, the task's
/// sender may not send to this host any more. `then`: the list as of a
/// project entry.
///
/// - A host sender: its `remove_host`, or a project entry after which it may
///   not send to this host under the task's project
///   ([`host_sender_permits`]). A newer `add_host` (a new key) changes
///   nothing. This host's own removal is the device list's (every principal
///   fenced, a new identity's store).
/// - `local`'s, sent to an address: a project entry after which that project
///   has no messaging here, as its start check asks.
/// - A member device's or a service's: its `remove`, or a `set_roles` after
///   which it doesn't hold what the task needs ([`covers`], as the start
///   check asks, of the member as the entry leaves it). A service's too: a
///   project entry, after which its scope doesn't cover the task (while a
///   repos document it depends on is still to be read, none).
/// - A browser grant: its issuer's `remove`, or its `set_roles` without
///   `control`.
fn ended(
    r: &WorkRecord,
    action: &Action,
    list: &Membership,
    then: Option<&ListAsOf>,
    projects: &Projects<'_>,
) -> Option<Reason> {
    let this_host = projects.host_id;
    let adm = &r.delegated;
    let member = match &adm.sender {
        DelegatedSender::Host { host_id, epoch } => {
            return match action {
                Action::RemoveHost { host_id: removed } => {
                    (host_id == removed).then_some(Reason::SenderRemoved)
                }
                _ => {
                    let project = r.target_project().unwrap_or_default();
                    host_sender_permits(then?, this_host, host_id, project, Some(*epoch)).err()
                }
            };
        }
        DelegatedSender::Local => {
            let project = then?.project(r.target_project()?);
            return Reason::of_project(project, this_host, this_host);
        }
        DelegatedSender::Native { device_id } | DelegatedSender::Service { device_id } => device_id,
        DelegatedSender::Browser { issuer, .. } => issuer,
    };
    // Whether the service `now` covers it, whatever its expiry (time 0), as
    // the start check judges.
    let service_covers = |now: &Member| {
        let principal = Principal::Service {
            device_id: member.clone(),
        };
        Authority::of_member(&principal, now, this_host, 0).is_ok_and(|authority| {
            covers(projects, &authority, &StartTask::of(r)) != Err(Event::Narrowed)
        })
    };
    let holds = match action {
        Action::ProjectSet { .. } | Action::ProjectRemove { .. }
            if matches!(adm.sender, DelegatedSender::Service { .. }) =>
        {
            service_covers(&list.member(member)?.member)
        }
        Action::Remove { device_id } if device_id == member => false,
        Action::SetRoles { device_id, change } if device_id == member => match change {
            RolesChange::Native(roles) => roles.contains(&Role::Control),
            RolesChange::Service { scope, expires_at } => {
                let mut now = list.member(member)?.member.clone();
                now.kind = MemberKind::Service {
                    scope: scope.clone(),
                    expires_at: *expires_at,
                };
                service_covers(&now)
            }
        },
        _ => true,
    };
    (!holds).then_some(Reason::SenderRemoved)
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

    fn permits(log: &TestLog, sender: &str, project: &str) -> Result<u64, Reason> {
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
        assert_eq!(permits(&log, "host-c", "notes"), Err(Reason::MessagingOff));
        assert_eq!(permits(&log, "host-b", "notes"), Err(Reason::MessagingOff));
        assert_eq!(
            permits(&log, "host-c", "build"),
            Err(Reason::SenderLeftTheProject)
        );
        assert_eq!(
            permits(&log, "host-d", "build"),
            Err(Reason::SenderLeftTheProject)
        );
        assert_eq!(
            permits(&log, "host-b", "nowhere"),
            Err(Reason::MessagingOff)
        );
        assert_eq!(permits(&log, "host-z", "build"), Err(Reason::SenderRemoved));
        // A project of B and C only: this host isn't in it.
        log.set_project("other", &["host-b", "host-c"], true);
        assert_eq!(
            permits(&log, "host-c", "other"),
            Err(Reason::SenderLeftTheProject)
        );
        // Messaging turned on lets C send under it; turned off again, not.
        log.set_project("notes", &[HOST, "host-c"], true);
        assert_eq!(permits(&log, "host-c", "notes"), Ok(c));
        assert_eq!(
            permits(&log, "host-c", "build"),
            Err(Reason::SenderLeftTheProject)
        );
        log.set_project("notes", &[HOST, "host-c"], false);
        assert_eq!(permits(&log, "host-c", "notes"), Err(Reason::MessagingOff));
    }

    /// A task also needs the membership epoch its admission recorded:
    /// after a removal and a re-add its sender is removed; a re-verification (a
    /// newer `add_host`, no removal) changes nothing. Leaving the project,
    /// its removal and `messaging` off each give the reason §6 has for it.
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
        assert_eq!(task(&log, b), Err(Reason::MessagingOff));
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(task(&log, b), Ok(b));
        // B leaves the project; this host leaves it.
        log.set_project("build", &[HOST, "host-d"], true);
        assert_eq!(task(&log, b), Err(Reason::SenderLeftTheProject));
        log.set_project("build", &["host-b", "host-d"], true);
        assert_eq!(task(&log, b), Err(Reason::SenderLeftTheProject));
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
        assert_eq!(task(&log, b), Err(Reason::SenderRemoved));
        log.add_host("host-b", 3, &secret("host-b 3"));
        let re_added = log.log.head().seq;
        assert_eq!(task(&log, b), Err(Reason::SenderRemoved));
        assert_eq!(
            permits(&log, "host-b", "build"),
            Err(Reason::SenderLeftTheProject),
            "no project lists it since its removal"
        );
        log.set_project("build", &[HOST, "host-b"], true);
        assert_eq!(permits(&log, "host-b", "build"), Ok(re_added));
        // The project removed.
        log.remove_project("build");
        assert_eq!(task(&log, re_added), Err(Reason::MessagingOff));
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
        assert_eq!(host_standing(&log.log, "host-z", None), None);
        assert_eq!(Admission::for_host(&log.log, "host-z", epoch), None);
    }
}
