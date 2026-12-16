//! The host encryption key in the bridge (the routine rotation, agreed with
//! Astation on 2026-11-23, #120 comment 7089435308; `r9::host_enc`): with
//! `host.delegated` and `host.senders` or `host.native_mail` on
//! (`HostFeatures::host_key`, designs/offline-tasks.md §3.1), the key file
//! is brought to the committed device list on the pass where the list's
//! head moved, when the previous key's window ends on the delegated clock's
//! `D` or on its boot-time counter (its ceiling there, or another boot: the
//! counter at the pass's reading, with `D`), and once a minute besides; the
//! receiver's view does the same before any mail is opened
//! (`mail_receiver`). A change of the key file (a promotion, a retirement)
//! has the waiting objects judged again. The commit watch the device list
//! runs just before it writes a commit (`commit_watch`) stamps a pending
//! key's application with `D` read then (`view_now`: the later of the
//! pass's reading and a fresh one, as every check of the key's window reads
//! it) and the boot-time counter with its boot at that fresh reading.
//!
//! Nothing runs with neither on, or while the list doesn't serve.
use super::*;
use crate::session_protocol::r9::host_enc;

/// The key file is brought to the list at least this often (a write that
/// failed, `D` read again after none, a file changed by another process).
const HOST_KEY_EVERY: Duration = Duration::from_secs(60);

impl HostBridge {
    /// See the module doc. A failure is a runtime.log line; nothing is
    /// decided on the key state until a pass brings it to the list.
    pub(crate) fn host_key_pass(&mut self) {
        if !self.features.host_key() {
            return;
        }
        let Some(pairing) = self.pairing.clone() else {
            return;
        };
        let (list, now_d, now_boot) = {
            let view = self.start_view();
            (view.list.clone(), view.now_d_ms, view.now_boot)
        };
        let Some(list) = list.filter(FeedStore::serves) else {
            return;
        };
        let identity = self.work_host();
        let head = list.membership.head();
        let due = match &self.work.host_key_checked {
            Some((who, seq, hash, at, retire_at, retire_boot)) => {
                *who != identity
                    || *seq != head.seq
                    || *hash != head.hash
                    || at.elapsed() >= HOST_KEY_EVERY
                    || retire_at.zip(now_d).is_some_and(|(due, now)| now >= due)
                    || retire_boot
                        .zip(now_boot)
                        .is_some_and(|(due, now)| now.boot != due.boot || now.ms >= due.ms)
            }
            None => true,
        };
        if !due {
            return;
        }
        let now = view_now(&self.start_view());
        match host_enc::reconcile(
            &pairing,
            &identity.atem_device_id,
            identity.host_trust_gen,
            &list.membership,
            now,
        ) {
            Ok(done) => {
                self.work.host_key_checked = Some((
                    identity,
                    head.seq,
                    head.hash,
                    Instant::now(),
                    done.retire_at,
                    done.retire_boot,
                ));
                self.host_keys_reconciled(&done);
            }
            Err(why) => {
                // Tried again within the minute.
                self.work.host_key_checked = None;
                delegated_mail_pass::log_limited(&UNRECONCILED, || {
                    format!("atem runtime: host encryption key: {why}")
                });
            }
        }
    }

    /// After the key file was brought to the list: its lines to runtime.log,
    /// and a change has the waiting objects judged again.
    pub(crate) fn host_keys_reconciled(&mut self, done: &host_enc::Reconciled) {
        for line in &done.lines {
            eprintln!("atem runtime: host encryption key: {line}");
        }
        if done.changed {
            self.work.host_keys_changed += 1;
        }
    }
}

/// `D` now, the delegated clock's mark (`host_clock::mark_of`) and its
/// boot-time counter with its boot: none without this pass's reading (the
/// start view's: nothing is decided on the key's window then, and a commit
/// gets no stamp), else `D` the later of that reading and one taken now
/// from the clock as the start view last observed it
/// (`ClockSnapshot::key_now`; review L2: never a reading a sleep made
/// stale), and the counter that fresh reading's. The stamp, the key pass
/// and the receiver's view all read it so: a stamp is never above the `D` a
/// later check compares it with, as a stamp read fresh after the pass's
/// reading would be above that reading, which reads as a clock below the
/// application and retires the previous key at once.
pub(crate) fn view_now(view: &StartView) -> Option<host_enc::DNow> {
    let clock = view.clock.as_ref();
    let fresh = clock.and_then(|c| c.key_now());
    let d_ms = view.now_d_ms?.max(fresh.map_or(0, |(d_ms, _)| d_ms));
    Some(host_enc::DNow {
        d_ms,
        // No snapshot: a mark no clock has, so no window opens on it.
        clock: clock.map_or(0, |c| c.mark()),
        // The counter at the fresh reading (none without one: no window
        // opens on it).
        boot: fresh.map(|(_, boot)| boot),
    })
}

/// The device list's commit watch (`MembershipHost::set_commit_watch`), with
/// `host.senders` or `host.native_mail` on (`HostFeatures::host_key`): a
/// commit that turns a key this host holds into the
/// list's previous key stamps it, just before the list is written, with
/// `D` and the clock's mark as `view_now` reads them then.
pub(crate) fn commit_watch(
    view: &Arc<std::sync::Mutex<StartView>>,
) -> crate::session_protocol::membership::CommitWatch {
    let view = view.clone();
    watch(Box::new(move || {
        view_now(
            &view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }))
}

/// The commit watch of the device list's open at a runtime's start (review
/// L1): a carriage record the open replays is the entry's first durable
/// application, stamped at that commit with the clock as its record in the
/// host-work store under `state` has it then (none: no stamp, the previous
/// key retired at once).
pub(crate) fn start_watch(state: PathBuf) -> crate::session_protocol::membership::CommitWatch {
    watch(Box::new(move || {
        crate::runtime::host_clock::start_reading(&state)
    }))
}

type Reading = Box<dyn Fn() -> Option<host_enc::DNow> + Send>;

fn watch(now: Reading) -> crate::session_protocol::membership::CommitWatch {
    Box::new(move |store, prev, next, pin| {
        for line in host_enc::stamp_application_locked(
            store,
            prev,
            next,
            &pin.host_id,
            pin.host_trust_gen,
            now(),
        ) {
            eprintln!("atem runtime: host encryption key: {line}");
        }
    })
}

static UNRECONCILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
