//! (`impl HostBridge`) Admission of host senders' mail on the receiving host
//! (the delegated host-work design II.4.2 step 7, II.4.4, II.6, II.7;
//! host-work-v1 §11.5, "On the receiving host"), with `host.senders` on (the
//! `[host_senders]` opt-in, or the debug-only hook). Each pass while hosting
//! runs, gate open or not (an inbox row holds its own sender's task starts,
//! so admission never waits for the gate): every inbox row the mailbox
//! committed becomes a decision in its own `BEGIN IMMEDIATE` transaction of
//! the host-work store, with the row's removal and the status owed to its
//! sender enqueued in the put engine (`outbox::enqueue`, until stored).
//! Nothing reaches an agent, and nothing is put, before that commits. Its
//! store is [`admit`].
//!
//! - **A request**: deduplicated against this host's own permanent records
//!   (a message record, a recorded whole refusal: never only the mailbox's
//!   claims); the sender's standing checked again on the committed list
//!   (`signed_at_head` at or after its current generation and epoch); then
//!   step 7: each recipient for this host's triple, with the sender's
//!   permit (`host_sender_permits`) in place of a channel scope, `select`
//!   expanded once with stage 1's `resolve` over the agents of routes that
//!   consent to it; the limits; the message record, its tasks (each with
//!   its admission record, `Admission::for_host`) and its early stops.
//! - **A `cancel` or `complete`** (II.7): applied to the sender's own task
//!   admitted at its current generation and epoch, else not reached; one
//!   whose task isn't here yet is kept as an early stop (ruling R38).
//! - **Status objects** (II.4.4): the message's current status, sealed to
//!   the sender's current `host_enc_key` with this host's
//!   `host_channel_key`, signed at the committed head; a refused
//!   authenticated object's status (`report`); and, each pass, the statuses
//!   owed for a host sender's task whose state changed ([`admit`]'s
//!   trigger). A sender with no current key, or no longer a current host,
//!   gets none: the record keeps the state for the owner.
use super::workspace_bridge::HostLaunchWorkspace;
use super::*;
use crate::runtime::delegated::admit::{self, InboxRow};
use crate::runtime::delegated::attempts::{AttemptEnd, SessionAnswer, attempt_end};
use crate::runtime::delegated::effects::Followup;
use crate::runtime::delegated::host_senders::{
    HostOp, HostSender, host_sender_permits, host_standing, host_task_covered,
};
use crate::runtime::delegated::outbox::{self, Policy};
use crate::runtime::delegated::start::{CANCELLED_BEFORE_SUBMISSION, Event, StartLaunch};
use crate::runtime::host_work::MessageRecord;
use crate::runtime::host_work::{Route, RouteLaunch};
use crate::session_protocol::r9::HostKey;
use atem_client::host_mail::{EnvelopePlain, HostRef, MailFields, ResultPlain};
use atem_client::host_principal::{host_principal, host_principal_key, parse_host_principal};
use atem_client::membership::{Membership, ProjectOp};
use atem_client::session::messages::{
    Delivery, Destination, Message, MessageReceipt, Recipient, RecipientReceipt,
};
use atem_client::session::select::Selector;
use rusqlite::Transaction;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::AtomicU64;

/// Tries of a row, or a report, that can't be decided before it is settled
/// (review M2).
pub(super) const MAX_ADMIT_FAILURES: u32 = 8;
/// How long, at least, a row or report has kept failing before it is
/// settled, on the session host's monotonic clock (review N2).
pub(super) const SETTLE_AFTER_MS: u64 = 60_000;
/// Inbox rows decided per pass, at most (the inbox holds 128).
const ROWS_PER_PASS: usize = 128;
/// Statuses sealed per pass, at most (the rest next pass).
const STATUSES_PER_PASS: usize = 64;

static UNADMITTED: AtomicU64 = AtomicU64::new(0);
static UNSEALED: AtomicU64 = AtomicU64::new(0);

/// A route as a host sender's request names it: its id and revision.
#[derive(Clone, Copy)]
struct RouteAt<'a> {
    id: &'a str,
    revision: u64,
}

/// A request that can't be decided yet because a launch on message's
/// workspace is still being read off the pass (ruling R7): nothing
/// written, it waits in the inbox and is decided on a later pass, never
/// counted as a failure. What else can clear (the workspace's records or
/// roots unavailable, its path unreadable now, a workspace being
/// prepared) is an admission that failed: tried again, counted toward
/// [`MAX_ADMIT_FAILURES`] and settled `busy` if it goes on.
#[derive(Debug)]
struct AdmissionWaits;

impl std::fmt::Display for AdmissionWaits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("waiting for a launch's workspace")
    }
}

impl std::error::Error for AdmissionWaits {}
/// Launches on message refused for want of a workspace (their lines).
static NO_LAUNCH_WORKSPACE: AtomicU64 = AtomicU64::new(0);

/// What signs and seals this host's status objects (design II.4.4): its
/// committed device list, itself as a current host at its own trust
/// generation, its `host_channel_key`, its account and the delegated
/// clock's `D`.
struct Signing {
    list: Arc<Membership>,
    key: Arc<HostKey>,
    me: HostRef,
    account: String,
    now_d: u64,
    /// A forward jump's anchor is pending: `D` may still come back down,
    /// so nothing is judged expired on it (review M1).
    anchored: bool,
}

impl Signing {
    /// `plain` sealed to host `to` (its current key, at its current trust
    /// generation), signed at the committed head, alive 24 h: its exact
    /// bytes and where they go. None when `to` can't receive one now (no
    /// longer a current host, or no key), or the seal failed (a line).
    fn seal(&self, to: &str, plain: &ResultPlain) -> Option<(Vec<u8>, HostRef)> {
        let host = self.list.host(to)?;
        let key = self.list.host_enc_key(to)?;
        let target = HostRef {
            host_id: to.to_owned(),
            host_trust_gen: host.host_trust_gen,
        };
        let fields = MailFields {
            account_id: self.account.clone(),
            genesis_hash: self.list.genesis_hash(),
            sender: self.me.clone(),
            recipient: target.clone(),
            enc_kid: atem_client::encoding::hex(&key.current.kid),
            id: uuid::Uuid::new_v4().to_string(),
            created_at: self.now_d,
            expires_at: self.now_d.saturating_add(hw::MAX_LIFETIME_MS),
            signed_at_head: self.list.head(),
        };
        match self.key.seal_result(&fields, plain, &key.current.key) {
            Ok(object) => Some((object.to_json().to_string().into_bytes(), target)),
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: a status to host {to} couldn't be sealed ({error})")
                });
                None
            }
        }
    }

    /// The current status of `record` (a host sender's message) to its
    /// sender, enqueued in `tx` (the one before it superseded), or none
    /// owed when the sender can't receive one (no key, no longer a current
    /// host, or another key than the one the message came under).
    fn status(
        &self,
        tx: &Transaction,
        store: &Store,
        record: &MessageRecord,
    ) -> anyhow::Result<()> {
        let message_id = &record.message.message_id;
        let plain = ResultPlain::Status {
            message_id: message_id.clone(),
            recipients: admit::receipts(store, record)?,
        };
        // Only to the sender at the key it was admitted under (review L4,
        // design II.2.1): re-verified since, its old outbox is gone, so
        // the new generation gets none.
        let sealed = parse_host_principal(&record.message.sender)
            .filter(|sender| {
                self.list.host(sender).is_some_and(|h| {
                    record.sender_key == json!(host_principal_key(&h.host_key).to_hex())
                })
            })
            .and_then(|sender| self.seal(sender, &plain));
        match sealed {
            Some((bytes, to)) => {
                let n = outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
                admit::sent(tx, message_id, n)
            }
            None => admit::clear(tx, message_id),
        }
    }

    /// The result of `task_id` (a host sender's task) to its sender, its
    /// reply as `reply_query` returns it once `submitted` (design II.4.4),
    /// enqueued in `tx` and recorded sent; none owed when it can't go: the
    /// reply isn't submitted (or no longer kept), or the sender can't
    /// receive one (no key, no longer a current host, or another key than
    /// the one its message came under). The owner still reads the reply.
    fn result(&self, tx: &Transaction, store: &Store, task_id: &str) -> anyhow::Result<()> {
        use crate::runtime::collab::results::{self, ReplyState};
        use crate::runtime::delegated::results_back;
        let reply = results::load(tx, task_id)?
            .filter(|row| row.state == ReplyState::Submitted && !row.reply.dropped);
        let task = store.work(task_id)?;
        let record = task
            .as_ref()
            .and_then(|t| t.message.as_ref())
            .map(|frame| store.message(&frame.message_id))
            .transpose()?
            .flatten();
        let (Some(reply), Some(task), Some(record)) = (reply, task, record) else {
            return results_back::clear_result(tx, task_id);
        };
        let plain = ResultPlain::Result {
            task_id: task_id.to_owned(),
            reply: reply.wire(),
        };
        let sealed = parse_host_principal(&task.principal)
            .filter(|sender| {
                self.list.host(sender).is_some_and(|h| {
                    record.sender_key == json!(host_principal_key(&h.host_key).to_hex())
                })
            })
            .and_then(|sender| self.seal(sender, &plain));
        match sealed {
            Some((bytes, to)) => {
                let n = outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
                results_back::result_sent(tx, task_id, n)
            }
            None => results_back::clear_result(tx, task_id),
        }
    }

    /// `{"kind":"status","object_id","refused":code}` to `sender`,
    /// enqueued in `tx` (none when it can't receive one).
    fn refusal(
        &self,
        tx: &Transaction,
        sender: &str,
        object_id: &str,
        code: &str,
    ) -> anyhow::Result<()> {
        let plain = ResultPlain::Refusal {
            object_id: object_id.to_owned(),
            refused: code.to_owned(),
        };
        if let Some((bytes, to)) = self.seal(sender, &plain) {
            outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
        }
        Ok(())
    }
}

/// What a mailbox `complete` did ([`HostBridge::mailbox_complete`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Completion {
    /// Completed now with its result.
    Completed,
    /// Completed already with this result: nothing more.
    Again,
    /// Completed already with another result (`work_complete`'s
    /// `request_id_reused`).
    Reused,
    /// Not awaiting its result: not reached.
    Unreached,
}

/// A report or an inbox row admission failed to decide (review M2).
enum Failed {
    Row(Box<InboxRow>, String),
    Report {
        evidence: String,
        sender: String,
        object_id: String,
    },
}

impl Failed {
    /// Its key in the failures' count.
    fn key(&self) -> String {
        match self {
            Failed::Row(row, _) => format!("row:{}", row.n),
            Failed::Report { evidence, .. } => format!("report:{evidence}"),
        }
    }
}

/// A launch on message a host sender's request reserved (design II.6;
/// host-work-v1 §11.5, "`select` from host senders"): its record, the
/// route it launches on and what its spawn-boundary check reads. Reserved
/// in the admission transaction; started once that commits.
pub(super) struct HostLaunch {
    record: LaunchRecord,
    route: Route,
    start: StartLaunch,
}

/// What one request's `select` recipients launch: the launches reserved
/// now, and each task that waits for a launch (its own, or one already
/// under way it shares): (task, launch request id, route, revision).
#[derive(Default)]
struct Launching {
    new: Vec<HostLaunch>,
    links: Vec<(String, String, String, u64)>,
    /// The profiles launched or shared for this request: one launch per
    /// profile per message (stage 1's; review L6).
    profiles: HashSet<String>,
    /// The workspace of each route this request may launch on, by route
    /// id, resolved before its transaction opened
    /// ([`HostBridge::launch_workspaces`]).
    workspaces: HashMap<String, HostLaunchWorkspace>,
}

/// The ops of every project in effect that lists both `sender` and this
/// host (`me`): a host sender's account permission toward it (design
/// II.2.3), whatever the route.
fn shared_ops(list: &Membership, me: &str, sender: &str) -> BTreeSet<ProjectOp> {
    if sender == me {
        return BTreeSet::new();
    }
    list.host_projects(sender)
        .into_iter()
        .filter(|name| list.project_hosts(name).contains(&me))
        .filter_map(|name| list.project(name))
        .flat_map(|project| project.ops.iter().copied())
        .collect()
}

/// `sender`'s authorization generation and membership epoch now, when it
/// may send on `list` an object it signed at `signed_seq` (design II.3.1,
/// check 3 again at admission): a current host, authorized at a generation
/// and in a membership epoch at or before that head. A revoke and a
/// readmit, or a removal and a re-add, since the object opened refuse it.
fn may_send(list: &Membership, sender: &str, signed_seq: u64) -> Option<(u64, u64)> {
    host_standing(list, sender, None)
        .ok()
        .filter(|(generation, epoch)| signed_seq >= *generation && signed_seq >= *epoch)
}

/// Whether `error` is a fault of the whole store rather than of one row's
/// own (review R3): SQLite busy or locked, an I/O failure, a full disk or
/// database, read-only, can't open, out of memory, corrupt, a locking
/// protocol failure, not a database.
fn store_wide(error: &anyhow::Error) -> bool {
    use rusqlite::ErrorCode::*;
    error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code)
        .is_some_and(|code| {
            matches!(
                code,
                DatabaseBusy
                    | DatabaseLocked
                    | SystemIoFailure
                    | DiskFull
                    | ReadOnly
                    | CannotOpen
                    | OutOfMemory
                    | DatabaseCorrupt
                    | FileLockingProtocolFailed
                    | NotADatabase
            )
        })
}

impl HostBridge {
    /// The signing of this host's status objects now, when it may sign
    /// (§11.5's sender rule: its committed list shows it a current host at
    /// its own trust generation), with its key and `D`.
    fn signing(&self) -> Option<Signing> {
        let list = self.send_list()?;
        let now_d = self.start_view().now_d_ms?;
        let key = self.host_key.clone()?;
        let host = self.work_host();
        if list
            .host(&host.atem_device_id)
            .is_none_or(|h| h.host_trust_gen != host.host_trust_gen)
        {
            return None;
        }
        Some(Signing {
            list,
            key,
            me: HostRef {
                host_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
            },
            account: host.account_id,
            now_d,
            anchored: self
                .work
                .clock
                .as_ref()
                .is_some_and(crate::runtime::host_clock::HostClock::anchored),
        })
    }

    /// Each pass while hosting runs, with `host.senders` on (and the
    /// store this identity's, its tables made): the refusals to report,
    /// then every inbox row decided (the module docs). The senders whose
    /// task starts the inbox holds follow it as it now stands. Debug
    /// builds: held while a test says (`<pty faults>/hold_admission`).
    pub(super) fn admit_mail(&mut self, cx: &mut Cx) {
        if !self.senders_on() || crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(signing) = self.signing() else {
            return;
        };
        // A launch on message runs in a recorded workspace: the records
        // open before admission reads them.
        if self
            .work
            .config
            .routes
            .iter()
            .any(|route| route.launch == RouteLaunch::OnMessage)
        {
            self.workspace_db();
        }
        let (mut decided, failed, followups, launches) =
            match self.admit_with(&signing, cx.sessions) {
                Ok(done) => done,
                Err(error) => {
                    super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                        format!(
                            "atem runtime: host senders' mail not admitted ({error:#}); tried again"
                        )
                    });
                    return;
                }
            };
        // Review M2: one that failed is tried again on the next passes; one
        // still failing after `MAX_ADMIT_FAILURES` tries in a row and
        // `SETTLE_AFTER_MS` since its first failure on the monotonic clock
        // (review N2: a passing fault, a lock held a while, settles
        // nothing) is settled, so it never holds its sender's starts for
        // good. A count goes once its row or report no longer fails.
        let now = self.clock.now();
        let mut counts = std::mem::take(&mut self.work.admit_failures);
        for failure in failed {
            let key = failure.key();
            let (tries, first) = counts.remove(&key).unwrap_or((0, now));
            let tries = tries + 1;
            let due = tries >= MAX_ADMIT_FAILURES && now.saturating_sub(first) >= SETTLE_AFTER_MS;
            if !due || !self.settle_failure(&signing, &failure, tries) {
                self.work.admit_failures.insert(key, (tries, first));
            } else {
                decided = true;
            }
        }
        // The senders the inbox holds as it now stands, before anything of
        // this pass is dispatched.
        if decided {
            self.mail_observe();
            self.publish_mail_gate();
        }
        // A cancel's withdrawal of an attempt waiting `accepted` (ruling
        // R46), after the commit that decided it, as a revoke's; the start
        // check refuses the attempt from now on (review N1: the record's
        // mark covers a restart).
        for followup in &followups {
            if let Followup::Withdraw {
                attempt_id,
                then: Event::Cancelled,
                ..
            } = followup
            {
                self.start_view().cancel(attempt_id);
            }
        }
        if !followups.is_empty() {
            self.work.followups.extend(followups);
            self.effects_pass(cx);
        }
        // Launches on message, reserved with their requests (committed):
        // handed to the launcher, each checked at the spawn boundary.
        for launch in launches {
            self.start_host_launch(launch);
        }
    }

    /// `launch`, reserved and committed with its request, handed to the
    /// launcher as a delegated sender's (design I.4.3, "Launches"): its
    /// guard fences it after the spawn, its check ([`launch_check`], the
    /// host sender's standing, the route and the project's `launch` op)
    /// runs at the spawn boundary, a reason that can clear waiting and one
    /// that can't failing it, never `outcome_unknown`.
    ///
    /// [`launch_check`]: crate::runtime::delegated::start::launch_check
    fn start_host_launch(&mut self, launch: HostLaunch) {
        let HostLaunch { record, start, .. } = launch;
        // Its workspace's record as the admission's lookup left it.
        self.refresh_spot(&start.workspace.id);
        // Its profile was approved in the pass that reserved it; one gone
        // since fails it, nothing started (its tasks fail with it).
        let Some(profile) = self.work.config.profile(&record.profile_id).cloned() else {
            let mut failed = record;
            failed.status.state = LaunchState::Failed;
            let saved = self.work.store.as_ref().map(|s| s.save_launch(&failed));
            if matches!(saved, Some(Err(_))) {
                self.work_fail();
            }
            return;
        };
        let permit = Arc::new(AtomicBool::new(true));
        let (guard, check) = self.delegated_spawn(&start, Some(&record.status.request_id), &permit);
        let status = record.status;
        let (auth, model) = profile.launch_defaults();
        let handout = RemoteLaunch {
            request_id: status.request_id.clone(),
            profile: profile.clone(),
            workspace: start.workspace.clone(),
            session_id: status.session_id,
            process_gen: status.process_gen,
            guard,
            check: Some(check),
            auth,
            model,
            after_sign_in: false,
            private: self.sign_in_root(),
            managed: self.managed_settings(),
            creds: self.cred_resolver(),
        };
        self.work.pending.insert(
            status.request_id,
            PendingLaunch {
                attachment: String::new(),
                control_gen: self.host.control_gen(&record.principal),
                principal: record.principal,
                profile,
                workspace: start.workspace.clone(),
                expires_at: record.expires_at,
                permit,
                local_route: None,
                delegated: Some(Self::delegated_pending(start, &handout)),
                signing_in: false,
            },
        );
        self.work.launches.push_back(handout);
    }

    /// Every report and inbox row decided, each on its own: whether a row
    /// was taken, and what failed (each logged; review M2: one failing
    /// skips none of the others).
    #[allow(clippy::type_complexity)]
    fn admit_with(
        &self,
        signing: &Signing,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<(bool, Vec<Failed>, Vec<Followup>, Vec<HostLaunch>)> {
        let Some(store) = self.outbox_store() else {
            return Ok((false, Vec::new(), Vec::new(), Vec::new()));
        };
        let mut followups = Vec::new();
        let mut launches = Vec::new();
        let mut failed = Vec::new();
        // II.4.4: an authenticated object refused at check 5 or 6 is
        // reported to its sender, `invalid_request`, its mark cleared in
        // the transaction that enqueues the status.
        for (evidence, sender, object_id) in admit::reports(&store.db, ROWS_PER_PASS)? {
            let reported = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                signing.refusal(&tx, &sender, &object_id, "invalid_request")?;
                admit::reported(&tx, &evidence)?;
                tx.commit()?;
                Ok(())
            })();
            if let Err(error) = reported {
                super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                    format!(
                        "atem runtime: host sender {sender}'s refused object {object_id} not reported ({error:#}); tried again"
                    )
                });
                failed.push(Failed::Report {
                    evidence,
                    sender,
                    object_id,
                });
            }
        }
        let mut decided = false;
        for row in admit::inbox(&store.db, ROWS_PER_PASS)? {
            // A row that can't be decided now stays, holding its sender's
            // task starts (fail closed) until it is settled, through a
            // restart too (it is the store's); the rows after it, another
            // sender's included, are decided all the same.
            match self.admit_row(store, signing, &row, sessions) {
                Ok((taken, after, launched)) => {
                    decided |= taken;
                    followups.extend(after);
                    launches.extend(launched);
                }
                Err(error) => {
                    super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                        format!(
                            "atem runtime: host sender {}'s mailbox object {} not admitted ({error:#}); tried again",
                            row.sender_host, row.object_id
                        )
                    });
                    failed.push(Failed::Row(Box::new(row), format!("{error:#}")));
                }
            }
        }
        Ok((decided, failed, followups, launches))
    }

    /// A row that failed `tries` times settled, as an unreadable task
    /// record is (review M2): refused `busy` to its sender by its own
    /// object id (a request's refusal recorded, as any whole refusal),
    /// removed, one runtime.log line; a report's mark cleared. Whether it
    /// was.
    fn settle_failure(&self, signing: &Signing, failure: &Failed, tries: u32) -> bool {
        let Some(store) = self.outbox_store() else {
            return false;
        };
        let settled = (|| -> anyhow::Result<()> {
            let tx = store.immediate()?;
            match failure {
                Failed::Row(row, _) => {
                    if let Some(EnvelopePlain::Request { message }) = &row.plain {
                        admit::refuse(
                            &tx,
                            &row.sender_host,
                            &message.message_id,
                            &message.digest(),
                            "busy",
                            signing.now_d,
                            message.expires_at,
                        )?;
                    }
                    signing.refusal(&tx, &row.sender_host, &row.object_id, "busy")?;
                    admit::take_row(&tx, row.n)?;
                }
                Failed::Report { evidence, .. } => admit::reported(&tx, evidence)?,
            }
            tx.commit()?;
            Ok(())
        })();
        match (&settled, failure) {
            (Ok(()), Failed::Row(row, error)) => eprintln!(
                "atem runtime: host sender {}'s mailbox object {} couldn't be admitted after {tries} tries ({error}); refused busy",
                row.sender_host, row.object_id
            ),
            (
                Ok(()),
                Failed::Report {
                    sender, object_id, ..
                },
            ) => eprintln!(
                "atem runtime: host sender {sender}'s refused object {object_id} couldn't be reported after {tries} tries; dropped"
            ),
            (Err(error), _) => super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                format!("atem runtime: a host sender's mailbox object not settled ({error:#})")
            }),
        }
        settled.is_ok()
    }

    /// One inbox row decided in its own transaction, removed with its
    /// decision (a stop waiting for room stays, held): whether the inbox
    /// changed (a row taken, or newly held).
    fn admit_row(
        &self,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<(bool, Vec<Followup>, Vec<HostLaunch>)> {
        // The disk and the workspace records first, never under the
        // store's write lock (review M6): the workspaces its launches on
        // message may need.
        let workspaces = match &row.plain {
            Some(EnvelopePlain::Request { message }) => {
                self.launch_workspaces(&signing.list, &row.sender_host, message, sessions)
            }
            _ => HashMap::new(),
        };
        let tx = store.immediate()?;
        let mut followups = Vec::new();
        let mut launches = Vec::new();
        let decided = match &row.plain {
            Some(EnvelopePlain::Request { message }) => {
                let launching = Launching {
                    workspaces,
                    ..Launching::default()
                };
                match self.admit_request(
                    &tx,
                    store,
                    signing,
                    row,
                    message,
                    sessions,
                    launching,
                    &mut launches,
                ) {
                    // Waiting (review I5): nothing written, decided later.
                    Err(error) if error.downcast_ref::<AdmissionWaits>().is_some() => {
                        return Ok((false, Vec::new(), Vec::new()));
                    }
                    other => other?,
                }
                true
            }
            Some(EnvelopePlain::Cancel { task_id }) => {
                self.admit_stop(&tx, store, signing, row, task_id, None, &mut followups)?
            }
            Some(EnvelopePlain::Complete { task_id, result }) => self.admit_stop(
                &tx,
                store,
                signing,
                row,
                task_id,
                Some(result),
                &mut followups,
            )?,
            // Its bytes no longer read (a stricter reader than the one that
            // wrote it): refused and reported (review L2).
            None => {
                admit::refuse_unreadable(&tx, row, signing.now_d)?;
                true
            }
        };
        if !decided {
            // A stop waiting for room among its sender's early stops: held
            // (ruling R47), holding that sender's task starts as every row
            // does.
            if row.held {
                return Ok((false, Vec::new(), Vec::new()));
            }
            admit::hold_row(&tx, row.n)?;
            tx.commit()?;
            return Ok((true, Vec::new(), Vec::new()));
        }
        admit::take_row(&tx, row.n)?;
        tx.commit()?;
        // Debug builds: the runtime is killed here, a request's admission
        // and its status committed, nothing put yet.
        #[cfg(not(test))]
        if matches!(row.plain, Some(EnvelopePlain::Request { .. })) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_admission_commit",
                "after a host sender's request was admitted, before its status was put",
            );
        }
        Ok((true, followups, launches))
    }

    /// The statuses owed (a host sender's task changed state: [`admit`]'s
    /// trigger), each sealed with its message's current state and enqueued,
    /// the mark cleared, in one transaction; at most
    /// [`STATUSES_PER_PASS`] a pass; then the whole refusals a resend asked
    /// again. With `host.senders` on, while hosting runs or is paused (a
    /// device-list entry's effects change tasks then too). Kept owed while
    /// this host can't sign.
    pub(super) fn mail_statuses(&mut self) {
        if !self.senders_on() || crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(signing) = self.signing() else {
            return;
        };
        let Some(store) = self.outbox_store() else {
            return;
        };
        let owed = match admit::owed(&store.db, STATUSES_PER_PASS) {
            Ok(owed) => owed,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: host senders' statuses not read ({error:#})")
                });
                return;
            }
        };
        for message_id in owed {
            let sealed = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                match store.message(&message_id)? {
                    Some(record) => signing.status(&tx, store, &record)?,
                    None => admit::clear(&tx, &message_id)?,
                }
                tx.commit()?;
                Ok(())
            })();
            // One that can't be built (a task record that doesn't read)
            // is dropped, never blocking the others: the record keeps the
            // state for the owner.
            if let Err(error) = sealed {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!(
                        "atem runtime: message {message_id}'s status not sent to its host sender ({error:#})"
                    )
                });
                let dropped = store.immediate().and_then(|tx| {
                    admit::clear(&tx, &message_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    return;
                }
            }
        }
        // The results owed (design II.4.4), each on its own (review N4).
        self.mail_results_owed(&signing);
        let Some(store) = self.outbox_store() else {
            return;
        };
        // Whole refusals a resend asked again (ruling R45's, for a refused
        // request): each sent again in its own transaction.
        let Ok(refusals) = admit::owed_refusals(&store.db, STATUSES_PER_PASS) else {
            return;
        };
        for (sender, message_id, code) in refusals {
            let sent = store.immediate().and_then(|tx| {
                signing.refusal(&tx, &sender, &message_id, &code)?;
                admit::refusal_sent(&tx, &sender, &message_id)?;
                Ok(tx.commit()?)
            });
            if let Err(error) = sent {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!(
                        "atem runtime: message {message_id}'s refusal not sent again to its host sender ({error:#})"
                    )
                });
                let dropped = store.immediate().and_then(|tx| {
                    admit::refusal_sent(&tx, &sender, &message_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    return;
                }
            }
        }
    }

    /// The results owed (design II.4.4): each reply sealed for its sender
    /// in its own transaction, at most [`STATUSES_PER_PASS`] a pass. A fault
    /// of the whole store (busy, locked, I/O, full; review R3) leaves every
    /// one owed and is never counted: no result is lost to a fault that
    /// isn't its own. A store error of its own (a constraint its rows hit, a
    /// column that doesn't read) keeps it owed and tried again, one that
    /// keeps failing never holding the later ones (review N4), and settled
    /// (its mark cleared, a runtime.log line) after [`MAX_ADMIT_FAILURES`]
    /// tries in a row and [`SETTLE_AFTER_MS`] since its first failure on the
    /// monotonic clock, as admission's rows are. One that can't be built (a
    /// record that doesn't read) is dropped at once. Either way the owner
    /// still reads the reply.
    fn mail_results_owed(&mut self, signing: &Signing) {
        use crate::runtime::delegated::results_back;
        let now = self.clock.now();
        let mut failures = std::mem::take(&mut self.work.result_failures);
        if let Some(store) = self.outbox_store() {
            let owed = results_back::owed_results(&store.db, STATUSES_PER_PASS).unwrap_or_default();
            for task_id in owed {
                let sealed = store.immediate().and_then(|tx| {
                    signing.result(&tx, store, &task_id)?;
                    Ok(tx.commit()?)
                });
                let Err(error) = sealed else {
                    failures.remove(&task_id);
                    continue;
                };
                // A fault of the whole store (review R3) isn't this
                // result's: it stays owed, uncounted, and the pass stops
                // (every result would meet it).
                if store_wide(&error) {
                    super::delegated_mail_pass::log_limited(&UNSEALED, || {
                        format!(
                            "atem runtime: host senders' results not sent yet ({error:#}); tried again"
                        )
                    });
                    break;
                }
                if error.downcast_ref::<rusqlite::Error>().is_some() {
                    let (tries, first) = failures.get(&task_id).copied().unwrap_or((0, now));
                    let tries = tries + 1;
                    if tries < MAX_ADMIT_FAILURES || now.saturating_sub(first) < SETTLE_AFTER_MS {
                        failures.insert(task_id.clone(), (tries, first));
                        super::delegated_mail_pass::log_limited(&UNSEALED, || {
                            format!(
                                "atem runtime: task {task_id}'s result not sent to its host sender yet ({error:#}); tried again"
                            )
                        });
                        continue;
                    }
                    eprintln!(
                        "atem runtime: task {task_id}'s result not sent to its host sender after {tries} tries ({error:#}); the owner still reads the reply"
                    );
                } else {
                    super::delegated_mail_pass::log_limited(&UNSEALED, || {
                        format!(
                            "atem runtime: task {task_id}'s result not sent to its host sender ({error:#})"
                        )
                    });
                }
                failures.remove(&task_id);
                let dropped = store.immediate().and_then(|tx| {
                    results_back::clear_result(&tx, &task_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    break;
                }
            }
        }
        self.work.result_failures = failures;
    }

    /// A host sender's request (design II.4.2 step 7, "Duplicates"; the
    /// module docs), decided in `tx`: its message record and tasks, or a
    /// refusal, and the status to its sender. `launching` holds the
    /// workspaces of its launches on message, resolved before `tx`. The
    /// launches on message it reserved go to `launched`, to start once
    /// `tx` commits.
    #[allow(clippy::too_many_arguments)]
    fn admit_request(
        &self,
        tx: &Transaction,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        message: &Message,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        mut launching: Launching,
        launched: &mut Vec<HostLaunch>,
    ) -> anyhow::Result<()> {
        let sender = row.sender_host.as_str();
        let principal = host_principal(sender);
        let id = &message.message_id;
        let digest = message.digest();
        // A refusal of the whole request, recorded for good when `record`
        // (a resend is answered the same), reported to its sender.
        let refuse = |code: &str, record: bool| -> anyhow::Result<()> {
            if record {
                admit::refuse(
                    tx,
                    sender,
                    id,
                    &digest,
                    code,
                    signing.now_d,
                    message.expires_at,
                )?;
            }
            signing.refusal(tx, sender, id, code)
        };
        // Duplicates: this host's own permanent records. The same content
        // again is its current status; other content, or an id another
        // principal used here, `request_id_reused` (host-work v1's rule).
        if let Some(old) = store.message(id)? {
            if old.message.sender != principal || old.receipt.digest != digest {
                return refuse("request_id_reused", false);
            }
            return signing.status(tx, store, &old);
        }
        let local: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE message_id=?1)",
            [id],
            |r| r.get(0),
        )?;
        if local {
            return refuse("request_id_reused", false);
        }
        if let Some((recorded, code)) = admit::refusal(tx, sender, id)? {
            return if recorded == digest {
                refuse(&code, false)
            } else {
                refuse("request_id_reused", false)
            };
        }
        // Expired before admission took it (a long pause, an outage; review
        // L6): no task past its deadline. Not judged under a clock anchor.
        if message.expires_at <= signing.now_d && !signing.anchored {
            return refuse("busy", true);
        }
        let list = &signing.list;
        // The sender's standing now, against the head it signed at.
        let Some(standing) = may_send(list, sender, row.signed_seq) else {
            return refuse("forbidden", true);
        };
        // A host sender's Message, without attachments (checked when it
        // opened; here as the last line).
        if !message.valid_from_host(sender) {
            return refuse("invalid_request", true);
        }
        let host = self.work_host();
        let mine: Vec<&Recipient> = message
            .recipients
            .iter()
            .filter(|r| r.host == host)
            .collect();
        // None for this host's triple (another host, or this one at an
        // older trust generation).
        if mine.is_empty() {
            return refuse("stale_target", true);
        }
        let mut tasks = Vec::new();
        let mut recipients = Vec::new();
        for r in mine {
            let delivery = self.deliver(
                list,
                message,
                &digest,
                r,
                sender,
                sessions,
                &mut tasks,
                &mut launching,
            )?;
            recipients.push(RecipientReceipt {
                recipient_id: r.recipient_id.clone(),
                delivery,
            });
        }
        // A task that could never be dispatched refuses the message (its
        // text and context are every task's).
        if tasks
            .iter()
            .any(|t| crate::runtime::collab::task_problem(&t.task, &host).is_some())
        {
            return refuse("invalid_request", true);
        }
        for task in &tasks {
            if store.work(&task.task.task_id)?.is_some() {
                return refuse("request_id_reused", true);
            }
        }
        // The limits (II.9), as a channel member's publish meets them; the
        // launches reserved count toward the launch records', as stage 1's.
        if (!tasks.is_empty() && store.over_capacity(&principal)?)
            || !crate::runtime::host_work::message_room(tx, &tasks)?
            || crate::runtime::host_work::open_records(tx, "launches")? + launching.new.len()
                > crate::runtime::host_work::MAX_RECORDS
        {
            return refuse("busy", true);
        }
        if let Err(error) = crate::runtime::collab::count_received(
            tx,
            &self.work.config.collab,
            &message.workflow_id,
            message.created_at,
        ) {
            if error.to_string().starts_with("limit:") {
                return refuse("busy", true);
            }
            return Err(error);
        }
        // Early stops of its tasks (ruling R38): a cancel cancels it now;
        // a complete finds it queued, not reached, `busy`; one kept before
        // a revoke and a readmit, or a removal and a re-add, no longer
        // applies, `forbidden` (review L5). What isn't reached is answered
        // by its own id (ruling R48, review N3).
        for task in &mut tasks {
            for stop in admit::take_stops(tx, sender, &task.task.task_id, standing)? {
                let unreached = match (stop.current, stop.kind.as_str()) {
                    (false, _) => Some("forbidden"),
                    (true, "cancel") => {
                        task.status.state = WorkState::Cancelled;
                        task.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
                        None
                    }
                    (true, _) => Some("busy"),
                };
                if let Some(code) = unreached {
                    signing.refusal(tx, sender, &stop.object_id, code)?;
                }
            }
        }
        let key = list
            .host(sender)
            .map(|h| host_principal_key(&h.host_key).to_hex())
            .unwrap_or_default();
        let record = MessageRecord {
            sender_key: json!(key),
            message: message.clone(),
            receipt: MessageReceipt {
                message_id: id.clone(),
                digest,
                sender: principal,
                recipients,
            },
        };
        crate::runtime::host_work::insert_message(tx, &record, &tasks)?;
        // The launches on message, reserved with the tasks that wait for
        // them, in this transaction (design II.6; stage 1's reservation).
        for launch in &launching.new {
            tx.execute(
                "INSERT INTO launches(id,record) VALUES(?1,?2)",
                rusqlite::params![
                    launch.record.status.request_id,
                    serde_json::to_string(&launch.record)?
                ],
            )?;
        }
        for (task_id, request_id, route_id, revision) in &launching.links {
            admit::link_launch(tx, task_id, request_id, route_id, *revision)?;
        }
        signing.status(tx, store, &record)?;
        launched.extend(launching.new);
        Ok(())
    }

    /// One recipient of a host sender's request for this host (step 7),
    /// with the sender's permit in place of a channel scope: a notice
    /// `stored`, an agent task `work`, a `select` expanded once
    /// (`resolved` or `no_match`), else `refused{forbidden}`. Its tasks go
    /// to `tasks`.
    #[allow(clippy::too_many_arguments)]
    fn deliver(
        &self,
        list: &Membership,
        message: &Message,
        digest: &str,
        r: &Recipient,
        sender: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        tasks: &mut Vec<WorkRecord>,
        launching: &mut Launching,
    ) -> anyhow::Result<Delivery> {
        let forbidden = || Delivery::Refused {
            code: "forbidden".into(),
        };
        let me = self.work_host().atem_device_id;
        let at = |route_id: &str, revision: u64| {
            self.work
                .config
                .route(route_id)
                .filter(|route| route.revision == revision)
        };
        let permits = |route: &crate::runtime::host_work::Route, op: HostOp| {
            let sender = HostSender {
                host_id: sender,
                admitted: None,
            };
            host_sender_permits(list, &me, &sender, route, op).is_ok()
        };
        Ok(match &r.destination {
            // A host notice: the account's `message` op (II.2.3).
            Destination::Host => {
                if shared_ops(list, &me, sender).contains(&ProjectOp::Message) {
                    Delivery::Stored {}
                } else {
                    forbidden()
                }
            }
            Destination::Project {
                route_id,
                route_revision,
            } => match at(route_id, *route_revision) {
                Some(route) if permits(route, HostOp::Notice) => Delivery::Stored {},
                _ => forbidden(),
            },
            Destination::Agent {
                route_id,
                route_revision,
                target,
            } => {
                let task = message.task(r);
                // The task's project: its session's workspace's (`""` for
                // one recorded with none, ruling R10; none while unknown).
                let project = self
                    .projects
                    .project_of(&target.session_id)
                    .map(Option::unwrap_or_default);
                let record = task.zip(project).and_then(|(task, project)| {
                    self.host_task(
                        list,
                        message,
                        digest,
                        sender,
                        RouteAt {
                            id: route_id,
                            revision: *route_revision,
                        },
                        task,
                        project.to_string(),
                    )
                });
                match record {
                    Some(record) if self.host_target_ok(&record, target, sessions) => {
                        let delivery = Delivery::Work {
                            work: (&record.status).into(),
                        };
                        tasks.push(record);
                        delivery
                    }
                    _ => forbidden(),
                }
            }
            Destination::Select {
                selectors,
                budget,
                launch,
            } => {
                // No project it shares with this host grants a task's ops.
                let ops = shared_ops(list, &me, sender);
                if !HostOp::Task.needs().iter().all(|op| ops.contains(op)) {
                    return Ok(forbidden());
                }
                let Ok(selectors) = selectors
                    .iter()
                    .map(|s| s.parse::<Selector>())
                    .collect::<Result<Vec<_>, _>>()
                else {
                    return Ok(forbidden());
                };
                // The agents of routes that consent to the sender and whose
                // grant covers a task (II.6, "The receiver decides"): no
                // sending session to leave out.
                let mut candidates =
                    self.candidates_where(sessions, |route| permits(route, HostOp::Task));
                // Launch on message: only with `launch`, on the routes its
                // conditions name (`host_launches`); the sessions launched
                // for it, by session id.
                let mut waiting = HashMap::new();
                if *launch
                    && !self.host_launches(
                        list,
                        sender,
                        &selectors,
                        message,
                        sessions,
                        &mut candidates,
                        &mut waiting,
                        launching,
                    )?
                {
                    return Ok(forbidden());
                }
                let resolved = crate::runtime::collab::resolve(
                    &me,
                    &candidates,
                    &selectors,
                    *budget,
                    "",
                    &message.message_id,
                    &r.recipient_id,
                );
                let host = self.work_host();
                let mut progress = Vec::new();
                for t in resolved {
                    // A launched session's project is its launch's
                    // workspace's, else the session's own (`""` for one
                    // recorded with none, ruling R10).
                    let launched = waiting.get(&t.session_id).cloned();
                    let project = match &launched {
                        Some((_, project)) => Some(project.clone()),
                        None => self
                            .projects
                            .project_of(&t.session_id)
                            .map(|key| key.unwrap_or_default().to_string()),
                    };
                    let Some(project) = project else {
                        continue;
                    };
                    let task = hw::WorkTask {
                        task_id: t.task_id,
                        workflow_id: message.workflow_id.clone(),
                        target: wire::Target {
                            account_id: host.account_id.clone(),
                            atem_device_id: host.atem_device_id.clone(),
                            host_trust_gen: host.host_trust_gen,
                            session_id: t.session_id,
                            process_gen: t.process_gen,
                        },
                        expires_at: message.expires_at,
                        prompt: message.text.clone(),
                        context: message.context.clone(),
                        attachments: Vec::new(),
                    };
                    if let Some(record) = self.host_task(
                        list,
                        message,
                        digest,
                        sender,
                        RouteAt {
                            id: &t.route_id,
                            revision: t.route_revision,
                        },
                        task,
                        project,
                    ) {
                        if let Some((request_id, _)) = launched {
                            launching.links.push((
                                record.task.task_id.clone(),
                                request_id,
                                t.route_id.clone(),
                                t.route_revision,
                            ));
                        }
                        progress.push((&record.status).into());
                        tasks.push(record);
                    }
                }
                // A launch no task took isn't reserved (stage 1's).
                let (taken, dropped): (Vec<_>, Vec<_>) = std::mem::take(&mut launching.new)
                    .into_iter()
                    .partition(|l| {
                        launching
                            .links
                            .iter()
                            .any(|link| link.1 == l.record.status.request_id)
                    });
                launching.new = taken;
                for l in dropped {
                    launching.profiles.remove(&l.record.profile_id);
                }
                if progress.is_empty() {
                    Delivery::NoMatch {}
                } else {
                    Delivery::Resolved { tasks: progress }
                }
            }
        })
    }

    /// The launches a host sender's `select` with `launch` may make or
    /// share (design II.6; host-work-v1 §11.5, "`select` from host
    /// senders"; collaboration §5, "When no agent runs"): on each route, in
    /// route id order, that one of its `atem:<this host>/<route_id>`
    /// selectors names, whose owner allows it (`launch = "on_message"`),
    /// that consents to the sender with a project granting `launch` as well
    /// as a task's ops (`HostOp::LaunchOnMessage`), and that has no agent
    /// among `candidates`. A launch already under way on that route (one a
    /// host sender's earlier request reserved, still starting, or started
    /// with its session not yet the route's agent) is shared; else one is
    /// reserved (`launching.new`, one per profile), its session a
    /// candidate, in the route's workspace (its one `paths` entry,
    /// `host_route_workspace`, until a `select` names one). `waiting`: each
    /// such session, by id, with its launch and its workspace's project.
    /// The route's workspace was resolved before the admission's
    /// transaction opened (`launching.workspaces`,
    /// [`HostBridge::launch_workspaces`]). False when a route it would
    /// launch on has no workspace for a launch it ever could (no one
    /// `paths` entry, one under no root, one the route doesn't reach): the
    /// recipient is refused (`forbidden`). An error ([`AdmissionWaits`])
    /// when it can't be told yet: the request waits in the inbox.
    #[allow(clippy::too_many_arguments)]
    fn host_launches(
        &self,
        list: &Membership,
        sender: &str,
        selectors: &[Selector],
        message: &Message,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        candidates: &mut Vec<crate::runtime::collab::Candidate>,
        waiting: &mut HashMap<String, (String, String)>,
        launching: &mut Launching,
    ) -> anyhow::Result<bool> {
        let me = self.work_host().atem_device_id;
        let store = self.work.store.as_ref().unwrap();
        let mut routes: Vec<&Route> = self.work.config.routes.iter().collect();
        routes.sort_by(|a, b| a.id.cmp(&b.id));
        for route in routes {
            let named = selectors.iter().any(|s| {
                matches!(s, Selector::Instance { atem_id, route_id: Some(id) }
                    if *atem_id == me && *id == route.id)
            });
            if !named
                || route.launch != RouteLaunch::OnMessage
                || candidates.iter().any(|c| c.route_id == route.id)
            {
                continue;
            }
            let host_sender = HostSender {
                host_id: sender,
                admitted: None,
            };
            let Ok(permit) =
                host_sender_permits(list, &me, &host_sender, route, HostOp::LaunchOnMessage)
            else {
                continue;
            };
            let Some(profile) = self.work.config.profile(&route.profile_id) else {
                continue;
            };
            // Under way: reserved by this request's other recipient, or by
            // an earlier request of the same sender (still starting, or
            // started and not yet its route's agent).
            let shared = launching
                .new
                .iter()
                .find(|l| l.route.id == route.id)
                .map(|l| l.record.clone())
                .or(self.host_launch_under_way(store, route, sender, sessions)?);
            if let Some(record) = shared {
                launching.profiles.insert(record.profile_id.clone());
                candidates.push(self.launch_candidate(route, &record, message.created_at));
                let project = record.workspace.and_then(|w| w.project).unwrap_or_default();
                waiting.insert(
                    record.status.session_id,
                    (record.status.request_id, project),
                );
                continue;
            }
            if !launching.profiles.insert(profile.id.clone()) {
                continue;
            }
            let Some(admission) =
                Admission::for_host(list, sender, &permit, &route.id, route.revision)
            else {
                continue;
            };
            // Where it runs: the route's own workspace, until a `select`
            // names one (designs/agent-workspaces.md §6). Its project
            // being read keeps the request waiting in the inbox (review
            // I5); what else can clear fails this try, counted (a
            // rate-limited runtime.log line, `admit_with`).
            let workspace = match launching.workspaces.get(&route.id) {
                Some(HostLaunchWorkspace::Ready(workspace)) => workspace.clone(),
                Some(HostLaunchWorkspace::Wait) => return Err(AdmissionWaits.into()),
                Some(HostLaunchWorkspace::Unavailable(why)) => {
                    anyhow::bail!(
                        "route `{}`'s workspace for a launch is unavailable now: {why}",
                        route.id
                    );
                }
                None => anyhow::bail!(
                    "route `{}`'s workspace for a launch wasn't resolved before the admission",
                    route.id
                ),
                Some(HostLaunchWorkspace::Refused(why)) => {
                    super::delegated_mail_pass::log_limited(&NO_LAUNCH_WORKSPACE, || {
                        format!(
                            "atem runtime: host sender {sender}'s launch on message refused: {why}"
                        )
                    });
                    return Ok(false);
                }
            };
            let record = LaunchRecord {
                principal: host_principal(sender),
                profile_id: profile.id.clone(),
                profile_revision: profile.revision,
                expires_at: message.expires_at,
                digest: hw::digest(&serde_json::to_vec(&(
                    &message.message_id,
                    &route.id,
                    route.revision,
                ))?),
                status: LaunchStatus {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    session_id: SessionId::new().to_string(),
                    process_gen: uuid::Uuid::new_v4().to_string(),
                    state: LaunchState::Starting,
                    detail: None,
                },
                workspace: Some(workspace.launched()),
                report: Some({
                    let (mode, model) = profile.launch_defaults();
                    crate::runtime::host_work::LaunchAuth::pending(mode, model)
                }),
            };
            candidates.push(self.launch_candidate(route, &record, message.created_at));
            waiting.insert(
                record.status.session_id.clone(),
                (
                    record.status.request_id.clone(),
                    workspace.project.clone().unwrap_or_default(),
                ),
            );
            launching.new.push(HostLaunch {
                start: StartLaunch {
                    admission,
                    profile: profile.clone(),
                    workspace,
                    expires_at: message.expires_at,
                },
                record,
                route: route.clone(),
            });
        }
        Ok(true)
    }

    /// The workspaces the launches on message of `message` may need, by
    /// route id, resolved before its admission's transaction opens (review
    /// M6: [`HostBridge::host_route_workspace`] checks the disk and writes
    /// the workspace records, never under the store's write lock): each
    /// route of this host a `select` recipient with `launch` names
    /// (`atem:<this host>/<route_id>`), that launches on message and has no
    /// agent now (`host_launches` launches on no other). Stale by the time
    /// the launch spawns, if at all: its spawn boundary checks the
    /// workspace again ([`ResolvedWorkspace::still`]). Only a route host
    /// sender `sender` may launch on ([`host_sender_permits`] over the
    /// committed device list `list`, as `host_launches` asks it): no
    /// workspace is recorded for a route it can't launch on (review m3).
    ///
    /// [`ResolvedWorkspace::still`]: crate::runtime::workspace_launch::ResolvedWorkspace::still
    fn launch_workspaces(
        &self,
        list: &Membership,
        sender: &str,
        message: &Message,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> HashMap<String, HostLaunchWorkspace> {
        let host = self.work_host();
        let host_sender = HostSender {
            host_id: sender,
            admitted: None,
        };
        let named: HashSet<String> = message
            .recipients
            .iter()
            .filter(|r| r.host == host)
            .filter_map(|r| match &r.destination {
                Destination::Select {
                    selectors,
                    launch: true,
                    ..
                } => Some(selectors),
                _ => None,
            })
            .flatten()
            .filter_map(|s| match s.parse::<Selector>() {
                Ok(Selector::Instance {
                    atem_id,
                    route_id: Some(id),
                }) if atem_id == host.atem_device_id => Some(id),
                _ => None,
            })
            .collect();
        self.work
            .config
            .routes
            .iter()
            .filter(|route| named.contains(&route.id) && route.launch == RouteLaunch::OnMessage)
            .filter(|route| {
                host_sender_permits(
                    list,
                    &host.atem_device_id,
                    &host_sender,
                    route,
                    HostOp::LaunchOnMessage,
                )
                .is_ok()
            })
            .filter(|route| {
                self.work
                    .config
                    .profile(&route.profile_id)
                    .is_some_and(|profile| {
                        !sessions
                            .values()
                            .any(|s| s.is_live() && self.session_matches(s, route, profile))
                    })
            })
            .map(|route| (route.id.clone(), self.host_route_workspace(route)))
            .collect()
    }

    /// A launch an earlier request of host sender `sender` made on `route`
    /// that is still under way (review L6, as stage 1 shares one): not
    /// started yet (the launcher has it), or started with its session live
    /// but its launch project not read yet (not yet the route's agent).
    /// Never another sender's: a launch carries its own sender's admission
    /// and expiry. Its record.
    fn host_launch_under_way(
        &self,
        store: &Store,
        route: &Route,
        sender: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<Option<LaunchRecord>> {
        let principal = host_principal(sender);
        for request_id in admit::launches_on(&store.db, &route.id, route.revision)? {
            let Some(record) = store.launch(&request_id)? else {
                continue;
            };
            if record.principal != principal {
                continue;
            }
            let session = &record.status.session_id;
            let live = SessionId::parse(session)
                .and_then(|id| sessions.get(&id))
                .is_some_and(|s| s.is_live() && s.process_gen == record.status.process_gen);
            let under_way = match record.status.state {
                LaunchState::Starting => self.work.pending.contains_key(&request_id),
                LaunchState::Started => live && self.projects.project_of(session).is_none(),
                _ => false,
            };
            if under_way {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// The task `task` of a host sender's message through `route_id` at
    /// `revision` (design I.4.1), to a session of `project` (its
    /// workspace's): queued, its admission record frozen from the sender's
    /// permit; none when the route doesn't take it.
    #[allow(clippy::too_many_arguments)]
    fn host_task(
        &self,
        list: &Membership,
        message: &Message,
        digest: &str,
        sender: &str,
        route: RouteAt<'_>,
        task: hw::WorkTask,
        project: String,
    ) -> Option<WorkRecord> {
        let RouteAt {
            id: route_id,
            revision,
        } = route;
        let route = self
            .work
            .config
            .route(route_id)
            .filter(|route| route.revision == revision)?;
        let profile = self.work.config.profile(&route.profile_id)?;
        let me = self.work_host().atem_device_id;
        let permit = host_sender_permits(
            list,
            &me,
            &HostSender {
                host_id: sender,
                admitted: None,
            },
            route,
            HostOp::Task,
        )
        .ok()?;
        let admission = Admission::for_host(list, sender, &permit, route_id, revision)?;
        let principal = host_principal(sender);
        Some(WorkRecord {
            control_gen: self.host.control_gen(&principal),
            principal,
            attachment_owner: String::new(),
            route_id: route_id.to_owned(),
            route_revision: revision,
            profile_id: profile.id.clone(),
            profile_revision: profile.revision,
            project,
            digest: hw::digest(&serde_json::to_vec(&(digest, &task.task_id)).ok()?),
            status: WorkStatus {
                task_id: task.task_id.clone(),
                receipt_id: uuid::Uuid::new_v4().to_string(),
                state: WorkState::Queued,
                detail: "waiting for a ready agent".into(),
                result: None,
                resolved: None,
            },
            task,
            turn_id: None,
            user_message_id: None,
            authorization_expires_at: None,
            message: Some(MessageFrame {
                message_id: message.message_id.clone(),
                mark: None,
            }),
            delegated: Some(admission),
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
        })
    }

    /// Whether an agent recipient's `target` is a session `record`'s route
    /// reaches on this host (a channel member's check, `work_allowed`'s:
    /// its process generation, provider, workspace and launch project).
    fn host_target_ok(
        &self,
        record: &WorkRecord,
        target: &wire::Target,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        let Some(route) = self.work.config.route(&record.route_id) else {
            return false;
        };
        let Some(profile) = self.work.config.profile(&record.profile_id) else {
            return false;
        };
        self.work_host().contains(target)
            && SessionId::parse(&target.session_id)
                .and_then(|id| sessions.get(&id))
                .is_some_and(|s| {
                    s.process_gen == target.process_gen
                        && self.session_matches(s, route, profile)
                        && self.session_project_is(s.id.as_str(), &record.project)
                })
    }

    /// A host sender's `cancel` or `complete` (`result`) of `task_id`
    /// (design II.7), decided in `tx`; false when it waits in the inbox
    /// (its sender's early stops full, ruling R38).
    ///
    /// - Its own task, admitted at its current generation and epoch, from
    ///   a sender that may send now: a cancel finds it `queued` or
    ///   `blocked` (no live attempt) and cancels it (`cancelled before
    ///   submission`); a complete finds it `awaiting_result` with the
    ///   project still covering a task and completes it with the result
    ///   snapshot. Otherwise it isn't reached, and is refused by its own
    ///   object id (ruling R48): `busy` for the task's state, `forbidden`
    ///   when the sender has no authority over it now. Either way the
    ///   message's current status goes to the sender.
    /// - No such task yet: an early stop until its expiry (dropped once
    ///   expired, or when its sender may not send now).
    /// - Another sender's task: nothing, and no status.
    #[allow(clippy::too_many_arguments)]
    fn admit_stop(
        &self,
        tx: &Transaction,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        task_id: &str,
        result: Option<&hw::ContextSnapshot>,
        followups: &mut Vec<Followup>,
    ) -> anyhow::Result<bool> {
        let sender = row.sender_host.as_str();
        let list = &signing.list;
        let standing = may_send(list, sender, row.signed_seq);
        let sends = standing.is_some();
        let Some(mut task) = store.work(task_id)? else {
            let Some(standing) = standing else {
                return Ok(true);
            };
            if row.expires_at <= signing.now_d && !signing.anchored {
                return Ok(true);
            }
            let kind = if result.is_some() {
                "complete"
            } else {
                "cancel"
            };
            return admit::keep_stop(tx, row, task_id, kind, standing);
        };
        if task.principal != host_principal(sender) {
            return Ok(true);
        }
        let me = self.work_host().atem_device_id;
        let current = task
            .delegated
            .as_ref()
            .and_then(|adm| adm.host_admitted())
            .filter(|(host_id, admitted)| {
                sends
                    && host_standing(list, host_id, Some((admitted.generation, admitted.epoch)))
                        .is_ok()
            });
        // What isn't reached is answered by its own id too (ruling R48), so
        // the sending host stops resending it: `busy` when the task's state
        // doesn't allow it, `forbidden` when the sender has no authority
        // over the task now.
        let unreached = match current {
            None => Some("forbidden"),
            // Ruling R46, review N1: `work_cancel`'s delegated rule, the
            // cancel durable on the task first when its attempt hasn't
            // started (`mailbox_cancel`, shared with natives' admission).
            Some(_) if result.is_none() => {
                (!self.mailbox_cancel(store, &mut task, &row.object_id, followups)?)
                    .then_some("busy")
            }
            Some((host_id, admitted)) => {
                let result = result.expect("a complete");
                let covered = host_task_covered(list, &me, host_id, admitted, HostOp::Task).is_ok();
                // An `outcome_unknown` task reconciled first, as the
                // channel's `work_complete` does.
                self.mailbox_reconcile(store, &mut task)?;
                if task.status.state == WorkState::AwaitingResult && !covered {
                    Some("forbidden")
                } else {
                    match self.mailbox_complete(store, &mut task, result)? {
                        Completion::Completed => None,
                        Completion::Again | Completion::Reused | Completion::Unreached => {
                            Some("busy")
                        }
                    }
                }
            }
        };
        let record = match &task.message {
            Some(frame) => store.message(&frame.message_id)?,
            None => None,
        };
        if let Some(record) = record {
            signing.status(tx, store, &record)?;
        }
        if let Some(code) = unreached {
            signing.refusal(tx, sender, &row.object_id, code)?;
        }
        Ok(true)
    }
}

impl HostBridge {
    /// Host sender `principal`'s cancel `cancel_id` of a task whose attempt
    /// was found started (reviews N1, N3): answered `busy` by its own id
    /// (ruling R48), enqueued in `tx`. None while this host can't sign, or
    /// for another principal's.
    pub(super) fn cancel_unreached(
        &self,
        tx: &Transaction,
        principal: &str,
        cancel_id: &str,
    ) -> anyhow::Result<()> {
        let Some(sender) = parse_host_principal(principal) else {
            return Ok(());
        };
        let Some(signing) = self.signing() else {
            return Ok(());
        };
        signing.refusal(tx, sender, cancel_id, "busy")
    }

    /// An `outcome_unknown` task reconciled from its receipt first, as the
    /// channel's `work_cancel` and `work_complete` reconcile one, written
    /// when that changed it: a mailbox stop then finds the state a
    /// channel's would (row 6 review, M5).
    pub(super) fn mailbox_reconcile(
        &self,
        store: &Store,
        task: &mut WorkRecord,
    ) -> anyhow::Result<()> {
        if task.status.state == WorkState::OutcomeUnknown {
            let before = task.status.clone();
            self.reconcile_work(task)?;
            if task.status != before {
                store.save_work(task)?;
            }
        }
        Ok(())
    }

    /// A mailbox `cancel` (its object id `cancel_id`) of `task`, its
    /// sender's own and with current authority, in the admission's
    /// transaction: `work_cancel`'s delegated rule, shared by host senders'
    /// and natives' admission. The task reconciled first
    /// ([`HostBridge::mailbox_reconcile`]). An attempt that hasn't started
    /// (waiting `accepted`, or never admitted: ruling R46) gets the cancel
    /// durable on the task first (`cancel_id`, review N1), so the start
    /// check refuses it and whoever withdraws it (the followup pushed to
    /// `followups`, the dispatch, the start's recovery) settles the task
    /// `cancelled`; with no live attempt, `queued` or `blocked` becomes
    /// `cancelled before submission`. Whether it reached the task (false:
    /// an attempt that started, or a task past `queued` and `blocked`).
    pub(super) fn mailbox_cancel(
        &self,
        store: &Store,
        task: &mut WorkRecord,
        cancel_id: &str,
        followups: &mut Vec<Followup>,
    ) -> anyhow::Result<bool> {
        self.mailbox_reconcile(store, task)?;
        let task_id = task.task.task_id.clone();
        Ok(match store.live_attempt(&task_id)? {
            Some(attempt) if !self.attempt_started(&attempt.attempt_id, &task_id) => {
                task.cancel_id = Some(cancel_id.to_owned());
                store.save_work(task)?;
                followups.push(Followup::Withdraw {
                    task_id,
                    attempt_id: attempt.attempt_id,
                    then: Event::Cancelled,
                });
                true
            }
            Some(_) => false,
            None if matches!(task.status.state, WorkState::Queued | WorkState::Blocked) => {
                task.status.state = WorkState::Cancelled;
                task.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
                store.save_work(task)?;
                true
            }
            None => false,
        })
    }

    /// A mailbox `complete` of `task` with `result`, its sender's own and
    /// with current authority, in the admission's transaction:
    /// `work_complete`'s rule, shared by host senders' and natives'
    /// admission, the task reconciled first. A task awaiting its result
    /// completes with it (`explicit correlated result published`).
    pub(super) fn mailbox_complete(
        &self,
        store: &Store,
        task: &mut WorkRecord,
        result: &hw::ContextSnapshot,
    ) -> anyhow::Result<Completion> {
        self.mailbox_reconcile(store, task)?;
        Ok(match task.status.state {
            WorkState::AwaitingResult => {
                task.status.state = WorkState::Completed;
                task.status.result = Some(result.clone());
                task.status.detail = crate::runtime::host_work::RESULT_PUBLISHED.into();
                store.save_work(task)?;
                Completion::Completed
            }
            WorkState::Completed if task.status.result.as_ref() == Some(result) => {
                Completion::Again
            }
            WorkState::Completed => Completion::Reused,
            _ => Completion::Unreached,
        })
    }

    /// Whether attempt `attempt_id` of `task_id` started: its receipt
    /// `executing` or past it (design I.6.4).
    pub(super) fn attempt_started(&self, attempt_id: &str, task_id: &str) -> bool {
        self.host
            .attempt_receipt(attempt_id, task_id)
            .is_some_and(|rc| {
                attempt_end(
                    SessionAnswer::Receipt(rc.state, rc.detail.as_deref()),
                    false,
                ) == Some(AttemptEnd::Started)
            })
    }
}
