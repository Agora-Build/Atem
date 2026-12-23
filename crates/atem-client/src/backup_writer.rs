//! Writing a K backup (§R9.5 "Writing a backup"), sans-I/O: allocate a
//! version, seal, upload (put-if-absent), publish the `k_backup` entry with
//! the log's CAS, and the `409` paths of both.
//!
//! The caller performs each [`Step`] and feeds the answer back; the writer
//! never sees `K` (the caller seals: the cred agent or Astation holds it)
//! and holds nothing that a restart loses: [`BackupWriter`] is the durable
//! state (store it after every call).
//!
//! - **Allocate:** `blob_version` = 1 + the highest of the newest committed
//!   version in the verified log, every version this writer uploaded and
//!   hasn't committed or discarded, and the `max_occupied` of the last
//!   `409` for this log. So each `409` moves the next attempt strictly
//!   higher; a `max_occupied` more than 1024 above the newest committed
//!   version is relay misbehaviour (stop and report).
//! - A version is **committed** only once a `k_backup` entry in the log
//!   names it; anything else the relay holds is occupied but uncommitted
//!   and never trusted.
//! - **Never a rollback** (#234 7964779752): each seal is re-based on the
//!   log's newest committed `k_backup` ([`BackupWriter::kids_for`]): the
//!   job's own new current kid, if it brings one, then every kid the
//!   newest backup lists but those the job declares pruned. A kid it must
//!   keep whose key the job doesn't hold stops the job
//!   ([`BackupError::MissingKey`]), and the result is checked with
//!   [`check_k_backup_prune`] before each seal and before an entry is
//!   rebuilt on a new head.
use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::backup::KBackupEnvelope;
use crate::encoding::Hash32;
use crate::keys::PublicKey;
use crate::membership::publish::{AppendReply, Prepared, Published, Publisher};
use crate::membership::{
    Action, ChangeRefusal, Conflict, Head, HostNow, Invalid, KBackupRecord, Membership, Stop,
    check_k_backup_prune,
};
use crate::provider::{KeyId, KeyProvider};
use crate::signed::MAX_BACKUP_KEYS;
use crate::signed::SignedObject;

/// A `max_occupied` more than this above the newest committed version is
/// relay misbehaviour.
pub const MAX_VERSION_SKIP: u64 = 1024;

/// What to back up: the `K` sequence (current kid first) for a kit, by a
/// manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupJob {
    /// The kids whose `K` the manager holds and backs up, current first.
    /// A first kid the newest committed `k_backup` doesn't list is the job's
    /// new current kid (a rotation); what is sealed is re-based on that
    /// backup ([`BackupWriter::kids_for`]), so these are the keys the
    /// manager can seal, not the list it commits. A later kid the newest
    /// backup doesn't list is not sealed unless `relist` names it.
    pub kids: Vec<String>,
    /// Kids of the newest committed `k_backup` the job drops on purpose:
    /// trailing ones after its current kid, which `on` for a newer kid
    /// retired (the list can't show it). Empty: every listed kid is kept.
    pub pruned: Vec<String>,
    /// Kids of the job's the newest committed `k_backup` doesn't list that
    /// it lists again, after that backup's kids (never first, never also
    /// pruned): a kid an earlier backup listed and a rollback dropped
    /// (#234 7964779752), never one an `on` retired. Empty: none. The
    /// writer can't see an `on`, so the app drops a kid from `relist` once
    /// an `on` has retired it, and from any saved or resumed job too: a
    /// stale `relist` would re-list the kid after another device pruned it.
    pub relist: Vec<String>,
    /// The kit's recovery key (current or pending).
    pub kit: PublicKey,
    /// The manager's device id (the entry's `signer`).
    pub signer: String,
}

/// The relay's answer to an envelope upload (put-if-absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutReply {
    /// `200`: stored, or the same bytes were already there.
    Stored,
    /// `409 {max_occupied}`: other bytes hold that version.
    Occupied { max_occupied: u64 },
}

/// The next thing the caller does.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Seal the keys of `kids`, in this order, to the job's kit at this
    /// version (`KBackupEnvelope::seal`) and pass it to
    /// [`BackupWriter::sealed`]. `kids` is the job re-based on the newest
    /// committed `k_backup` ([`BackupWriter::kids_for`]): every one is a
    /// kid of the job's.
    Seal {
        blob_version: u64,
        kids: Vec<String>,
    },
    /// Store the writer (it now holds this exact body: §R9.4 rule 1), then
    /// have the manager's key sign it with [`BackupWriter::sign`].
    Sign { body: Value },
    /// Upload these envelope bytes (put-if-absent at this version).
    Put { blob_version: u64, bytes: String },
    /// Append this entry with the log CAS (`expected` = the head it chains
    /// from).
    Append { entry: SignedObject, expected: Head },
    /// The `409` said `more`: fetch `…/entries?after=<after>` and pass them to
    /// [`BackupWriter::fetched`].
    Fetch { after: u64 },
    /// The log's newest committed backup covers the job.
    Done { committed: u64 },
    /// Stopped; nothing more is sent.
    Failed(BackupError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// A `409` reported `max_occupied` more than 1024 above the newest
    /// committed version.
    RelayMisbehaviour { max_occupied: u64, committed: u64 },
    /// The envelope handed to `sealed` isn't the one asked for.
    WrongEnvelope,
    /// The relay returned entries that don't verify, or showed two histories.
    RelayInvalid,
    /// The relay showed conflicting signed history: stop signing.
    Diverged,
    /// Signing the entry failed.
    Sign(Invalid),
    /// The relay's log goes beyond an entry still pending on this device's
    /// clock: wait for it, then start again.
    Waiting { on: Hash32 },
    /// The relay's `409` didn't move the verified log to the head it
    /// reported: try again later.
    RelayInconsistent,
    /// An answer that doesn't fit the current step.
    UnexpectedReply,
    /// The newest committed `k_backup` lists `kid`, which the job neither
    /// holds nor declares pruned: sealing without it would drop a key the
    /// account still uses (#234 7964779752). Get its grant, then back up
    /// again.
    MissingKey { kid: String },
    /// The re-based kids are more than a backup holds (`count` of
    /// [`MAX_BACKUP_KEYS`]): prune retired kids first.
    TooManyKids { count: usize },
    /// The job names no kid to back up.
    NoKids,
    /// The job's `relist` names `kid`, which it also prunes or which is its
    /// own current kid.
    BadRelist { kid: String },
    /// The signer guard refuses the re-based `k_backup`
    /// ([`check_k_backup_prune`]): a declared prune that isn't trailing, an
    /// older kid as the current one, a full log.
    Refused(ChangeRefusal),
}

/// What became of the `k_backup` entry a saved writer state holds, against
/// a verified log ([`BackupWriter::saved_entry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedEntry {
    /// No entry was prepared: nothing was signed.
    Nothing,
    /// The entry was prepared and never signed: never sent.
    Unsigned,
    /// The log holds the entry at `seq`: it committed.
    Committed { seq: u64 },
    /// Another entry holds `seq`, or the log goes on from another head than
    /// the one it was built on: it never commits.
    Lost { seq: u64 },
    /// The log still ends at the head it was built on. After a fresh full
    /// fetch the entry did not commit (an append either committed or it
    /// didn't). Fetch again right before redrafting, and ask again if the
    /// log has moved. The one residual: an old append still in flight that
    /// lands after the fetch.
    Unanswered { seq: u64 },
    /// The log is behind the head it was built on: fetch the relay's log
    /// first.
    Behind,
}

/// What was discarded durably: an envelope, and an entry that was sent and
/// can never be named (a `k_backup` naming a version ≥ ours won the CAS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discarded {
    Envelope {
        blob_version: u64,
        backup_hash: Hash32,
    },
    Entry {
        entry_hash: Hash32,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum Phase {
    Seal {
        blob_version: u64,
        kids: Vec<String>,
    },
    /// The body is stored; next the signature, then the upload (a new
    /// envelope) or the append (an entry rebuilt on a new head).
    Sign {
        then_upload: bool,
    },
    Upload,
    Publish,
    Fetch {
        after: u64,
        lost: Option<Hash32>,
    },
    Done {
        committed: u64,
    },
    Failed(BackupError),
}

/// The writer's durable state.
#[derive(Debug, Clone, PartialEq)]
pub struct BackupWriter {
    job: BackupJob,
    phase: Phase,
    envelope: Option<KBackupEnvelope>,
    /// Versions uploaded and not yet committed or discarded.
    uploaded: BTreeSet<u64>,
    last_max_occupied: Option<u64>,
    publisher: Publisher,
    discarded: Vec<Discarded>,
}

impl BackupWriter {
    /// Starts a backup on the writer's verified log: the first allocation.
    pub fn start(log: &Membership, job: BackupJob) -> (BackupWriter, Step) {
        let mut writer = BackupWriter {
            job,
            phase: Phase::Done { committed: 0 },
            envelope: None,
            uploaded: BTreeSet::new(),
            last_max_occupied: None,
            publisher: Publisher::new(),
            discarded: Vec::new(),
        };
        let step = writer.allocate(log);
        (writer, step)
    }

    pub fn job(&self) -> &BackupJob {
        &self.job
    }

    /// Everything discarded so far, in order.
    pub fn discarded(&self) -> &[Discarded] {
        &self.discarded
    }

    pub fn envelope(&self) -> Option<&KBackupEnvelope> {
        self.envelope.as_ref()
    }

    /// The version of the newest committed backup in `log` (0: none).
    pub fn committed(log: &Membership) -> u64 {
        log.k_backup().map_or(0, |r| r.blob_version)
    }

    /// What this job seals on `log` (§R9.5; #234 7964779752): its own new
    /// current kid, when `kids[0]` is a kid the newest committed `k_backup`
    /// doesn't list, then every kid that backup lists except the ones the
    /// job declares pruned (a declared kid the backup no longer lists is
    /// already gone), then the `relist` kids it doesn't list. Any other job
    /// kid that backup doesn't list is not sealed. With no committed
    /// `k_backup` (the account's first key), the job's kids, nothing to
    /// prune. Refused when the job names no kid, when a kid to keep or to
    /// re-list isn't one of the job's ([`BackupError::MissingKey`]), when
    /// `relist` names a pruned kid or the job's current one, when there are
    /// more than a backup holds, and when [`check_k_backup_prune`] refuses
    /// it (a prune that isn't trailing, an older kid first, a re-listed kid
    /// no backup listed, a full log).
    pub fn kids_for(&self, log: &Membership) -> Result<Vec<String>, BackupError> {
        let job = &self.job;
        if job.kids.is_empty() {
            return Err(BackupError::NoKids);
        }
        if let Some(kid) = job
            .relist
            .iter()
            .find(|kid| job.pruned.contains(kid) || job.kids.first() == Some(kid))
        {
            return Err(BackupError::BadRelist { kid: kid.clone() });
        }
        if let Some(kid) = job.relist.iter().find(|kid| !job.kids.contains(kid)) {
            return Err(BackupError::MissingKey { kid: kid.clone() });
        }
        let newest = log.k_backup().map(|record| record.kids.as_slice());
        let kids: Vec<String> = match newest {
            None => {
                if let Some(kid) = job.pruned.first() {
                    return Err(BackupError::Refused(
                        ChangeRefusal::KBackupPruneNotTrailing { kid: kid.clone() },
                    ));
                }
                job.kids.clone()
            }
            Some(newest) => {
                let new_current = job.kids.first().filter(|kid| !newest.contains(kid));
                // Never the job's current kid (refused above).
                let relisted = job.relist.iter().filter(|kid| !newest.contains(kid));
                new_current
                    .into_iter()
                    .chain(newest.iter().filter(|kid| !job.pruned.contains(kid)))
                    .chain(relisted)
                    .cloned()
                    .collect()
            }
        };
        if let Some(kid) = kids.iter().find(|kid| !job.kids.contains(kid)) {
            return Err(BackupError::MissingKey { kid: kid.clone() });
        }
        if kids.len() > MAX_BACKUP_KEYS {
            return Err(BackupError::TooManyKids { count: kids.len() });
        }
        let pruned: Vec<String> = job
            .pruned
            .iter()
            .filter(|kid| newest.is_some_and(|newest| newest.contains(kid)))
            .cloned()
            .collect();
        // Only the kids are judged: a `k_backup` is never paced, and the
        // version and hash are the verifier's.
        let action = Action::KBackup(KBackupRecord {
            blob_version: 1,
            kids: kids.clone(),
            recovery_key: job.kit.clone(),
            backup_hash: Hash32([0; 32]),
        });
        check_k_backup_prune(log, &action, 0, &pruned).map_err(BackupError::Refused)?;
        Ok(kids)
    }

    /// The log's newest committed backup covers this `K` sequence and the
    /// current kit: nothing more to write.
    pub fn covers(log: &Membership, kids: &[String]) -> bool {
        log.k_backup()
            .is_some_and(|r| r.kids == kids && r.recovery_key == *log.recovery_key())
    }

    /// The new `K`'s current kid may be used: a committed `k_backup` in the
    /// log names it first (§R9.5 step 4, "before first use").
    pub fn may_use_k(log: &Membership, kid: &str) -> bool {
        log.k_backup()
            .is_some_and(|r| r.kids.first().map(String::as_str) == Some(kid))
    }

    /// After a restart (§R9.5 step 6): resend the stored bytes in order, the
    /// upload (idempotent) and then the entry (CAS). A `409` on the resent
    /// upload means the relay collected the envelope and another writer took
    /// the version: allocation goes on above it.
    pub fn restart(&mut self) -> Step {
        // A body stored without its signature is signed again (same body,
        // same entry_hash); that is `Phase::Sign`, resumed as is.
        if self.phase == Phase::Publish && self.envelope.is_some() {
            self.phase = Phase::Upload;
        }
        self.resume()
    }

    /// Whether `log`'s newest committed backup covers what this job would
    /// seal on it, with the current kit.
    fn covered(&self, log: &Membership) -> bool {
        self.job.kit == *log.recovery_key()
            && self
                .kids_for(log)
                .is_ok_and(|kids| Self::covers(log, &kids))
    }

    /// The current step (to send again, e.g. after a timeout).
    pub fn resume(&self) -> Step {
        match &self.phase {
            Phase::Seal { blob_version, kids } => Step::Seal {
                blob_version: *blob_version,
                kids: kids.clone(),
            },
            Phase::Sign { .. } => match self.publisher.prepared() {
                Some(prepared) => Step::Sign {
                    body: prepared.body.clone(),
                },
                None => Step::Failed(BackupError::UnexpectedReply),
            },
            Phase::Upload => {
                let envelope = self.envelope.as_ref().expect("uploading an envelope");
                Step::Put {
                    blob_version: envelope.blob_version,
                    bytes: envelope.jcs(),
                }
            }
            Phase::Publish => match self.publisher.outstanding() {
                Some((entry, expected)) => Step::Append {
                    entry: entry.object().clone(),
                    expected,
                },
                None => Step::Failed(BackupError::UnexpectedReply),
            },
            Phase::Fetch { after, .. } => Step::Fetch { after: *after },
            Phase::Done { committed } => Step::Done {
                committed: *committed,
            },
            Phase::Failed(error) => Step::Failed(error.clone()),
        }
    }

    fn allocate(&mut self, log: &Membership) -> Step {
        let committed = Self::committed(log);
        if let Some(max) = self.last_max_occupied
            && max > committed.saturating_add(MAX_VERSION_SKIP)
        {
            return self.fail(BackupError::RelayMisbehaviour {
                max_occupied: max,
                committed,
            });
        }
        let highest = [
            committed,
            self.uploaded.iter().next_back().copied().unwrap_or(0),
            self.last_max_occupied.unwrap_or(0),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        let kids = match self.kids_for(log) {
            Ok(kids) => kids,
            Err(error) => return self.fail(error),
        };
        let blob_version = highest + 1;
        self.phase = Phase::Seal {
            blob_version,
            kids: kids.clone(),
        };
        Step::Seal { blob_version, kids }
    }

    fn fail(&mut self, error: BackupError) -> Step {
        self.phase = Phase::Failed(error.clone());
        Step::Failed(error)
    }

    fn done(&mut self, log: &Membership) -> Step {
        let committed = Self::committed(log);
        self.phase = Phase::Done { committed };
        Step::Done { committed }
    }

    /// The caller sealed the asked version (step 2): the envelope and the
    /// prepared entry are stored, then the entry is signed. Next: upload.
    /// A log that moved since the seal was asked, so that the job re-bases
    /// on other kids, drops the envelope and asks for a new seal.
    pub fn sealed(&mut self, log: &Membership, envelope: KBackupEnvelope, signed_at: u64) -> Step {
        let Phase::Seal {
            blob_version,
            ref kids,
        } = self.phase
        else {
            return Step::Failed(BackupError::UnexpectedReply);
        };
        let fits = envelope.blob_version == blob_version
            && envelope.kids == *kids
            && envelope.recovery_key == self.job.kit
            && envelope.account_id == log.account_id()
            && envelope.genesis_hash == log.genesis_hash();
        if !fits {
            return Step::Failed(BackupError::WrongEnvelope);
        }
        match self.kids_for(log) {
            Ok(now) if now == envelope.kids => {}
            Ok(_) => return self.allocate(log),
            Err(error) => return self.fail(error),
        }
        if let Err(error) = self.draft_entry(log, &envelope, signed_at) {
            return self.fail(error);
        }
        self.envelope = Some(envelope);
        self.phase = Phase::Sign { then_upload: true };
        self.resume()
    }

    /// Signs the stored body with the manager's key (§R9.4 rule 1: after the
    /// body was stored). Next: the upload, or the append of a rebuilt entry.
    pub fn sign(&mut self, provider: &dyn KeyProvider, key: &KeyId) -> Step {
        let Phase::Sign { then_upload } = self.phase else {
            return Step::Failed(BackupError::UnexpectedReply);
        };
        if let Err(e) = self.publisher.sign(provider, key, None) {
            return self.fail(match e {
                crate::membership::publish::PublishError::Sign(invalid) => {
                    BackupError::Sign(invalid)
                }
                _ => BackupError::UnexpectedReply,
            });
        }
        self.phase = if then_upload {
            Phase::Upload
        } else {
            Phase::Publish
        };
        self.resume()
    }

    fn draft_entry(
        &mut self,
        log: &Membership,
        envelope: &KBackupEnvelope,
        signed_at: u64,
    ) -> Result<(), BackupError> {
        let action = Action::KBackup(KBackupRecord {
            blob_version: envelope.blob_version,
            kids: envelope.kids.clone(),
            recovery_key: envelope.recovery_key.clone(),
            backup_hash: envelope.backup_hash(),
        });
        let body = log.draft(&self.job.signer, signed_at, &action);
        self.publisher = Publisher::new();
        self.publisher
            .prepare(log, body)
            .map_err(|_| BackupError::UnexpectedReply)?;
        Ok(())
    }

    fn discard_envelope(&mut self) {
        if let Some(envelope) = self.envelope.take() {
            self.uploaded.remove(&envelope.blob_version);
            self.discarded.push(Discarded::Envelope {
                blob_version: envelope.blob_version,
                backup_hash: envelope.backup_hash(),
            });
        }
        self.publisher = Publisher::new();
    }

    /// The relay's answer to the upload (step 3).
    pub fn put_reply(&mut self, log: &Membership, reply: PutReply) -> Step {
        if self.phase != Phase::Upload {
            return Step::Failed(BackupError::UnexpectedReply);
        }
        match reply {
            PutReply::Stored => {
                let version = self.envelope.as_ref().expect("uploading").blob_version;
                self.uploaded.insert(version);
                self.phase = Phase::Publish;
                self.resume()
            }
            PutReply::Occupied { max_occupied } => {
                self.discard_envelope();
                self.last_max_occupied =
                    Some(self.last_max_occupied.unwrap_or(0).max(max_occupied));
                if self.covered(log) {
                    return self.done(log);
                }
                self.allocate(log)
            }
        }
    }

    /// The relay's answer to the CAS append (steps 4 and 5). `log` is the
    /// writer's verified log: a `409`'s entries are verified into it.
    /// `signed_at` is used if the entry must be rebuilt on a new head.
    pub fn append_reply(
        &mut self,
        log: &mut Membership,
        reply: AppendReply,
        now: &HostNow,
        signed_at: u64,
    ) -> Step {
        if self.phase != Phase::Publish {
            return Step::Failed(BackupError::UnexpectedReply);
        }
        let sent = self.publisher.outstanding().map(|(e, _)| e.hash());
        let ours = self.envelope.as_ref().expect("publishing").blob_version;
        match self.publisher.reply(reply, log, now) {
            Ok(Published::Committed(_)) => {
                self.uploaded.remove(&ours);
                self.envelope = None;
                self.done(log)
            }
            Ok(Published::StoredPending { .. }) => {
                // Committed at the relay; our log applies it once the entry it
                // depends on takes effect here.
                self.uploaded.remove(&ours);
                self.envelope = None;
                self.phase = Phase::Done { committed: ours };
                Step::Done { committed: ours }
            }
            Ok(Published::LostRace { .. }) => self.after_loss(log, sent, signed_at),
            Ok(Published::Waiting { on, .. }) => self.fail(BackupError::Waiting { on }),
            Ok(Published::RelayInconsistent { .. }) => self.fail(BackupError::RelayInconsistent),
            Ok(Published::FetchMore { after, .. }) => {
                self.phase = Phase::Fetch { after, lost: sent };
                self.resume()
            }
            Ok(Published::Diverged { .. }) => self.fail(BackupError::Diverged),
            Ok(Published::RelayInvalid { .. }) => self.fail(BackupError::RelayInvalid),
            Err(_) => Step::Failed(BackupError::UnexpectedReply),
        }
    }

    /// The rest of a `409`'s entries (`…/entries?after=`), verified into
    /// `log` before anything is rebuilt.
    pub fn fetched(
        &mut self,
        log: &mut Membership,
        entries: &[SignedObject],
        more: bool,
        now: &HostNow,
        signed_at: u64,
    ) -> Step {
        let Phase::Fetch { lost, .. } = self.phase else {
            return Step::Failed(BackupError::UnexpectedReply);
        };
        let before = log.head();
        let eval = log.evaluate_objects(entries, now);
        let stop = eval.stop.clone();
        *log = eval.next;
        match stop {
            Some(Stop::Invalid { .. }) => return self.fail(BackupError::RelayInvalid),
            // Unverified entries that don't chain from ours: not signed
            // conflicting history; give up for now and refetch later.
            Some(Stop::NeedBefore { .. }) => return self.fail(BackupError::RelayInconsistent),
            Some(Stop::Frozen)
            | Some(Stop::Conflict {
                outcome: Conflict::Freeze,
                ..
            }) => return self.fail(BackupError::Diverged),
            Some(Stop::Deferred { on, .. }) => return self.fail(BackupError::Waiting { on }),
            Some(Stop::Conflict {
                outcome: Conflict::Ignored(_),
                ..
            }) => return self.fail(BackupError::RelayInconsistent),
            _ => {}
        }
        if more {
            // A page that says more follow must move the log; otherwise the
            // relay could keep us fetching forever.
            if log.head() == before {
                return self.fail(BackupError::RelayInconsistent);
            }
            self.phase = Phase::Fetch {
                after: log.head().seq,
                lost,
            };
            return self.resume();
        }
        self.after_loss(log, lost, signed_at)
    }

    /// Step 5 after the log moved under our entry.
    fn after_loss(&mut self, log: &Membership, sent: Option<Hash32>, signed_at: u64) -> Step {
        let ours = self.envelope.as_ref().expect("publishing").blob_version;
        if Self::committed(log) >= ours {
            // A `k_backup` naming a version ≥ ours won: ours can never be
            // named. Discard both.
            self.discard_envelope();
            if let Some(entry_hash) = sent {
                self.discarded.push(Discarded::Entry { entry_hash });
            }
            if self.covered(log) {
                return self.done(log);
            }
            // Re-based on the backup that won: its kids kept, or the job
            // stops for a key it lacks.
            return self.allocate(log);
        }
        // An unrelated entry won the seq: keep the uploaded envelope (its
        // bytes don't depend on the head) and rebuild only the entry, if the
        // kit it names is still current or pending.
        let kit_named = *log.recovery_key() == self.job.kit
            || log.pending_recovery_keys().any(|k| *k == self.job.kit);
        if !kit_named {
            self.discard_envelope();
            self.job.kit = log.recovery_key().clone();
            return self.allocate(log);
        }
        let envelope = self.envelope.clone().expect("publishing");
        // A lower version committed meanwhile can name other kids: the
        // envelope is rebuilt on the new head only while the job still
        // re-bases on its kids, else it is sealed again (or the job stops).
        match self.kids_for(log) {
            Ok(kids) if kids == envelope.kids => {}
            Ok(_) => {
                self.discard_envelope();
                return self.allocate(log);
            }
            Err(error) => return self.fail(error),
        }
        match self.draft_entry(log, &envelope, signed_at) {
            Ok(()) => {
                self.phase = Phase::Sign { then_upload: false };
                self.resume()
            }
            Err(error) => self.fail(error),
        }
    }

    /// The prepared entry (durable).
    pub fn prepared(&self) -> Option<&Prepared> {
        self.publisher.prepared()
    }

    /// The writer's durable form (§R9.5 "Writing a backup" step 2, §R9.4
    /// rules 1 and 4): the job, the phase, the envelope and its version, the
    /// versions uploaded and not committed, the last `max_occupied`, the
    /// prepared entry and what was discarded. Store it after every call that
    /// returns a step, before acting on the step. `None` once nothing is in
    /// flight (`Done`, `Failed`).
    pub fn to_json(&self) -> Option<Value> {
        let phase = match &self.phase {
            Phase::Seal { blob_version, kids } => {
                json!({"name": "seal", "blob_version": blob_version, "kids": kids})
            }
            Phase::Sign { then_upload } => json!({"name": "sign", "then_upload": then_upload}),
            Phase::Upload => json!({"name": "upload"}),
            Phase::Publish => json!({"name": "publish"}),
            Phase::Fetch { after, lost } => {
                json!({"name": "fetch", "after": after, "lost": lost.map(|h| h.to_hex())})
            }
            Phase::Done { .. } | Phase::Failed(_) => return None,
        };
        let discarded: Vec<Value> = self
            .discarded
            .iter()
            .map(|d| match d {
                Discarded::Envelope {
                    blob_version,
                    backup_hash,
                } => json!({"envelope": {"blob_version": blob_version, "backup_hash": backup_hash.to_hex()}}),
                Discarded::Entry { entry_hash } => json!({"entry": entry_hash.to_hex()}),
            })
            .collect();
        Some(json!({
            "v": 2,
            "job": {
                "kids": self.job.kids,
                "pruned": self.job.pruned,
                "relist": self.job.relist,
                "kit": self.job.kit.to_json(),
                "signer": self.job.signer,
            },
            "phase": phase,
            "envelope": self.envelope.as_ref().map(KBackupEnvelope::to_json),
            "uploaded": self.uploaded.iter().collect::<Vec<_>>(),
            "last_max_occupied": self.last_max_occupied,
            "prepared": self.publisher.prepared().map(Prepared::to_json),
            "discarded": discarded,
        }))
    }

    /// What became of the entry in a saved writer state of any version (an
    /// earlier build's `v: 1` too, which [`BackupWriter::from_json`]
    /// refuses), judged against `log`, the relay's log verified up to its
    /// head: only its `prepared` part is read, nothing is resumed or sent.
    /// What an app does with a state it can't resume (never resend its
    /// bytes): atem-client-bindings.md, "A saved writer state from an
    /// earlier build". Refuses a state whose prepared entry is another
    /// account's or another log's.
    pub fn saved_entry(saved: &Value, log: &Membership) -> Result<SavedEntry, Invalid> {
        let prepared = match saved.get("prepared") {
            None | Some(Value::Null) => return Ok(SavedEntry::Nothing),
            Some(value) => Prepared::from_json(value)?,
        };
        let genesis = log.genesis_hash().to_hex();
        if prepared.body["account_id"].as_str() != Some(log.account_id())
            || prepared.body["genesis_hash"].as_str() != Some(genesis.as_str())
        {
            return Err(Invalid::Malformed("the saved entry is another log's"));
        }
        let Some(entry) = &prepared.signed else {
            return Ok(SavedEntry::Unsigned);
        };
        let seq = entry.seq;
        if let Some(at) = log.entry(seq) {
            return Ok(if at.hash() == entry.hash() {
                SavedEntry::Committed { seq }
            } else {
                SavedEntry::Lost { seq }
            });
        }
        let expected = prepared.expected;
        Ok(match log.entry(expected.seq) {
            Some(at) if at.hash() == expected.hash => SavedEntry::Unanswered { seq },
            Some(_) => SavedEntry::Lost { seq },
            None => SavedEntry::Behind,
        })
    }

    /// A writer resumed from [`BackupWriter::to_json`] after a restart, and
    /// the step to perform: the one it stood at (the same body is signed
    /// again, never a sibling), except that an append in flight resends the
    /// upload first (§R9.5 step 6). Refuses parts that don't belong
    /// together (phase, envelope, prepared entry, job).
    pub fn from_json(value: &Value) -> Result<(BackupWriter, Step), Invalid> {
        let bad = |what: &'static str| Invalid::Malformed(what);
        let o = value.as_object().ok_or(bad("writer state"))?;
        if o.get("v").and_then(Value::as_u64) != Some(2) || o.len() != 8 {
            return Err(bad("writer state"));
        }
        let job = o.get("job").and_then(Value::as_object).ok_or(bad("job"))?;
        if job.len() != 5 {
            return Err(bad("job"));
        }
        let strings = |v: Option<&Value>, what: &'static str| {
            v.and_then(Value::as_array)
                .ok_or(bad(what))?
                .iter()
                .map(|k| k.as_str().map(str::to_owned).ok_or(bad(what)))
                .collect::<Result<Vec<_>, _>>()
        };
        let kids = strings(job.get("kids"), "job kids")?;
        let pruned = strings(job.get("pruned"), "job pruned")?;
        let relist = strings(job.get("relist"), "job relist")?;
        let kit = PublicKey::from_json_as(
            job.get("kit").ok_or(bad("job kit"))?,
            crate::keys::Alg::Ed25519,
        )
        .map_err(|_| bad("job kit"))?;
        let signer = job
            .get("signer")
            .and_then(Value::as_str)
            .ok_or(bad("job signer"))?
            .to_owned();
        let u64_of = |v: Option<&Value>, what| v.and_then(Value::as_u64).ok_or(bad(what));
        let phase_v = o
            .get("phase")
            .and_then(Value::as_object)
            .ok_or(bad("phase"))?;
        let phase = match phase_v.get("name").and_then(Value::as_str) {
            Some("seal") => Phase::Seal {
                blob_version: u64_of(phase_v.get("blob_version"), "phase")?,
                kids: strings(phase_v.get("kids"), "phase")?,
            },
            Some("sign") => Phase::Sign {
                then_upload: phase_v
                    .get("then_upload")
                    .and_then(Value::as_bool)
                    .ok_or(bad("phase"))?,
            },
            Some("upload") => Phase::Upload,
            Some("publish") => Phase::Publish,
            Some("fetch") => Phase::Fetch {
                after: u64_of(phase_v.get("after"), "phase")?,
                lost: match phase_v.get("lost") {
                    Some(Value::String(h)) => Some(Hash32::from_hex(h).map_err(|_| bad("phase"))?),
                    _ => None,
                },
            },
            _ => return Err(bad("phase")),
        };
        let envelope = match o.get("envelope") {
            Some(Value::Null) | None => None,
            Some(v) => {
                let bytes = crate::canonical::jcs(v).map_err(|_| bad("envelope"))?;
                Some(KBackupEnvelope::parse(bytes.as_bytes()).map_err(|_| bad("envelope"))?)
            }
        };
        let uploaded = o
            .get("uploaded")
            .and_then(Value::as_array)
            .ok_or(bad("uploaded"))?
            .iter()
            .map(|v| v.as_u64().ok_or(bad("uploaded")))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let last_max_occupied = match o.get("last_max_occupied") {
            Some(Value::Null) | None => None,
            v => Some(u64_of(v, "last_max_occupied")?),
        };
        let prepared = match o.get("prepared") {
            Some(Value::Null) | None => None,
            Some(v) => Some(Prepared::from_json(v)?),
        };
        let discarded = o
            .get("discarded")
            .and_then(Value::as_array)
            .ok_or(bad("discarded"))?
            .iter()
            .map(|d| {
                if let Some(e) = d.get("envelope") {
                    Ok(Discarded::Envelope {
                        blob_version: u64_of(e.get("blob_version"), "discarded")?,
                        backup_hash: Hash32::from_hex(
                            e.get("backup_hash")
                                .and_then(Value::as_str)
                                .ok_or(bad("discarded"))?,
                        )
                        .map_err(|_| bad("discarded"))?,
                    })
                } else {
                    Ok(Discarded::Entry {
                        entry_hash: Hash32::from_hex(
                            d.get("entry")
                                .and_then(Value::as_str)
                                .ok_or(bad("discarded"))?,
                        )
                        .map_err(|_| bad("discarded"))?,
                    })
                }
            })
            .collect::<Result<Vec<_>, Invalid>>()?;
        // What each phase needs to go on.
        let ok = match &phase {
            Phase::Seal { .. } => prepared.is_none(),
            Phase::Sign { .. } => prepared.is_some() && envelope.is_some(),
            Phase::Upload => {
                envelope.is_some() && prepared.as_ref().is_some_and(|p| p.signed.is_some())
            }
            Phase::Publish => {
                envelope.is_some() && prepared.as_ref().is_some_and(|p| p.signed.is_some())
            }
            Phase::Fetch { .. } => envelope.is_some(),
            Phase::Done { .. } | Phase::Failed(_) => false,
        };
        if !ok {
            return Err(bad("writer state for its phase"));
        }
        // What is sealed, or to be sealed, is the job's keys.
        let the_jobs = |sealed: &[String]| sealed.iter().all(|kid| kids.contains(kid));
        if let Phase::Seal { kids: sealing, .. } = &phase
            && !the_jobs(sealing)
        {
            return Err(bad("the seal is not the job's"));
        }
        if let Some(e) = &envelope
            && (!the_jobs(&e.kids) || e.recovery_key != kit)
        {
            return Err(bad("the envelope is not the job's"));
        }
        // The prepared body is the job's signer's `k_backup` naming the
        // stored envelope.
        if let Some(p) = &prepared {
            let record = &p.body["k_backup"];
            let names_envelope = envelope.as_ref().is_some_and(|e| {
                record["blob_version"].as_u64() == Some(e.blob_version)
                    && record["backup_hash"].as_str() == Some(e.backup_hash().to_hex().as_str())
            });
            if p.body["action"] != "k_backup"
                || p.body["signer"].as_str() != Some(signer.as_str())
                || !names_envelope
            {
                return Err(bad(
                    "the prepared entry is not the job's k_backup of the envelope",
                ));
            }
        }
        // §R9.5 step 6: after a restart the upload is resent before the
        // entry (the relay may have collected an envelope it never saw
        // named), as `restart` does.
        let phase = match phase {
            Phase::Publish => Phase::Upload,
            other => other,
        };
        let writer = BackupWriter {
            job: BackupJob {
                kids,
                pruned,
                relist,
                kit,
                signer,
            },
            phase,
            envelope,
            uploaded,
            last_max_occupied,
            publisher: Publisher::resume(prepared),
            discarded,
        };
        let step = writer.resume();
        Ok((writer, step))
    }
}
