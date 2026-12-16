//! The host's acknowledgments of control records to its own Station
//! (host-work-v1 §11.4 "Acknowledgments", wire rules 9 and 10 (O5); the
//! delegated host-work design I.5.5, I.5.8 "Acknowledgment" and "Delivery
//! progress is not application"; step 4's Decision 20): the results a host
//! owes its Station, written in the transaction that applies their records,
//! sent once it committed, and sent again as §11.4 says. Only with
//! the control feeds on: the book and its table exist only then (the feed
//! store's [`super::feeds::FeedStore::with_acks`]).
//!
//! - **Durable before acknowledged.** A record's result is written in the
//!   record's own transaction (the feed store's `FeedTx`:
//!   [`AckBook::on_committed`]) with its effects, its intents and the scan
//!   cursor, and goes only once that transaction committed: the bridge
//!   sends at the end of its Station step, after the records' followups
//!   (a revoke's session-v1 fence included). A crash at any point loses no
//!   result: a row stays until a connection took it with no refusal, and a
//!   restart sends what the book holds again. A sent mark that can't be
//!   written is kept in memory: nothing goes again on that connection.
//! - **What a result says.** Exactly the state's per-effect results for
//!   that application (`Applied::effects`; a re-verified pending record's
//!   `Reapplied::applied.effects`): each effect not in force with the
//!   state's reason (O5), written by the shared core's builder
//!   (`ControlAck::to_json`), never `write_intent`'s boolean. The same
//!   record applied again (a `pending` one that applies, a `duplicate`) is
//!   acknowledged again with that result. A collision (the state's verdict,
//!   `Why::Collision`: another body under a `record_id` its principal's
//!   record counted with) is never kept, whether or not the first body's
//!   result still is: logged once, acknowledged nowhere, so it can't make
//!   the Station refuse an ack carrying others. Another body the state
//!   took as no collision (the body held never counted: `pending` or
//!   `refused`) replaces the result held, and goes in an ack of its own
//!   (the Station may track the first body under that id). A row that
//!   doesn't read, or that the writer wouldn't take, is skipped, kept as it
//!   is, and logged once with no content.
//! - **What an ack names.** The host's own claim (the account, the root,
//!   the host id and trust generation of the identity its store is bound
//!   to), and the host's own Station's feed and its cursor as committed now,
//!   whatever feed a result's record was read from (wire rule 9): a
//!   feedless result (a record carried over a channel), and a re-verified
//!   one whose feed a reset has replaced since (**Atem's reading, for
//!   Astation**: a result names its record, the ack's feed and cursor say
//!   how far the host reads the feed it reads now). A result read from
//!   another Station's feed (one the host has left) is dropped unsent: the
//!   host has no link to that Station.
//! - **Resends** (§11.4). In-force results (`applied` or `duplicate`) of
//!   `revoke` and `interrupt_running` records are kept: a service's own
//!   revoke's (signed with its key) is sent again on every connection and
//!   every [`RESEND_EVERY_MS`] on `D` until its `issued_at` plus
//!   [`RESEND_FOR_MS`], then dropped; any other (a native's record, an
//!   `interrupt_running`) once per connection. Every other result goes once,
//!   and stays until its connection ends with no `control_ack_refused` (or
//!   [`ONCE_KEPT_MS`] pass on it with none); on a refused connection it goes
//!   again on the next, and after a restart once more.
//!   **Bounded (Atem's reading, for Astation):** at most
//!   [`RESENT_PER_PRINCIPAL`] results of a principal that are entirely
//!   `duplicate`, once per connection, are kept for resending, its first
//!   ones (§11.4 says "at most once per connection"; the Station counts
//!   each effect once per host, whichever record said so), so a Station
//!   that re-issues stops without end can't grow the book. A result that
//!   puts an effect in force (`applied`: once per effect) and a service's
//!   own revoke (bounded by its 25 hours) are always kept (review I1).
//! - **A connection** is a link generation on its socket
//!   ([`StationLink`]): a restart, a reconnection and a re-authentication
//!   each start a new one. Nothing goes on one before the Station's
//!   `heads` came there (the bridge's `acks_due`): until it associated the
//!   link (through Astation's `:8080`, until the host's route proof
//!   verified) the Station refuses its calls, and a refusal holds the
//!   connection (below).
//! - **A refusal** (`control_ack_refused`, Decision 20) advances nothing
//!   here: no result is taken as delivered, dropped or moved on; the sync
//!   closes the gates. **Atem's reading:** nothing more is sent on the
//!   connection the refused ack went on (an ack's claim is its link's
//!   association or it isn't, so the next one there would be refused too,
//!   and closing the gates again with each); the book goes on at the next
//!   connection, where everything sent on the refused one goes again: its
//!   results read as never sent (in memory; ruling T36b, N4), so a second
//!   refused connection in a row that never took one loses none.
//! - **Delivered** (for an opted-out host's start, `host_work::Kept`: a
//!   removed service's revoke stops keeping the control feeds only once
//!   nothing is owed for its records; the removal: agreed with Astation,
//!   #120 7450924202; the acknowledgments: Atem's own condition, stricter
//!   than that answer). A result kept only to go again once per connection
//!   is delivered once a connection it went on ended with no refusal, or
//!   lasted [`ONCE_KEPT_MS`] with none: the rule that spends a result that
//!   goes once, judged where it would spend one, at the book's next write
//!   after that connection ended (the next connection's first, as a rule)
//!   or once the time passed on the same one. The book records it in the
//!   row then (`delivered_gen`; kept when the result goes again; cleared
//!   when a new result replaces it). A refusal, or a suspension (for every
//!   connection on its socket), read before that judgement leaves no mark:
//!   what went there reads as never sent and is judged afresh where it goes
//!   next. One read after it doesn't undo a mark already written, just as
//!   it doesn't bring back a result that goes once already spent (the
//!   result still goes again). Nothing the book sends depends on the mark,
//!   and a mark that doesn't read is none. A mark whose write fails leaves
//!   the row owed. [`AckBook::owed`] reads it, read only: a row with no
//!   mark, one that goes once (until spent), a service's own revoke (until
//!   the book drops it, its window over), and a row that doesn't read are
//!   owed.
//! - **The cursor** ("the ack of the cursor itself goes on"). An ack also
//!   goes when the committed cursor moved since the last ack of this run,
//!   with whatever results are due (none, for a page with no record).
//! - **A host sender's revoke entry** (wire rules 3 to 6, 9 and 10: rule
//!   4's entry form, [`Acked::entry`]; design II.3.1, "Reporting a revoke
//!   as applied"), with `host.senders` on: written in the transaction that
//!   writes the entry's effects on host senders' tasks with host-work's
//!   applied device-list `seq` (`host_senders_pass`), naming the entry
//!   (`seq`, `entry_hash`) and that applied `seq`; its revocation, and its
//!   interrupt when it asked for one, `applied`. Feedless (rule 9: the ack
//!   names the host's own Station's feed and cursor), in force and bounded
//!   by no deadline: once per connection, as §11.4 says, and kept; once
//!   host-work applied a later `host_sender_readmit` of the same host, kept
//!   but never sent again ([`AckBook::on_readmitted`], `superseded_by`).
//!   Due only with `host.senders` on: with it off, rows an earlier run
//!   wrote wait as they are. Never `pending` (**Atem's readings, for
//!   Astation's confirmation**: host-work writes an entry's effects in the
//!   pass after the device list commits it, and while it can't write them
//!   it can't write a result either). A store whose feeds aren't loaded for
//!   its identity (its control state doesn't read) owes it in the table
//!   ([`AckBook::owe`]), for the book that loads it.
//! - **A new host identity's store** reads its feed from 0 and acknowledges
//!   what it applied itself (**Atem's reading, for Astation and
//!   Auth/Portal**): a stop applied under the previous identity is
//!   `applied` again under the new one, never `duplicate` from another
//!   store; the old store's results go aside with it, unsent ones
//!   included. The Station counts per host and effect, so nothing counts
//!   twice.
use super::station::StationLink;
use anyhow::{Context, Result, anyhow};
use atem_client::control::relay::MAX_ACK_RESULTS;
use atem_client::control::{
    AckResult, ApplicationResult, Applied, ControlAck, ControlAction, ControlPrincipal,
    ControlRecord, ControlSigner, EffectKind, EffectResult, EffectWhy, EntryRef, FeedPos, Why,
};
use atem_client::encoding::Hash32;
use atem_client::host_principal::host_principal;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// A service's own revoke's in-force result is sent again this often while
/// connected (§11.4), on `D`.
pub const RESEND_EVERY_MS: u64 = 600_000;
/// ...until this long after its `issued_at` (§11.4: the latest deadline of
/// the ledger's revocation, 24 hours after a start at most an hour after
/// `issued_at`, plus an hour), on `D`.
pub const RESEND_FOR_MS: u64 = 25 * 3_600_000;
/// A principal's results kept for resending that are entirely `duplicate`
/// and go once per connection, at most (review I1: one that puts an effect
/// in force, and a service's own revoke, are always kept; the module docs).
pub const RESENT_PER_PRINCIPAL: usize = 4;
/// A result that goes once leaves the book this long (on `D`) after it went
/// on a connection that no `control_ack_refused` came on, if that connection
/// lasts (a refusal answers an ack at once); else when the connection ends.
pub const ONCE_KEPT_MS: u64 = 600_000;

/// The book's table, made with the book (the control feeds on only).
/// `resend_until_ms`: 0, sent once; `NULL`, once per connection; else
/// every connection and every 10 minutes until then, on `D`. `sent_gen`
/// and `sent_ms`: the link generation and `D` of its last send (`NULL`:
/// never sent).
/// `key`: the record's `record_id`, or `entry:<seq>` for a host sender's
/// revoke entry. `digest`: the hex SHA-256 of the record's body's `jcs`, the
/// body whose result the row holds (review m2), or the entry's
/// `entry_hash`. `alone`: 1 when it replaced another body's result under
/// its `record_id` (ruling T36b, N2): it goes in an ack of its own.
/// `applied_seq`: an entry's, host-work's applied device-list `seq` its
/// effects were written with; `NULL` for a record. `superseded_by`: an
/// entry's, the `seq` of the later `host_sender_readmit` of the same host
/// host-work applied: the row is kept and never sent again (`NULL`: in
/// force, or a record).
const TABLE: &str = "CREATE TABLE IF NOT EXISTS control_acks (
    origin TEXT NOT NULL, feed_id TEXT NOT NULL, key TEXT NOT NULL, principal TEXT NOT NULL,
    digest TEXT NOT NULL, effects TEXT NOT NULL, resend_until_ms INTEGER, sent_gen INTEGER,
    sent_ms INTEGER, alone INTEGER NOT NULL DEFAULT 0, applied_seq INTEGER,
    superseded_by INTEGER, delivered_gen INTEGER, PRIMARY KEY(principal, key))";

/// The columns a table of an earlier build lacks, in the order they came.
const NEW_COLUMNS: [&str; 3] = ["applied_seq", "superseded_by", "delivered_gen"];

/// The table, made if missing; one of an earlier build gets its new
/// columns first.
fn prepare(db: &Connection) -> Result<()> {
    for column in NEW_COLUMNS {
        let (made, present): (bool, bool) = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='control_acks'),
                EXISTS(SELECT 1 FROM pragma_table_info('control_acks') WHERE name=?1)",
            [column],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if made && !present {
            db.execute_batch(&format!(
                "ALTER TABLE control_acks ADD COLUMN {column} INTEGER"
            ))?;
        }
    }
    db.execute_batch(TABLE)?;
    Ok(())
}

/// The prefix of an entry's `key`.
const ENTRY_KEY: &str = "entry:";

/// How often a result is sent again (the module docs). Ordered: what a
/// result is kept for is the most of what its applications ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resend {
    /// Once: not in force, or not a stop's.
    Once,
    /// Once per connection.
    PerConnection,
    /// A service's own revoke's: every connection and every
    /// [`RESEND_EVERY_MS`] until this `D` (its `issued_at` plus
    /// [`RESEND_FOR_MS`]).
    Until(u64),
}

impl Resend {
    /// How `record`'s result, `applied`, is sent again.
    fn of(record: &ControlRecord, applied: &Applied) -> Resend {
        let in_force = applied.effects.iter().any(|e| {
            matches!(
                e.result,
                ApplicationResult::Applied | ApplicationResult::Duplicate
            )
        });
        let action = record.action();
        let stop = matches!(
            action,
            ControlAction::Revoke { .. } | ControlAction::InterruptRunning { .. }
        );
        if !(in_force && stop) {
            return Resend::Once;
        }
        let own_revoke = matches!(record.principal(), ControlPrincipal::Service(_))
            && matches!(record.signer(), ControlSigner::Principal)
            && matches!(action, ControlAction::Revoke { .. });
        if own_revoke {
            Resend::Until(record.issued_at().saturating_add(RESEND_FOR_MS))
        } else {
            Resend::PerConnection
        }
    }

    fn stored(self) -> Option<i64> {
        match self {
            Resend::Once => Some(0),
            Resend::PerConnection => None,
            Resend::Until(until) => Some(i64::try_from(until).unwrap_or(i64::MAX)),
        }
    }

    fn read(stored: Option<i64>) -> Option<Resend> {
        match stored {
            None => Some(Resend::PerConnection),
            Some(0) => Some(Resend::Once),
            Some(until) => u64::try_from(until).ok().map(Resend::Until),
        }
    }
}

/// What a result names (wire rule 4: exactly one of two forms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A control record, by its `record_id`; `digest`, the SHA-256 of its
    /// body's `jcs`: which body under that id (review m2).
    Record { record_id: String, digest: Hash32 },
    /// A host sender's device-list revoke (`host_sender_revoke`, design
    /// II.3.1), by `{seq, entry_hash}`, with host-work's applied device-list
    /// `seq` its effects were written with (at least `entry.seq`: rule 5).
    Entry { entry: EntryRef, applied_seq: u64 },
}

impl Subject {
    /// Its `key` in the table (and in an ack, at most once: rule 6).
    fn key(&self) -> String {
        match self {
            Subject::Record { record_id, .. } => record_id.clone(),
            Subject::Entry { entry, .. } => format!("{ENTRY_KEY}{}", entry.seq),
        }
    }

    /// Its `digest` in the table: the body's, or the entry's hash.
    fn digest(&self) -> Hash32 {
        match self {
            Subject::Record { digest, .. } => *digest,
            Subject::Entry { entry, .. } => entry.entry_hash,
        }
    }

    fn applied_seq(&self) -> Option<i64> {
        match self {
            Subject::Record { .. } => None,
            Subject::Entry { applied_seq, .. } => {
                Some(i64::try_from(*applied_seq).unwrap_or(i64::MAX))
            }
        }
    }

    /// From a row's `key`, `digest` and `applied_seq`: an entry's key is
    /// `entry:` and its `seq` (decimal, 1 or more, no leading zero); none
    /// for one that doesn't read.
    fn read(key: String, digest: Hash32, applied_seq: Option<i64>) -> Option<Subject> {
        let Some(applied_seq) = applied_seq else {
            return Some(Subject::Record {
                record_id: key,
                digest,
            });
        };
        let seq: u64 = key
            .strip_prefix(ENTRY_KEY)
            .filter(|n| !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()))?
            .parse()
            .ok()?;
        Some(Subject::Entry {
            entry: EntryRef {
                seq,
                entry_hash: digest,
            },
            applied_seq: u64::try_from(applied_seq).ok()?,
        })
    }

    /// Its result with `effects`.
    fn result(&self, effects: &[EffectResult]) -> AckResult {
        match self {
            Subject::Record { record_id, .. } => AckResult::Record {
                record_id: record_id.clone(),
                effects: effects.to_vec(),
            },
            Subject::Entry { entry, applied_seq } => AckResult::Entry {
                entry: *entry,
                applied_seq: *applied_seq,
                effects: effects.to_vec(),
            },
        }
    }
}

/// One result as the transaction that applies what it names gives it, for
/// the book ([`AckBook::on_committed`]): a record's, or a host sender's
/// revoke entry's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acked {
    /// The feed it was read from: its Station's origin and `feed_id`;
    /// empty for a record read at no position (carried over a channel) and
    /// for an entry (the device list's).
    pub origin: String,
    pub feed_id: String,
    /// `service:<id>` or `host:<host_id>`.
    pub principal: String,
    pub subject: Subject,
    /// Every effect it carries with its result, in a record's order (or an
    /// entry's: its revocation, then its interrupt), each not in force with
    /// its reason (O5): the state's own for a record.
    pub effects: Vec<EffectResult>,
    pub resend: Resend,
    /// The state took it as a collision (`Why::Collision`, ruling T36b,
    /// N2): never kept.
    pub collision: bool,
    /// An entry's: the later `host_sender_readmit` of the same host the
    /// same transaction applied (its `seq`): kept, never sent.
    pub superseded: Option<u64>,
}

impl Acked {
    /// `record`'s result, as `applied` gives it, read at `pos`.
    pub fn of(record: &ControlRecord, applied: &Applied, pos: Option<&FeedPos>) -> Acked {
        Acked {
            origin: pos.map_or_else(String::new, |p| p.origin.clone()),
            feed_id: pos.map_or_else(String::new, |p| p.feed_id.clone()),
            principal: record.principal().name(),
            subject: Subject::Record {
                record_id: record.record_id().to_owned(),
                digest: Hash32::of(record.object().jcs().as_bytes()),
            },
            effects: applied.effects.clone(),
            resend: Resend::of(record, applied),
            collision: applied.why == Some(Why::Collision),
            superseded: None,
        }
    }

    /// The result of `entry`, a `host_sender_revoke` of `host_id` (with
    /// `interrupt_running`: its interrupt too), as host-work writes its
    /// effects on host senders' tasks, in the transaction that moves its
    /// applied device-list `seq` to `applied_seq` (design II.3.1, wire rule
    /// 4's entry form). Each effect `applied`: the verifier takes a revoke
    /// only of a host authorized as a sender (`already_revoked`), so the
    /// entry starts a revocation of its own, and its interrupt is that
    /// revocation's first (a native's `interrupt_running` for it waits,
    /// `pending`, until host-work's applied `seq` reaches the entry, then
    /// is a duplicate). In force and bounded by no deadline: once per
    /// connection (§11.4), until host-work applies a later
    /// `host_sender_readmit` of the same host ([`Acked::superseded`],
    /// [`AckBook::on_readmitted`]).
    pub fn entry(
        host_id: &str,
        entry: EntryRef,
        interrupt_running: bool,
        applied_seq: u64,
    ) -> Acked {
        let applied = |effect| EffectResult {
            effect,
            result: ApplicationResult::Applied,
            why: None,
        };
        let mut effects = vec![applied(EffectKind::Revocation)];
        if interrupt_running {
            effects.push(applied(EffectKind::Interrupt));
        }
        Acked {
            origin: String::new(),
            feed_id: String::new(),
            principal: host_principal(host_id),
            subject: Subject::Entry { entry, applied_seq },
            effects,
            resend: Resend::PerConnection,
            collision: false,
            superseded: None,
        }
    }

    fn result(&self) -> AckResult {
        self.subject.result(&self.effects)
    }
}

/// The host's claim an ack carries: the identity its store is bound to,
/// and the device list's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub account_id: String,
    pub genesis_hash: Hash32,
    pub host_id: String,
    pub host_trust_gen: u64,
}

/// An ack due now ([`AckBook::due`]), and the results it carries; hand it
/// back to [`AckBook::sent`] once the link took it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueAck {
    pub ack: ControlAck,
    /// Its results' rows: `(principal, key)`.
    rows: Vec<(String, String)>,
}

/// A connection: a link generation and its socket.
type Link = (u64, u64);

/// When a result last went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    Never,
    /// On a connection of an earlier run: any connection of this run is
    /// another.
    Earlier,
    /// On `link`, at `D` = `at_ms` (`None`: no reading then).
    On {
        link: Link,
        at_ms: Option<u64>,
    },
}

/// Whether a result sent on connection `l` at `D` = `at_ms` was taken
/// there, judged on `link` at `now_d` (`held`: the connection a refusal
/// came on): no refusal came on `l`, and `l` ended (another connection
/// now) or lasted [`ONCE_KEPT_MS`] (review m1).
fn taken(l: Link, at_ms: Option<u64>, link: Link, held: Option<Link>, now_d: Option<u64>) -> bool {
    Some(l) != held
        && (l != link
            || at_ms
                .zip(now_d)
                .is_some_and(|(at, d)| d >= at.saturating_add(ONCE_KEPT_MS)))
}

/// One result the book holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    origin: String,
    feed_id: String,
    principal: String,
    subject: Subject,
    effects: Vec<EffectResult>,
    resend: Resend,
    sent: Sent,
    /// It replaced another body's result under its `record_id` (ruling
    /// T36b, N2): it goes in an ack of its own.
    alone: bool,
    /// An entry's lifted by a later readmit (its `seq`): kept, never due.
    superseded: Option<u64>,
    /// Delivered (the module docs): a result kept only to go once per
    /// connection, sent on a connection that ended with no refusal (or
    /// lasted [`ONCE_KEPT_MS`] with none). Nothing it sends depends on it.
    delivered: bool,
}

impl Row {
    /// Due on `link` at `now_d`; `held`: the connection a refusal came on.
    /// Never an entry's a readmit lifted.
    fn due(&self, link: Link, held: Option<Link>, now_d: Option<u64>) -> bool {
        if self.superseded.is_some() {
            return false;
        }
        let on_this = matches!(self.sent, Sent::On { link: l, .. } if l == link);
        match self.resend {
            _ if self.sent == Sent::Never => true,
            // Once more after a restart (whether its connection was refused
            // isn't known), and on the connection after a refused one
            // (review m1).
            Resend::Once => match self.sent {
                Sent::Earlier => true,
                Sent::On { link: l, .. } => l != link && Some(l) == held,
                Sent::Never => true,
            },
            Resend::PerConnection => !on_this,
            Resend::Until(until) => {
                if now_d.is_some_and(|d| d >= until) {
                    return false;
                }
                if !on_this {
                    return true;
                }
                match (self.sent, now_d) {
                    (
                        Sent::On {
                            at_ms: Some(at), ..
                        },
                        Some(d),
                    ) => d < at || d >= at.saturating_add(RESEND_EVERY_MS),
                    // Sent with no reading, one now: the ten minutes start.
                    (Sent::On { at_ms: None, .. }, Some(_)) => true,
                    _ => false,
                }
            }
        }
    }

    /// Done with for good, on `link` at `now_d` (`held`: the connection a
    /// refusal came on): one that goes once, sent on a connection that
    /// ended with no refusal, or that lasted [`ONCE_KEPT_MS`] with none
    /// (review m1); one past its resends.
    fn spent(&self, link: Link, held: Option<Link>, now_d: Option<u64>) -> bool {
        match (self.resend, self.sent) {
            (_, Sent::Never) | (Resend::Once, Sent::Earlier) => false,
            (Resend::Once, Sent::On { link: l, at_ms }) => taken(l, at_ms, link, held, now_d),
            (Resend::Until(until), _) => now_d.is_some_and(|d| d >= until),
            (Resend::PerConnection, _) => false,
        }
    }

    /// Delivered now, on `link` at `now_d` (`held`: the connection a
    /// refusal came on), and not marked yet: one kept only to go once per
    /// connection, sent on this run on a connection that ended with no
    /// refusal, or that lasted [`ONCE_KEPT_MS`] with none ([`taken`], the
    /// rule that spends one that goes once). The connection's generation.
    fn delivered_on(&self, link: Link, held: Option<Link>, now_d: Option<u64>) -> Option<u64> {
        match (self.resend, self.sent, self.delivered) {
            (Resend::PerConnection, Sent::On { link: l, at_ms }, false)
                if taken(l, at_ms, link, held, now_d) =>
            {
                Some(l.0)
            }
            _ => None,
        }
    }

    /// Leaves the book: spent, or read from another Station's feed than
    /// `link`'s (one the host has left: never sent there).
    fn gone(&self, link: &StationLink, held: Option<Link>, now_d: Option<u64>) -> bool {
        self.spent((link.link_gen, link.socket), held, now_d)
            || (!self.origin.is_empty() && link.origin.as_deref().is_some_and(|o| self.origin != o))
    }

    /// Kept for resending and entirely `duplicate` once per connection: what
    /// the per-principal bound takes (review I1).
    fn bounded(resend: Resend, effects: &[EffectResult]) -> bool {
        resend == Resend::PerConnection
            && effects
                .iter()
                .all(|e| e.result == ApplicationResult::Duplicate)
    }

    fn result(&self) -> AckResult {
        self.subject.result(&self.effects)
    }

    /// Its table row's key: `(principal, key)`.
    fn id(&self) -> (String, String) {
        (self.principal.clone(), self.subject.key())
    }

    /// The row in `tx`, its sent and delivered marks cleared (an upsert by
    /// its key: a new result, not delivered yet).
    fn write(&self, tx: &Connection) -> Result<()> {
        tx.execute(
            "INSERT INTO control_acks(origin,feed_id,key,principal,digest,effects,resend_until_ms,sent_gen,sent_ms,alone,applied_seq,superseded_by,delivered_gen)
            VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,NULL,?8,?9,?10,NULL)
            ON CONFLICT(principal,key) DO UPDATE SET origin=excluded.origin,
                feed_id=excluded.feed_id, digest=excluded.digest, effects=excluded.effects,
                resend_until_ms=excluded.resend_until_ms, sent_gen=NULL, sent_ms=NULL,
                alone=excluded.alone, applied_seq=excluded.applied_seq,
                superseded_by=excluded.superseded_by, delivered_gen=NULL",
            params![
                self.origin,
                self.feed_id,
                self.subject.key(),
                self.principal,
                self.subject.digest().to_hex(),
                effects_text(&self.effects),
                self.resend.stored(),
                i64::from(self.alone),
                self.subject.applied_seq(),
                self.superseded.map(|seq| i64::try_from(seq).unwrap_or(i64::MAX)),
            ],
        )?;
        Ok(())
    }
}

/// The columns [`read_rows`] reads, in its order.
const COLUMNS: &str = "origin, feed_id, key, principal, digest, effects, resend_until_ms, sent_gen,
    alone, applied_seq, superseded_by, delivered_gen";

/// The rows `sql` (selecting [`COLUMNS`]) gives with `params`, each as the
/// book reads it: `None` for one that doesn't read, or that the shared
/// writer wouldn't take. Each column is read as whatever it holds: a row
/// that doesn't read is skipped, never the whole book.
fn read_rows(
    db: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<Option<Row>>> {
    let mut q = db.prepare(sql)?;
    let rows = q.query_map(params, |r| {
        let text = |i| r.get::<_, String>(i).ok();
        Ok((
            (text(0), text(1), text(2), text(3), text(4), text(5)),
            r.get::<_, Option<i64>>(6).ok(),
            r.get::<_, Option<i64>>(7).ok(),
            r.get::<_, i64>(8).ok(),
            r.get::<_, Option<i64>>(9).ok(),
            r.get::<_, Option<i64>>(10).ok(),
            r.get::<_, Option<i64>>(11).ok(),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.ok().and_then(
            |(texts, resend, sent, alone, applied_seq, superseded, delivered)| {
                let (Some(origin), Some(feed_id), Some(key), Some(principal)) =
                    (texts.0, texts.1, texts.2, texts.3)
                else {
                    return None;
                };
                let digest = Hash32::from_hex(&texts.4?).ok()?;
                let subject = Subject::read(key, digest, applied_seq?)?;
                // Only an entry is lifted by a readmit.
                let superseded = match (superseded?, &subject) {
                    (None, _) => None,
                    (Some(seq), Subject::Entry { .. }) => Some(u64::try_from(seq).ok()?),
                    (Some(_), Subject::Record { .. }) => return None,
                };
                let row = Row {
                    origin,
                    feed_id,
                    principal,
                    subject,
                    effects: read_effects(&texts.5?).ok()?,
                    resend: Resend::read(resend?)?,
                    sent: if sent?.is_some() {
                        Sent::Earlier
                    } else {
                        Sent::Never
                    },
                    alone: alone? != 0,
                    superseded,
                    // A mark that doesn't read is no mark (owed): the row
                    // reads and goes as before (review N2).
                    delivered: delivered.flatten().is_some(),
                };
                writable(&row.result()).then_some(row)
            },
        ));
    }
    Ok(out)
}

/// The results the host owes its own Station (the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckBook {
    /// In the order they were first written.
    rows: Vec<Row>,
    /// The feed and cursor the last ack of this run named.
    acked: Option<(String, u64)>,
    /// The connection the last ack went on.
    link: Option<Link>,
    /// A refusal came on this connection: nothing more goes on it.
    held: Option<Link>,
    /// The collisions logged, `(principal, record_id)` (ruling T36b, N2:
    /// once each; bounded by the record ids the state counts).
    collisions: BTreeSet<(String, String)>,
    refusals: u64,
    /// The Station's suspensions of this host's service (III.5).
    suspensions: u64,
    /// `held` is a suspension's on Astation's local link, which ends when
    /// the Station serves that link again ([`AckBook::on_resumed`]); a
    /// refusal's holds for its connection.
    held_by_suspension: bool,
    /// Rows that don't read, or that the shared writer wouldn't take: kept
    /// on disk as they are, never sent (review m6).
    unreadable: u64,
    /// Results the shared writer wouldn't take, not kept (none from the
    /// state, which writes only well-formed results).
    unwritable: u64,
    /// `runtime.log` lines not taken yet.
    lines: Vec<String>,
}

impl AckBook {
    /// The book in `db`, its table made if missing.
    pub fn load(db: &Connection) -> Result<AckBook> {
        prepare(db)?;
        let mut book = AckBook::default();
        let sql = format!("SELECT {COLUMNS} FROM control_acks ORDER BY rowid");
        for read in read_rows(db, &sql, [])? {
            match read {
                Some(row) => book.rows.push(row),
                None => book.unreadable += 1,
            }
        }
        if book.unreadable > 0 {
            // Once, with no content.
            book.lines.push(format!(
                "atem runtime: {} control acknowledgment row(s) don't read; kept as they are, never sent",
                book.unreadable
            ));
        }
        Ok(book)
    }

    /// Whether the book in `db` still owes `principal`'s Station a result,
    /// read only (no table made, nothing written; a start's mode decision,
    /// `host_work::Store::kept_at_start`; the module docs, "Delivered"): a
    /// row kept only to go once per connection with no delivered mark, one
    /// that goes once (until spent), a service's own revoke (until the book
    /// drops it, its window over), or a row that doesn't read. No book,
    /// nothing owed; a table that can't be read (one of an earlier build
    /// with no `delivered_gen` included) owes (fail safe).
    pub fn owed(db: &Connection, principal: &str) -> Result<bool> {
        let made: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='control_acks')",
            [],
            |r| r.get(0),
        )?;
        if !made {
            return Ok(false);
        }
        let sql = format!("SELECT {COLUMNS} FROM control_acks WHERE principal=?1");
        let Ok(rows) = read_rows(db, &sql, [principal]) else {
            return Ok(true);
        };
        Ok(rows.iter().any(|row| match row {
            Some(row) => !(row.resend == Resend::PerConnection && row.delivered),
            None => true,
        }))
    }

    /// The results of records applied in `tx`, the records' own transaction
    /// (each written there; adopt the book only once `tx` committed). A
    /// record already held, the same body applied again (a `pending` one
    /// that now applies, one served again), is held with its new result,
    /// due again, sent again as the most of what its results ask. A
    /// collision (the state's verdict, ruling T36b, N2) is never kept,
    /// whether or not a result is held under its `record_id`: logged once,
    /// with no content (review m2). Another body the state took as no
    /// collision (the body held never counted) replaces the result held,
    /// in an ack of its own from then on. A principal's first
    /// [`RESENT_PER_PRINCIPAL`] results that are entirely `duplicate` once
    /// per connection are kept for resending, a later one goes once; one
    /// that puts an effect in force, and a service's own revoke, are always
    /// kept (review I1), and a result once kept stays kept when its record
    /// is applied again (ruling T36b, N1): only a new result, or one held
    /// to go once, is capped.
    pub fn on_committed(&mut self, tx: &Connection, results: &[Acked]) -> Result<()> {
        for acked in results {
            let key = acked.subject.key();
            if acked.collision {
                let key = (acked.principal.clone(), key);
                if !self.collisions.contains(&key) {
                    self.lines.push(format!(
                        "atem runtime: another body under {} record {} isn't acknowledged; the first body's result stands",
                        key.0, key.1
                    ));
                    self.collisions.insert(key);
                }
                continue;
            }
            let held = self
                .rows
                .iter()
                .position(|r| r.principal == acked.principal && r.subject.key() == key);
            if !writable(&acked.result()) {
                self.unwritable += 1;
                if self.unwritable.is_power_of_two() {
                    self.lines.push(format!(
                        "atem runtime: {} control acknowledgment(s) the shared writer refused; not kept",
                        self.unwritable
                    ));
                }
                continue;
            }
            // Another body than the one held, which the state took as no
            // collision: the body held never counted.
            let replaced =
                held.is_some_and(|i| self.rows[i].subject.digest() != acked.subject.digest());
            let mut resend = match held {
                Some(i) if !replaced => acked.resend.max(self.rows[i].resend),
                _ => acked.resend,
            };
            let cappable = held.is_none_or(|i| replaced || self.rows[i].resend == Resend::Once);
            if Row::bounded(resend, &acked.effects) && cappable {
                let bounded = self
                    .rows
                    .iter()
                    .enumerate()
                    .filter(|(i, r)| {
                        Some(*i) != held
                            && r.principal == acked.principal
                            && Row::bounded(r.resend, &r.effects)
                    })
                    .count();
                if bounded >= RESENT_PER_PRINCIPAL {
                    resend = Resend::Once;
                }
            }
            let alone = replaced || held.is_some_and(|i| self.rows[i].alone);
            let row = Row {
                origin: acked.origin.clone(),
                feed_id: acked.feed_id.clone(),
                principal: acked.principal.clone(),
                subject: acked.subject.clone(),
                effects: acked.effects.clone(),
                resend,
                sent: Sent::Never,
                alone,
                superseded: acked.superseded,
                delivered: false,
            };
            row.write(tx)?;
            match held {
                Some(i) => self.rows[i] = row,
                None => self.rows.push(row),
            }
        }
        Ok(())
    }

    /// `readmits` (each `(host:<host_id>, seq)`: a `host_sender_readmit`
    /// host-work applied in `tx`, in `seq` order) lift that host's entry
    /// results written before them: each row of its revokes at a lower
    /// `seq`, not lifted yet, gets the readmit's `seq` (`superseded_by`),
    /// in `tx` and here. A lifted row is kept, never due again: its
    /// revocation is no longer in force (host-work-v1 §11.4, "A host
    /// sender's revoke entry", "Resends"). Call it before
    /// [`AckBook::on_committed`] with the same transaction's results, which
    /// carry their own ([`Acked::superseded`]).
    pub fn on_readmitted(&mut self, tx: &Connection, readmits: &[(String, u64)]) -> Result<()> {
        for (principal, readmit) in readmits {
            for row in &mut self.rows {
                let Subject::Entry { entry, .. } = &row.subject else {
                    continue;
                };
                if row.principal != *principal || entry.seq >= *readmit || row.superseded.is_some()
                {
                    continue;
                }
                tx.execute(
                    "UPDATE control_acks SET superseded_by=?3 WHERE principal=?1 AND key=?2",
                    params![
                        principal,
                        row.subject.key(),
                        i64::try_from(*readmit).unwrap_or(i64::MAX)
                    ],
                )?;
                row.superseded = Some(*readmit);
            }
        }
        Ok(())
    }

    /// `results`, host senders' revoke entries' ([`Acked::entry`]), and
    /// `readmits` (as [`AckBook::on_readmitted`] takes them), written in
    /// `tx` (the transaction of their effects) where no book is loaded for
    /// the store's identity (its control state doesn't read): owed to the
    /// book that loads the table, its table made if missing; the readmits
    /// lift the rows already there first. Each entry's result is written
    /// once (host-work applies an entry once: its applied `seq` moves past
    /// it in the same transaction), so no bound or collision applies; one
    /// the shared writer wouldn't take isn't written, and is logged.
    pub fn owe(tx: &Connection, results: &[Acked], readmits: &[(String, u64)]) -> Result<()> {
        if results.is_empty() && readmits.is_empty() {
            return Ok(());
        }
        prepare(tx)?;
        for (principal, readmit) in readmits {
            tx.execute(
                "UPDATE control_acks SET superseded_by=?2 WHERE principal=?1
                AND applied_seq IS NOT NULL AND superseded_by IS NULL
                AND CAST(substr(key, ?3) AS INTEGER) < ?2",
                params![
                    principal,
                    i64::try_from(*readmit).unwrap_or(i64::MAX),
                    ENTRY_KEY.len() + 1
                ],
            )?;
        }
        for acked in results {
            if !writable(&acked.result()) {
                eprintln!(
                    "atem runtime: a host sender's revoke result the shared writer refused; not kept"
                );
                continue;
            }
            Row {
                origin: acked.origin.clone(),
                feed_id: acked.feed_id.clone(),
                principal: acked.principal.clone(),
                subject: acked.subject.clone(),
                effects: acked.effects.clone(),
                resend: acked.resend,
                sent: Sent::Never,
                alone: false,
                superseded: acked.superseded,
                delivered: false,
            }
            .write(tx)?;
        }
        Ok(())
    }

    /// The acks due on `link` at `now_d` (`D`; `None`: no reading, so no
    /// resend by time), host senders' entry results only with `entries`
    /// (`host.senders` on: with it off they wait as they are, ruling R57,
    /// L1), never one a readmit lifted, naming `feed` (the host's own Station's feed and its
    /// committed cursor; `None`: none read, nothing goes) under `claim`: the
    /// results due, at most [`MAX_ACK_RESULTS`] an ack and a `record_id` or
    /// an entry `seq` once each (wire rule 6), or one ack with none when only
    /// the cursor moved. Nothing on a
    /// connection a refusal came on, nor with no link or origin.
    pub fn due(
        &self,
        link: &StationLink,
        feed: Option<(&str, u64)>,
        claim: &Claim,
        now_d: Option<u64>,
        entries: bool,
    ) -> Vec<DueAck> {
        let id = (link.link_gen, link.socket);
        let (Some(origin), Some((feed_id, cursor))) = (link.origin.as_deref(), feed) else {
            return Vec::new();
        };
        if self.held == Some(id) {
            return Vec::new();
        }
        let due: Vec<&Row> = self
            .rows
            .iter()
            .filter(|r| {
                (r.origin.is_empty() || r.origin == origin)
                    && (entries || !matches!(r.subject, Subject::Entry { .. }))
                    && r.due(id, self.held, now_d)
            })
            .collect();
        let moved = self
            .acked
            .as_ref()
            .is_none_or(|(f, c)| f != feed_id || *c != cursor);
        if due.is_empty() && !moved {
            return Vec::new();
        }
        let ack = |rows: Vec<&Row>| DueAck {
            ack: ControlAck {
                account_id: claim.account_id.clone(),
                genesis_hash: claim.genesis_hash,
                host_id: claim.host_id.clone(),
                host_trust_gen: claim.host_trust_gen,
                origin: origin.to_owned(),
                feed_id: feed_id.to_owned(),
                cursor,
                results: rows.iter().map(|r| r.result()).collect(),
            },
            rows: rows.iter().map(|r| r.id()).collect(),
        };
        let mut acks = Vec::new();
        let mut batch: Vec<&Row> = Vec::new();
        let mut ids = BTreeSet::new();
        for row in due {
            // A result that replaced another body's goes alone (ruling
            // T36b, N2): the Station may track the first body's effects
            // under its id and refuse the whole ack carrying it.
            if row.alone {
                acks.push(ack(vec![row]));
                continue;
            }
            let key = row.subject.key();
            if batch.len() == MAX_ACK_RESULTS || ids.contains(&key) {
                acks.push(ack(std::mem::take(&mut batch)));
                ids.clear();
            }
            ids.insert(key);
            batch.push(row);
        }
        if !batch.is_empty() || acks.is_empty() {
            acks.push(ack(batch));
        }
        acks
    }

    /// `sent`, acks [`AckBook::due`] gave, were handed to `link` at `now_d`:
    /// their results are marked sent there, the cursor they named is the one
    /// acknowledged, and what is spent (one sent once, on a connection that
    /// ended or lasted [`ONCE_KEPT_MS`] with no refusal; a result past its
    /// resends; one read from another Station's feed than `link`'s) leaves
    /// the book, in `tx`; one kept only to go once per connection, taken so
    /// where it went last, is marked delivered first (the module docs).
    /// Whether anything changed (else nothing was written).
    pub fn sent(
        &mut self,
        tx: &Connection,
        link: &StationLink,
        now_d: Option<u64>,
        sent: &[DueAck],
    ) -> Result<bool> {
        let mut changed = false;
        // Delivered first, from where each went last (a new send would
        // replace it): what spends one that goes once.
        let id = (link.link_gen, link.socket);
        for row in &mut self.rows {
            if let Some(generation) = row.delivered_on(id, self.held, now_d) {
                tx.execute(
                    "UPDATE control_acks SET delivered_gen=?3 WHERE principal=?1 AND key=?2",
                    params![
                        row.principal,
                        row.subject.key(),
                        i64::try_from(generation).unwrap_or(i64::MAX),
                    ],
                )?;
                row.delivered = true;
                changed = true;
            }
        }
        for (principal, key) in self.mark_sent(link, now_d, sent) {
            tx.execute(
                "UPDATE control_acks SET sent_gen=?3, sent_ms=?4 WHERE principal=?1 AND key=?2",
                params![
                    principal,
                    key,
                    i64::try_from(link.link_gen).unwrap_or(i64::MAX),
                    now_d.map(|d| i64::try_from(d).unwrap_or(i64::MAX)),
                ],
            )?;
            changed = true;
        }
        let gone: Vec<(String, String)> = self
            .rows
            .iter()
            .filter(|r| r.gone(link, self.held, now_d))
            .map(Row::id)
            .collect();
        for (principal, key) in &gone {
            tx.execute(
                "DELETE FROM control_acks WHERE principal=?1 AND key=?2",
                params![principal, key],
            )?;
        }
        if !gone.is_empty() {
            self.rows.retain(|r| !gone.contains(&r.id()));
            changed = true;
        }
        Ok(changed)
    }

    /// [`AckBook::sent`]'s marks in memory alone, as when they couldn't be
    /// written (review m5): the results marked sent on `link` at `now_d`,
    /// so none goes again on it; what leaves the book waits for a write.
    /// The rows marked.
    pub fn mark_sent(
        &mut self,
        link: &StationLink,
        now_d: Option<u64>,
        sent: &[DueAck],
    ) -> Vec<(String, String)> {
        let id = (link.link_gen, link.socket);
        let mut marked = Vec::new();
        for due in sent {
            for (principal, key) in &due.rows {
                let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|r| r.principal == *principal && r.subject.key() == *key)
                else {
                    continue;
                };
                row.sent = Sent::On {
                    link: id,
                    at_ms: now_d,
                };
                marked.push((principal.clone(), key.clone()));
            }
            self.acked = Some((due.ack.feed_id.clone(), due.ack.cursor));
            self.link = Some(id);
        }
        marked
    }

    /// Whether [`AckBook::sent`] with nothing sent would change something:
    /// remove a result past its resends, or one read from another
    /// Station's feed than `link`'s, or mark one delivered.
    pub fn tidy_due(&self, link: &StationLink, now_d: Option<u64>) -> bool {
        let id = (link.link_gen, link.socket);
        self.rows.iter().any(|r| {
            r.gone(link, self.held, now_d) || r.delivered_on(id, self.held, now_d).is_some()
        })
    }

    /// `control_ack_refused` (Decision 20): nothing advances (the module
    /// docs); nothing more goes on the connection the last ack went on, and
    /// what went on it reads as never sent (in memory), so it goes on the
    /// next connection that takes it, however many refused connections
    /// come first (ruling T36b, N4).
    pub fn on_refused(&mut self) {
        self.refusals += 1;
        // While a suspension holds a connection, a refusal is the
        // suspension's (the suspended Station refuses the link's calls):
        // the hold stays the suspension's, ending with it (review N1);
        // what went on the refused connection still reads as never sent.
        if !self.held_by_suspension {
            self.held = self.link;
        }
        if let Some(refused) = self.link {
            for row in &mut self.rows {
                if matches!(row.sent, Sent::On { link, .. } if link == refused) {
                    row.sent = Sent::Never;
                }
            }
        }
    }

    /// The Station suspended this host's service on `link`'s socket (the
    /// delegated host-work design III.5, its `service_suspended`): as after
    /// a refusal, but for every connection on that socket (a
    /// re-authentication's generations too), whatever the last ack's was:
    /// nothing more goes on `link`, and what went on that socket reads as
    /// never sent (in memory), so it goes on the next connection that takes
    /// it. Nothing is taken as delivered. On Astation's local link the hold
    /// ends when the Station serves the link again
    /// ([`AckBook::on_resumed`]).
    pub fn on_suspended(&mut self, link: &StationLink) {
        let held = (link.link_gen, link.socket);
        self.suspensions += 1;
        self.held = Some(held);
        self.held_by_suspension = true;
        for row in &mut self.rows {
            if matches!(row.sent, Sent::On { link: (_, socket), .. } if socket == held.1) {
                row.sent = Sent::Never;
            }
        }
    }

    /// A suspension's notice for `socket` that no Station link took (its
    /// socket gone first: review N2): what went on that socket reads as
    /// never sent (in memory), so it goes on the next connection. Nothing
    /// is held: nothing more can go on a gone socket.
    pub fn on_socket_suspended(&mut self, socket: u64) {
        self.suspensions += 1;
        for row in &mut self.rows {
            if matches!(row.sent, Sent::On { link: (_, s), .. } if s == socket) {
                row.sent = Sent::Never;
            }
        }
    }

    /// A suspension on Astation's local link ended: the Station serves the
    /// link again (its feed's resynchronization read), or the link
    /// generation it held ended. Its hold ends, so what it held goes now,
    /// once (on the same connection, or the next), and a later refusal is a
    /// refusal's again. A refusal's hold stays.
    pub fn on_resumed(&mut self) {
        if !self.held_by_suspension {
            return;
        }
        self.held_by_suspension = false;
        self.held = None;
    }

    /// The `runtime.log` lines not taken yet (rows that don't read, a
    /// collision, a result the writer refused).
    pub fn take_lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.lines)
    }

    /// For the state dump (debug builds).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn dump(&self) -> Value {
        json!({
            "results": self.rows.len(),
            "unsent": self.rows.iter().filter(|r| r.sent == Sent::Never).count(),
            "acked": self.acked.as_ref().map(|(feed_id, cursor)| json!({"feed_id": feed_id, "cursor": cursor})),
            "held": self.held.is_some() && self.held == self.link,
            "refusals": self.refusals,
            "suspensions": self.suspensions,
            "unreadable": self.unreadable,
        })
    }
}

/// An origin and a feed the writer takes, for [`writable`]: any would do.
const CHECK_ORIGIN: &str = "https://station.agora.build";
const CHECK_FEED: &str = "00000000-0000-4000-8000-000000000000";

/// Whether the shared core's writer takes `result` (its grammar, wire rule
/// 3's effect sets and rule 10's reasons), in an ack of its own (review
/// m6): one it wouldn't take is never put in a batch, where it would take
/// the others down with it.
fn writable(result: &AckResult) -> bool {
    ControlAck {
        account_id: "acct".into(),
        genesis_hash: Hash32([0; 32]),
        host_id: "host".into(),
        host_trust_gen: 1,
        origin: CHECK_ORIGIN.into(),
        feed_id: CHECK_FEED.into(),
        cursor: 0,
        results: vec![result.clone()],
    }
    .to_json()
    .is_ok()
}

/// Effects as the book's table keeps them: the wire's form.
fn effects_text(effects: &[EffectResult]) -> String {
    Value::Array(
        effects
            .iter()
            .map(|e| {
                let mut o = json!({"effect": e.effect.code(), "result": e.result.code()});
                if let Some(why) = &e.why {
                    o["why"] = json!(why.code());
                }
                o
            })
            .collect(),
    )
    .to_string()
}

fn read_effects(text: &str) -> Result<Vec<EffectResult>> {
    let value: Value = serde_json::from_str(text)?;
    value
        .as_array()
        .context("effects aren't a list")?
        .iter()
        .map(|e| {
            let text = |k: &str| {
                e.get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("an effect without {k}"))
            };
            Ok(EffectResult {
                effect: EffectKind::from_code(text("effect")?).context("an effect")?,
                result: ApplicationResult::from_code(text("result")?).context("a result")?,
                why: match e.get("why") {
                    None => None,
                    Some(why) => Some(
                        why.as_str()
                            .and_then(EffectWhy::read)
                            .context("an effect's reason")?,
                    ),
                },
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "acks_tests.rs"]
mod tests;
