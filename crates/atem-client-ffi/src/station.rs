//! The Station's side of delegated host work (design I.5.8;
//! `designs/protocol/atem-host-work-v1.md` §11.4): the relay calls a host
//! makes to its Station and their answers, and the Station's reference
//! acknowledgment ledger. A host makes these calls with its control feeds
//! on: opted in (`[host_senders] enabled = true`, a release opt-in, default
//! off), or in host-work-v1 §11's controls-only mode.
//!
//! These are production exports for Station builders (plan decision 6): a
//! Station that isn't written in Rust uses them instead of reimplementing
//! the wire, the counting or the report rules. The built-in Station uses
//! `atem_client::control` directly; both are the same code and pass the
//! same fixtures (`r9-control-ack-*`).
//!
//! - **Relay calls.** `relay_decode_to_station` reads a host's call
//!   (`control_sync`, `control_ack`, `membership_fetch`) strictly, and the
//!   builders write the Station's answers (`relay_control_sync_result`,
//!   `relay_heads`, `relay_membership_fetch_result`), each checked as the
//!   host's reader checks it. The host side (`relay_control_sync`,
//!   `relay_control_ack`, `relay_membership_fetch`, `relay_decode_to_host`)
//!   is exported too, for tests and other hosts. The calling host is the
//!   link's verified association, never a field of a call. With host
//!   senders, `relay_decode_to_host_with` reads `heads` with the host's own
//!   mailbox (the mailbox calls themselves: [`crate::mailbox`]), and
//!   `relay_host_features`/`relay_decode_host_features` write and read the
//!   host's announcement of `host.senders`. Unlock custody's put
//!   (`custody_put`, `custody_put_result`; #234) reads through the same two
//!   decoders, each object as its exact text, with `relay_custody_put`,
//!   `relay_custody_put_result` and `relay_custody_put_result_answers`; the
//!   put's own rule is [`crate::custody`]'s `custody_put_check`.
//! - **The ledger.** `AckLedgerHandle` is one device list's
//!   acknowledgments at one Station: what each covered host has in force,
//!   the reports owed to the Portal and the re-sign alerts. A handle never
//!   changes: every call that moves it returns an `AckTransition` whose
//!   `next` state (which holds every report not yet settled) the Station
//!   persists in one transaction before any HTTP, and adopts only once
//!   that committed; it sends that state's `pending_reports()`, never the
//!   transition's `made`.
//! - **A replacement feed's snapshot.** `check_control_snapshot_consistency`
//!   checks the snapshot of a feed a Station publishes after a rollback
//!   against the records it retained (host-work-v1 §11.1, "Resets";
//!   Astation #114, items 2 and 6): consistency only, never that a
//!   history, a clock or an author's stops are complete.
//!
//! - **A removed host's route proof.** `verify_removed_host_route` checks
//!   a route proof as a host's the list removed (`designs/projects.md`
//!   §10): the host, the trust generation of the key that signed and the
//!   `seq` of the entry that removed it, for the 60 seconds a Station
//!   still answers that host's `membership_fetch`.
//!
//! Errors: input a reader, a builder or the ledger refuses is
//! `Invalid{code}` (the relay's `too_large`, `not_strict`, `wrong_message`,
//! `unknown_field`, `malformed`; a record's parse codes; the ledger's
//! `incomplete_link`, `not_the_link`, `other_account`, `other_station`,
//! `not_the_record`, `record_id_reused`, `unknown_revocation`); a state
//! that doesn't load is `Stored{code}`.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use atem_client::canonical::{Numbers, parse_strict};
use atem_client::control::{
    Accept, AckLedger, AckResult, ApplicationResult, CallRefused, ControlAck, ControlRecord,
    ControlSync, ControlSyncResult, CustodyPut, CustodyPutResult, EffectKind, EffectResult,
    EffectWhy, EntryRef, FeedEntry, FeedHead, Heads, LedgerAlert, LedgerTransition,
    LinkAssociation, MembershipFetch, MembershipFetchResult, RefusalCode, RefusedCall, RelayError,
    Report, ReportAnswer, ReportIntent, SnapshotConsistency, SnapshotInput, SyncMismatch, ToHost,
    ToStation, check_snapshot_consistency,
};
use atem_client::custody::Outcome;
use atem_client::host_features::HostFeatures;
use serde_json::Value;

use crate::control::{effect_kind, result_kind};
use crate::encoding::{canonical, canonical_lossy, hash_of};
use crate::error::{AtemError, Result};
use crate::log::{MembershipLog, object_json, objects_of};
use crate::types::{
    ControlAckInfo, ControlEffectKind, ControlEffectResult, ControlResultKind,
    ControlSnapshotConsistency, ControlSnapshotMark, LedgerAlertInfo, LinkAssociationInfo, LogHead,
    RelayAccept, RelayAckResult, RelayFeedHead, RelayFeedRecord, RelayMailboxHead,
    RelayRefusalCode, RelaySyncVerdict, RelayToHost, RelayToHostWithMailbox, RelayToStation,
    ReportAnswerKind, ReportIntentInfo, StationReport,
};

fn refusal_code(code: RefusalCode) -> RelayRefusalCode {
    match code {
        RefusalCode::Forbidden => RelayRefusalCode::Forbidden,
    }
}

fn refused(call: RefusedCall, code: RelayRefusalCode) -> Result<String> {
    let code = match code {
        RelayRefusalCode::Forbidden => RefusalCode::Forbidden,
    };
    Ok(wire(CallRefused { call, code }.to_json()?))
}

/// Largest ledger state `AckLedgerHandle::from_json` reads, checked before
/// parsing.
pub const MAX_ACK_LEDGER_JSON: usize = 64 << 20;

/// The ledger state's format (`"v"`).
const STATE_VERSION: u64 = 1;

// ------------------------------------------------------------ conversions

fn effect_of(kind: ControlEffectKind) -> EffectKind {
    match kind {
        ControlEffectKind::Revocation => EffectKind::Revocation,
        ControlEffectKind::Interrupt => EffectKind::Interrupt,
        ControlEffectKind::Hold => EffectKind::Hold,
        ControlEffectKind::Release => EffectKind::Release,
        ControlEffectKind::Cover => EffectKind::Cover,
    }
}

fn result_of(kind: ControlResultKind) -> ApplicationResult {
    match kind {
        ControlResultKind::Applied => ApplicationResult::Applied,
        ControlResultKind::Duplicate => ApplicationResult::Duplicate,
        ControlResultKind::Pending => ApplicationResult::Pending,
        ControlResultKind::Refused => ApplicationResult::Refused,
    }
}

/// An effect kind by its wire name (`revocation`, `interrupt`, `hold`,
/// `release`, `cover`).
#[cfg(feature = "wasm")]
pub(crate) fn effect_kind_of(code: &str) -> Option<ControlEffectKind> {
    EffectKind::from_code(code).map(effect_kind)
}

/// A result by its wire name (`applied`, `duplicate`, `pending`,
/// `refused`).
#[cfg(feature = "wasm")]
pub(crate) fn result_kind_of(code: &str) -> Option<ControlResultKind> {
    ApplicationResult::from_code(code).map(result_kind)
}

/// The effects as the core takes them. A reason that isn't well formed is
/// passed on as written, for the ack's own check to refuse (`malformed`).
fn effects_of(effects: &[ControlEffectResult]) -> Vec<EffectResult> {
    effects
        .iter()
        .map(|e| EffectResult {
            effect: effect_of(e.effect),
            result: result_of(e.result),
            why: e.why.as_ref().map(|why| {
                EffectWhy::read(why).unwrap_or_else(|| EffectWhy::Unrecognized(why.clone()))
            }),
        })
        .collect()
}

fn effects_info(effects: &[EffectResult]) -> Vec<ControlEffectResult> {
    effects
        .iter()
        .map(|e| ControlEffectResult {
            effect: effect_kind(e.effect),
            result: result_kind(e.result),
            why: e.why.as_ref().map(|why| why.code().to_owned()),
        })
        .collect()
}

impl ControlAckInfo {
    fn to_ack(&self) -> Result<ControlAck> {
        let results = self
            .results
            .iter()
            .map(|r| {
                Ok(match r {
                    RelayAckResult::Record { record_id, effects } => AckResult::Record {
                        record_id: record_id.clone(),
                        effects: effects_of(effects),
                    },
                    RelayAckResult::Entry {
                        seq,
                        entry_hash,
                        applied_seq,
                        effects,
                    } => AckResult::Entry {
                        entry: EntryRef {
                            seq: *seq,
                            entry_hash: hash_of(entry_hash)?,
                        },
                        applied_seq: *applied_seq,
                        effects: effects_of(effects),
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ControlAck {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?,
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            origin: self.origin.clone(),
            feed_id: self.feed_id.clone(),
            cursor: self.cursor,
            results,
        })
    }

    fn of(ack: &ControlAck) -> Self {
        ControlAckInfo {
            account_id: ack.account_id.clone(),
            genesis_hash: ack.genesis_hash.to_hex(),
            host_id: ack.host_id.clone(),
            host_trust_gen: ack.host_trust_gen,
            origin: ack.origin.clone(),
            feed_id: ack.feed_id.clone(),
            cursor: ack.cursor,
            results: ack
                .results
                .iter()
                .map(|r| match r {
                    AckResult::Record { record_id, effects } => RelayAckResult::Record {
                        record_id: record_id.clone(),
                        effects: effects_info(effects),
                    },
                    AckResult::Entry {
                        entry,
                        applied_seq,
                        effects,
                    } => RelayAckResult::Entry {
                        seq: entry.seq,
                        entry_hash: entry.entry_hash.to_hex(),
                        applied_seq: *applied_seq,
                        effects: effects_info(effects),
                    },
                })
                .collect(),
        }
    }
}

impl RelayFeedHead {
    fn to_feed(&self) -> FeedHead {
        FeedHead {
            origin: self.origin.clone(),
            feed_id: self.feed_id.clone(),
            head: self.head,
            station_time: self.station_time,
        }
    }
}

impl LinkAssociationInfo {
    fn to_link(&self) -> Result<LinkAssociation> {
        Ok(LinkAssociation {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?,
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            connection_id: self.connection_id.clone(),
        })
    }
}

fn report_info(report: &Report) -> StationReport {
    match report {
        Report::RevocationApplied {
            integration_id,
            host,
            record_id,
        } => StationReport::RevocationApplied {
            integration_id: integration_id.clone(),
            host: host.clone(),
            record_id: record_id.clone(),
        },
        Report::Revoked {
            integration_id,
            outcome,
            pending_hosts,
        } => StationReport::Revoked {
            integration_id: integration_id.clone(),
            outcome: outcome.code().into(),
            pending_hosts: pending_hosts.clone(),
        },
    }
}

fn intent_info(intent: &ReportIntent) -> ReportIntentInfo {
    ReportIntentInfo {
        report_id: intent.report_id.clone(),
        report: report_info(&intent.report),
        not_before: intent.not_before.clone(),
    }
}

fn alert_info(alert: &LedgerAlert) -> LedgerAlertInfo {
    match alert {
        LedgerAlert::ReportRefused { report_id } => LedgerAlertInfo::ReportRefused {
            report_id: report_id.clone(),
        },
        LedgerAlert::ReportingStopped { client_id } => LedgerAlertInfo::ReportingStopped {
            client_id: client_id.clone(),
        },
        LedgerAlert::ReportsDropped { client_id, dropped } => LedgerAlertInfo::ReportsDropped {
            client_id: client_id.clone(),
            dropped: dropped.clone(),
        },
    }
}

/// A builder's message, as the reader's bound measured it.
fn wire(value: Value) -> String {
    value.to_string()
}

// -------------------------------------------------------------- relay calls

/// Reads a host's call to its Station strictly (at most 256 KiB, one strict
/// I-JSON parse, exact fields): `control_sync`, `control_ack`,
/// `membership_fetch` or `custody_put` (its object a JSON object, kept as its
/// exact text: its own checks are `custody_put_check`'s, whose `malformed`
/// the Station answers). Another relay message (`push_hint`, …) is
/// `Invalid{wrong_message}`: dispatch it elsewhere. The calling host is the
/// link's verified association: compare a `control_ack`'s claim with it
/// (`AckLedgerHandle::ack` does).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_decode_to_station(message: String) -> Result<RelayToStation> {
    Ok(match ToStation::decode(message.as_bytes())? {
        ToStation::ControlSync(sync) => RelayToStation::ControlSync {
            request_id: sync.request_id,
            origin: sync.origin,
            feed_id: sync.feed_id,
            after: sync.after,
        },
        ToStation::ControlAck(ack) => RelayToStation::ControlAck {
            ack: ControlAckInfo::of(&ack),
        },
        ToStation::MembershipFetch(fetch) => RelayToStation::MembershipFetch { after: fetch.after },
        // Unlock custody's put (#234): the object kept as its exact text.
        ToStation::CustodyPut(put) => RelayToStation::CustodyPut {
            object_json: String::from_utf8_lossy(put.object_bytes()).into_owned(),
            request_id: put.request_id,
        },
    })
}

/// Reads a Station's message to a host strictly: `control_sync_result`
/// (each record as the Station sent it, of any JSON type: judge each with
/// `parse_control_record`), `heads`, `membership_fetch_result`, a refusal,
/// or `custody_put_result` (an outcome of the put's closed list, `stored`
/// exactly where that outcome carries it, kept as its exact text).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_decode_to_host(message: String) -> Result<RelayToHost> {
    to_host(ToHost::decode(message.as_bytes())?)
}

/// `relay_decode_to_host` with the fields `accept` turns on: on a
/// connection whose host announced `host.senders` (with
/// `host_features`), read `heads` with `RelayAccept{mailbox: true}` to get
/// the host's own mailbox (`mailbox_id`, `head`) beside it when the Station
/// announces one (host-work-v1 §11.5 rule 6), and on one whose host
/// announced `host.native_mail`, with `native_mailbox: true`, its native
/// mailbox (designs/offline-tasks.md §2.4; the shared core's
/// `ToHost::decode_mailboxes`). Every other message
/// reads as `relay_decode_to_host` reads it, with no mailbox; a `heads`
/// that carries a mailbox `accept` didn't turn on is
/// `Invalid{unknown_field}`. `heads` keeps §11.4's 256 KiB bound; the
/// mailbox calls themselves are `relay_mailbox_decode_to_host`'s.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_decode_to_host_with(
    message: String,
    accept: RelayAccept,
) -> Result<RelayToHostWithMailbox> {
    let accept = Accept {
        mailbox: accept.mailbox,
        native_mailbox: accept.native_mailbox,
    };
    let (message, heads) = ToHost::decode_mailboxes(message.as_bytes(), accept)?;
    let head = |m: atem_client::control::MailboxHead| RelayMailboxHead {
        mailbox_id: m.mailbox_id,
        head: m.head,
    };
    Ok(RelayToHostWithMailbox {
        message: to_host(message)?,
        mailbox: heads.mailbox.map(head),
        native_mailbox: heads.native_mailbox.map(head),
    })
}

fn to_host(message: ToHost) -> Result<RelayToHost> {
    Ok(match message {
        ToHost::ControlSyncResult(page) => RelayToHost::ControlSyncResult {
            request_id: page.request_id,
            origin: page.origin,
            feed_id: page.feed_id,
            after: page.after,
            head: page.head,
            station_time: page.station_time,
            records: page
                .records
                .iter()
                .map(|e| RelayFeedRecord {
                    feed_seq: e.feed_seq,
                    record_json: e.raw().to_string(),
                })
                .collect(),
        },
        ToHost::Heads(heads) => RelayToHost::Heads {
            feeds: heads
                .feeds
                .iter()
                .map(|f| RelayFeedHead {
                    origin: f.origin.clone(),
                    feed_id: f.feed_id.clone(),
                    head: f.head,
                    station_time: f.station_time,
                })
                .collect(),
            membership: heads.membership.into(),
        },
        ToHost::MembershipFetchResult(result) => RelayToHost::MembershipFetchResult {
            head: result.head.into(),
            entries: result.entries.iter().map(object_json).collect(),
        },
        ToHost::ControlSyncRefused(code) => RelayToHost::ControlSyncRefused {
            code: refusal_code(code),
        },
        ToHost::MembershipFetchRefused(code) => RelayToHost::MembershipFetchRefused {
            code: refusal_code(code),
        },
        ToHost::ControlAckRefused(code) => RelayToHost::ControlAckRefused {
            code: refusal_code(code),
        },
        // Unlock custody's answer (#234): `stored` kept as its exact text.
        ToHost::CustodyPutResult(result) => RelayToHost::CustodyPutResult {
            stored_json: result
                .stored()
                .map(|s| String::from_utf8_lossy(s).into_owned()),
            outcome: result.outcome.as_str().into(),
            request_id: result.request_id,
        },
    })
}

/// `control_sync{request_id, origin, feed_id?, after}` (host → Station).
/// Without `feed_id` (initial discovery), `after` is 0. `request_id` is the
/// caller's, a lowercase UUID v4: a host makes a fresh one for every call,
/// a retry after a timeout and a call on a new link generation included,
/// even at the same cursor.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_control_sync(
    request_id: String,
    origin: String,
    feed_id: Option<String>,
    after: u64,
) -> Result<String> {
    let sync = ControlSync {
        request_id,
        origin,
        feed_id,
        after,
    };
    Ok(wire(sync.to_json()?))
}

/// `control_sync_result{request_id, origin, feed_id, after, head,
/// station_time, records}` (Station → host): the answer to the call
/// `request_id` names, echoing its `after`, on the feed it named (a call
/// that named none: the account's current feed). At most 64 records,
/// ascending `feed_seq` strictly after `after` and at most `head` (a `head`
/// below `after`: no records), 256 KiB in all. Each record must be one the
/// control parser accepts (`Invalid{code}` with its parse code otherwise):
/// a Station validates records at intake and serves only what it stored.
#[cfg_attr(feature = "uniffi", uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn relay_control_sync_result(
    request_id: String,
    origin: String,
    feed_id: String,
    after: u64,
    head: u64,
    station_time: u64,
    records: Vec<RelayFeedRecord>,
) -> Result<String> {
    let records = records
        .iter()
        .map(|r| {
            let record = ControlRecord::parse(r.record_json.as_bytes())?;
            Ok(FeedEntry::new(r.feed_seq, &record))
        })
        .collect::<Result<Vec<_>>>()?;
    let page = ControlSyncResult {
        request_id,
        origin,
        feed_id,
        after,
        head,
        station_time,
        records,
    };
    Ok(wire(page.to_json()?))
}

/// Whether the `control_sync_result` text `result` answers the
/// `control_sync` text `call`, each read strictly by its own reader
/// (`Invalid{code}` if either isn't one): `Answers` when both carry the
/// same `request_id`, origin, feed (when the call named one) and `after`,
/// else the first field that differs. The one matching decision, here so
/// every reader takes the same.
///
/// It compares the two messages only. The caller compares the rest of
/// what it captured with the call: the authenticated link generation (a
/// result read on another generation answers nothing), the account and
/// the genesis; and it keeps at most one live call per link generation, so
/// a result that answers a retired, timed-out or old-generation call
/// advances nothing and opens no gate. A `request_id` is a correlation
/// value, never authorization. A refusal (`control_sync_refused`) names a
/// call kind and carries no id: it is never a result here.
///
/// A call from 0 that named no feed is answered on whichever feed the
/// result names; check it against the own feed this generation's `heads`
/// announced. An answering result whose `head` is below its `after` (no
/// records) says the feed went back: mark a rescan from 0 durably and
/// never move the cursor on it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_control_sync_answers(call: String, result: String) -> Result<RelaySyncVerdict> {
    let call = ControlSync::decode(call.as_bytes())?;
    let result = ControlSyncResult::decode(result.as_bytes())?;
    Ok(match result.answers(&call) {
        Ok(()) => RelaySyncVerdict::Answers,
        Err(SyncMismatch::RequestId) => RelaySyncVerdict::RequestId,
        Err(SyncMismatch::Origin) => RelaySyncVerdict::Origin,
        Err(SyncMismatch::FeedId) => RelaySyncVerdict::FeedId,
        Err(SyncMismatch::After) => RelaySyncVerdict::After,
    })
}

/// `heads{feeds, membership}` (Station → host): each covering feed's head
/// (at most 64, a feed once) and the device list's head. Send it on every
/// (re)connection, every 30 seconds and at once when a record is stored.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_heads(feeds: Vec<RelayFeedHead>, membership: LogHead) -> Result<String> {
    let heads = Heads {
        feeds: feeds.iter().map(RelayFeedHead::to_feed).collect(),
        membership: membership.to_head()?,
    };
    Ok(wire(heads.to_json()?))
}

/// `control_ack{…}` (host → Station), checked as the Station's reader
/// checks it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_control_ack(ack: ControlAckInfo) -> Result<String> {
    Ok(wire(ack.to_ack()?.to_json()?))
}

/// `host_features{features}` (host → Station): what this connection
/// supports, sent once after each verified route proof on that connection
/// (`host.senders` is the one defined name; #120 7428460136). Each name is
/// 1 to 64 bytes of `[a-z0-9._-]`, at most 8, distinct (`Invalid` otherwise).
/// Unsigned: the proof already authenticated the connection.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_host_features(features: Vec<String>) -> Result<String> {
    Ok(HostFeatures::new(&features)?.to_json())
}

/// A host's `host_features` read strictly (Station side; at most 1 KiB,
/// exactly its four keys): the listed names this build defines, today
/// `["host.senders"]` or none. A name it doesn't know is ignored; anything
/// that isn't a valid `host_features` is `Invalid{code}` (`too_large`,
/// `not_strict_json`, `malformed`), which a Station ignores and logs. Only
/// accept it on a link whose latest route proof verified, and keep it only
/// for that connection: a new proof, a refusal, a suspension or the
/// connection's end retires it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_decode_host_features(message: String) -> Result<Vec<String>> {
    let parsed = HostFeatures::parse(message.as_bytes())?;
    Ok(parsed.known().into_iter().map(str::to_owned).collect())
}

/// `membership_fetch{after}` (host → Station): the host's own device-list
/// fetch.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_membership_fetch(after: u64) -> Result<String> {
    Ok(wire(MembershipFetch { after }.to_json()?))
}

/// `custody_put{request_id, object}` (host → Station; unlock custody, #234):
/// the object text verbatim (one strict I-JSON object, no white space around
/// it), a lowercase UUID v4 `request_id`, a fresh one for every put, a
/// retry's included; at most 256 KiB. `Invalid{code}` otherwise.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_custody_put(request_id: String, object_json: String) -> Result<String> {
    Ok(CustodyPut::with_object_text(request_id, object_json).to_text()?)
}

/// `custody_put_result{request_id, outcome, stored?}` (Station → host): the
/// answer to the put `request_id` names, as `custody_put_check` decided it
/// (`CustodyPutAnswer.outcome` and `.stored`), `stored_json` verbatim.
/// Refused (`Invalid{malformed}`) for an outcome outside the put's closed
/// list, or `stored_json` where the outcome doesn't carry it (or missing
/// where it must): the host would drop such an answer.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_custody_put_result(
    request_id: String,
    outcome: String,
    stored_json: Option<String>,
) -> Result<String> {
    let outcome = Outcome::of_str(&outcome).ok_or(RelayError::Malformed("outcome"))?;
    Ok(CustodyPutResult::new(request_id, outcome, stored_json).to_text()?)
}

/// `custody_put_result` from the Station's own answer, as
/// `custody_put_check` decided it: its outcome and `stored` verbatim
/// (`Invalid{malformed}` for bytes that aren't UTF-8, never changed, or an
/// outcome and `stored` the reader wouldn't take together).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_custody_put_answer(
    request_id: String,
    answer: crate::custody::CustodyPutAnswer,
) -> Result<String> {
    let answer = crate::custody::put_answer_of(&answer)?;
    Ok(CustodyPutResult::of_answer(request_id, &answer)?.to_text()?)
}

/// Whether the `custody_put_result` text `result` answers the `custody_put`
/// text `put`, each read strictly by its own reader (`Invalid{code}` if
/// either isn't one): the same `request_id` (a fresh one for every put, a
/// retry's included). An answer that answers no live put (a retired put's,
/// another put's) is drained, never read.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_custody_put_result_answers(put: String, result: String) -> Result<bool> {
    let put = CustodyPut::decode(put.as_bytes())?;
    let result = CustodyPutResult::decode(result.as_bytes())?;
    Ok(result.answers(&put))
}

/// `membership_fetch_result{head, entries}` (Station → host): the device
/// list's head and the entries after the host's `after` (signed objects'
/// JSON), as an R9.3 carriage: at most 64.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_membership_fetch_result(head: LogHead, entries: Vec<String>) -> Result<String> {
    let result = MembershipFetchResult {
        head: head.to_head()?,
        entries: objects_of(&entries)?,
    };
    Ok(wire(result.to_json()?))
}

/// `control_sync_refused{code}` (Station → host): this link may not read
/// the feed it asked for (another account's). Agreed with Astation,
/// 2026-11-11: exactly `{"type":"relay","op":"control_sync_refused",
/// "code":"forbidden"}`, naming nothing. Never send an empty page instead.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_control_sync_refused(code: RelayRefusalCode) -> Result<String> {
    refused(RefusedCall::ControlSync, code)
}

/// `membership_fetch_refused{code}` (Station → host): this link may not
/// fetch that device list.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_membership_fetch_refused(code: RelayRefusalCode) -> Result<String> {
    refused(RefusedCall::MembershipFetch, code)
}

record! {
    /// Who signed a route proof `verify_removed_host_route` verified: a
    /// host the list removed. Never a route.
    pub struct RemovedHostRoute {
        pub host_id: String,
        /// The trust generation of the host's newest `add_host` before its
        /// removal, whose `host_channel_key` signed the proof.
        pub host_trust_gen: u64,
        /// The `seq` of the `remove_host` entry that removed it: the last
        /// entry a Station carries to it (`designs/projects.md` §10).
        pub removed_at_seq: u64,
    }
}

/// A route proof (`{"body","sig"}`, the `proof` of a `host_route` relay
/// message, as received) checked as a **removed** host's
/// (`designs/projects.md` §10), against the Station's own list and its own
/// challenge (`nonce`, 32 bytes; `room`) and the connection's `atem_id`.
/// For the Station that refused the route `unknown_host` and still answers
/// that host's `membership_fetch` for 60 seconds, up to the entry that
/// removed it: this says whether the proof is by such a host, and gives no
/// route.
///
/// Every check of the route proof (session-v1 R9.7b) in its order, with
/// its codes, as `Invalid{code}`: `malformed`; `frozen` (the list);
/// `wrong_account`; `unknown_host` (`host_id` is no removed host at the
/// list's head: a current host, or one never added); `bad_signature` (not
/// by the key of its newest `add_host` before the removal); `stale_log`,
/// `fork` (the proof's `head` against the list); `nonce_mismatch`,
/// `room_mismatch`, `atem_id_mismatch`. A `nonce` that isn't 32 bytes is
/// `Invalid{malformed}` before anything is read.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_removed_host_route(
    log: Arc<MembershipLog>,
    proof_json: String,
    nonce: Vec<u8>,
    room: String,
    atem_id: String,
) -> Result<RemovedHostRoute> {
    let nonce: [u8; atem_client::host_route::NONCE_BYTES] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| AtemError::malformed("the challenge's nonce is 32 bytes"))?;
    let route = atem_client::host_route::verify_removed_host_route(
        &log.lock(),
        proof_json.as_bytes(),
        &nonce,
        &room,
        &atem_id,
    )
    .map_err(|refusal| AtemError::Invalid {
        code: refusal.code().into(),
        detail: refusal.to_string(),
    })?;
    Ok(RemovedHostRoute {
        host_id: route.host_id,
        host_trust_gen: route.host_trust_gen,
        removed_at_seq: route.removed_at_seq,
    })
}

/// `control_ack_refused{code}` (Station → host): the reply to an ack
/// `AckLedgerHandle::ack` refuses for its association on this link
/// (`not_the_link`, `other_account`, `other_station`); no other refusal of
/// an ack gets a reply. Nothing is counted either way.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_control_ack_refused(code: RelayRefusalCode) -> Result<String> {
    refused(RefusedCall::ControlAck, code)
}

/// The class of the Portal's HTTP `status` for a report (Auth/Portal's): a
/// network error or a timeout, which has no status, is `Retry`; never pass
/// a "no response" sentinel such as 0 (no status the Portal answers with:
/// `Refuse`). Never follow a 3xx: it would carry the `station.report`
/// bearer wherever it points.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn report_answer(status: u16) -> ReportAnswerKind {
    match ReportAnswer::of_status(status) {
        ReportAnswer::Confirm => ReportAnswerKind::Confirm,
        ReportAnswer::Retry => ReportAnswerKind::Retry,
        ReportAnswer::Refuse => ReportAnswerKind::Refuse,
        ReportAnswer::StopReporting => ReportAnswerKind::StopReporting,
    }
}

// --------------------------------------------------------------- the ledger

/// The Station's reference acknowledgment ledger for one device list (an
/// account and its root) at one Station (its exact origin): which covered
/// hosts have each revocation in force, the reports owed to the Portal
/// (`revocation_applied` per host and integration, `revoked` per
/// revocation) and the native-signed records still to re-sign.
///
/// **A handle never changes.** `record`, `learn_revoked_at`, `ack`,
/// `tick`, `confirm`, `refuse`, `stop_reporting` and `resume_reporting`
/// return an `AckTransition`; the handle they were called on stays as it
/// was, so it is safe to share across threads.
///
/// **Persistence.** In one transaction, store `next.to_json()` (it holds
/// every report not yet settled). Only once it committed, use `next`, then
/// POST its `pending_reports()` and raise the transition's alerts. After a
/// restart, send the committed state's `pending_reports()`, never stored
/// transitions. If the commit failed, keep the handle you called
/// on: the host resends its ack, and the same call gives the same next
/// state and the same report ids. Serialize transitions of one ledger
/// (compare-and-swap on the stored state): a replica whose commit lost
/// loads the new state and calls again.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct AckLedgerHandle {
    ledger: AckLedger,
}

impl std::fmt::Debug for AckLedgerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AckLedgerHandle").finish_non_exhaustive()
    }
}

impl AckLedgerHandle {
    fn wrap(ledger: AckLedger) -> Arc<Self> {
        Arc::new(AckLedgerHandle { ledger })
    }
}

/// What a ledger call gives: the state after it, the reports it made and
/// the operator alerts it raised.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AckTransition {
    /// The state after the call. Store `next.to_json()` in one transaction
    /// and use `next` once it committed; until then (and if it failed) the
    /// handle called on is the current state.
    pub next: Arc<AckLedgerHandle>,
    /// What this call made, in the order made. Never send these: `next`
    /// holds each until it is settled, and its `pending_reports()` offers
    /// them in order (none while reporting is stopped).
    pub made: Vec<ReportIntentInfo>,
    /// Raise these once the transaction committed.
    pub alerts: Vec<LedgerAlertInfo>,
}

fn transition(t: LedgerTransition) -> AckTransition {
    AckTransition {
        made: t.made.iter().map(intent_info).collect(),
        alerts: t.alerts.iter().map(alert_info).collect(),
        next: AckLedgerHandle::wrap(t.next),
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl AckLedgerHandle {
    /// The empty ledger of the device list `account_id`/`genesis_hash`
    /// (lowercase hex) at the Station `origin`, exact as hosts compare it
    /// (`station_route::normalize_relay`'s form: `https://` and a lowercase
    /// host, a port only when not the default, no path, trailing slash or
    /// user info; `http://` on a loopback address for development).
    /// `Invalid{malformed}` otherwise.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(origin: String, account_id: String, genesis_hash: String) -> Result<Arc<Self>> {
        let ledger = AckLedger::new(&origin, &account_id, hash_of(&genesis_hash)?)?;
        Ok(Self::wrap(ledger))
    }

    /// A state `to_json()` wrote. `Stored{code}`: `too_large` (over 64
    /// MiB), `malformed` (not strict JSON, not an object, no `v`),
    /// `unsupported_version` (a `v` other than 1), `stored_invalid` (the
    /// ledger's own rules refuse it, among them a `pending` list not in the
    /// order the reports were made, which would stall a principal, or it
    /// isn't exactly `to_json()`'s form). Nothing is loaded then: keep reporting stopped and never
    /// start again from an empty ledger (it would report again what the
    /// Portal has, under the same ids, and lose the deadlines).
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_json(state_json: String) -> Result<Arc<Self>> {
        if state_json.len() > MAX_ACK_LEDGER_JSON {
            return Err(AtemError::stored(
                "too_large",
                format!("a ledger state is at most {MAX_ACK_LEDGER_JSON} bytes"),
            ));
        }
        let value = parse_strict(
            state_json.as_bytes(),
            MAX_ACK_LEDGER_JSON,
            Numbers::IntegersOnly,
        )
        .map_err(|e| AtemError::stored("malformed", format!("not strict JSON: {e:?}")))?;
        let object = value
            .as_object()
            .ok_or_else(|| AtemError::stored("malformed", "not an object"))?;
        match object.get("v").map(Value::as_u64) {
            None => return Err(AtemError::stored("malformed", "no state version `v`")),
            Some(Some(STATE_VERSION)) => {}
            Some(_) => {
                return Err(AtemError::stored(
                    "unsupported_version",
                    format!("this binding reads ledger state version {STATE_VERSION}"),
                ));
            }
        }
        let ledger = AckLedger::from_json(&value)
            .map_err(|e| AtemError::stored("stored_invalid", e.to_string()))?;
        // Exactly the export: another spelling of the state is refused.
        let exact = match (canonical(&ledger.to_json()), canonical(&value)) {
            (Ok(ours), Ok(theirs)) => ours == theirs,
            _ => false,
        };
        if !exact {
            return Err(AtemError::stored(
                "stored_invalid",
                "the state isn't exactly to_json()'s form",
            ));
        }
        Ok(Self::wrap(ledger))
    }

    /// The durable state: canonical JSON (`"v": 1`).
    pub fn to_json(&self) -> String {
        canonical_lossy(&self.ledger.to_json())
    }

    pub fn origin(&self) -> String {
        self.ledger.origin().into()
    }

    pub fn account_id(&self) -> String {
        self.ledger.account_id().into()
    }

    /// Lowercase hex.
    pub fn genesis_hash(&self) -> String {
        self.ledger.genesis_hash().to_hex()
    }

    /// A record the Station stored in its feed (its JSON, as the control
    /// parser reads it), before it serves it, at `now_ms`. For the
    /// Station's own `revoke` (signed with the integration's service key),
    /// the first of its principal starts the revocation: `revoked_at_ms` is
    /// when the Portal revoked the integration, an authenticated original
    /// time (the deadline's start, but at most an hour after the record's
    /// `issued_at`: the start kept is `min(revoked_at_ms, issued_at + 1
    /// hour)`), or none when you have none: the start is then the record's
    /// `issued_at` (late, never early; never pass `now`, 0 or a guess), and
    /// `learn_revoked_at` lowers it later. Pass, in this order (Portal #41
    /// 7235134223, agreed by Atem 7248626049): the integration's
    /// `revokedAt`; when that is `null` (revoked before Portal migration
    /// 004), the `at` of its first `integration_revoked` change; when you
    /// have neither (for example, a late start that read only a cursor-0
    /// snapshot), none.
    /// `covered_hosts` are the hosts its grant covered. For any other
    /// record `revoked_at_ms` is unused and `covered_hosts` are the hosts
    /// its re-sign alert waits for. The same record again changes nothing.
    pub fn record(
        &self,
        record_json: String,
        revoked_at_ms: Option<u64>,
        covered_hosts: Vec<String>,
        now_ms: u64,
    ) -> Result<AckTransition> {
        let record = ControlRecord::parse(record_json.as_bytes())?;
        Ok(transition(self.ledger.record(
            &record,
            revoked_at_ms,
            &covered_hosts,
            now_ms,
        )?))
    }

    /// An authenticated original revocation time of `principal`
    /// (`service:<id>`) learned after its own revoke was recorded (the
    /// integration's `revokedAt`, from a checkpoint or the feed), at
    /// `now_ms`: it only lowers the start (`min(start, revoked_at_ms)`; an
    /// equal or later time changes nothing; at the same `now_ms`, two learns
    /// give the same state in either order); a date that ends the window
    /// makes the final at once, after the per-host reports already made.
    /// After the final it still lowers the stored start, but makes no report
    /// and changes no report or the final: no report changes and none is
    /// sent twice. The reports and their ids don't change. `Invalid{code}`:
    /// `malformed` for a value above 2^53 − 1, `unknown_revocation` for a
    /// principal with no own revoke recorded: keep the date, and pass it to
    /// `record`, or learn it again once the own revoke is committed (another
    /// replica may have just recorded it, as with any lost
    /// compare-and-swap).
    pub fn learn_revoked_at(
        &self,
        principal: String,
        revoked_at_ms: u64,
        now_ms: u64,
    ) -> Result<AckTransition> {
        Ok(transition(self.ledger.learn_revoked_at(
            &principal,
            revoked_at_ms,
            now_ms,
        )?))
    }

    /// A host's `control_ack` (the message as received, read strictly) on
    /// the link whose verified association is `link`, at `now_ms`. Refused
    /// whole (`Invalid{code}`) when its claims aren't the link's
    /// (`not_the_link`), the link is incomplete (`incomplete_link`), it is
    /// another device list's or Station's (`other_account`,
    /// `other_station`), or a result names a record with other effects than
    /// it carries (`not_the_record`).
    pub fn ack(
        &self,
        link: LinkAssociationInfo,
        ack_json: String,
        now_ms: u64,
    ) -> Result<AckTransition> {
        let ack = ControlAck::decode(ack_json.as_bytes())?;
        Ok(transition(self.ledger.ack(
            &link.to_link()?,
            &ack,
            now_ms,
        )?))
    }

    /// The Station's timer at `now_ms`: a revocation whose deadline (24 h
    /// after its start: `record`'s clamped `revoked_at_ms`, or the own
    /// revoke's `issued_at`, lowered by `learn_revoked_at`) passed gets its
    /// `revoked` report.
    pub fn tick(&self, now_ms: u64) -> AckTransition {
        transition(self.ledger.tick(now_ms))
    }

    /// The Portal answered `200` (`ReportAnswerKind::Confirm`).
    pub fn confirm(&self, report_id: String) -> AckTransition {
        transition(self.ledger.confirm(&report_id))
    }

    /// The Portal refused the report for good (`ReportAnswerKind::Refuse`):
    /// it is settled, never sent again, with a `ReportRefused` alert.
    pub fn refuse(&self, report_id: String) -> AckTransition {
        transition(self.ledger.refuse(&report_id))
    }

    /// The Portal answered `403` (`ReportAnswerKind::StopReporting`) to the
    /// report client `client_id` (the Station's client at Auth): the ledger
    /// records the ID and holds every report, none sent, until
    /// `resume_reporting`; counting and reports go on. One
    /// `ReportingStopped` alert; a ledger already stopped changes nothing.
    /// `Invalid{malformed}` for an ID that isn't 1 to 128 characters of
    /// `[A-Za-z0-9._:-]`.
    pub fn stop_reporting(&self, client_id: String) -> Result<AckTransition> {
        Ok(transition(self.ledger.stop_reporting(&client_id)?))
    }

    /// The Station reports again as the report client `client_id` (at
    /// start; the built-in Station's ID comes from its configuration and
    /// always resumes). The ID is compared only at a resume after a `403`
    /// stop: a ledger not stopped changes nothing, whatever the ID. The
    /// stop's own ID clears the stop and keeps every report. Another ID than
    /// the stop's is, as Atem reads Auth/Portal's "start fresh" (for
    /// Auth/Portal to confirm), another Station at Auth: the reports pending
    /// at that moment are dropped, done unsent (`dropped_reports`, a
    /// `ReportsDropped` alert naming each), and every revocation reports on
    /// as usual under the new ID.
    pub fn resume_reporting(&self, client_id: String) -> Result<AckTransition> {
        Ok(transition(self.ledger.resume_reporting(&client_id)?))
    }

    /// What to send now, after a commit, a restart or a failed POST: for
    /// each principal, its earliest report not yet settled (confirmed,
    /// refused or dropped), when every report its `not_before` names is
    /// settled too, in delivery order. Reports of one principal thus go in
    /// the order they were made, one at a time. Nothing while reporting is
    /// stopped.
    pub fn pending_reports(&self) -> Vec<ReportIntentInfo> {
        self.ledger
            .pending_reports()
            .iter()
            .map(intent_info)
            .collect()
    }

    /// The native-signed records not yet in force, for every effect they
    /// carry, on every host they cover (`record_id`s, sorted): Astation
    /// alerts the owner to re-sign those whose signer was removed.
    pub fn resign_alerts(&self) -> Vec<String> {
        self.ledger.resign_alerts()
    }

    /// The reports the Portal refused for good.
    pub fn refused_reports(&self) -> Vec<String> {
        self.ledger.refused_reports()
    }

    /// The reports a resume under another report client ID than the stop's
    /// dropped unsent (kept, so the alert can be raised again at start).
    pub fn dropped_reports(&self) -> Vec<String> {
        self.ledger.dropped_reports()
    }

    /// The report client ID each report of `dropped_reports` was dropped
    /// under (the stopped one), in the same order.
    pub fn dropped_client_ids(&self) -> Vec<String> {
        self.ledger.dropped_client_ids()
    }

    /// The Portal refused this Station's reports (`403`): every report is
    /// held.
    pub fn reporting_stopped(&self) -> bool {
        self.ledger.reporting_stopped()
    }

    /// The report client ID reporting is stopped under, while it is.
    pub fn stopped_client_id(&self) -> Option<String> {
        self.ledger.stopped_client_id().map(str::to_owned)
    }
}

// ------------------------------------------- the replacement feed's snapshot

/// Checks the snapshot of a replacement feed (a new `feed_id` a Station
/// publishes after a rollback) for **consistency** with the records the
/// restored Station retained (`atem_client::control::check_snapshot_consistency`;
/// host-work-v1 §11.1, "Resets"; Astation #114, items 2 and 6). It never
/// says that the retained records are the whole history, that a mark
/// bounds every time the old deployment signed or reserved, or that every
/// author's stops reached the Station: those stay the Station's and the
/// owner's to establish.
///
/// `log` is the device list at the verifying head (never frozen);
/// `origin` the Station's exact origin (`normalize_relay`'s form);
/// `candidate_feed_id` the replacement feed's (a UUID v4);
/// `retained_json` the retained records in their feed's order and
/// `snapshot_json` the snapshot's in publication order (each record's
/// JSON, as the control parser reads it); `marks` each service
/// principal's mark, once each; `covered` the principals the snapshot
/// covers (`service:<id>`), once each; `provisioned` the services you
/// provisioned at `origin` and haven't handed over (`service:<id>`, once
/// each; may be empty, then nothing is checked against it).
///
/// Checked first over the retained records: `invalid_retained` for one
/// that isn't valid at the head, but a removed manager's stop (`reason` the
/// verifier's code, `index` its position in `retained_json`): verify them
/// at a head that includes them, or drop what doesn't verify from what you
/// pass as retained; it is never a request to re-sign. Then record by
/// record in publication order, then over the whole snapshot, the first
/// failure answered: `invalid_record` (not valid at the head; a removed
/// manager's original is `removed_manager`: a current manager signs it
/// again), `wrong_origin`, `not_signed_anew` (a cover, hold or release
/// whose signed object is a retained record's: those are always signed
/// anew), `not_candidate_feed` (a record signed anew with the service's
/// own key names the candidate feed), `cover_not_first` (a covered
/// principal's cover comes first, a hold or release after it),
/// `uncovered_cover`, `not_above_mark` (signed anew with the service's own
/// key, issued at or below its principal's mark or with none); then a
/// covered principal with no cover (`cover_not_first`); then
/// `coverage_dropped` for a provisioned service (in sorted order) that is
/// neither covered, nor revoked by a `revoke` of it the snapshot carries,
/// nor removed from the device list at the head (a Portal-only revoke, an
/// expiry, an absent key or a missing reservation never clears coverage;
/// agreed with Astation, Astation #114 comments 7208700195 and
/// 7209301522; its place in the order Atem's choice; and Atem's reading,
/// for Astation's agreement: a provisioned service the list doesn't hold
/// at the head is neither covered nor removed, so it fails closed: leave a
/// service out of `provisioned` until its `service_add` is in the list);
/// then each effect of each retained `revoke` or `interrupt_running` that
/// the snapshot alone doesn't keep on a fresh state (a revocation, or an
/// interrupt due because its principal is revoked, in force; an interrupt
/// not yet due, of a principal nothing revokes, an `interrupt_running` of
/// that principal in the snapshot, which a new host holds pending as a
/// host that read the old feed does): `stop_lost` when that retained stop
/// is valid at the head,
/// `stop_not_resigned` (`reason` `removed_manager`) when a removed manager
/// signed it, a genuine stop a current manager signs again (I.5.4). It is
/// effect-only: whether a snapshot stop is a conforming copy of a removed
/// or demoted manager's original is `check_resigned_copy`'s, stricter.
/// Holds and releases aren't compared: the Portal's current state
/// decides them. A snapshot `revoke` or `interrupt_running` whose signed
/// object (body and signature) is a retained record's is that stop
/// carried as it is, whoever signed it (a current manager or the service's
/// own key): it needs neither the candidate feed nor the mark, but is
/// still valid at the head and of your origin.
///
/// Errors: a record its parse refuses is `Invalid{code}` (its parse code);
/// any other input outside its grammar (an origin not in its exact form, a
/// candidate feed that isn't a UUID v4, a mark, covered or provisioned
/// principal that isn't `service:<id>`, a principal marked, covered or
/// provisioned twice, a mark above 2^53 − 1, a frozen list) is
/// `Invalid{malformed}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn check_control_snapshot_consistency(
    log: Arc<MembershipLog>,
    origin: String,
    candidate_feed_id: String,
    retained_json: Vec<String>,
    snapshot_json: Vec<String>,
    marks: Vec<ControlSnapshotMark>,
    covered: Vec<String>,
    provisioned: Vec<String>,
) -> Result<ControlSnapshotConsistency> {
    let records = |jsons: &[String]| -> Result<Vec<ControlRecord>> {
        jsons
            .iter()
            .map(|json| Ok(ControlRecord::parse(json.as_bytes())?))
            .collect()
    };
    let (retained, snapshot) = (records(&retained_json)?, records(&snapshot_json)?);
    let mut by_principal = BTreeMap::new();
    for mark in marks {
        if by_principal.insert(mark.principal, mark.mark_ms).is_some() {
            return Err(AtemError::malformed("a principal marked twice"));
        }
    }
    let count = covered.len();
    let covered: BTreeSet<String> = covered.into_iter().collect();
    if covered.len() != count {
        return Err(AtemError::malformed("a principal covered twice"));
    }
    let count = provisioned.len();
    let provisioned: BTreeSet<String> = provisioned.into_iter().collect();
    if provisioned.len() != count {
        return Err(AtemError::malformed("a principal provisioned twice"));
    }
    let list = log.lock();
    let answer = check_snapshot_consistency(&SnapshotInput {
        list: &list,
        origin: &origin,
        candidate_feed_id: &candidate_feed_id,
        retained: &retained,
        snapshot: &snapshot,
        marks: &by_principal,
        covered: &covered,
        provisioned: &provisioned,
    })?;
    Ok(match answer {
        SnapshotConsistency::Consistent => ControlSnapshotConsistency::Consistent,
        SnapshotConsistency::Inconsistent(i) => ControlSnapshotConsistency::Inconsistent {
            index: i.index as u64,
            code: i.code.code().into(),
            principal: i.principal,
            record_id: i.record_id,
            reason: i.reason,
            effect: i.effect.map(|e| e.code().into()),
            revoke_seq: i.revoke_seq,
        },
    })
}
