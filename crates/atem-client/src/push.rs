//! Push hints, seen and the relay's schedule (§R9.9).
//!
//! Atem never sends tool or summary in clear. For each approval the host
//! signs one **open** hint per recipient (every native member with
//! `control` at its head), the tool and summary HPKE-sealed to that
//! member's `enc_key`, and later one **resolved** hint; a device that saw
//! the card in the foreground makes the host sign a **seen**. Everything
//! here is pure and shared:
//!
//! - the host builds and signs: [`open_hint`], [`resolved_hint`],
//!   [`seen`], [`recipients`]; it keeps the per-approval state of seen with
//!   [`HostApproval`] and resends until acknowledged with [`Outbox`];
//! - clients and the relay verify: [`Hint::verify`] (signature by the
//!   newest `add_host` key of the host in the verifier's log, binding,
//!   times, skew, staleness, sealed part), [`Seen::verify`]; a recipient
//!   opens its sealed part with [`Hint::open`]; both keep accepted hints by
//!   their full identity with [`HintBook`] (identical bytes idempotent,
//!   other bytes refused, a resolved dominates an open);
//! - the schedule ([`stages`], [`send_now`]) is a pure function of the
//!   **signed `created_at`**, `expires_at` and the relay's clock, so a late
//!   receipt, a retry, a restart or a failover can't move a deadline;
//!   [`RelayLedger`] is a reference relay over a shared store (the real
//!   relay is Astation's: its HTTP shapes and storage are its own).
//!
//! A second kind of hint, **`outcome_unknown`** (delegated host-work design
//! I.4.6, feature `host.alerts`), tells the owner's devices that a task's
//! outcome is unknown: [`alert_hint`] builds one per recipient (the task,
//! session, sender and reason sealed to its `enc_key`), [`AlertHint::verify`]
//! reads it as strictly as an open approval hint, [`AlertHint::open`] opens
//! it; [`HintBook`], [`Outbox`] and [`RelayLedger`] carry it like an open
//! hint, under its own identity ([`AlertKey`], [`Identity::Alert`]). It is a
//! body of the same `type`, told apart by a `kind` field no approval hint
//! has; no host sends it while `host.alerts` is unadvertised.
//!
//! A third kind, **`unlock_requested`** (e2e-encryption.md "Unlock custody
//! (#234)", "Unlock requests: the carrier"; agreed with Astation, #120
//! 7727695614, its ack and resolutions #234 7777373284), asks every unlock
//! custodian at the host's committed head to answer one unlock request: an
//! open hint per custodian ([`unlock_hints`], the request's hash sealed to
//! its `enc_key`) and one resolved hint when the unlock ends
//! ([`unlock_resolved_hint`]). [`UnlockHint::verify`] reads both as strictly
//! as an approval's, [`UnlockHint::open`] gives the custodian the request's
//! hash ([`UnlockPlain`]) to check the bytes `unlock_get` returns;
//! [`HintBook`], [`Outbox`] and [`RelayLedger`] carry it under its own
//! identity ([`UnlockKey`], [`Identity::UnlockOpen`],
//! [`Identity::UnlockResolved`]), a resolved hint dominating its opens as an
//! approval's does. [`HostUnlock`] is the host's record of one unlock (its
//! hints to each custodian once, a custodian promoted while it is open
//! included, and its resolved hint once), and [`close_unlocks`] resolves
//! every unlock of a run when it ends. The approval and alert verifiers
//! refuse it `malformed`; no host sends it while `host.unlock` is
//! unadvertised.
//!
//! A fourth kind, **`task_status`** (designs/offline-tasks.md §4.4, feature
//! `host.task_hints`; agreed in principle with Astation, #120 7689760742
//! item 11), tells a native task's sender device that its task was taken or
//! settled: [`task_hint`] builds the one hint, the task's id, state and
//! detail sealed to that device's `enc_key` ([`TaskPlain`]);
//! [`TaskHint::verify`] reads it as strictly as an alert's hint,
//! [`TaskHint::open`] opens it. Its identity is the task's `hint_id` (a
//! UUID v4 the host draws at admission, never the task id) with the hint's
//! `created_at` and its device ([`TaskHintKey`], [`Identity::Task`]): a task
//! has a hint at admission and one at its settling, and the later one
//! dominates the earlier one ([`HintBook::offer_task`], [`RelayLedger`]),
//! as a resolved hint dominates its opens. The other verifiers refuse it
//! `malformed`, and its verifier theirs; no host sends it while
//! `host.task_hints` is unadvertised.
//!
//! A fifth kind, **`key_needed`** (e2e-encryption.md "K rotation v2
//! (#234)", "The `key_needed` push hint"; feature `host.keys`), tells every
//! custodian at the host's committed head that the host lacks its current
//! key, a counting state, or `on` after its migration: an open hint per
//! custodian ([`key_hints`], the kid and the need sealed to its `enc_key`,
//! [`KeyPlain`]) and one resolved hint when the need ends
//! ([`key_resolved_hint`]: `applied` or `ended`). Its identity is the
//! need's episode, `need_id` ([`KeyNeedKey`], [`Identity::KeyOpen`],
//! [`Identity::KeyResolved`]); [`HintBook`] and [`Outbox`] carry it as an
//! unlock's, a resolved hint dominating its opens. It is **silent**
//! (Astation, #234 7927553143): the Mac answers at once in the background,
//! a phone while Astation is in the foreground, with no notification and no
//! provider push, so [`RelayLedger`] schedules none for it (it acknowledges
//! and forwards it, and forgets an episode once its hints are stale).
//! [`HostKeyNeed`] is the host's record of one episode (15 minutes; a need
//! that lasts starts the next as the window ends). The other verifiers
//! refuse it `malformed`, and its verifier theirs. A custodian that opens
//! one answers over the host's channel (`key_get`, `key_put`,
//! [`crate::session::keys`]): there is no Station grant store.
//!
//! A sixth kind, **`astation_message`** (designs/messages-and-tasks.md
//! §4.3), tells every native member holding `manage` at the host's
//! committed head that an agent sent a message to the people in Astation:
//! [`astation_message_hint`] builds one per recipient
//! ([`astation_message_recipients`]), the message's id, its sending session
//! and the start of its text sealed to that member's `enc_key`
//! ([`AstationMessagePlain`]); [`AstationMessageHint::verify`] and
//! [`AstationMessageHint::open`] read it. It is built and carried as a
//! `task_status` hint is: the same body with one fresh `hint_id` for the
//! message (the same in every recipient's hint), this kind in its seal's
//! `info`, the same window, resends and acknowledgment
//! ([`Identity::AstationMessage`]). One hint goes per message and
//! recipient, none for a later change, so nothing dominates it: a book
//! holds one per `hint_id` and device, and another for that pair is a
//! duplicate. The other verifiers refuse it `malformed`, and its verifier
//! theirs.
//!
//! A seventh kind, **`cred_requested`** (designs/credentials.md "Requests",
//! feature `host.creds`), tells every custodian at the host's committed head
//! that an agent asks for access to a credential: an open hint per custodian
//! ([`cred_request_hint`], the request itself sealed to its `enc_key`) and
//! one resolved hint when the request ends ([`cred_request_resolved_hint`]:
//! `approved`, `denied` or `ended`). It is built and carried as an
//! `unlock_requested` hint is, under its own identity ([`CredRequestKey`],
//! [`Identity::CredRequestOpen`], [`Identity::CredRequestResolved`]), but for
//! its window: the request stays open for 24 hours and a hint for 15
//! minutes, so every hint's window, the resolved one's too, starts when the
//! host signs it. A custodian gets one open hint per request; the request
//! stays readable over the host's channel ([`crate::session::creds`]) after
//! that. [`HostCredRequest`] is the host's record of one request. The other
//! verifiers refuse it `malformed`, and its verifier theirs.
//!
//! Identity of a hint or seen: `(account_id, genesis_hash, host_id,
//! host_trust_gen, session_id, process_gen, approval_id)`, plus `state` and
//! `recipient.device_id` for a hint and `device_id` for a seen; every match,
//! deduplication and suppression uses all of it.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::SignedObject;
use crate::account_key::KeyNeed;
use crate::canonical::jcs;
use crate::credentials::CredRequest;
use crate::custody::custodians;
use crate::custody::unlock::{Ended, UNLOCK_TTL_MS};
use crate::domain;
use crate::encoding::{Hash32, enc, u64_field};
use crate::error::{Error, Result};
use crate::hpke::{self, Sealed};
use crate::keys::{PublicKey, enc_kid};
use crate::membership::{MemberKind, MemberStatus, Membership, Role};
use crate::provider::{KeyId, KeyProvider};
use crate::session::alerts;
use crate::session::wire::is_uuid_v4;
use crate::signed::SealedPart;

/// `expires_at − created_at` is at most 15 minutes.
pub const MAX_HINT_LIFETIME_MS: u64 = 900_000;
/// Clients refuse a `created_at` more than this far ahead of their clock,
/// and stop showing a hint this long after `expires_at`; a seen applies
/// within this of the approval's window; Atem resends until `expires_at` +
/// this.
pub const CLIENT_SKEW_MS: u64 = 300_000;
/// The relay refuses an open whose `created_at` is further than this from
/// its clock at first receipt (never clamped).
pub const RELAY_SKEW_MS: u64 = 120_000;
/// No provider send at or after `expires_at −` this.
pub const GUARD_MARGIN_MS: u64 = 15_000;
/// The mobile stage is due this long after `created_at`.
pub const MOBILE_STAGE_MS: u64 = 60_000;
/// A seen with no open yet is kept until `created_at +` this.
pub const PENDING_SEEN_MS: u64 = 1_200_000;
/// At most this many pending seens per account (the oldest dropped first).
pub const MAX_PENDING_SEENS: usize = 256;
/// Atem resends an unacknowledged hint or seen this often.
pub const RESEND_MS: u64 = 10_000;
/// The sealed summary and tool bounds (§1, r8's approval bounds).
pub const MAX_TOOL_BYTES: usize = 128;
pub const MAX_SUMMARY_BYTES: usize = 512;
/// The `kind` of the `outcome_unknown` hint (and of its ack entry).
pub const ALERT_KIND: &str = "outcome_unknown";
/// The `kind` of the `unlock_requested` hint, open and resolved (and of
/// their ack entries).
pub const UNLOCK_KIND: &str = "unlock_requested";
/// The `kind` of the `task_status` hint (and of its ack entry).
pub const TASK_KIND: &str = "task_status";
/// The `kind` of the `key_needed` hint, open and resolved (and of their ack
/// entries).
pub const KEY_KIND: &str = "key_needed";
/// The `kind` of the `astation_message` hint (and of its ack entry).
pub const ASTATION_MESSAGE_KIND: &str = "astation_message";
/// The `kind` of the `cred_requested` hint, open and resolved (and of their
/// ack entries).
pub const CRED_REQUEST_KIND: &str = "cred_requested";
/// A `task_status` hint's sealed `detail` is at most this long: an alert's
/// reason's bound, so the hint stays a small push payload. The host cuts a
/// longer detail back ([`task_hint_detail`]); `work_query` reads it whole.
pub const MAX_TASK_DETAIL_BYTES: usize = 256;

// -------------------------------------------------------------- identity

/// The approval a hint or seen is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApprovalKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    pub session_id: String,
    pub process_gen: String,
    pub approval_id: String,
}

impl ApprovalKey {
    /// The approval `approval_id` of `session_id`/`process_gen` on host
    /// `host_id` (at `host_trust_gen`) of the account `log` names.
    pub fn new(
        log: &Membership,
        host_id: &str,
        host_trust_gen: u64,
        session_id: &str,
        process_gen: &str,
        approval_id: &str,
    ) -> Self {
        ApprovalKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            session_id: session_id.into(),
            process_gen: process_gen.into(),
            approval_id: approval_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("session_id".into(), json!(self.session_id));
        out.insert("process_gen".into(), json!(self.process_gen));
        out.insert("approval_id".into(), json!(self.approval_id));
    }

    fn read(o: &Map<String, Value>) -> Result<ApprovalKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(ApprovalKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| *g >= 1)
                .ok_or(Error::Malformed("host_trust_gen"))?,
            session_id: s("session_id")?,
            process_gen: s("process_gen")?,
            approval_id: s("approval_id")?,
        })
    }
}

/// The alert an `outcome_unknown` hint is about: the host's alert id
/// within the host's account, genesis and trust generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlertKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The alert's UUID v4 (`alert_list`'s `alert_id`).
    pub alert_id: String,
}

impl AlertKey {
    /// The alert `alert_id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, alert_id: &str) -> Self {
        AlertKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            alert_id: alert_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("alert_id".into(), json!(self.alert_id));
    }

    fn read(o: &Map<String, Value>) -> Result<AlertKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(AlertKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| *g >= 1)
                .ok_or(Error::Malformed("host_trust_gen"))?,
            alert_id: s("alert_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("alert_id"))
                }
            })?,
        })
    }
}

/// The unlock an `unlock_requested` hint is about: the host's `unlock_id`
/// within the host's account, genesis and trust generation. A retry is a new
/// unlock with its own `unlock_id` (agreed with Astation, #234 7777373284
/// item 3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnlockKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The unlock's UUID v4 (`unlock_get`'s and `unlock_answer`'s
    /// `unlock_id`, and the link path's `unlockRequest.unlock_id`).
    pub unlock_id: String,
}

impl UnlockKey {
    /// The unlock `unlock_id` of host `host_id` (at `host_trust_gen`) of
    /// the account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, unlock_id: &str) -> Self {
        UnlockKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            unlock_id: unlock_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("unlock_id".into(), json!(self.unlock_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    fn read(o: &Map<String, Value>) -> Result<UnlockKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(UnlockKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            unlock_id: s("unlock_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("unlock_id"))
                }
            })?,
        })
    }
}

/// The task a `task_status` hint is about, as the body names it: the task's
/// own `hint_id` (a UUID v4 the host draws at the task's admission and keeps
/// on its record, never the task id, which stays sealed) within the host's
/// account, genesis and trust generation. Every hint of one task shares it,
/// so its notifications collapse on it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskHintKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The task's `hint_id`.
    pub hint_id: String,
}

impl TaskHintKey {
    /// The task whose `hint_id` this is, on host `host_id` (at
    /// `host_trust_gen`) of the account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, hint_id: &str) -> Self {
        TaskHintKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            hint_id: hint_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("hint_id".into(), json!(self.hint_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    fn read(o: &Map<String, Value>) -> Result<TaskHintKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(TaskHintKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            hint_id: s("hint_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("hint_id"))
                }
            })?,
        })
    }
}

/// The need a `key_needed` hint is about: one episode of a host's need, its
/// `need_id` (a UUID v4 the host draws for each 15-minute episode) within
/// the host's account, genesis and trust generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyNeedKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The episode's UUID v4.
    pub need_id: String,
}

impl KeyNeedKey {
    /// The episode `need_id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, need_id: &str) -> Self {
        KeyNeedKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            need_id: need_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("need_id".into(), json!(self.need_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    fn read(o: &Map<String, Value>) -> Result<KeyNeedKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(KeyNeedKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            need_id: s("need_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("need_id"))
                }
            })?,
        })
    }
}

/// The access request a `cred_requested` hint is about: its `request_id`
/// within the host's account, genesis and trust generation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredRequestKey {
    pub account_id: String,
    /// Lowercase hex (a public value: ordered for maps).
    pub genesis_hash: String,
    pub host_id: String,
    pub host_trust_gen: u64,
    /// The request's UUID v4.
    pub request_id: String,
}

impl CredRequestKey {
    /// The request `request_id` of host `host_id` (at `host_trust_gen`) of the
    /// account `log` names.
    pub fn new(log: &Membership, host_id: &str, host_trust_gen: u64, request_id: &str) -> Self {
        CredRequestKey {
            account_id: log.account_id().into(),
            genesis_hash: log.genesis_hash().to_hex(),
            host_id: host_id.into(),
            host_trust_gen,
            request_id: request_id.into(),
        }
    }

    fn fields(&self, out: &mut Map<String, Value>) {
        out.insert("account_id".into(), json!(self.account_id));
        out.insert("genesis_hash".into(), json!(self.genesis_hash));
        out.insert("host_id".into(), json!(self.host_id));
        out.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        out.insert("request_id".into(), json!(self.request_id));
    }

    /// The five fields, read strictly: non-empty account and host, the
    /// genesis as 64 lowercase hex, a generation from 1 to 2^53−1, a
    /// lowercase UUID v4.
    fn read(o: &Map<String, Value>) -> Result<CredRequestKey> {
        let s = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        Ok(CredRequestKey {
            account_id: s("account_id")?,
            genesis_hash: Hash32::from_hex(&s("genesis_hash")?)?.to_hex(),
            host_id: s("host_id")?,
            host_trust_gen: o
                .get("host_trust_gen")
                .and_then(Value::as_u64)
                .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
                .ok_or(Error::Malformed("host_trust_gen"))?,
            request_id: s("request_id").and_then(|id| {
                if is_uuid_v4(&id) {
                    Ok(id)
                } else {
                    Err(Error::Malformed("request_id"))
                }
            })?,
        })
    }
}

/// The full identity (`push_ack` entries name it).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Identity {
    /// An open hint for one recipient.
    Open {
        key: ApprovalKey,
        device_id: String,
    },
    Resolved {
        key: ApprovalKey,
    },
    Seen {
        key: ApprovalKey,
        device_id: String,
    },
    /// An `outcome_unknown` hint for one recipient.
    Alert {
        key: AlertKey,
        device_id: String,
    },
    /// An `unlock_requested` hint for one custodian.
    UnlockOpen {
        key: UnlockKey,
        device_id: String,
    },
    /// An unlock's resolved hint.
    UnlockResolved {
        key: UnlockKey,
    },
    /// A `task_status` hint: its task's `hint_id`, its own `created_at` (a
    /// task has one at admission and one at its settling) and its device.
    Task {
        key: TaskHintKey,
        created_at: u64,
        device_id: String,
    },
    /// A `key_needed` hint for one custodian.
    KeyOpen {
        key: KeyNeedKey,
        device_id: String,
    },
    /// A need's resolved hint.
    KeyResolved {
        key: KeyNeedKey,
    },
    /// An `astation_message` hint: its message's `hint_id` (the body a
    /// task hint has, so the same key), its `created_at` and its device.
    AstationMessage {
        key: TaskHintKey,
        created_at: u64,
        device_id: String,
    },
    /// A `cred_requested` hint for one custodian.
    CredRequestOpen {
        key: CredRequestKey,
        device_id: String,
    },
    /// An access request's resolved hint.
    CredRequestResolved {
        key: CredRequestKey,
    },
}

impl Identity {
    /// The approval an identity is about; none for another kind's.
    pub fn key(&self) -> Option<&ApprovalKey> {
        match self {
            Identity::Open { key, .. }
            | Identity::Resolved { key }
            | Identity::Seen { key, .. } => Some(key),
            Identity::Alert { .. }
            | Identity::UnlockOpen { .. }
            | Identity::UnlockResolved { .. }
            | Identity::Task { .. }
            | Identity::KeyOpen { .. }
            | Identity::KeyResolved { .. }
            | Identity::AstationMessage { .. }
            | Identity::CredRequestOpen { .. }
            | Identity::CredRequestResolved { .. } => None,
        }
    }

    /// The access request a `cred_requested` hint's identity is about.
    pub fn cred_request_key(&self) -> Option<&CredRequestKey> {
        match self {
            Identity::CredRequestOpen { key, .. } | Identity::CredRequestResolved { key } => {
                Some(key)
            }
            _ => None,
        }
    }

    /// The need a `key_needed` hint's identity is about.
    pub fn key_need(&self) -> Option<&KeyNeedKey> {
        match self {
            Identity::KeyOpen { key, .. } | Identity::KeyResolved { key } => Some(key),
            _ => None,
        }
    }

    /// The task a `task_status` hint's identity is about.
    pub fn task_key(&self) -> Option<&TaskHintKey> {
        match self {
            Identity::Task { key, .. } => Some(key),
            _ => None,
        }
    }

    /// The unlock an `unlock_requested` hint's identity is about.
    pub fn unlock_key(&self) -> Option<&UnlockKey> {
        match self {
            Identity::UnlockOpen { key, .. } | Identity::UnlockResolved { key } => Some(key),
            _ => None,
        }
    }

    /// The `push_ack` entry.
    pub fn to_ack(&self) -> Value {
        let mut o = Map::new();
        match self {
            Identity::Open { key, device_id } => {
                o.insert("kind".into(), json!("hint"));
                key.fields(&mut o);
                o.insert("state".into(), json!("open"));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::Resolved { key } => {
                o.insert("kind".into(), json!("hint"));
                key.fields(&mut o);
                o.insert("state".into(), json!("resolved"));
            }
            Identity::Seen { key, device_id } => {
                o.insert("kind".into(), json!("seen"));
                key.fields(&mut o);
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::Alert { key, device_id } => {
                o.insert("kind".into(), json!(ALERT_KIND));
                key.fields(&mut o);
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::UnlockOpen { key, device_id } => {
                o.insert("kind".into(), json!(UNLOCK_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("open"));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::UnlockResolved { key } => {
                o.insert("kind".into(), json!(UNLOCK_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("resolved"));
            }
            Identity::Task {
                key,
                created_at,
                device_id,
            } => {
                o.insert("kind".into(), json!(TASK_KIND));
                key.fields(&mut o);
                o.insert("created_at".into(), json!(created_at));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::KeyOpen { key, device_id } => {
                o.insert("kind".into(), json!(KEY_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("open"));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::KeyResolved { key } => {
                o.insert("kind".into(), json!(KEY_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("resolved"));
            }
            Identity::AstationMessage {
                key,
                created_at,
                device_id,
            } => {
                o.insert("kind".into(), json!(ASTATION_MESSAGE_KIND));
                key.fields(&mut o);
                o.insert("created_at".into(), json!(created_at));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::CredRequestOpen { key, device_id } => {
                o.insert("kind".into(), json!(CRED_REQUEST_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("open"));
                o.insert("device_id".into(), json!(device_id));
            }
            Identity::CredRequestResolved { key } => {
                o.insert("kind".into(), json!(CRED_REQUEST_KIND));
                key.fields(&mut o);
                o.insert("state".into(), json!("resolved"));
            }
        }
        Value::Object(o)
    }

    /// A `push_ack` entry as received (exact fields).
    pub fn from_ack(value: &Value) -> Result<Identity> {
        let o = value.as_object().ok_or(Error::Malformed("ack"))?;
        let device = || -> Result<String> {
            o.get("device_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Malformed("device_id"))
        };
        // An alert's ack: `kind`, its five identity fields and the device.
        if o.get("kind").and_then(Value::as_str) == Some(ALERT_KIND) {
            if o.len() != 7 {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(Identity::Alert {
                key: AlertKey::read(o)?,
                device_id: device()?,
            });
        }
        // An unlock's ack (agreed with Astation, #234 7777373284): `kind`,
        // its five identity fields and `state`, and `device_id` on an open
        // only.
        if o.get("kind").and_then(Value::as_str) == Some(UNLOCK_KIND) {
            let key = UnlockKey::read(o)?;
            let (identity, n) = match o.get("state").and_then(Value::as_str) {
                Some("open") => (
                    Identity::UnlockOpen {
                        key,
                        device_id: device()?,
                    },
                    8,
                ),
                Some("resolved") => (Identity::UnlockResolved { key }, 7),
                _ => return Err(Error::Malformed("ack state")),
            };
            if o.len() != n {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(identity);
        }
        // A key hint's ack (Atem's reading, for Astation's agreement, as an
        // unlock's): `kind`, its five identity fields and `state`, and
        // `device_id` on an open only.
        if o.get("kind").and_then(Value::as_str) == Some(KEY_KIND) {
            let key = KeyNeedKey::read(o)?;
            let (identity, n) = match o.get("state").and_then(Value::as_str) {
                Some("open") => (
                    Identity::KeyOpen {
                        key,
                        device_id: device()?,
                    },
                    8,
                ),
                Some("resolved") => (Identity::KeyResolved { key }, 7),
                _ => return Err(Error::Malformed("ack state")),
            };
            if o.len() != n {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(identity);
        }
        // A `cred_requested` hint's ack: an unlock's, with `request_id`
        // (designs/credentials.md "Requests").
        if o.get("kind").and_then(Value::as_str) == Some(CRED_REQUEST_KIND) {
            let key = CredRequestKey::read(o)?;
            let (identity, n) = match o.get("state").and_then(Value::as_str) {
                Some("open") => (
                    Identity::CredRequestOpen {
                        key,
                        device_id: device()?,
                    },
                    8,
                ),
                Some("resolved") => (Identity::CredRequestResolved { key }, 7),
                _ => return Err(Error::Malformed("ack state")),
            };
            if o.len() != n {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(identity);
        }
        // A task hint's ack (Atem's reading, for Astation's agreement):
        // `kind`, its five identity fields, the hint's `created_at` and the
        // device, exactly.
        if o.get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
            if o.len() != 8 {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(Identity::Task {
                key: TaskHintKey::read(o)?,
                created_at: o
                    .get("created_at")
                    .and_then(Value::as_u64)
                    .filter(|t| *t <= crate::canonical::MAX_SAFE_INTEGER)
                    .ok_or(Error::Malformed("created_at"))?,
                device_id: device()?,
            });
        }
        // An `astation_message` hint's ack: a task hint's, with its own
        // kind (designs/messages-and-tasks.md §4.3, "the same
        // acknowledgment").
        if o.get("kind").and_then(Value::as_str) == Some(ASTATION_MESSAGE_KIND) {
            if o.len() != 8 {
                return Err(Error::Malformed("unknown field in an ack"));
            }
            return Ok(Identity::AstationMessage {
                key: TaskHintKey::read(o)?,
                created_at: o
                    .get("created_at")
                    .and_then(Value::as_u64)
                    .filter(|t| *t <= crate::canonical::MAX_SAFE_INTEGER)
                    .ok_or(Error::Malformed("created_at"))?,
                device_id: device()?,
            });
        }
        let key = ApprovalKey::read(o)?;
        let (identity, n) = match (
            o.get("kind").and_then(Value::as_str),
            o.get("state").and_then(Value::as_str),
        ) {
            (Some("hint"), Some("open")) => (
                Identity::Open {
                    key,
                    device_id: device()?,
                },
                10,
            ),
            (Some("hint"), Some("resolved")) => (Identity::Resolved { key }, 9),
            (Some("seen"), None) => (
                Identity::Seen {
                    key,
                    device_id: device()?,
                },
                9,
            ),
            _ => return Err(Error::Malformed("ack kind")),
        };
        if o.len() != n {
            return Err(Error::Malformed("unknown field in an ack"));
        }
        Ok(identity)
    }
}

/// `{"type":"relay","op":"push_ack","acks":[…]}`.
pub fn push_ack(acks: &[Identity]) -> Value {
    json!({"type": "relay", "op": "push_ack", "acks": acks.iter().map(Identity::to_ack).collect::<Vec<_>>()})
}

/// The identities a `push_ack` names (an entry that doesn't parse is
/// skipped: it acknowledges nothing).
pub fn parse_push_ack(message: &Value) -> Vec<Identity> {
    if message.get("type").and_then(Value::as_str) != Some("relay")
        || message.get("op").and_then(Value::as_str) != Some("push_ack")
    {
        return Vec::new();
    }
    message
        .get("acks")
        .and_then(Value::as_array)
        .map(|acks| {
            acks.iter()
                .filter_map(|a| Identity::from_ack(a).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// `{"type":"relay","op":"push_hint","hints":[…]}`.
pub fn push_hint_message(hints: &[SignedObject]) -> Value {
    json!({"type": "relay", "op": "push_hint", "hints": hints.iter().map(SignedObject::to_json).collect::<Vec<_>>()})
}

/// `{"type":"relay","op":"push_seen","seen":{body, sig}}`.
pub fn push_seen_message(seen: &SignedObject) -> Value {
    json!({"type": "relay", "op": "push_seen", "seen": seen.to_json()})
}

// ------------------------------------------------------------- the hint

/// The sealed plaintext: `jcs({"summary":…, "tool":…})`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintPlain {
    pub tool: String,
    pub summary: String,
}

impl HintPlain {
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.tool.is_empty()
            || self.tool.len() > MAX_TOOL_BYTES
            || self.summary.len() > MAX_SUMMARY_BYTES
        {
            return Err(Error::TooLarge);
        }
        Ok(Zeroizing::new(
            jcs(&json!({"summary": self.summary, "tool": self.tool}))?.into_bytes(),
        ))
    }

    /// Exactly the canonical `{"summary","tool"}` (anything else refused).
    fn parse(plain: &[u8]) -> Result<HintPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 2 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = HintPlain {
            tool: o
                .get("tool")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("tool"))?
                .to_owned(),
            summary: o
                .get("summary")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("summary"))?
                .to_owned(),
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), approval_id, session_id, process_gen,
/// u64(created_at), u64(expires_at), device_id, enc_kid])`.
pub fn seal_info(
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        key.approval_id.as_bytes(),
        key.session_id.as_bytes(),
        key.process_gen.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// The recipients of an approval's open hints: every native member with
/// `control` in effect at the host's head, with its `enc_key`.
pub fn recipients(log: &Membership) -> Vec<(String, PublicKey)> {
    log.members()
        .into_iter()
        .filter_map(|id| {
            let state = log.member(id)?;
            match &state.member.kind {
                MemberKind::Native { enc_key, roles }
                    if state.status == MemberStatus::Active && roles.contains(&Role::Control) =>
                {
                    Some((id.to_owned(), enc_key.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

fn open_body(
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: &Sealed,
) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("state".into(), json!("open"));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Value::Object(o)
}

#[allow(clippy::too_many_arguments)]
fn sign_open(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let body = open_body(key, created_at, expires_at, device_id, kid, &sealed);
    Ok(
        SignedObject::sign(provider, host_key, body)?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open hint for `device_id`, the tool and summary
/// sealed to its `enc_key` (with `host_channel_key` behind `provider`).
#[allow(clippy::too_many_arguments)]
pub fn open_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &HintPlain,
) -> Result<SignedObject> {
    let kid = enc_kid(enc_key)?;
    let info = seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_open(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `open_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn open_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &HintPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    let kid = enc_kid(enc_key)?;
    let info = seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_open(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The host signs the resolved hint (`reason` the `approval_closed` reason).
pub fn resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &ApprovalKey,
    created_at: u64,
    expires_at: u64,
    reason: &str,
    resolved_at: u64,
) -> Result<SignedObject> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("state".into(), json!("resolved"));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("reason".into(), json!(reason));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// The host signs a seen for `device_id`.
pub fn seen(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &ApprovalKey,
    created_at: u64,
    device_id: &str,
    seen_at: u64,
) -> Result<SignedObject> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-seen"));
    o.insert("v".into(), json!(1));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("device_id".into(), json!(device_id));
    o.insert("seen_at".into(), json!(seen_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// Who verifies a hint: the clock rules differ (§R9.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verifier {
    /// Refuses `created_at > now + 300 s`; a hint stale after `expires_at
    /// + 300 s` is not shown.
    Client,
    /// At first receipt, refuses an open whose `created_at` is more than
    /// 120 s from its clock (a resolved is still accepted).
    Relay,
}

/// Why a hint or seen is refused: the relay's `push_hint` refusal codes
/// (§R9.11) plus the structural ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not a well-formed hint/seen (exact fields, §R9.1).
    Malformed(&'static str),
    /// Another account, genesis, host or trust generation than the
    /// verifier's log (or a host it doesn't hold).
    Binding,
    BadSignature,
    /// `expires_at ≤ created_at`, or a lifetime over 15 min.
    InvalidTimes,
    Skew,
    Stale,
    /// An open hint without its sealed part, or whose `enc`/`ct` aren't the
    /// ones `sealed_hash` names.
    BadSealed,
    /// The same identity with other bytes (the first stays).
    Duplicate,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Malformed(_) => "malformed",
            Refusal::Binding => "binding",
            Refusal::BadSignature => "bad_signature",
            Refusal::InvalidTimes => "invalid_times",
            Refusal::Skew => "skew",
            Refusal::Stale => "stale",
            Refusal::BadSealed => "bad_sealed",
            Refusal::Duplicate => "duplicate",
        }
    }
}

/// A verified hint.
#[derive(Debug, Clone, PartialEq, Eq)]
///
/// Its fields are private: only [`Hint::verify`] makes one, so a hint can
/// only be opened (its decryption `info` built from its fields) after its
/// signature verified.
pub struct Hint {
    object: SignedObject,
    key: ApprovalKey,
    created_at: u64,
    expires_at: u64,
    state: HintState,
}

impl Hint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &ApprovalKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &HintState {
        &self.state
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: String,
        resolved_at: u64,
    },
}

const KEY_FIELDS: [&str; 7] = [
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "session_id",
    "process_gen",
    "approval_id",
];

fn exact(o: &Map<String, Value>, extra: &[&str]) -> std::result::Result<(), Refusal> {
    let n = 2 + KEY_FIELDS.len() + extra.len();
    let known =
        |k: &str| ["type", "v"].contains(&k) || KEY_FIELDS.contains(&k) || extra.contains(&k);
    if o.len() != n || !o.keys().all(|k| known(k)) {
        return Err(Refusal::Malformed("fields"));
    }
    Ok(())
}

/// The signature with the newest `add_host` key of the body's host, and the
/// binding to the verifier's log (account, genesis, host trust generation).
fn check_host(
    object: &SignedObject,
    key: &ApprovalKey,
    log: &Membership,
) -> std::result::Result<(), Refusal> {
    check_host_signed(object, key, log).map_err(|(r, _)| r)
}

/// `check_host`, also telling whether the signature had verified when it
/// refused (only a binding refusal after it can name an identity).
fn check_host_signed(
    object: &SignedObject,
    key: &ApprovalKey,
    log: &Membership,
) -> std::result::Result<(), (Refusal, bool)> {
    check_binding(
        object,
        (
            &key.account_id,
            &key.genesis_hash,
            &key.host_id,
            key.host_trust_gen,
        ),
        log,
    )
}

/// The host's signature, then the binding of `(account, genesis, host,
/// trust generation)` to the verifier's log.
fn check_binding(
    object: &SignedObject,
    (account_id, genesis_hash, host_id, host_trust_gen): (&str, &str, &str, u64),
    log: &Membership,
) -> std::result::Result<(), (Refusal, bool)> {
    let host = log.host(host_id).ok_or((Refusal::Binding, false))?;
    // The signature first: a tampered field fails here whatever it says.
    object
        .verify(&host.host_key)
        .map_err(|_| (Refusal::BadSignature, false))?;
    if account_id != log.account_id()
        || genesis_hash != log.genesis_hash().to_hex()
        || host_trust_gen != host.host_trust_gen
    {
        return Err((Refusal::Binding, true));
    }
    Ok(())
}

/// `expires_at > created_at` and ≤ 15 min, the verifier's skew rule (`open`:
/// the relay's bound applies to opens, not to a resolved hint), staleness.
fn check_times(
    created_at: u64,
    expires_at: u64,
    now_ms: u64,
    verifier: Verifier,
    open: bool,
) -> std::result::Result<(), Refusal> {
    if expires_at <= created_at || expires_at - created_at > MAX_HINT_LIFETIME_MS {
        return Err(Refusal::InvalidTimes);
    }
    match verifier {
        Verifier::Client if created_at > now_ms.saturating_add(CLIENT_SKEW_MS) => {
            return Err(Refusal::Skew);
        }
        Verifier::Relay if open && created_at.abs_diff(now_ms) > RELAY_SKEW_MS => {
            return Err(Refusal::Skew);
        }
        _ => {}
    }
    if expires_at.saturating_add(CLIENT_SKEW_MS) <= now_ms {
        return Err(Refusal::Stale);
    }
    Ok(())
}

/// An open hint's `recipient` and `sealed_hash`: exactly `{device_id,
/// enc_kid}` (16 lower-case hex) and a hash.
fn open_recipient(
    o: &Map<String, Value>,
) -> std::result::Result<(String, String, Hash32), Refusal> {
    let r = o
        .get("recipient")
        .and_then(Value::as_object)
        .filter(|r| r.len() == 2)
        .ok_or(Refusal::Malformed("recipient"))?;
    let device_id = r
        .get("device_id")
        .and_then(Value::as_str)
        .ok_or(Refusal::Malformed("recipient.device_id"))?;
    let enc_kid = r
        .get("enc_kid")
        .and_then(Value::as_str)
        .filter(|k| k.len() == 16 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or(Refusal::Malformed("recipient.enc_kid"))?;
    let sealed_hash = o
        .get("sealed_hash")
        .and_then(Value::as_str)
        .and_then(|h| Hash32::from_hex(h).ok())
        .ok_or(Refusal::Malformed("sealed_hash"))?;
    Ok((device_id.to_owned(), enc_kid.to_owned(), sealed_hash))
}

/// A refusal, and the identity when the signature had verified (boxed:
/// an identity is a handful of strings).
pub type Reported = (Refusal, Option<Box<Identity>>);

fn exact_or(o: &Map<String, Value>, extra: &[&str]) -> std::result::Result<(), Reported> {
    exact(o, extra).map_err(|r| (r, None))
}

fn identity_of(key: &ApprovalKey, state: &HintState) -> Identity {
    match state {
        HintState::Open { device_id, .. } => Identity::Open {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        HintState::Resolved { .. } => Identity::Resolved { key: key.clone() },
    }
}

fn u64_of(o: &Map<String, Value>, k: &'static str) -> std::result::Result<u64, Refusal> {
    o.get(k)
        .and_then(Value::as_u64)
        .ok_or(Refusal::Malformed(k))
}

impl Hint {
    /// §R9.9 verification with the verifier's log and clock (`now_ms`),
    /// in this order: exact fields, signature by the host's newest key,
    /// binding, `expires_at > created_at` and ≤ 15 min, skew (the
    /// verifier's rule), staleness. The sealed part is checked after the
    /// identity's duplicate check ([`HintBook::offer`]), so a hint is
    /// refused for its times, or as a conflicting duplicate, whatever it
    /// carries.
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<Hint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`Hint::verify`], also naming the hint's identity in a refusal once
    /// its signature verified (times, skew, staleness, binding): the relay
    /// acknowledges every hint it can identify, refused ones included
    /// (§R9.9), so the host stops resending them.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<Hint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        let state = o.get("state").and_then(Value::as_str);
        match state {
            Some("open") => exact_or(
                o,
                &[
                    "state",
                    "created_at",
                    "expires_at",
                    "recipient",
                    "sealed_hash",
                ],
            )?,
            Some("resolved") => exact_or(
                o,
                &["state", "created_at", "expires_at", "reason", "resolved_at"],
            )?,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        }
        let key = ApprovalKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if state == Some("open") {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            HintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            HintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?
                    .to_owned(),
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        check_host_signed(object, &key, log)
            .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity_of(&key, &state)))))?;
        let identified = |r: Refusal| (r, Some(Box::new(identity_of(&key, &state))));
        let open = matches!(state, HintState::Open { .. });
        check_times(created_at, expires_at, now_ms, verifier, open).map_err(identified)?;
        Ok(Hint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names
    /// (a resolved hint carries none). Checked by [`HintBook::offer`] after
    /// the identity's duplicate check, and by [`Hint::open`].
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (HintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (HintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        match &self.state {
            HintState::Open { device_id, .. } => Identity::Open {
                key: self.key.clone(),
                device_id: device_id.clone(),
            },
            HintState::Resolved { .. } => Identity::Resolved {
                key: self.key.clone(),
            },
        }
    }

    /// The recipient opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`. A hint for another device
    /// or another `enc_key` (its `enc_kid`) is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<HintPlain> {
        let HintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        HintPlain::parse(&plain)
    }
}

/// A verified seen.
#[derive(Debug, Clone, PartialEq, Eq)]
///
/// Only [`Seen::verify`] makes one (private fields).
pub struct Seen {
    object: SignedObject,
    key: ApprovalKey,
    created_at: u64,
    device_id: String,
    seen_at: u64,
}

impl Seen {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &ApprovalKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn seen_at(&self) -> u64 {
        self.seen_at
    }
}

impl Seen {
    /// Exact fields, the host's signature and the binding.
    pub fn verify(object: &SignedObject, log: &Membership) -> std::result::Result<Seen, Refusal> {
        if object.body_type() != "atem-seen" {
            return Err(Refusal::Malformed("type"));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(Refusal::Malformed("body"))?;
        exact(o, &["created_at", "device_id", "seen_at"])?;
        let key = ApprovalKey::read(o).map_err(|_| Refusal::Malformed("identity"))?;
        check_host(object, &key, log)?;
        Ok(Seen {
            object: object.clone(),
            created_at: u64_of(o, "created_at")?,
            device_id: o
                .get("device_id")
                .and_then(Value::as_str)
                .ok_or(Refusal::Malformed("device_id"))?
                .to_owned(),
            seen_at: u64_of(o, "seen_at")?,
            key,
        })
    }

    pub fn identity(&self) -> Identity {
        Identity::Seen {
            key: self.key.clone(),
            device_id: self.device_id.clone(),
        }
    }

    /// Within the open's window: `seen_at ∈ [created_at − 300 s,
    /// created_at + 900 s + 300 s]`, and the same `created_at`.
    pub fn in_window(&self, open_created_at: u64) -> bool {
        self.created_at == open_created_at
            && self.seen_at >= open_created_at.saturating_sub(CLIENT_SKEW_MS)
            && self.seen_at <= open_created_at + MAX_HINT_LIFETIME_MS + CLIENT_SKEW_MS
    }
}

// ------------------------------------------- the outcome_unknown hint

/// The sealed plaintext of an `outcome_unknown` hint:
/// `jcs({"reason":…, "sender":…, "session_id":…, "task_id":…})`. Every field
/// is bounded as `alert_list`'s alert is (its task id for its sender,
/// [`crate::session::wire::is_delegated_task_id`],
/// [`alerts::valid_sender`], [`alerts::valid_reason`], a session id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPlain {
    pub task_id: String,
    pub session_id: String,
    pub sender: String,
    pub reason: String,
}

impl AlertPlain {
    fn check(&self) -> Result<()> {
        if self.reason.len() > alerts::MAX_REASON_BYTES {
            return Err(Error::TooLarge);
        }
        if !crate::session::wire::is_delegated_task_id(&self.task_id, &self.sender) {
            return Err(Error::Malformed("task_id"));
        }
        if !crate::session::wire::is_session_id(&self.session_id) {
            return Err(Error::Malformed("session_id"));
        }
        if !alerts::valid_sender(&self.sender) {
            return Err(Error::Malformed("sender"));
        }
        if !alerts::valid_reason(&self.reason) {
            return Err(Error::Malformed("reason"));
        }
        Ok(())
    }

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        Ok(Zeroizing::new(
            jcs(&json!({
                "reason": self.reason,
                "sender": self.sender,
                "session_id": self.session_id,
                "task_id": self.task_id,
            }))?
            .into_bytes(),
        ))
    }

    /// Exactly the canonical four fields (anything else refused).
    fn parse(plain: &[u8]) -> Result<AlertPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 4 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let field = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        let parsed = AlertPlain {
            task_id: field("task_id")?,
            session_id: field("session_id")?,
            sender: field("sender")?,
            reason: field("reason")?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "outcome_unknown", alert_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: the approval seal's label with
/// 11 fields (an approval's has 12) and the kind in the place of its
/// `approval_id`, so neither kind's seal opens as the other's.
pub fn alert_seal_info(
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        ALERT_KIND.as_bytes(),
        key.alert_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

fn alert_body(
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: &Sealed,
) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(ALERT_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Value::Object(o)
}

#[allow(clippy::too_many_arguments)]
fn sign_alert(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let body = alert_body(key, created_at, expires_at, device_id, kid, &sealed);
    Ok(
        SignedObject::sign(provider, host_key, body)?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one `outcome_unknown` hint for `device_id`, the task,
/// session, sender and reason sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). Like an open approval hint it
/// lives at most 15 minutes (`expires_at − created_at`).
#[allow(clippy::too_many_arguments)]
pub fn alert_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &AlertPlain,
) -> Result<SignedObject> {
    if !is_uuid_v4(&key.alert_id) {
        return Err(Error::Malformed("alert_id"));
    }
    let kid = enc_kid(enc_key)?;
    let info = alert_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_alert(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `alert_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn alert_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &AlertPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    if !is_uuid_v4(&key.alert_id) {
        return Err(Error::Malformed("alert_id"));
    }
    let kid = enc_kid(enc_key)?;
    let info = alert_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_alert(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The hints of one alert: one per recipient of `log` ([`recipients`]),
/// every native member with `control` at its head.
pub fn alert_hints(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    log: &Membership,
    key: &AlertKey,
    created_at: u64,
    expires_at: u64,
    plain: &AlertPlain,
) -> Result<Vec<SignedObject>> {
    recipients(log)
        .iter()
        .map(|(device, enc_key)| {
            alert_hint(
                provider, host_key, key, created_at, expires_at, device, enc_key, plain,
            )
        })
        .collect()
}

/// A verified `outcome_unknown` hint. Its fields are private: only
/// [`AlertHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertHint {
    object: SignedObject,
    key: AlertKey,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_kid: String,
    sealed_hash: Hash32,
}

const ALERT_FIELDS: [&str; 12] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "alert_id",
    "created_at",
    "expires_at",
    "recipient",
    "sealed_hash",
];

impl AlertHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &AlertKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// The recipient device.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn enc_kid(&self) -> &str {
        &self.enc_kid
    }
    pub fn sealed_hash(&self) -> &Hash32 {
        &self.sealed_hash
    }

    /// §R9.9 verification, as for an open approval hint and in the same
    /// order: exact fields, signature by the host's newest key, binding,
    /// `expires_at > created_at` and ≤ 15 min, skew (the verifier's rule),
    /// staleness; the sealed part is checked by [`HintBook::offer_alert`]
    /// after the duplicate check, and by [`AlertHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<AlertHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`AlertHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness).
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<AlertHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(ALERT_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        if o.len() != ALERT_FIELDS.len() || !o.keys().all(|k| ALERT_FIELDS.contains(&k.as_str())) {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = AlertKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
        let identity = Identity::Alert {
            key: key.clone(),
            device_id: device_id.clone(),
        };
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, true)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(AlertHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            device_id,
            enc_kid,
            sealed_hash,
        })
    }

    /// The hint carries its sealed part, the one `sealed_hash` names.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match self.object.sealed() {
            Some(sealed) if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == self.sealed_hash => {
                Ok(())
            }
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        Identity::Alert {
            key: self.key.clone(),
            device_id: self.device_id.clone(),
        }
    }

    /// The recipient opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`. A hint for another device
    /// or another `enc_key` (its `enc_kid`) is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<AlertPlain> {
        if self.device_id != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), self.enc_kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = alert_seal_info(
            &self.key,
            self.created_at,
            self.expires_at,
            device_id,
            &self.enc_kid,
        )?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        AlertPlain::parse(&plain)
    }
}

// ------------------------------------------- the unlock_requested hint

/// The sealed plaintext of an open `unlock_requested` hint:
/// `jcs({"request_hash": "<64 hex>"})`, the SHA-256 of the
/// `atem-unlock-request-v1` statement the host asks for. The custodian
/// checks the bytes `unlock_pending` hands it against it
/// ([`crate::session::unlock::UnlockPending::request_hash`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPlain {
    pub request_hash: Hash32,
}

impl UnlockPlain {
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            jcs(&json!({"request_hash": self.request_hash.to_hex()}))?.into_bytes(),
        ))
    }

    /// Exactly the canonical `{"request_hash"}`, 64 lowercase hex (anything
    /// else refused).
    fn parse(plain: &[u8]) -> Result<UnlockPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 1 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = UnlockPlain {
            request_hash: o
                .get("request_hash")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("request_hash"))
                .and_then(Hash32::from_hex)?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// Why an unlock ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockReason {
    /// A custodian's grant opened the host's key.
    Granted,
    /// The owner denied it (`owner_denied`, "Deny" or "Deny and revoke").
    Denied,
    /// Its 300 s passed.
    Expired,
}

impl UnlockReason {
    pub const ALL: [UnlockReason; 3] = [
        UnlockReason::Granted,
        UnlockReason::Denied,
        UnlockReason::Expired,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            UnlockReason::Granted => "granted",
            UnlockReason::Denied => "denied",
            UnlockReason::Expired => "expired",
        }
    }

    /// Exactly one of the three.
    pub fn of_str(reason: &str) -> Option<UnlockReason> {
        UnlockReason::ALL.into_iter().find(|r| r.as_str() == reason)
    }

    /// What ended a run ([`crate::custody::unlock::UnlockRun::ended`]) as the
    /// resolved hint names it: a grant `granted`, the owner's denial
    /// `denied`, expiry `expired`.
    pub const fn of_end(ended: &Ended) -> UnlockReason {
        match ended {
            Ended::Granted { .. } => UnlockReason::Granted,
            Ended::OwnerDenied { .. } => UnlockReason::Denied,
            Ended::Expired => UnlockReason::Expired,
        }
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "unlock_requested", unlock_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: an alert's layout (11 fields) with
/// this kind and the `unlock_id`, so no kind's sealed part opens as
/// another's.
pub fn unlock_seal_info(
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        UNLOCK_KIND.as_bytes(),
        key.unlock_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// An unlock hint's window: `expires_at` after `created_at`, by at most
/// [`UNLOCK_TTL_MS`] (300 s). The host's first hints of an unlock carry
/// exactly 300 s; a hint signed later for a custodian promoted while the
/// unlock is open carries its own `created_at` and the unlock's `expires_at`
/// (Atem's reading, for Astation's agreement: so the relay's 120 s skew
/// bound at first receipt takes it, and its push schedule runs from when it
/// was signed).
fn unlock_window_ok(created_at: u64, expires_at: u64) -> bool {
    expires_at > created_at && expires_at - created_at <= UNLOCK_TTL_MS
}

/// What every unlock hint the host builds satisfies: a UUID v4
/// `unlock_id`, the window, times within 2^53−1.
fn unlock_check(key: &UnlockKey, created_at: u64, expires_at: u64) -> Result<()> {
    if !is_uuid_v4(&key.unlock_id) {
        return Err(Error::Malformed("unlock_id"));
    }
    if !unlock_window_ok(created_at, expires_at) || expires_at > crate::canonical::MAX_SAFE_INTEGER
    {
        return Err(Error::Malformed("an unlock hint's window"));
    }
    Ok(())
}

fn unlock_head(
    key: &UnlockKey,
    state: &str,
    created_at: u64,
    expires_at: u64,
) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(UNLOCK_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    o
}

#[allow(clippy::too_many_arguments)]
fn sign_unlock(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = unlock_head(key, "open", created_at, expires_at);
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `unlock_requested` hint for the custodian
/// `device_id`, the request's hash sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). `expires_at` is the unlock's
/// (`created_at` + 300 s for its first hints).
#[allow(clippy::too_many_arguments)]
pub fn unlock_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &UnlockPlain,
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = unlock_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_unlock(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `unlock_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn unlock_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &UnlockPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = unlock_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_unlock(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The open hints of one unlock: one per custodian at `log`'s head
/// ([`crate::custody::custodians()`]: native managers in effect with a P-256
/// `auth_key`), by device id, each for exactly 300 s from `created_at`.
///
/// Call it once per unlock, never again: a second call signs each
/// custodian's identity again with another ephemeral, which the relay and
/// the clients refuse `duplicate` (the first stays), so its resends never
/// land. A host uses [`HostUnlock::open_hints`], which signs each custodian
/// once and the custodians promoted later on their own; this is the
/// one-shot builder (the vectors' and the tests').
pub fn unlock_hints(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    log: &Membership,
    key: &UnlockKey,
    created_at: u64,
    plain: &UnlockPlain,
) -> Result<Vec<SignedObject>> {
    let expires_at = created_at.saturating_add(UNLOCK_TTL_MS);
    custodians(log)
        .iter()
        .map(|c| {
            unlock_hint(
                provider,
                host_key,
                key,
                created_at,
                expires_at,
                &c.device_id,
                &c.enc_key,
                plain,
            )
        })
        .collect()
}

/// The host signs an unlock's resolved hint: its identity and window (the
/// first hints' `created_at` and `expires_at`), why it ended and when; no
/// recipient and no sealed part. It closes every custodian's prompt.
pub fn unlock_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &UnlockKey,
    created_at: u64,
    expires_at: u64,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    unlock_check(key, created_at, expires_at)?;
    if resolved_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("resolved_at"));
    }
    let mut o = unlock_head(key, "resolved", created_at, expires_at);
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// An `unlock_requested` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: UnlockReason,
        resolved_at: u64,
    },
}

/// A verified `unlock_requested` hint. Its fields are private: only
/// [`UnlockHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockHint {
    object: SignedObject,
    key: UnlockKey,
    created_at: u64,
    expires_at: u64,
    state: UnlockHintState,
}

/// The fields every unlock hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const UNLOCK_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "unlock_id",
    "created_at",
    "expires_at",
    "state",
];

impl UnlockHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &UnlockKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &UnlockHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, an approval's or an
    /// alert's ids, a `reason` no unlock ends with, an `unlock_id` that isn't
    /// a lowercase UUID v4: `malformed`), signature by the host's newest
    /// key, binding, the window (`expires_at` after `created_at` by at most
    /// 300 s: `invalid_times`), skew (the verifier's rule; the relay's only
    /// for an open), staleness (`expires_at + 300 s`). The sealed part is
    /// checked by [`HintBook::offer_unlock`] after the duplicate check, and
    /// by [`UnlockHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<UnlockHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`UnlockHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, window, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<UnlockHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(UNLOCK_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != UNLOCK_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| UNLOCK_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = UnlockKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            UnlockHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            UnlockHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(UnlockReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = unlock_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        let identified = |r: Refusal| (r, Some(Box::new(identity.clone())));
        if !unlock_window_ok(created_at, expires_at) {
            return Err(identified(Refusal::InvalidTimes));
        }
        check_times(created_at, expires_at, now_ms, verifier, open).map_err(identified)?;
        Ok(UnlockHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (UnlockHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (UnlockHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        unlock_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the request's
    /// hash. A hint for another device or another `enc_key` (its `enc_kid`),
    /// or a resolved hint, is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<UnlockPlain> {
        let UnlockHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = unlock_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        UnlockPlain::parse(&plain)
    }
}

fn unlock_identity(key: &UnlockKey, state: &UnlockHintState) -> Identity {
    match state {
        UnlockHintState::Open { device_id, .. } => Identity::UnlockOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        UnlockHintState::Resolved { .. } => Identity::UnlockResolved { key: key.clone() },
    }
}

// ------------------------------------------------ the task_status hint

/// The sealed plaintext of a `task_status` hint:
/// `jcs({"detail":…, "state":…, "task_id":…})` (designs/offline-tasks.md
/// §4.4): the task (a native's, so a UUID v4), its state when the host signed
/// the hint (any but `outcome_unknown`, which keeps its own alert hint), and
/// its detail, at most [`MAX_TASK_DETAIL_BYTES`] with no control (Cc) or
/// format (Cf) character, empty allowed (a queued task has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPlain {
    pub task_id: String,
    pub state: crate::session::host_work::WorkState,
    pub detail: String,
}

/// The `detail` a host seals for a task whose detail is `detail`: a line
/// break (line feed, carriage return, vertical tab, form feed, next line
/// U+0085, line separator U+2028 or paragraph separator U+2029: neither
/// control nor format characters, which SwiftUI and Flutter render as line
/// breaks; Astation's suggestion, #120 7919839636) or a tab becomes a space (a run of them, or one after a space,
/// one space), every other control (Cc) and format (Cf) character is left
/// out, white space (White_Space) at the start is left out, then the text
/// is cut back to a whole character within [`MAX_TASK_DETAIL_BYTES`] and
/// white space at its end left out (Atem's reading, for Astation's
/// agreement: the hint is a notification; `work_query` reads the detail
/// whole).
pub fn task_hint_detail(detail: &str) -> String {
    let mut out = String::new();
    for c in detail.chars() {
        let c = match c {
            '\n' | '\r' | '\t' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
                if out.ends_with(' ') =>
            {
                continue;
            }
            '\n' | '\r' | '\t' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => ' ',
            c if c.is_control() || crate::session::framing::is_format(c) => continue,
            c => c,
        };
        if out.is_empty() && c.is_whitespace() {
            continue;
        }
        if out.len() + c.len_utf8() > MAX_TASK_DETAIL_BYTES {
            break;
        }
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    out
}

/// The rule a `task_status` hint's `detail` reads under: at most
/// [`MAX_TASK_DETAIL_BYTES`] with no control (Cc) or format (Cf) character,
/// empty allowed. An item's reason (designs/messages-and-tasks.md §6) and an
/// `astation_message` hint's `text` read under it too.
pub fn task_detail_ok(detail: &str) -> bool {
    detail.len() <= MAX_TASK_DETAIL_BYTES
        && !detail
            .chars()
            .any(|c| c.is_control() || crate::session::framing::is_format(c))
}

impl TaskPlain {
    fn check(&self) -> Result<()> {
        if !is_uuid_v4(&self.task_id) {
            return Err(Error::Malformed("task_id"));
        }
        if self.state == crate::session::host_work::WorkState::OutcomeUnknown {
            return Err(Error::Malformed("state"));
        }
        if !task_detail_ok(&self.detail) {
            return Err(Error::Malformed("detail"));
        }
        Ok(())
    }

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        Ok(Zeroizing::new(
            jcs(&json!({
                "detail": self.detail,
                "state": self.state,
                "task_id": self.task_id,
            }))?
            .into_bytes(),
        ))
    }

    /// Exactly the canonical three fields (anything else refused).
    fn parse(plain: &[u8]) -> Result<TaskPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 3 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let field = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        let parsed = TaskPlain {
            task_id: field("task_id")?,
            state: serde_json::from_value(Value::String(field("state")?))
                .map_err(|_| Error::Malformed("state"))?,
            detail: field("detail")?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "task_status", hint_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: an alert's layout (11 fields)
/// with this kind and the `hint_id`, so no kind's sealed part opens as
/// another's.
pub fn task_seal_info(
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        TASK_KIND.as_bytes(),
        key.hint_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// What every task hint the host builds satisfies: a UUID v4 `hint_id`, a
/// window after `created_at` of at most 15 minutes, times within 2^53−1.
fn task_check(key: &TaskHintKey, created_at: u64, expires_at: u64) -> Result<()> {
    if !is_uuid_v4(&key.hint_id) {
        return Err(Error::Malformed("hint_id"));
    }
    if expires_at <= created_at
        || expires_at - created_at > MAX_HINT_LIFETIME_MS
        || expires_at > crate::canonical::MAX_SAFE_INTEGER
    {
        return Err(Error::Malformed("a task hint's window"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_task(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(TASK_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one `task_status` hint for the task's sender `device_id`,
/// the task, its state and detail sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). The host's window is exactly 15
/// minutes ([`MAX_HINT_LIFETIME_MS`]); the verifiers take any of at most
/// that.
#[allow(clippy::too_many_arguments)]
pub fn task_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &TaskPlain,
) -> Result<SignedObject> {
    task_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = task_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_task(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `task_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn task_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &TaskPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    task_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = task_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_task(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// Where a native task's `task_status` hints go: its sender `device_id`,
/// while it is a recipient at `log`'s head ([`recipients`]: a native member
/// in effect holding `control`), with its `enc_key`. None for a device
/// removed, demoted, or no native member (the alerts' and approvals' rule:
/// a sender without `control` no longer reads its task either).
pub fn task_hint_recipient(log: &Membership, device_id: &str) -> Option<PublicKey> {
    recipients(log)
        .into_iter()
        .find(|(device, _)| device == device_id)
        .map(|(_, enc_key)| enc_key)
}

/// A verified `task_status` hint. Its fields are private: only
/// [`TaskHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHint {
    object: SignedObject,
    key: TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_kid: String,
    sealed_hash: Hash32,
}

const TASK_FIELDS: [&str; 12] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "hint_id",
    "created_at",
    "expires_at",
    "recipient",
    "sealed_hash",
];

impl TaskHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &TaskHintKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// The recipient device: the task's sender.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn enc_kid(&self) -> &str {
        &self.enc_kid
    }
    pub fn sealed_hash(&self) -> &Hash32 {
        &self.sealed_hash
    }

    /// §R9.9's verification, as for an alert's hint and in the same order:
    /// exact fields (an unknown field, another `kind`, a `state`, an
    /// approval's, an alert's or an unlock's ids, a `hint_id` that isn't a
    /// lowercase UUID v4: `malformed`), signature by the host's newest key,
    /// binding, `expires_at > created_at` and ≤ 15 min, skew (the
    /// verifier's rule), staleness; the sealed part is checked by
    /// [`HintBook::offer_task`] after the duplicate check, and by
    /// [`TaskHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<TaskHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`TaskHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<TaskHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(TASK_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        if o.len() != TASK_FIELDS.len() || !o.keys().all(|k| TASK_FIELDS.contains(&k.as_str())) {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = TaskHintKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
        let identity = Identity::Task {
            key: key.clone(),
            created_at,
            device_id: device_id.clone(),
        };
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, true)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(TaskHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            device_id,
            enc_kid,
            sealed_hash,
        })
    }

    /// The hint carries its sealed part, the one `sealed_hash` names.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match self.object.sealed() {
            Some(sealed) if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == self.sealed_hash => {
                Ok(())
            }
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        Identity::Task {
            key: self.key.clone(),
            created_at: self.created_at,
            device_id: self.device_id.clone(),
        }
    }

    /// The sender opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`: the task, its state and
    /// detail. A hint for another device or another `enc_key` (its
    /// `enc_kid`) is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<TaskPlain> {
        if self.device_id != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), self.enc_kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = task_seal_info(
            &self.key,
            self.created_at,
            self.expires_at,
            device_id,
            &self.enc_kid,
        )?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        TaskPlain::parse(&plain)
    }
}

// ---------------------------------------------- the key_needed hint

/// The sealed plaintext of an open `key_needed` hint: `jcs({"kid", "need"})`
/// (e2e-encryption.md "K rotation v2 (#234)", "The `key_needed` push hint"):
/// the current kid and what the host needs for it ([`KeyNeed`]: `grant`, its
/// `K` isn't held; `state`, no state counts; `on`, its migration report is
/// ready). The custodian then asks `key_get` over the host's channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPlain {
    pub kid: String,
    pub need: KeyNeed,
}

impl KeyPlain {
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !crate::credentials::statements::kid_ok(&self.kid) {
            return Err(Error::Malformed("kid"));
        }
        Ok(Zeroizing::new(
            jcs(&json!({"kid": self.kid, "need": self.need.as_str()}))?.into_bytes(),
        ))
    }

    /// Exactly the canonical `{"kid", "need"}` (anything else refused).
    fn parse(plain: &[u8]) -> Result<KeyPlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        if o.len() != 2 {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = KeyPlain {
            kid: o
                .get("kid")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("kid"))?
                .to_owned(),
            need: o
                .get("need")
                .and_then(Value::as_str)
                .and_then(KeyNeed::of_str)
                .ok_or(Error::Malformed("need"))?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// Why a need ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyReason {
    /// What it asked for arrived (the key, a state, `on`).
    Applied,
    /// The kid or the need changed, the host was removed, the list froze.
    Ended,
}

impl KeyReason {
    pub const ALL: [KeyReason; 2] = [KeyReason::Applied, KeyReason::Ended];

    pub const fn as_str(self) -> &'static str {
        match self {
            KeyReason::Applied => "applied",
            KeyReason::Ended => "ended",
        }
    }

    /// Exactly one of the two.
    pub fn of_str(reason: &str) -> Option<KeyReason> {
        KeyReason::ALL.into_iter().find(|r| r.as_str() == reason)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "key_needed", need_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: the alert's and the unlock's
/// layout (11 fields) with this kind and the `need_id`, so no kind's sealed
/// part opens as another's.
pub fn key_seal_info(
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        KEY_KIND.as_bytes(),
        key.need_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// What every key hint the host builds satisfies: a UUID v4 `need_id`, a
/// window after `created_at` of at most 15 minutes, times within 2^53−1.
fn key_check(key: &KeyNeedKey, created_at: u64, expires_at: u64) -> Result<()> {
    if !is_uuid_v4(&key.need_id) {
        return Err(Error::Malformed("need_id"));
    }
    if expires_at <= created_at
        || expires_at - created_at > MAX_HINT_LIFETIME_MS
        || expires_at > crate::canonical::MAX_SAFE_INTEGER
    {
        return Err(Error::Malformed("a key hint's window"));
    }
    Ok(())
}

fn key_head(key: &KeyNeedKey, state: &str, created_at: u64, expires_at: u64) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(KEY_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    o
}

#[allow(clippy::too_many_arguments)]
fn sign_key(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = key_head(key, "open", created_at, expires_at);
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `key_needed` hint for the custodian
/// `device_id`, the kid and the need sealed to its `enc_key` (with
/// `host_channel_key` behind `provider`). `expires_at` is the need's
/// episode's (`created_at` + 15 minutes for its first hints).
#[allow(clippy::too_many_arguments)]
pub fn key_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &KeyPlain,
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = key_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_key(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `key_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
/// vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn key_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &KeyPlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = key_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_key(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// The open hints of one need's episode: one per custodian at `log`'s head
/// ([`crate::custody::custodians()`]), by device id, each for exactly 15
/// minutes from `created_at`. Call it once per episode (a second call signs
/// each custodian's identity again with another ephemeral, which the relay
/// and the clients refuse `duplicate`); a host uses
/// [`HostKeyNeed::open_hints`].
pub fn key_hints(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    log: &Membership,
    key: &KeyNeedKey,
    created_at: u64,
    plain: &KeyPlain,
) -> Result<Vec<SignedObject>> {
    let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
    custodians(log)
        .iter()
        .map(|c| {
            key_hint(
                provider,
                host_key,
                key,
                created_at,
                expires_at,
                &c.device_id,
                &c.enc_key,
                plain,
            )
        })
        .collect()
}

/// The host signs a need's resolved hint: its identity and window (the
/// episode's first `created_at` and its `expires_at`), why it ended and
/// when; no recipient and no sealed part. It closes every custodian's
/// prompt.
pub fn key_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    reason: KeyReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    key_check(key, created_at, expires_at)?;
    if resolved_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("resolved_at"));
    }
    let mut o = key_head(key, "resolved", created_at, expires_at);
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// A `key_needed` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: KeyReason,
        resolved_at: u64,
    },
}

/// A verified `key_needed` hint. Its fields are private: only
/// [`KeyHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHint {
    object: SignedObject,
    key: KeyNeedKey,
    created_at: u64,
    expires_at: u64,
    state: KeyHintState,
}

/// The fields every key hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const KEY_HINT_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "need_id",
    "created_at",
    "expires_at",
    "state",
];

impl KeyHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &KeyNeedKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &KeyHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, another kind's ids, a
    /// `reason` no need ends with, a `need_id` that isn't a lowercase UUID
    /// v4: `malformed`), signature by the host's newest key, binding,
    /// `expires_at > created_at` and ≤ 15 min (`invalid_times`), skew (the
    /// verifier's rule; the relay's only for an open), staleness
    /// (`expires_at + 300 s`). The sealed part is checked by
    /// [`HintBook::offer_key`] after the duplicate check, and by
    /// [`KeyHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<KeyHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`KeyHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<KeyHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(KEY_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != KEY_HINT_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| KEY_HINT_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = KeyNeedKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            KeyHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            KeyHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(KeyReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = key_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, open)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(KeyHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (KeyHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (KeyHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        key_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the kid and the
    /// need. A hint for another device or another `enc_key` (its `enc_kid`),
    /// or a resolved hint, is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<KeyPlain> {
        let KeyHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = key_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        KeyPlain::parse(&plain)
    }
}

fn key_identity(key: &KeyNeedKey, state: &KeyHintState) -> Identity {
    match state {
        KeyHintState::Open { device_id, .. } => Identity::KeyOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        KeyHintState::Resolved { .. } => Identity::KeyResolved { key: key.clone() },
    }
}

// ------------------------------------------ the cred_requested hint

/// The sealed plaintext of an open `cred_requested` hint: the request
/// itself, as its `jcs`.
fn cred_request_plain(request: &CredRequest) -> Result<Zeroizing<Vec<u8>>> {
    request
        .check()
        .map_err(|_| Error::Malformed("an access request"))?;
    Ok(Zeroizing::new(jcs(&request.to_json())?.into_bytes()))
}

/// Exactly a canonical request (anything else refused).
fn read_cred_request(plain: &[u8]) -> Result<CredRequest> {
    let value = crate::canonical::parse_payload(plain)?;
    let request =
        CredRequest::from_json(&value).map_err(|_| Error::Malformed("an access request"))?;
    if *cred_request_plain(&request)? != plain {
        return Err(Error::Malformed("plaintext not canonical"));
    }
    Ok(request)
}

/// Why an access request ended: the resolved hint's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredRequestReason {
    /// A custodian approved it.
    Approved,
    /// A custodian denied it.
    Denied,
    /// Its session ended, or its 24 hours passed.
    Ended,
}

impl CredRequestReason {
    pub const ALL: [CredRequestReason; 3] = [
        CredRequestReason::Approved,
        CredRequestReason::Denied,
        CredRequestReason::Ended,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredRequestReason::Approved => "approved",
            CredRequestReason::Denied => "denied",
            CredRequestReason::Ended => "ended",
        }
    }

    /// Exactly one of the three.
    pub fn of_str(reason: &str) -> Option<CredRequestReason> {
        CredRequestReason::ALL
            .into_iter()
            .find(|r| r.as_str() == reason)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "cred_requested", request_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: an unlock's layout (11 fields)
/// with this kind and the `request_id`, so no kind's sealed part opens as
/// another's.
pub fn cred_request_seal_info(
    key: &CredRequestKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        CRED_REQUEST_KIND.as_bytes(),
        key.request_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

/// The fields every `cred_requested` hint has, at the window that starts at
/// `created_at`: a UUID v4 `request_id`, times within 2^53−1.
fn cred_request_head(
    key: &CredRequestKey,
    state: &str,
    created_at: u64,
) -> Result<Map<String, Value>> {
    if !is_uuid_v4(&key.request_id) {
        return Err(Error::Malformed("request_id"));
    }
    let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
    if expires_at > crate::canonical::MAX_SAFE_INTEGER {
        return Err(Error::Malformed("created_at"));
    }
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(CRED_REQUEST_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert("state".into(), json!(state));
    Ok(o)
}

/// One open hint, its seal made by `seal` from the custodian's key, the
/// `info` and the plaintext.
#[allow(clippy::too_many_arguments)]
fn sign_cred_request(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
    seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<Sealed>,
) -> Result<SignedObject> {
    if request.request_id != key.request_id {
        return Err(Error::Malformed("request_id"));
    }
    let mut o = cred_request_head(key, "open", created_at)?;
    let kid = enc_kid(enc_key)?;
    let expires_at = created_at + MAX_HINT_LIFETIME_MS;
    let info = cred_request_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = seal(recipient, &info, &cred_request_plain(request)?)?;
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one open `cred_requested` hint for the custodian
/// `device_id`, the `request` that `key` names sealed to its `enc_key`
/// (with `host_channel_key` behind `provider`). Its window is exactly
/// 900,000 ms ([`MAX_HINT_LIFETIME_MS`]) from `created_at`, when it is
/// signed.
pub fn cred_request_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
) -> Result<SignedObject> {
    sign_cred_request(
        provider,
        host_key,
        key,
        created_at,
        device_id,
        enc_key,
        request,
        |recipient, info, plain| hpke::seal(recipient, info, b"", plain),
    )
}

/// `cred_request_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`
/// (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn cred_request_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    created_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    request: &CredRequest,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    sign_cred_request(
        provider,
        host_key,
        key,
        created_at,
        device_id,
        enc_key,
        request,
        |recipient, info, plain| hpke::seal_with_ikm(recipient, info, b"", plain, ikm_e),
    )
}

/// The host signs a request's resolved hint: its identity, why it ended and
/// when; no recipient and no sealed part. It closes every custodian's card.
/// Its window starts at `resolved_at`: the request may end hours after its
/// open hints did.
pub fn cred_request_resolved_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &CredRequestKey,
    reason: CredRequestReason,
    resolved_at: u64,
) -> Result<SignedObject> {
    let mut o = cred_request_head(key, "resolved", resolved_at)?;
    o.insert("reason".into(), json!(reason.as_str()));
    o.insert("resolved_at".into(), json!(resolved_at));
    SignedObject::sign(provider, host_key, Value::Object(o))
}

/// A `cred_requested` hint's own part: an open's custodian and seal, or a
/// resolved's reason and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredRequestHintState {
    Open {
        device_id: String,
        enc_kid: String,
        sealed_hash: Hash32,
    },
    Resolved {
        reason: CredRequestReason,
        resolved_at: u64,
    },
}

/// A verified `cred_requested` hint. Its fields are private: only
/// [`CredRequestHint::verify`] makes one, so a hint can only be opened (its
/// decryption `info` built from its fields) after its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredRequestHint {
    object: SignedObject,
    key: CredRequestKey,
    created_at: u64,
    expires_at: u64,
    state: CredRequestHintState,
}

/// The fields every `cred_requested` hint has; an open adds `recipient` and
/// `sealed_hash`, a resolved `reason` and `resolved_at`.
const CRED_REQUEST_FIELDS: [&str; 11] = [
    "type",
    "v",
    "kind",
    "account_id",
    "genesis_hash",
    "host_id",
    "host_trust_gen",
    "request_id",
    "created_at",
    "expires_at",
    "state",
];

impl CredRequestHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &CredRequestKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn state(&self) -> &CredRequestHintState {
        &self.state
    }

    /// §R9.9's verification, in an open approval hint's order: exact fields
    /// (an unknown field, another `kind` or `state`, another kind's ids, a
    /// `reason` no request ends with, a `request_id` that isn't a lowercase
    /// UUID v4: `malformed`), signature by the host's newest key, binding,
    /// `expires_at > created_at` and ≤ 15 min (`invalid_times`), skew (the
    /// verifier's rule; the relay's only for an open), staleness
    /// (`expires_at + 300 s`). The sealed part is checked by
    /// [`HintBook::offer_cred_request`] after the duplicate check, and by
    /// [`CredRequestHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<CredRequestHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`CredRequestHint::verify`], also naming the hint's identity in a refusal
    /// once its signature verified (binding, times, skew, staleness): the
    /// relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<CredRequestHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(CRED_REQUEST_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        let open = match o.get("state").and_then(Value::as_str) {
            Some("open") => true,
            Some("resolved") => false,
            _ => return Err(unidentified(Refusal::Malformed("state"))),
        };
        let own: [&str; 2] = if open {
            ["recipient", "sealed_hash"]
        } else {
            ["reason", "resolved_at"]
        };
        if o.len() != CRED_REQUEST_FIELDS.len() + own.len()
            || !o
                .keys()
                .all(|k| CRED_REQUEST_FIELDS.contains(&k.as_str()) || own.contains(&k.as_str()))
        {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key =
            CredRequestKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let state = if open {
            let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
            CredRequestHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            }
        } else {
            CredRequestHintState::Resolved {
                reason: o
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(CredRequestReason::of_str)
                    .ok_or(unidentified(Refusal::Malformed("reason")))?,
                resolved_at: u64_of(o, "resolved_at").map_err(unidentified)?,
            }
        };
        let identity = cred_request_identity(&key, &state);
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, open)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(CredRequestHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            state,
        })
    }

    /// An open hint carries its sealed part, the one `sealed_hash` names; a
    /// resolved hint carries none.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match (&self.state, self.object.sealed()) {
            (CredRequestHintState::Open { sealed_hash, .. }, Some(sealed))
                if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash =>
            {
                Ok(())
            }
            (CredRequestHintState::Resolved { .. }, None) => Ok(()),
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        cred_request_identity(&self.key, &self.state)
    }

    /// The custodian opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`, and gets the request.
    /// A hint for another device or another `enc_key` (its `enc_kid`), or a
    /// resolved hint, is refused before opening; a request with another
    /// `request_id` than the hint's, after it.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<CredRequest> {
        let CredRequestHintState::Open {
            device_id: recipient,
            enc_kid: kid,
            ..
        } = &self.state
        else {
            return Err(Error::Malformed("a resolved hint has no sealed part"));
        };
        if recipient != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info =
            cred_request_seal_info(&self.key, self.created_at, self.expires_at, device_id, kid)?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        let request = read_cred_request(&plain)?;
        if request.request_id != self.key.request_id {
            return Err(Error::Malformed("request_id"));
        }
        Ok(request)
    }
}

fn cred_request_identity(key: &CredRequestKey, state: &CredRequestHintState) -> Identity {
    match state {
        CredRequestHintState::Open { device_id, .. } => Identity::CredRequestOpen {
            key: key.clone(),
            device_id: device_id.clone(),
        },
        CredRequestHintState::Resolved { .. } => Identity::CredRequestResolved { key: key.clone() },
    }
}

// --------------------------------------------- the astation_message hint

/// An `astation_message` hint's sealed `text` is at most this long: the
/// hint detail's bound.
pub const MAX_ASTATION_TEXT_BYTES: usize = MAX_TASK_DETAIL_BYTES;

/// The sealed plaintext of an `astation_message` hint:
/// `jcs({"from_session"?:…, "message_id":…, "text":…})`
/// (designs/messages-and-tasks.md §4.3): the message's id (a UUID v4), the
/// sending session's id when a session sent it (none from the owner's
/// terminal), and the start of the message's text under the hint detail's
/// rules ([`task_detail_ok`]: at most 256 bytes with no control or format
/// character, empty allowed). The host cuts the text with
/// [`task_hint_detail`]; `message_query` reads it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstationMessagePlain {
    pub message_id: String,
    pub from_session: Option<String>,
    pub text: String,
}

impl AstationMessagePlain {
    fn check(&self) -> Result<()> {
        if !is_uuid_v4(&self.message_id) {
            return Err(Error::Malformed("message_id"));
        }
        if self
            .from_session
            .as_deref()
            .is_some_and(|s| !crate::session::wire::is_session_id(s))
        {
            return Err(Error::Malformed("from_session"));
        }
        if !task_detail_ok(&self.text) {
            return Err(Error::Malformed("text"));
        }
        Ok(())
    }

    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let mut o = json!({"message_id": self.message_id, "text": self.text});
        if let Some(session) = &self.from_session {
            o["from_session"] = json!(session);
        }
        Ok(Zeroizing::new(jcs(&o)?.into_bytes()))
    }

    /// Exactly the canonical fields (anything else refused).
    fn parse(plain: &[u8]) -> Result<AstationMessagePlain> {
        let value =
            crate::canonical::parse_strict(plain, 4096, crate::canonical::Numbers::IntegersOnly)?;
        let o = value.as_object().ok_or(Error::Malformed("plaintext"))?;
        let field = |k: &'static str| -> Result<String> {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Malformed(k))
        };
        let from_session = match o.contains_key("from_session") {
            true => Some(field("from_session")?),
            false => None,
        };
        if o.len() != 2 + usize::from(from_session.is_some()) {
            return Err(Error::Malformed("plaintext fields"));
        }
        let parsed = AstationMessagePlain {
            message_id: field("message_id")?,
            from_session,
            text: field("text")?,
        };
        if *parsed.bytes()? != plain {
            return Err(Error::Malformed("plaintext not canonical"));
        }
        Ok(parsed)
    }
}

/// `info = enc(["atem-push-seal-v1", account_id, genesis_hash, host_id,
/// u64(host_trust_gen), "astation_message", hint_id, u64(created_at),
/// u64(expires_at), device_id, enc_kid])`: a task hint's layout with this
/// kind, so neither's sealed part opens as the other's.
pub fn astation_message_seal_info(
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_kid: &str,
) -> Result<Vec<u8>> {
    let genesis = Hash32::from_hex(&key.genesis_hash)?;
    Ok(enc(&[
        domain::PUSH_SEAL.as_bytes(),
        key.account_id.as_bytes(),
        genesis.as_bytes(),
        key.host_id.as_bytes(),
        &u64_field(key.host_trust_gen),
        ASTATION_MESSAGE_KIND.as_bytes(),
        key.hint_id.as_bytes(),
        &u64_field(created_at),
        &u64_field(expires_at),
        device_id.as_bytes(),
        enc_kid.as_bytes(),
    ]))
}

#[allow(clippy::too_many_arguments)]
fn sign_astation_message(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    kid: &str,
    sealed: Sealed,
) -> Result<SignedObject> {
    let mut o = Map::new();
    o.insert("type".into(), json!("atem-push-hint"));
    o.insert("v".into(), json!(1));
    o.insert("kind".into(), json!(ASTATION_MESSAGE_KIND));
    key.fields(&mut o);
    o.insert("created_at".into(), json!(created_at));
    o.insert("expires_at".into(), json!(expires_at));
    o.insert(
        "recipient".into(),
        json!({"device_id": device_id, "enc_kid": kid}),
    );
    o.insert("sealed_hash".into(), json!(sealed.hash().to_hex()));
    Ok(
        SignedObject::sign(provider, host_key, Value::Object(o))?.with_sealed(SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        }),
    )
}

/// The host signs one `astation_message` hint for the recipient
/// `device_id`, the message's id, sending session and text sealed to its
/// `enc_key` (with `host_channel_key` behind `provider`). `key` carries the
/// fresh `hint_id` the host drew for the message, never the message id,
/// which stays sealed. The window is a task hint's: the host's exactly 15
/// minutes ([`MAX_HINT_LIFETIME_MS`]), the verifiers take any of at most
/// that.
#[allow(clippy::too_many_arguments)]
pub fn astation_message_hint(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &AstationMessagePlain,
) -> Result<SignedObject> {
    task_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = astation_message_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal(recipient, &info, b"", &plain.bytes()?)?;
    sign_astation_message(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// `astation_message_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`
/// (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[allow(clippy::too_many_arguments)]
pub fn astation_message_hint_with_ikm(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    key: &TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKey,
    plain: &AstationMessagePlain,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    task_check(key, created_at, expires_at)?;
    let kid = enc_kid(enc_key)?;
    let info = astation_message_seal_info(key, created_at, expires_at, device_id, &kid)?;
    let recipient = enc_key.as_32().ok_or(Error::BadKey)?;
    let sealed = hpke::seal_with_ikm(recipient, &info, b"", &plain.bytes()?, ikm_e)?;
    sign_astation_message(
        provider, host_key, key, created_at, expires_at, device_id, &kid, sealed,
    )
}

/// Where a message's `astation_message` hints go: every native member in
/// effect holding `manage` at `log`'s head, with its `enc_key`.
pub fn astation_message_recipients(log: &Membership) -> Vec<(String, PublicKey)> {
    log.members()
        .into_iter()
        .filter_map(|id| {
            let state = log.member(id)?;
            match &state.member.kind {
                MemberKind::Native { enc_key, roles }
                    if state.status == MemberStatus::Active && roles.contains(&Role::Manage) =>
                {
                    Some((id.to_owned(), enc_key.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// A verified `astation_message` hint. Its fields are private: only
/// [`AstationMessageHint::verify`] makes one, so a hint can only be opened
/// (its decryption `info` built from its fields) after its signature
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstationMessageHint {
    object: SignedObject,
    key: TaskHintKey,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_kid: String,
    sealed_hash: Hash32,
}

impl AstationMessageHint {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }
    pub fn key(&self) -> &TaskHintKey {
        &self.key
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// The recipient device.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn enc_kid(&self) -> &str {
        &self.enc_kid
    }
    pub fn sealed_hash(&self) -> &Hash32 {
        &self.sealed_hash
    }

    /// §R9.9's verification, as for a task's hint and in the same order:
    /// exact fields (a task hint's twelve; another `kind`: `malformed`),
    /// signature by the host's newest key, binding, `expires_at >
    /// created_at` and ≤ 15 min, skew (the verifier's rule), staleness; the
    /// sealed part is checked by [`HintBook::offer_astation_message`] after
    /// the duplicate check, and by [`AstationMessageHint::open`].
    pub fn verify(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<AstationMessageHint, Refusal> {
        Self::verify_reporting(object, log, now_ms, verifier).map_err(|(r, _)| r)
    }

    /// [`AstationMessageHint::verify`], also naming the hint's identity in
    /// a refusal once its signature verified (binding, times, skew,
    /// staleness): the relay acknowledges every hint it can identify.
    pub fn verify_reporting(
        object: &SignedObject,
        log: &Membership,
        now_ms: u64,
        verifier: Verifier,
    ) -> std::result::Result<AstationMessageHint, Reported> {
        let unidentified = |r: Refusal| (r, None);
        if object.body_type() != "atem-push-hint" {
            return Err(unidentified(Refusal::Malformed("type")));
        }
        let o = object
            .body()
            .as_object()
            .ok_or(unidentified(Refusal::Malformed("body")))?;
        if o.get("kind").and_then(Value::as_str) != Some(ASTATION_MESSAGE_KIND) {
            return Err(unidentified(Refusal::Malformed("kind")));
        }
        if o.len() != TASK_FIELDS.len() || !o.keys().all(|k| TASK_FIELDS.contains(&k.as_str())) {
            return Err(unidentified(Refusal::Malformed("fields")));
        }
        let key = TaskHintKey::read(o).map_err(|_| unidentified(Refusal::Malformed("identity")))?;
        let created_at = u64_of(o, "created_at").map_err(unidentified)?;
        let expires_at = u64_of(o, "expires_at").map_err(unidentified)?;
        let (device_id, enc_kid, sealed_hash) = open_recipient(o).map_err(unidentified)?;
        let identity = Identity::AstationMessage {
            key: key.clone(),
            created_at,
            device_id: device_id.clone(),
        };
        check_binding(
            object,
            (
                &key.account_id,
                &key.genesis_hash,
                &key.host_id,
                key.host_trust_gen,
            ),
            log,
        )
        .map_err(|(r, signed)| (r, signed.then(|| Box::new(identity.clone()))))?;
        check_times(created_at, expires_at, now_ms, verifier, true)
            .map_err(|r| (r, Some(Box::new(identity.clone()))))?;
        Ok(AstationMessageHint {
            object: object.clone(),
            key,
            created_at,
            expires_at,
            device_id,
            enc_kid,
            sealed_hash,
        })
    }

    /// The hint carries its sealed part, the one `sealed_hash` names.
    pub fn check_sealed(&self) -> std::result::Result<(), Refusal> {
        match self.object.sealed() {
            Some(sealed) if Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == self.sealed_hash => {
                Ok(())
            }
            _ => Err(Refusal::BadSealed),
        }
    }

    pub fn identity(&self) -> Identity {
        Identity::AstationMessage {
            key: self.key.clone(),
            created_at: self.created_at,
            device_id: self.device_id.clone(),
        }
    }

    /// The recipient opens its sealed part with its `enc_key` behind
    /// `provider` (`enc_key_id`), as `device_id`: the message's id, its
    /// sending session and the start of its text. A hint for another device
    /// or another `enc_key` (its `enc_kid`) is refused before opening.
    pub fn open(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &KeyId,
        device_id: &str,
    ) -> Result<AstationMessagePlain> {
        if self.device_id != device_id {
            return Err(Error::Malformed("not this device's hint"));
        }
        let ours = enc_kid(&provider.public_key(enc_key_id)?)?;
        if !crate::encoding::ct_eq(ours.as_bytes(), self.enc_kid.as_bytes()) {
            return Err(Error::Malformed("not this enc_key's hint"));
        }
        self.check_sealed().map_err(|_| Error::OpenFailed)?;
        let sealed = self.object.sealed().ok_or(Error::OpenFailed)?;
        let info = astation_message_seal_info(
            &self.key,
            self.created_at,
            self.expires_at,
            device_id,
            &self.enc_kid,
        )?;
        let plain = provider.hpke_open(enc_key_id, &sealed.enc, &sealed.ct, &info, b"")?;
        AstationMessagePlain::parse(&plain)
    }
}

// ------------------------------------------------------------- the book

/// What happened to a hint offered to a [`HintBook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// New: show it (client) / schedule it (relay).
    Accepted,
    /// The same bytes again.
    Idempotent,
    /// An open for an approval already resolved: ignored (a resolved
    /// dominates, whatever order they arrive in).
    IgnoredAfterResolved,
}

/// Accepted hints by full identity (clients dedup and the relay's store).
#[derive(Debug, Clone, Default)]
pub struct HintBook {
    hints: BTreeMap<Identity, Hint>,
    resolved: BTreeSet<ApprovalKey>,
    /// The accepted `outcome_unknown` hints (an alert has no resolved hint
    /// and no seen: it ends with its task).
    alerts: BTreeMap<Identity, AlertHint>,
    /// The accepted `unlock_requested` hints, open and resolved.
    unlocks: BTreeMap<Identity, UnlockHint>,
    unlocks_resolved: BTreeSet<UnlockKey>,
    /// The accepted `task_status` hints, and the latest `created_at`
    /// accepted per task and device (a later hint dominates an earlier one).
    tasks: BTreeMap<Identity, TaskHint>,
    task_latest: BTreeMap<(TaskHintKey, String), u64>,
    /// The accepted `key_needed` hints, open and resolved.
    keys: BTreeMap<Identity, KeyHint>,
    keys_resolved: BTreeSet<KeyNeedKey>,
    /// The accepted `astation_message` hints, one per `hint_id` and device:
    /// nothing resolves or replaces one.
    astation_messages: BTreeMap<(TaskHintKey, String), AstationMessageHint>,
    /// The accepted `cred_requested` hints, open and resolved.
    cred_requests: BTreeMap<Identity, CredRequestHint>,
    cred_requests_resolved: BTreeSet<CredRequestKey>,
}

impl HintBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers a verified hint. The same identity with other bytes is
    /// [`Refusal::Duplicate`] (the first stays); a new one must carry its
    /// sealed part ([`Hint::check_sealed`]).
    pub fn offer(&mut self, hint: Hint) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        // A resolved dominates its opens, whatever order they arrive in.
        if matches!(hint.state, HintState::Open { .. }) && self.resolved.contains(&hint.key) {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.hints.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        match &hint.state {
            HintState::Resolved { .. } => {
                self.resolved.insert(hint.key.clone());
            }
            HintState::Open { .. } => {}
        }
        self.hints.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted hint with exactly these bytes, if any.
    pub fn stored(&self, object: &SignedObject) -> Option<&Hint> {
        self.hints.values().find(|h| h.object == *object)
    }

    /// Offers a verified `outcome_unknown` hint: the same identity with
    /// other bytes is [`Refusal::Duplicate`] (the first stays); a new one
    /// must carry its sealed part ([`AlertHint::check_sealed`]).
    pub fn offer_alert(&mut self, hint: AlertHint) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        if let Some(stored) = self.alerts.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        self.alerts.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `outcome_unknown` hint with exactly these bytes, if any.
    pub fn stored_alert(&self, object: &SignedObject) -> Option<&AlertHint> {
        self.alerts.values().find(|h| h.object == *object)
    }

    /// Offers a verified `unlock_requested` hint: a resolved hint dominates
    /// its unlock's opens whatever order they arrive in; the same identity
    /// with other bytes is [`Refusal::Duplicate`] (the first stays); a new
    /// one must carry its sealed part if open, none if resolved
    /// ([`UnlockHint::check_sealed`]).
    pub fn offer_unlock(&mut self, hint: UnlockHint) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        if matches!(hint.state, UnlockHintState::Open { .. })
            && self.unlocks_resolved.contains(&hint.key)
        {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.unlocks.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        if matches!(hint.state, UnlockHintState::Resolved { .. }) {
            self.unlocks_resolved.insert(hint.key.clone());
        }
        self.unlocks.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `unlock_requested` hint with exactly these bytes, if any.
    pub fn stored_unlock(&self, object: &SignedObject) -> Option<&UnlockHint> {
        self.unlocks.values().find(|h| h.object == *object)
    }

    pub fn is_unlock_resolved(&self, key: &UnlockKey) -> bool {
        self.unlocks_resolved.contains(key)
    }

    /// The accepted open hints of an unlock.
    pub fn unlock_opens(&self, key: &UnlockKey) -> Vec<&UnlockHint> {
        self.unlocks
            .values()
            .filter(|h| h.key == *key && matches!(h.state, UnlockHintState::Open { .. }))
            .collect()
    }

    /// Offers a verified `key_needed` hint: a resolved hint dominates its
    /// need's opens whatever order they arrive in; the same identity with
    /// other bytes is [`Refusal::Duplicate`] (the first stays); a new one
    /// must carry its sealed part if open, none if resolved
    /// ([`KeyHint::check_sealed`]).
    pub fn offer_key(&mut self, hint: KeyHint) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        if matches!(hint.state, KeyHintState::Open { .. }) && self.keys_resolved.contains(&hint.key)
        {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.keys.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        if matches!(hint.state, KeyHintState::Resolved { .. }) {
            self.keys_resolved.insert(hint.key.clone());
        }
        self.keys.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `key_needed` hint with exactly these bytes, if any.
    pub fn stored_key(&self, object: &SignedObject) -> Option<&KeyHint> {
        self.keys.values().find(|h| h.object == *object)
    }

    pub fn is_key_resolved(&self, key: &KeyNeedKey) -> bool {
        self.keys_resolved.contains(key)
    }

    /// The accepted open hints of a need.
    pub fn key_opens(&self, key: &KeyNeedKey) -> Vec<&KeyHint> {
        self.keys
            .values()
            .filter(|h| h.key == *key && matches!(h.state, KeyHintState::Open { .. }))
            .collect()
    }

    /// Offers a verified `task_status` hint: a later hint of the same task
    /// and device dominates an earlier one whatever order they arrive in
    /// (an earlier one after it: [`Accepted::IgnoredAfterResolved`],
    /// nothing kept; Atem's reading, for Astation's agreement); the same
    /// identity with other bytes is [`Refusal::Duplicate`] (the first
    /// stays); a new one must carry its sealed part
    /// ([`TaskHint::check_sealed`]).
    pub fn offer_task(&mut self, hint: TaskHint) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        let task = (hint.key.clone(), hint.device_id.clone());
        if self
            .task_latest
            .get(&task)
            .is_some_and(|latest| *latest > hint.created_at)
        {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.tasks.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        self.task_latest.insert(task, hint.created_at);
        self.tasks.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `task_status` hint with exactly these bytes, if any.
    pub fn stored_task(&self, object: &SignedObject) -> Option<&TaskHint> {
        self.tasks.values().find(|h| h.object == *object)
    }

    /// The latest accepted `task_status` hint of a task to `device_id`:
    /// what its sender shows.
    pub fn latest_task(&self, key: &TaskHintKey, device_id: &str) -> Option<&TaskHint> {
        let created_at = self.task_latest.get(&(key.clone(), device_id.to_owned()))?;
        self.tasks.get(&Identity::Task {
            key: key.clone(),
            created_at: *created_at,
            device_id: device_id.to_owned(),
        })
    }

    /// Whether a later hint of the same task and device than `hint` was
    /// accepted (it dominates `hint`).
    pub fn is_task_superseded(&self, hint: &TaskHint) -> bool {
        self.task_latest
            .get(&(hint.key.clone(), hint.device_id.clone()))
            .is_some_and(|latest| *latest > hint.created_at)
    }

    /// Offers a verified `astation_message` hint. The book holds one per
    /// `hint_id` and device: the same bytes again are idempotent, any other
    /// hint for that pair, one with another `created_at` included, is
    /// [`Refusal::Duplicate`] (the first stays); a new one must carry its
    /// sealed part ([`AstationMessageHint::check_sealed`]).
    pub fn offer_astation_message(
        &mut self,
        hint: AstationMessageHint,
    ) -> std::result::Result<Accepted, Refusal> {
        let pair = (hint.key.clone(), hint.device_id.clone());
        if let Some(stored) = self.astation_messages.get(&pair) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        self.astation_messages.insert(pair, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `astation_message` hint with exactly these bytes, if
    /// any.
    pub fn stored_astation_message(&self, object: &SignedObject) -> Option<&AstationMessageHint> {
        self.astation_messages
            .values()
            .find(|h| h.object == *object)
    }

    /// Offers a verified `cred_requested` hint: a resolved hint dominates
    /// its request's opens whatever order they arrive in; the same identity
    /// with other bytes is [`Refusal::Duplicate`] (the first stays); a new
    /// one must carry its sealed part if open, none if resolved
    /// ([`CredRequestHint::check_sealed`]).
    pub fn offer_cred_request(
        &mut self,
        hint: CredRequestHint,
    ) -> std::result::Result<Accepted, Refusal> {
        let identity = hint.identity();
        if matches!(hint.state, CredRequestHintState::Open { .. })
            && self.cred_requests_resolved.contains(&hint.key)
        {
            return Ok(Accepted::IgnoredAfterResolved);
        }
        if let Some(stored) = self.cred_requests.get(&identity) {
            return if stored.object == hint.object {
                Ok(Accepted::Idempotent)
            } else {
                Err(Refusal::Duplicate)
            };
        }
        hint.check_sealed()?;
        if matches!(hint.state, CredRequestHintState::Resolved { .. }) {
            self.cred_requests_resolved.insert(hint.key.clone());
        }
        self.cred_requests.insert(identity, hint);
        Ok(Accepted::Accepted)
    }

    /// The accepted `cred_requested` hint with exactly these bytes, if any.
    pub fn stored_cred_request(&self, object: &SignedObject) -> Option<&CredRequestHint> {
        self.cred_requests.values().find(|h| h.object == *object)
    }

    pub fn is_cred_request_resolved(&self, key: &CredRequestKey) -> bool {
        self.cred_requests_resolved.contains(key)
    }

    pub fn is_resolved(&self, key: &ApprovalKey) -> bool {
        self.resolved.contains(key)
    }

    /// The accepted open hints of an approval.
    pub fn opens(&self, key: &ApprovalKey) -> Vec<&Hint> {
        self.hints
            .values()
            .filter(|h| h.key == *key && matches!(h.state, HintState::Open { .. }))
            .collect()
    }

    /// Forgets hints whose `expires_at + 300 s` passed (a client's memory
    /// bound; a relay keeps its own retention).
    pub fn prune(&mut self, now_ms: u64) {
        let expired: BTreeSet<ApprovalKey> = self
            .hints
            .values()
            .filter(|h| h.expires_at + CLIENT_SKEW_MS <= now_ms)
            .map(|h| h.key.clone())
            .collect();
        self.hints.retain(|_, h| !expired.contains(&h.key));
        self.resolved.retain(|k| !expired.contains(k));
        self.alerts
            .retain(|_, h| h.expires_at + CLIENT_SKEW_MS > now_ms);
        // An unlock goes with its last hint (a late custodian's may end with
        // it, never after).
        let live: BTreeSet<UnlockKey> = self
            .unlocks
            .values()
            .filter(|h| h.expires_at + CLIENT_SKEW_MS > now_ms)
            .map(|h| h.key.clone())
            .collect();
        self.unlocks.retain(|_, h| live.contains(&h.key));
        self.unlocks_resolved.retain(|k| live.contains(k));
        // A need goes with its last hint, as an unlock does.
        let live: BTreeSet<KeyNeedKey> = self
            .keys
            .values()
            .filter(|h| h.expires_at + CLIENT_SKEW_MS > now_ms)
            .map(|h| h.key.clone())
            .collect();
        self.keys.retain(|_, h| live.contains(&h.key));
        self.keys_resolved.retain(|k| live.contains(k));
        // A task's latest goes with its last hint (an earlier one is stale
        // by then too).
        self.tasks
            .retain(|_, h| h.expires_at + CLIENT_SKEW_MS > now_ms);
        let tasks = &self.tasks;
        self.task_latest.retain(|(key, device), created_at| {
            tasks.contains_key(&Identity::Task {
                key: key.clone(),
                created_at: *created_at,
                device_id: device.clone(),
            })
        });
        self.astation_messages
            .retain(|_, h| h.expires_at + CLIENT_SKEW_MS > now_ms);
        // An access request goes with its last hint, as an unlock does.
        let live: BTreeSet<CredRequestKey> = self
            .cred_requests
            .values()
            .filter(|h| h.expires_at + CLIENT_SKEW_MS > now_ms)
            .map(|h| h.key.clone())
            .collect();
        self.cred_requests.retain(|_, h| live.contains(&h.key));
        self.cred_requests_resolved.retain(|k| live.contains(k));
    }
}

// --------------------------------------------------------- the schedule

/// What kind of device a recipient is (the relay knows its devices).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Desktop,
    Mobile,
}

/// A recipient as the schedule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientInfo {
    pub class: DeviceClass,
    /// A desktop Astation of this device is connected (in-app card instead
    /// of a desktop OS push).
    pub connected: bool,
    /// A mobile device that opted in to immediate pushes.
    pub immediate_mobile: bool,
}

/// One stage of §R9.9's schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// In-app card to a connected client (not a provider push), at
    /// `created_at`.
    InApp,
    /// Desktop OS push at `created_at` when no desktop Astation is connected.
    DesktopOs,
    /// Mobile push at `created_at`, only when opted in.
    MobileImmediate,
    /// Mobile push at `created_at + 60 s` if no resolved and no seen.
    Mobile,
}

impl Stage {
    pub const fn is_provider_push(self) -> bool {
        !matches!(self, Stage::InApp)
    }

    pub const fn kind(self) -> &'static str {
        match self {
            Stage::InApp => "in_app",
            Stage::DesktopOs => "desktop_os",
            Stage::MobileImmediate | Stage::Mobile => "mobile",
        }
    }
}

/// The stages for one recipient and when each is due (from the signed
/// `created_at` only).
pub fn stages(created_at: u64, recipient: RecipientInfo) -> Vec<(Stage, u64)> {
    let mut out = Vec::new();
    match recipient.class {
        DeviceClass::Desktop if recipient.connected => out.push((Stage::InApp, created_at)),
        DeviceClass::Desktop => out.push((Stage::DesktopOs, created_at)),
        DeviceClass::Mobile => {
            if recipient.connected {
                out.push((Stage::InApp, created_at));
            }
            if recipient.immediate_mobile {
                out.push((Stage::MobileImmediate, created_at));
            }
            out.push((Stage::Mobile, created_at + MOBILE_STAGE_MS));
        }
    }
    out
}

/// The provider guard: `expires_at − 15 s`.
pub fn guard(expires_at: u64) -> u64 {
    expires_at.saturating_sub(GUARD_MARGIN_MS)
}

/// Whether a stage is sent at `now`: due, before the guard (a stage due at
/// or after it is never sent; one already due when the open is accepted
/// late is sent at once while still before it), not cancelled by a
/// resolved, and, for the mobile stage, no seen. `InApp` isn't a provider
/// send and isn't guarded.
pub fn send_now(
    stage: Stage,
    due: u64,
    now: u64,
    expires_at: u64,
    resolved: bool,
    seen: bool,
) -> bool {
    if resolved || now < due {
        return false;
    }
    if stage == Stage::Mobile && seen {
        return false;
    }
    !stage.is_provider_push() || (due < guard(expires_at) && now < guard(expires_at))
}

/// The next time something may become due for this recipient (a timer),
/// `None` when nothing is left.
pub fn next_due(
    created_at: u64,
    expires_at: u64,
    recipient: RecipientInfo,
    sent: &BTreeSet<Stage>,
    now: u64,
) -> Option<u64> {
    stages(created_at, recipient)
        .into_iter()
        .filter(|(s, due)| !sent.contains(s) && (*due < guard(expires_at) || !s.is_provider_push()))
        .map(|(_, due)| due.max(now))
        .min()
}

// ------------------------------------------------- reference relay

/// One provider push (or a replacement after the resolved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    pub device_id: String,
    /// `desktop_os`, `mobile`, `in_app` or `replace`.
    pub kind: &'static str,
    /// When the stage became due (absolute, relay clock): its time from the
    /// signed `created_at`, or the open's acceptance if that was later (a
    /// late receipt sends a due stage at once); for `replace`, the time it
    /// was sent.
    pub due_at: u64,
    /// `approval_id` (collapse id / tag).
    pub collapse_id: String,
}

/// The relay's verdict on a received hint or seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Idempotent,
    IgnoredAfterResolved,
    /// A seen applied to its open.
    Applied,
    /// A seen with no open yet, stored.
    Pending,
    Refused(Refusal),
}

impl Verdict {
    pub fn code(&self) -> &'static str {
        match self {
            Verdict::Accepted => "accepted",
            Verdict::Idempotent => "idempotent",
            Verdict::IgnoredAfterResolved => "ignored_after_resolved",
            Verdict::Applied => "applied",
            Verdict::Pending => "pending",
            Verdict::Refused(r) => r.code(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ApprovalState {
    created_at: u64,
    expires_at: u64,
    /// Recipient → when its open was accepted (relay clock).
    recipients: BTreeMap<String, u64>,
    seen: bool,
    resolved: bool,
    /// (device, stage) sent once, across replicas.
    sent: BTreeSet<(String, Stage)>,
    replaced: bool,
}

/// One alert's push state at the relay: the same schedule as an open hint's
/// ([`stages`], [`send_now`]) from the signed `created_at`, with nothing to
/// cancel it (an alert has no seen and no resolved hint).
#[derive(Debug, Clone, Default)]
struct AlertState {
    created_at: u64,
    expires_at: u64,
    /// Recipient → when its hint was accepted (relay clock).
    recipients: BTreeMap<String, u64>,
    /// (device, stage) sent once, across replicas.
    sent: BTreeSet<(String, Stage)>,
}

/// One unlock's push state at the relay, or one access request's: each
/// custodian's hint on the schedule of an open hint ([`stages`], [`send_now`]) from its own signed
/// `created_at`, guarded by its `expires_at` (a custodian promoted while it
/// is open gets a hint signed later); a resolved hint cancels what is left and replaces what went, as an
/// approval's does. There is no seen.
#[derive(Debug, Clone, Default)]
struct UnlockRelayState {
    /// Custodian → its hint's `created_at` and `expires_at`, and when it was
    /// accepted (relay clock).
    recipients: BTreeMap<String, (u64, u64, u64)>,
    resolved: bool,
    /// (device, stage) sent once, across replicas.
    sent: BTreeSet<(String, Stage)>,
    replaced: bool,
}

/// One `key_needed` episode at the relay: silent (no notification and no
/// provider push, Astation's decision), kept only for its latest
/// `expires_at` (the episode is forgotten 300 s after it, when every hint of
/// it is stale).
#[derive(Debug, Clone, Default)]
struct KeyRelayState {
    expires_at: u64,
}

/// One task's push state for one device at the relay: its latest hint on the
/// schedule of an open hint ([`stages`], [`send_now`]) from that hint's
/// signed `created_at`, guarded by its `expires_at`. A later hint of the task
/// replaces it, so what is left of the earlier one's stages is never sent,
/// and its own stages push under the same collapse id (`hint_id`). There is
/// no resolved hint and no seen.
#[derive(Debug, Clone, Default)]
struct TaskRelayState {
    created_at: u64,
    expires_at: u64,
    /// When the hint was accepted (relay clock).
    accepted_at: u64,
    /// The stages sent once, across replicas.
    sent: BTreeSet<Stage>,
}

/// A reference relay over its durable store (a value the caller persists
/// and shares between replicas; "set-if-absent" is a map insert here).
/// Every send is decided by [`stages`]/[`send_now`] from the signed
/// `created_at`, never from receipt time.
#[derive(Debug, Clone, Default)]
pub struct RelayLedger {
    book: HintBook,
    approvals: BTreeMap<ApprovalKey, ApprovalState>,
    /// The `outcome_unknown` hints' alerts.
    alerts: BTreeMap<AlertKey, AlertState>,
    /// The `unlock_requested` hints' unlocks (collapse id: `unlock_id`).
    unlocks: BTreeMap<UnlockKey, UnlockRelayState>,
    /// The `task_status` hints, by task and device (collapse id:
    /// `hint_id`).
    tasks: BTreeMap<(TaskHintKey, String), TaskRelayState>,
    /// The `key_needed` hints' episodes, silent (no push of any kind),
    /// each forgotten 300 s after its latest `expires_at`.
    key_needs: BTreeMap<KeyNeedKey, KeyRelayState>,
    /// The `astation_message` hints, by message and device, on a task
    /// hint's schedule (collapse id: `hint_id`).
    astation_messages: BTreeMap<(TaskHintKey, String), TaskRelayState>,
    /// The `cred_requested` hints' requests, on an unlock's schedule
    /// (collapse id: `request_id`).
    cred_requests: BTreeMap<CredRequestKey, UnlockRelayState>,
    /// Seens with no open yet, by identity, with their arrival order.
    pending: BTreeMap<Identity, (u64, Seen)>,
    applied_seens: BTreeSet<Identity>,
    order: u64,
}

impl RelayLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A hint arrives (`push_hint`); every hint is acknowledged whatever
    /// the verdict (the ack names its identity when it could be read).
    pub fn receive_hint(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        // A resend of bytes already accepted (a lost ack, a reconnect) is
        // idempotent whenever it arrives: the skew bound applies at first
        // receipt only. The bytes are the verified ones.
        if let Some(stored) = self.book.stored_alert(object) {
            return (Verdict::Idempotent, Some(stored.identity()));
        }
        if let Some(stored) = self.book.stored_unlock(object) {
            let verdict = match stored.state {
                UnlockHintState::Open { .. } if self.book.is_unlock_resolved(&stored.key) => {
                    Verdict::IgnoredAfterResolved
                }
                _ => Verdict::Idempotent,
            };
            return (verdict, Some(stored.identity()));
        }
        if let Some(stored) = self.book.stored_key(object) {
            let verdict = match stored.state {
                KeyHintState::Open { .. } if self.book.is_key_resolved(&stored.key) => {
                    Verdict::IgnoredAfterResolved
                }
                _ => Verdict::Idempotent,
            };
            return (verdict, Some(stored.identity()));
        }
        if let Some(stored) = self.book.stored_cred_request(object) {
            let verdict = match stored.state {
                CredRequestHintState::Open { .. }
                    if self.book.is_cred_request_resolved(&stored.key) =>
                {
                    Verdict::IgnoredAfterResolved
                }
                _ => Verdict::Idempotent,
            };
            return (verdict, Some(stored.identity()));
        }
        if let Some(stored) = self.book.stored_task(object) {
            let verdict = if self.book.is_task_superseded(stored) {
                Verdict::IgnoredAfterResolved
            } else {
                Verdict::Idempotent
            };
            return (verdict, Some(stored.identity()));
        }
        if let Some(stored) = self.book.stored_astation_message(object) {
            return (Verdict::Idempotent, Some(stored.identity()));
        }
        // An `unlock_requested`, `task_status` or `outcome_unknown` hint
        // carries a `kind`, which no approval hint has: each is verified as
        // its own kind, strictly (a kind none knows is the alert verifier's
        // `malformed`).
        if object.body().get("kind").and_then(Value::as_str) == Some(UNLOCK_KIND) {
            return self.receive_unlock(object, log, now);
        }
        if object.body().get("kind").and_then(Value::as_str) == Some(TASK_KIND) {
            return self.receive_task(object, log, now);
        }
        if object.body().get("kind").and_then(Value::as_str) == Some(KEY_KIND) {
            return self.receive_key(object, log, now);
        }
        if object.body().get("kind").and_then(Value::as_str) == Some(ASTATION_MESSAGE_KIND) {
            return self.receive_astation_message(object, log, now);
        }
        if object.body().get("kind").and_then(Value::as_str) == Some(CRED_REQUEST_KIND) {
            return self.receive_cred_request(object, log, now);
        }
        if object.body().get("kind").is_some() {
            return self.receive_alert(object, log, now);
        }
        if let Some(stored) = self.book.stored(object) {
            let identity = stored.identity();
            let verdict = match stored.state {
                HintState::Open { .. } if self.book.is_resolved(&stored.key) => {
                    Verdict::IgnoredAfterResolved
                }
                _ => Verdict::Idempotent,
            };
            return (verdict, Some(identity));
        }
        let hint = match Hint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let key = hint.key.clone();
        let (created_at, expires_at) = (hint.created_at, hint.expires_at);
        let state = hint.state.clone();
        let verdict = match self.book.offer(hint) {
            Err(r) => return (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Idempotent) => Verdict::Idempotent,
            Ok(Accepted::IgnoredAfterResolved) => Verdict::IgnoredAfterResolved,
            Ok(Accepted::Accepted) => Verdict::Accepted,
        };
        if verdict == Verdict::Accepted {
            let approval = self.approvals.entry(key.clone()).or_insert(ApprovalState {
                created_at,
                expires_at,
                ..Default::default()
            });
            match state {
                HintState::Open { device_id, .. } => {
                    approval.recipients.insert(device_id.clone(), now);
                    // A pending seen for this approval applies at once.
                    let matching: Vec<Identity> = self
                        .pending
                        .iter()
                        .filter(|(id, (_, s))| {
                            id.key() == Some(&key)
                                && s.device_id == device_id
                                && s.in_window(created_at)
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in matching {
                        self.pending.remove(&id);
                        self.applied_seens.insert(id);
                        approval.seen = true;
                    }
                }
                HintState::Resolved { .. } => approval.resolved = true,
            }
        }
        (verdict, Some(identity))
    }

    /// An `outcome_unknown` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]), offered to the book (identical bytes
    /// idempotent, other bytes under its identity refused, a missing or
    /// mismatched sealed part refused) and scheduled for its recipient.
    fn receive_alert(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match AlertHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let (key, created_at, expires_at) = (hint.key.clone(), hint.created_at, hint.expires_at);
        let device_id = hint.device_id.clone();
        match self.book.offer_alert(hint) {
            Err(r) => (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Accepted) => {
                self.alerts
                    .entry(key)
                    .or_insert(AlertState {
                        created_at,
                        expires_at,
                        ..Default::default()
                    })
                    .recipients
                    .insert(device_id, now);
                (Verdict::Accepted, Some(identity))
            }
            Ok(_) => (Verdict::Idempotent, Some(identity)),
        }
    }

    /// An `unlock_requested` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]: the skew bound for an open), offered to the
    /// book (a resolved dominating its opens, identical bytes idempotent,
    /// other bytes under its identity refused, a missing or mismatched
    /// sealed part refused) and scheduled for its custodian.
    fn receive_unlock(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match UnlockHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let key = hint.key.clone();
        let (created_at, expires_at) = (hint.created_at, hint.expires_at);
        let state = hint.state.clone();
        let verdict = match self.book.offer_unlock(hint) {
            Err(r) => return (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Idempotent) => Verdict::Idempotent,
            Ok(Accepted::IgnoredAfterResolved) => Verdict::IgnoredAfterResolved,
            Ok(Accepted::Accepted) => Verdict::Accepted,
        };
        if verdict == Verdict::Accepted {
            let unlock = self.unlocks.entry(key).or_default();
            match state {
                UnlockHintState::Open { device_id, .. } => {
                    unlock
                        .recipients
                        .insert(device_id, (created_at, expires_at, now));
                }
                UnlockHintState::Resolved { .. } => unlock.resolved = true,
            }
        }
        (verdict, Some(identity))
    }

    /// A `cred_requested` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]: the skew bound for an open), offered to the
    /// book (a resolved dominating its opens, identical bytes idempotent,
    /// other bytes under its identity refused, a missing or mismatched
    /// sealed part refused) and scheduled for its custodian.
    fn receive_cred_request(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match CredRequestHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let key = hint.key.clone();
        let (created_at, expires_at) = (hint.created_at, hint.expires_at);
        let state = hint.state.clone();
        let verdict = match self.book.offer_cred_request(hint) {
            Err(r) => return (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Idempotent) => Verdict::Idempotent,
            Ok(Accepted::IgnoredAfterResolved) => Verdict::IgnoredAfterResolved,
            Ok(Accepted::Accepted) => Verdict::Accepted,
        };
        if verdict == Verdict::Accepted {
            let request = self.cred_requests.entry(key).or_default();
            match state {
                CredRequestHintState::Open { device_id, .. } => {
                    request
                        .recipients
                        .insert(device_id, (created_at, expires_at, now));
                }
                CredRequestHintState::Resolved { .. } => request.resolved = true,
            }
        }
        (verdict, Some(identity))
    }

    /// A `key_needed` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]: the skew bound for an open), offered to the
    /// book (a resolved dominating its opens, identical bytes idempotent,
    /// other bytes under its identity refused, a missing or mismatched
    /// sealed part refused) and scheduled for its custodian as an unlock's.
    fn receive_key(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match KeyHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let key = hint.key.clone();
        let expires_at = hint.expires_at;
        let verdict = match self.book.offer_key(hint) {
            Err(r) => return (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Idempotent) => Verdict::Idempotent,
            Ok(Accepted::IgnoredAfterResolved) => Verdict::IgnoredAfterResolved,
            Ok(Accepted::Accepted) => Verdict::Accepted,
        };
        if verdict == Verdict::Accepted {
            let entry = self.key_needs.entry(key).or_default();
            entry.expires_at = entry.expires_at.max(expires_at);
        }
        (verdict, Some(identity))
    }

    /// A `task_status` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]: the skew bound, as for an open), offered to the
    /// book (a later hint of the task and device dominating an earlier one,
    /// identical bytes idempotent, other bytes under its identity refused, a
    /// missing or mismatched sealed part refused) and scheduled for its
    /// device in the place of the task's earlier hint.
    fn receive_task(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match TaskHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let task = (hint.key.clone(), hint.device_id.clone());
        let (created_at, expires_at) = (hint.created_at, hint.expires_at);
        match self.book.offer_task(hint) {
            Err(r) => (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Accepted) => {
                self.tasks.insert(
                    task,
                    TaskRelayState {
                        created_at,
                        expires_at,
                        accepted_at: now,
                        sent: BTreeSet::new(),
                    },
                );
                (Verdict::Accepted, Some(identity))
            }
            Ok(Accepted::IgnoredAfterResolved) => (Verdict::IgnoredAfterResolved, Some(identity)),
            Ok(Accepted::Idempotent) => (Verdict::Idempotent, Some(identity)),
        }
    }

    /// An `astation_message` hint arrives: verified as the relay does
    /// ([`Verifier::Relay`]: the skew bound, as for an open), offered to the
    /// book (identical bytes idempotent, another hint for its `hint_id` and
    /// device refused, a missing or mismatched sealed part refused) and
    /// scheduled for its device as a task's hint is.
    fn receive_astation_message(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let hint = match AstationMessageHint::verify_reporting(object, log, now, Verifier::Relay) {
            Ok(h) => h,
            Err((r, identity)) => return (Verdict::Refused(r), identity.map(|i| *i)),
        };
        let identity = hint.identity();
        let message = (hint.key.clone(), hint.device_id.clone());
        let (created_at, expires_at) = (hint.created_at, hint.expires_at);
        match self.book.offer_astation_message(hint) {
            Err(r) => (Verdict::Refused(r), Some(identity)),
            Ok(Accepted::Accepted) => {
                // The first hint of a message to a device keeps its
                // schedule: no later one replaces it.
                self.astation_messages
                    .entry(message)
                    .or_insert(TaskRelayState {
                        created_at,
                        expires_at,
                        accepted_at: now,
                        sent: BTreeSet::new(),
                    });
                (Verdict::Accepted, Some(identity))
            }
            Ok(_) => (Verdict::Idempotent, Some(identity)),
        }
    }

    /// A seen arrives (`push_seen`).
    pub fn receive_seen(
        &mut self,
        object: &SignedObject,
        log: &Membership,
        now: u64,
    ) -> (Verdict, Option<Identity>) {
        let seen = match Seen::verify(object, log) {
            Ok(s) => s,
            Err(r) => return (Verdict::Refused(r), None),
        };
        let identity = seen.identity();
        if self.book.is_resolved(&seen.key) {
            return (Verdict::IgnoredAfterResolved, Some(identity));
        }
        if self.applied_seens.contains(&identity) {
            return (Verdict::Idempotent, Some(identity));
        }
        let open = self
            .book
            .opens(&seen.key)
            .into_iter()
            .find(|h| matches!(&h.state, HintState::Open { device_id, .. } if *device_id == seen.device_id))
            .map(|h| h.created_at);
        match open {
            Some(created_at) if seen.in_window(created_at) => {
                self.applied_seens.insert(identity.clone());
                if let Some(a) = self.approvals.get_mut(&seen.key) {
                    a.seen = true;
                }
                (Verdict::Applied, Some(identity))
            }
            Some(_) => (Verdict::Refused(Refusal::InvalidTimes), Some(identity)),
            None => {
                if !self.pending.contains_key(&identity) {
                    self.order += 1;
                    self.pending
                        .insert(identity.clone(), (self.order, seen.clone()));
                    let account: Vec<(u64, Identity)> = self
                        .pending
                        .iter()
                        .filter(|(id, _)| {
                            id.key()
                                .is_some_and(|k| k.account_id == seen.key.account_id)
                        })
                        .map(|(id, (o, _))| (*o, id.clone()))
                        .collect();
                    if account.len() > MAX_PENDING_SEENS
                        && let Some((_, oldest)) = account.iter().min_by_key(|(o, _)| *o)
                    {
                        self.pending.remove(oldest);
                    }
                }
                self.expire(now);
                (Verdict::Pending, Some(identity))
            }
        }
    }

    fn expire(&mut self, now: u64) {
        self.pending
            .retain(|_, (_, s)| now < s.created_at + PENDING_SEEN_MS);
        // A need's episodes come back to back while it lasts: each is
        // forgotten once all its hints are stale.
        self.key_needs
            .retain(|_, k| now < k.expires_at.saturating_add(CLIENT_SKEW_MS));
    }

    /// The pushes due at `now`, each sent once (recorded in the store, so a
    /// replica taking over never repeats one). `device(id)` tells the
    /// relay's knowledge of a recipient.
    pub fn due(&mut self, now: u64, device: &dyn Fn(&str) -> RecipientInfo) -> Vec<Push> {
        self.expire(now);
        let mut pushes = Vec::new();
        for (key, a) in &mut self.approvals {
            if a.resolved {
                if !a.replaced {
                    a.replaced = true;
                    for d in a.recipients.keys() {
                        pushes.push(Push {
                            device_id: d.clone(),
                            kind: "replace",
                            due_at: now,
                            collapse_id: key.approval_id.clone(),
                        });
                    }
                }
                continue;
            }
            for (d, accepted_at) in &a.recipients {
                for (stage, due) in stages(a.created_at, device(d)) {
                    if !stage.is_provider_push() || a.sent.contains(&(d.clone(), stage)) {
                        continue;
                    }
                    if send_now(stage, due, now, a.expires_at, a.resolved, a.seen) {
                        a.sent.insert((d.clone(), stage));
                        pushes.push(Push {
                            device_id: d.clone(),
                            kind: stage.kind(),
                            // A stage already due when the open was accepted
                            // (a late receipt) is due at the acceptance.
                            due_at: due.max(*accepted_at),
                            collapse_id: key.approval_id.clone(),
                        });
                    }
                }
            }
        }
        for (key, a) in &mut self.alerts {
            for (d, accepted_at) in &a.recipients {
                for (stage, due) in stages(a.created_at, device(d)) {
                    if !stage.is_provider_push() || a.sent.contains(&(d.clone(), stage)) {
                        continue;
                    }
                    if send_now(stage, due, now, a.expires_at, false, false) {
                        a.sent.insert((d.clone(), stage));
                        pushes.push(Push {
                            device_id: d.clone(),
                            kind: stage.kind(),
                            due_at: due.max(*accepted_at),
                            collapse_id: key.alert_id.clone(),
                        });
                    }
                }
            }
        }
        let unlocks = self.unlocks.iter_mut().map(|(k, u)| (&k.unlock_id, u));
        let requests = self.cred_requests.iter_mut();
        for (id, u) in unlocks.chain(requests.map(|(k, u)| (&k.request_id, u))) {
            if u.resolved {
                if !u.replaced {
                    u.replaced = true;
                    for d in u.recipients.keys() {
                        pushes.push(Push {
                            device_id: d.clone(),
                            kind: "replace",
                            due_at: now,
                            collapse_id: id.clone(),
                        });
                    }
                }
                continue;
            }
            for (d, (created_at, expires_at, accepted_at)) in &u.recipients {
                for (stage, due) in stages(*created_at, device(d)) {
                    if !stage.is_provider_push() || u.sent.contains(&(d.clone(), stage)) {
                        continue;
                    }
                    if send_now(stage, due, now, *expires_at, false, false) {
                        u.sent.insert((d.clone(), stage));
                        pushes.push(Push {
                            device_id: d.clone(),
                            kind: stage.kind(),
                            due_at: due.max(*accepted_at),
                            collapse_id: id.clone(),
                        });
                    }
                }
            }
        }
        // `key_needed` is silent: nothing is pushed for it. An
        // `astation_message` hint is pushed as a task's.
        for ((key, d), t) in self
            .tasks
            .iter_mut()
            .chain(self.astation_messages.iter_mut())
        {
            for (stage, due) in stages(t.created_at, device(d)) {
                if !stage.is_provider_push() || t.sent.contains(&stage) {
                    continue;
                }
                if send_now(stage, due, now, t.expires_at, false, false) {
                    t.sent.insert(stage);
                    pushes.push(Push {
                        device_id: d.clone(),
                        kind: stage.kind(),
                        due_at: due.max(t.accepted_at),
                        collapse_id: key.hint_id.clone(),
                    });
                }
            }
        }
        pushes
    }

    /// The earliest time [`RelayLedger::due`] may return something.
    pub fn next_wake(&self, now: u64, device: &dyn Fn(&str) -> RecipientInfo) -> Option<u64> {
        let alerts = self.alerts.values().flat_map(|a| {
            a.recipients.keys().filter_map(move |d| {
                stages(a.created_at, device(d))
                    .into_iter()
                    .filter(|(s, due)| {
                        s.is_provider_push()
                            && !a.sent.contains(&(d.clone(), *s))
                            && *due < guard(a.expires_at)
                    })
                    .map(|(_, due)| due.max(now))
                    .min()
            })
        });
        let unlocks = self.unlocks.values().chain(self.cred_requests.values());
        let unlocks = unlocks.filter(|u| !u.resolved).flat_map(|u| {
            u.recipients
                .iter()
                .filter_map(move |(d, (created_at, expires_at, _))| {
                    stages(*created_at, device(d))
                        .into_iter()
                        .filter(|(s, due)| {
                            s.is_provider_push()
                                && !u.sent.contains(&(d.clone(), *s))
                                && *due < guard(*expires_at)
                        })
                        .map(|(_, due)| due.max(now))
                        .min()
                })
        });
        let tasks = self.tasks.iter().chain(&self.astation_messages);
        let tasks = tasks.filter_map(|((_, d), t)| {
            stages(t.created_at, device(d))
                .into_iter()
                .filter(|(s, due)| {
                    s.is_provider_push() && !t.sent.contains(s) && *due < guard(t.expires_at)
                })
                .map(|(_, due)| due.max(now))
                .min()
        });
        self.approvals
            .values()
            .filter(|a| !a.resolved)
            .flat_map(|a| {
                a.recipients.keys().filter_map(move |d| {
                    let sent: BTreeSet<Stage> = a
                        .sent
                        .iter()
                        .filter(|(x, _)| x == d)
                        .map(|(_, s)| *s)
                        .collect();
                    stages(a.created_at, device(d))
                        .into_iter()
                        .filter(|(s, due)| {
                            s.is_provider_push()
                                && !sent.contains(s)
                                && *due < guard(a.expires_at)
                                && !(*s == Stage::Mobile && a.seen)
                        })
                        .map(|(_, due)| due.max(now))
                        .min()
                })
            })
            .chain(alerts)
            .chain(unlocks)
            .chain(tasks)
            .min()
    }
}

// ------------------------------------------------------- the host side

/// What the host answers an `approval_seen` with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeenOutcome {
    /// The first seen of this device: answer `seen` and send this signed
    /// object (`push_seen`) until acknowledged.
    Signed(SignedObject),
    /// A later one: answer `seen`, never re-signed (the first one's bytes
    /// are what the outbox resends).
    Repeat,
    /// The attachment has no `control`.
    Forbidden,
    /// Not pending for that exact session and process (closed, or another
    /// process).
    StaleTarget,
}

/// One approval's push state on the host (§R9.9).
#[derive(Debug, Clone)]
pub struct HostApproval {
    pub key: ApprovalKey,
    pub created_at: u64,
    pub expires_at: u64,
    closed: bool,
    seen_by: BTreeMap<String, SignedObject>,
}

impl HostApproval {
    pub fn new(key: ApprovalKey, created_at: u64, expires_at: u64) -> Self {
        HostApproval {
            key,
            created_at,
            expires_at,
            closed: false,
            seen_by: BTreeMap::new(),
        }
    }

    /// The open hints, one per recipient of `log` ([`recipients`]).
    pub fn open_hints(
        &self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        plain: &HintPlain,
    ) -> Result<Vec<SignedObject>> {
        recipients(log)
            .iter()
            .map(|(device, enc_key)| {
                open_hint(
                    provider,
                    host_key,
                    &self.key,
                    self.created_at,
                    self.expires_at,
                    device,
                    enc_key,
                    plain,
                )
            })
            .collect()
    }

    /// An `approval_seen` from `device_id` for `(session_id, process_gen)`
    /// on an attachment with or without `control`.
    #[allow(clippy::too_many_arguments)]
    pub fn seen(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        device_id: &str,
        has_control: bool,
        session_id: &str,
        process_gen: &str,
        seen_at: u64,
    ) -> Result<SeenOutcome> {
        if !has_control {
            return Ok(SeenOutcome::Forbidden);
        }
        if self.closed || session_id != self.key.session_id || process_gen != self.key.process_gen {
            return Ok(SeenOutcome::StaleTarget);
        }
        if self.seen_by.contains_key(device_id) {
            return Ok(SeenOutcome::Repeat);
        }
        let object = seen(
            provider,
            host_key,
            &self.key,
            self.created_at,
            device_id,
            seen_at,
        )?;
        self.seen_by.insert(device_id.into(), object.clone());
        Ok(SeenOutcome::Signed(object))
    }

    /// The approval closed: the resolved hint (sent until acknowledged).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: &str,
        resolved_at: u64,
    ) -> Result<SignedObject> {
        self.closed = true;
        resolved_hint(
            provider,
            host_key,
            &self.key,
            self.created_at,
            self.expires_at,
            reason,
            resolved_at,
        )
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// One unlock's push state on the host (e2e-encryption.md "Unlock custody
/// (#234)", "Unlock requests: the carrier"): its identity and window
/// (`created_at` + 300 s), the custodians it signed a hint for, and whether
/// it was resolved. A retry is a new unlock, with its own (agreed with
/// Astation, #234 7777373284 item 3).
///
/// - [`HostUnlock::open_hints`] signs one hint for each custodian at the
///   head it is given that it hasn't hinted yet: all of them at the start;
///   called again when the committed custodian set changes, the custodians
///   promoted since ("the host resends the hints when its custodian set
///   changes"), never twice to one (a second hint of one identity is
///   another ephemeral's bytes, which the relay refuses `duplicate`). The
///   first call's hints carry the unlock's `created_at`; a later call's carry
///   `now` and the unlock's `expires_at` (Atem's reading, for Astation's
///   agreement); nothing once it closed or its window passed.
/// - [`HostUnlock::close`] signs its resolved hint once (with the first
///   hints' window): at its own expiry (`expired`) or, through
///   [`close_unlocks`], when its run ends.
///
/// The sends and resends are [`Outbox::send_unlock_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostUnlock {
    pub key: UnlockKey,
    pub created_at: u64,
    pub expires_at: u64,
    hinted: BTreeSet<String>,
    opened: bool,
    closed: bool,
}

impl HostUnlock {
    /// The unlock `key` asked at `created_at`, open for 300 s. `Err` for an
    /// `unlock_id` that isn't a UUID v4 or a time beyond 2^53−1.
    pub fn new(key: UnlockKey, created_at: u64) -> Result<Self> {
        let expires_at = created_at.saturating_add(UNLOCK_TTL_MS);
        unlock_check(&key, created_at, expires_at)?;
        Ok(HostUnlock {
            key,
            created_at,
            expires_at,
            hinted: BTreeSet::new(),
            opened: false,
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id (see the type's doc for their times).
    ///
    /// The first call must come, and its hints go out, within 120 s of the
    /// `created_at` given to [`HostUnlock::new`] ([`RELAY_SKEW_MS`]): the
    /// relay refuses an open hint first seen further from its `created_at`
    /// (`skew`, acknowledged, never sent again), so a host starts an
    /// unlock's hints only when its Station link can carry them at once, as
    /// for approvals (a debug build asserts the call's time).
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        plain: &UnlockPlain,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        let created_at = if self.opened {
            now.max(self.created_at)
        } else {
            debug_assert!(
                now.abs_diff(self.created_at) <= RELAY_SKEW_MS,
                "an unlock's first hints signed {} ms from its created_at",
                now.abs_diff(self.created_at)
            );
            self.created_at
        };
        if self.closed || created_at >= self.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                unlock_hint(
                    provider,
                    host_key,
                    &self.key,
                    created_at,
                    self.expires_at,
                    &c.device_id,
                    &c.enc_key,
                    plain,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.opened = true;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: UnlockReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object = unlock_resolved_hint(
            provider,
            host_key,
            &self.key,
            self.created_at,
            self.expires_at,
            reason,
            resolved_at,
        )?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// A run ended (a grant or the owner's denial on any of its unlocks, or the
/// last one's expiry): the resolved hint of every one of its unlocks not
/// resolved yet, for `reason` ([`UnlockReason::of_end`]), so every
/// custodian's prompt closes, the retry's too (agreed with Astation, #234
/// 7777373284 item 3: "sign a resolved hint for both `unlock_id`s when
/// either ends"). An unlock that expired on its own before (resolved
/// `expired` then) isn't signed again.
pub fn close_unlocks(
    unlocks: &mut [HostUnlock],
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<Vec<SignedObject>> {
    let mut out = Vec::new();
    for unlock in unlocks {
        if let Some(object) = unlock.close(provider, host_key, reason, resolved_at)? {
            out.push(object);
        }
    }
    Ok(out)
}

/// One `key_needed` episode's push state on the host (e2e-encryption.md "K
/// rotation v2 (#234)", "The `key_needed` push hint"): its identity and
/// window (`created_at` + 15 minutes), the custodians it signed a hint for,
/// and whether it was resolved. While a need lasts the host starts a new
/// episode (a new `need_id`) as the previous window ends (Atem's reading
/// R-14, the runtime's schedule); a window ending is not resolved, a need
/// that ends is ([`HostKeyNeed::close`]).
///
/// - [`HostKeyNeed::open_hints`] signs one hint for each custodian at the
///   head it is given that it hasn't hinted yet: all of them at the start;
///   called again when the committed custodian set changes (a custodian
///   promoted while the need is open gets its own hint), never twice to
///   one. The first call's hints carry the episode's `created_at`; a later
///   call's carry `now` and the episode's `expires_at`; nothing once it
///   closed or its window passed.
/// - [`HostKeyNeed::close`] signs its resolved hint once (with the first
///   hints' window).
///
/// The sends and resends are [`Outbox::send_key_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostKeyNeed {
    pub key: KeyNeedKey,
    pub created_at: u64,
    pub expires_at: u64,
    hinted: BTreeSet<String>,
    opened: bool,
    closed: bool,
}

impl HostKeyNeed {
    /// The episode `key` started at `created_at`, open for 15 minutes.
    /// `Err` for a `need_id` that isn't a UUID v4 or a time beyond 2^53−1.
    pub fn new(key: KeyNeedKey, created_at: u64) -> Result<Self> {
        let expires_at = created_at.saturating_add(MAX_HINT_LIFETIME_MS);
        key_check(&key, created_at, expires_at)?;
        Ok(HostKeyNeed {
            key,
            created_at,
            expires_at,
            hinted: BTreeSet::new(),
            opened: false,
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id (see the type's doc for their times).
    ///
    /// The first call must come, and its hints go out, within 120 s of the
    /// `created_at` given to [`HostKeyNeed::new`] ([`RELAY_SKEW_MS`]): the
    /// relay refuses an open hint first seen further from its `created_at`,
    /// so a host starts an episode only while its Station link carries relay
    /// messages (a debug build asserts the call's time).
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        plain: &KeyPlain,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        let created_at = if self.opened {
            now.max(self.created_at)
        } else {
            debug_assert!(
                now.abs_diff(self.created_at) <= RELAY_SKEW_MS,
                "a need's first hints signed {} ms from its created_at",
                now.abs_diff(self.created_at)
            );
            self.created_at
        };
        if self.closed || created_at >= self.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                key_hint(
                    provider,
                    host_key,
                    &self.key,
                    created_at,
                    self.expires_at,
                    &c.device_id,
                    &c.enc_key,
                    plain,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.opened = true;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: KeyReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object = key_resolved_hint(
            provider,
            host_key,
            &self.key,
            self.created_at,
            self.expires_at,
            reason,
            resolved_at,
        )?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// One access request's push state on the host (designs/credentials.md
/// "Requests"): the request, the custodians it signed a hint for, and
/// whether it ended.
///
/// - [`HostCredRequest::open_hints`] signs one hint for each custodian at
///   the head it is given that it hasn't hinted yet: all of them at the
///   start; called again while the request is open, the custodians promoted
///   since, never twice to one (a second hint of one identity is another
///   ephemeral's bytes, which the relay refuses `duplicate`). Each hint's
///   window starts at the call's `now`; nothing once the request ended.
/// - [`HostCredRequest::close`] signs its resolved hint once: at the first
///   answer, at the end of its session or of its 24 hours.
///
/// The sends and resends are [`Outbox::send_cred_request_hints`]'s.
#[derive(Debug, Clone)]
pub struct HostCredRequest {
    pub key: CredRequestKey,
    pub request: CredRequest,
    hinted: BTreeSet<String>,
    closed: bool,
}

impl HostCredRequest {
    /// The open `request` that `key` names. `Err` for a request outside its
    /// rules, or another `request_id` than the key's.
    pub fn new(key: CredRequestKey, request: CredRequest) -> Result<Self> {
        cred_request_plain(&request)?;
        if key.request_id != request.request_id {
            return Err(Error::Malformed("request_id"));
        }
        Ok(HostCredRequest {
            key,
            request,
            hinted: BTreeSet::new(),
            closed: false,
        })
    }

    /// The open hints this call signs: one per custodian at `log`'s head not
    /// hinted yet, by device id, signed at `now`. Its hints go out within
    /// 120 s of `now` ([`RELAY_SKEW_MS`]): the relay refuses an open hint
    /// first seen further from its `created_at`, so the host calls it when
    /// its Station link can carry them at once.
    pub fn open_hints(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        log: &Membership,
        now: u64,
    ) -> Result<Vec<SignedObject>> {
        if self.closed || now >= self.request.expires_at {
            return Ok(Vec::new());
        }
        let new: Vec<_> = custodians(log)
            .into_iter()
            .filter(|c| !self.hinted.contains(&c.device_id))
            .collect();
        let hints = new
            .iter()
            .map(|c| {
                cred_request_hint(
                    provider,
                    host_key,
                    &self.key,
                    now,
                    &c.device_id,
                    &c.enc_key,
                    &self.request,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.hinted.extend(new.into_iter().map(|c| c.device_id));
        Ok(hints)
    }

    /// The resolved hint, the first time (`None` once it was closed).
    pub fn close(
        &mut self,
        provider: &dyn KeyProvider,
        host_key: &KeyId,
        reason: CredRequestReason,
        resolved_at: u64,
    ) -> Result<Option<SignedObject>> {
        if self.closed {
            return Ok(None);
        }
        let object =
            cred_request_resolved_hint(provider, host_key, &self.key, reason, resolved_at)?;
        self.closed = true;
        Ok(Some(object))
    }

    /// The custodians it signed a hint for, by device id.
    pub fn hinted(&self) -> impl Iterator<Item = &String> {
        self.hinted.iter()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

#[derive(Debug, Clone)]
struct Pending {
    object: SignedObject,
    next_at: u64,
    live_until: u64,
    /// Queue order: a resend lists its hints as first sent.
    order: u64,
}

/// The host's reliable delivery to the relay (§R9.9): every hint and seen
/// is kept and resent (the same bytes) every 10 s and at each reconnect
/// until the relay acknowledges its identity, the approval's resolved hint
/// is acknowledged, or `expires_at + 300 s` passes. In memory only: a broker
/// restart ends the approvals and their resends. Hints due together travel
/// in one `push_hint` message; each seen in its own `push_seen`.
#[derive(Debug, Clone, Default)]
pub struct Outbox {
    pending: BTreeMap<Identity, Pending>,
    order: u64,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues hints and returns the `push_hint` message to send now (all of
    /// them in one message).
    pub fn send_hints(&mut self, hints: &[Hint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `outcome_unknown` hints, resent like any hint until their
    /// identity is acknowledged or `expires_at + 300 s` passes (no resolved
    /// hint follows an alert); returns the `push_hint` message to send now.
    pub fn send_alert_hints(&mut self, hints: &[AlertHint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `unlock_requested` hints, open or resolved, resent like any
    /// hint until their identity is acknowledged, their unlock's resolved
    /// hint is, or `expires_at + 300 s` passes; returns the `push_hint`
    /// message to send now.
    pub fn send_unlock_hints(&mut self, hints: &[UnlockHint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `task_status` hints, resent like any hint until their
    /// identity is acknowledged or `expires_at + 300 s` passes (a task's
    /// later hint doesn't end an earlier one here: the caller acknowledges
    /// what it replaces, as [`Outbox::on_ack`] takes); returns the
    /// `push_hint` message to send now.
    pub fn send_task_hints(&mut self, hints: &[TaskHint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `astation_message` hints, resent like any hint until their
    /// identity is acknowledged or `expires_at + 300 s` passes; returns the
    /// `push_hint` message to send now.
    pub fn send_astation_message_hints(
        &mut self,
        hints: &[AstationMessageHint],
        now: u64,
    ) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `key_needed` hints, open or resolved, resent like any hint
    /// until their identity is acknowledged, their need's resolved hint is,
    /// or `expires_at + 300 s` passes; returns the `push_hint` message to
    /// send now.
    pub fn send_key_hints(&mut self, hints: &[KeyHint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues `cred_requested` hints, open or resolved, resent like any hint
    /// until their identity is acknowledged, their request's resolved hint
    /// is, or `expires_at + 300 s` passes; returns the `push_hint` message
    /// to send now.
    pub fn send_cred_request_hints(&mut self, hints: &[CredRequestHint], now: u64) -> Value {
        for h in hints {
            self.order += 1;
            self.pending.insert(
                h.identity(),
                Pending {
                    object: h.object.clone(),
                    next_at: now + RESEND_MS,
                    live_until: h.expires_at + CLIENT_SKEW_MS,
                    order: self.order,
                },
            );
        }
        push_hint_message(&hints.iter().map(|h| h.object.clone()).collect::<Vec<_>>())
    }

    /// Queues a seen; returns the `push_seen` message to send now.
    pub fn send_seen(&mut self, seen: &Seen, expires_at: u64, now: u64) -> Value {
        self.order += 1;
        self.pending.insert(
            seen.identity(),
            Pending {
                object: seen.object.clone(),
                next_at: now + RESEND_MS,
                live_until: expires_at + CLIENT_SKEW_MS,
                order: self.order,
            },
        );
        push_seen_message(&seen.object)
    }

    /// A `push_ack`: each named identity is done; an acknowledged resolved
    /// hint ends everything of its approval, unlock, need or request.
    pub fn on_ack(&mut self, acks: &[Identity]) {
        for ack in acks {
            self.pending.remove(ack);
            match ack {
                Identity::Resolved { key } => {
                    self.pending.retain(|id, _| id.key() != Some(key));
                }
                Identity::UnlockResolved { key } => {
                    self.pending.retain(|id, _| id.unlock_key() != Some(key));
                }
                Identity::KeyResolved { key } => {
                    self.pending.retain(|id, _| id.key_need() != Some(key));
                }
                Identity::CredRequestResolved { key } => {
                    self.pending
                        .retain(|id, _| id.cred_request_key() != Some(key));
                }
                _ => {}
            }
        }
    }

    fn messages(&mut self, now: u64, all: bool) -> Vec<Value> {
        self.pending.retain(|_, p| now < p.live_until);
        let mut due: Vec<(&Identity, &mut Pending)> = self
            .pending
            .iter_mut()
            .filter(|(_, p)| all || now >= p.next_at)
            .collect();
        due.sort_by_key(|(_, p)| p.order);
        let mut hints = Vec::new();
        let mut out = Vec::new();
        for (id, p) in due {
            p.next_at = now + RESEND_MS;
            match id {
                Identity::Seen { .. } => out.push(push_seen_message(&p.object)),
                _ => hints.push(p.object.clone()),
            }
        }
        if !hints.is_empty() {
            out.insert(0, push_hint_message(&hints));
        }
        out
    }

    /// The messages due for a resend at `now` (every 10 s).
    pub fn tick(&mut self, now: u64) -> Vec<Value> {
        self.messages(now, false)
    }

    /// The link reconnected: everything unacknowledged, now.
    pub fn reconnect(&mut self, now: u64) -> Vec<Value> {
        self.messages(now, true)
    }

    /// The earliest resend time.
    pub fn next_at(&self) -> Option<u64> {
        self.pending.values().map(|p| p.next_at).min()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }
}
