//! The receiver's checks 1 to 6 of an envelope (delegated host-work design
//! II.4.2) and the sending host's check of a result (II.4.4).
//!
//! [`open_envelope`] judges an `atem-envelope` that arrived in this host's
//! mailbox, from this host's own device list and clock, in the design's
//! order:
//!
//! 1. **Strict parse and pin.** The body's exact fields ([`MailBody`]), the
//!    `type`, and `account_id` and `genesis_hash` equal this list's.
//! 2. **The recipient.** It is this host, at its current trust generation
//!    (both final), and `enc_kid` names one of the keys the caller passes in
//!    [`Recipient::keys`] (its current key; its previous one only while the 24 h
//!    window and a rotation's `retire_previous` allow it, which is the
//!    caller's to say). The key part waits when `signed_at_head` is beyond
//!    this head (below) and the kid is one this host made
//!    ([`Recipient::generated`]): its own new `host_enc_key` may be there.
//! 3. **The sender.** A current host, at exactly its newest `add_host`
//!    generation; one that may message this host at this list's head
//!    (designs/projects.md §6: a live project with `messaging` holds both);
//!    and this list's entry at `signed_at_head.seq` has
//!    `signed_at_head.hash`. A sender signs at a head that includes its own
//!    `add_host`, so the claimed generation's `add_host` is also at or before
//!    `signed_at_head.seq`. What this list's head settles is refused: a
//!    sender it doesn't know, has removed or shares no such project with, a
//!    generation below the sender's newest or one this list doesn't hold at
//!    that head (`generation_ahead`), a `signed_at_head` with another hash.
//! 4. **The signature**, with the key of the sender's newest `add_host`
//!    ([`VerifiedMail::verify`]: the only way to a [`VerifiedMail`], which is
//!    all `unseal_*` take), and `sealed_hash` naming `enc` and `ct`: the
//!    signature never covered a sealed part its `sealed_hash` doesn't name, so
//!    such a copy isn't the sender's (`sealed_hash_mismatch`, unauthenticated).
//! 5. **The times.** `expires_at` after `created_at`, at most 24 h later, not
//!    passed; `created_at` at most 60 s ahead of the caller's clock.
//! 6. **The open and the plaintext's strict parse**, and (for a
//!    request) the Message's id, times and sender equal to the body's and a
//!    Message a host sender may send ([`Message::valid_from_host`]).
//!
//! **Pending.** A `signed_at_head.seq` beyond this host's head can't be
//! judged yet, whatever the sender's standing in this list: entries this host
//! hasn't seen may add the sender (unknown here), re-add it at a newer
//! generation (removed), put it in a project with this host or bring its
//! newer generation,
//! and no sender can know the hash of an entry that doesn't exist; and they
//! may hold this host's own new `host_enc_key`, so a key it made but doesn't
//! list waits too (it opens once the caller lists the key). Two claims
//! are settled at any head: a generation below the sender's newest
//! (`stale_sender_generation`), and an envelope from a removed host at the
//! generation it last held (`removed_sender`, after the body's times): that
//! generation never returns. Step 5 runs first, on the body's times; an
//! object that fails it is [`EnvelopeVerdict::Refused`]. Then, when this list
//! already holds the claimed `(host_id, host_trust_gen)`'s `add_host` (a
//! current host at its newest generation, or a removed host's result), the
//! copy is verified before waiting, signed and intact, since that pair has
//! exactly one key forever: a bad signature is `bad_signature` and a sealed
//! part its `sealed_hash` doesn't name `sealed_hash_mismatch`, so neither
//! junk nor a variant of the sender's own object can fill a known sender's
//! waiting slots. Otherwise the signature can't be checked yet. Last, a kid
//! in neither [`Recipient::keys`] nor [`Recipient::generated`] is refused
//! `enc_key_not_accepted`: every `host_enc_key` entry for this host carries
//! this host's own `enc_sig`, so no entry it lacks can make that key one it
//! accepts. An object that passes is [`EnvelopeVerdict::Pending`], to be
//! judged again after each device-list advance. When the head is **not**
//! beyond this list's, that head settles the standing and the generation: an unknown sender at or
//! below it is `unknown_sender`, a removed one `removed_sender`, one that
//! may not message this host `no_messaging_project`, and a claimed
//! generation the list doesn't hold, or
//! whose `add_host` comes after `signed_at_head.seq`, is `generation_ahead`:
//! at a head this list holds it knows the list the sender signed at
//! (generations rise with `seq`), and no later entry changes those
//! refusals. The host marks every refused object done and never judges it
//! again (host-work-v1 §11.5); this module only judges.
//!
//! **Refused or refused-authenticated.** Until step 4 passes (the signature,
//! and the sealed part it names), nothing says the sender sent this copy, so
//! a failure is [`EnvelopeVerdict::Refused`] (kept as evidence under its
//! hash; nothing is told to anyone, and it claims no id). After it, the copy
//! is the sender's, intact, and a failure of step 5 or 6 is
//! [`EnvelopeVerdict::RefusedAuthenticated`]: the host answers it with a
//! status naming the object's id and `refused: "invalid_request"` (II.4.4).
//! Only a verified, intact copy claims its id: the claim is
//! `(sender.host_id, id)`, the authenticated sender's (host-work-v1 §11.5).
//! The verdict names the sender as `(host_id, host_trust_gen)`, whose
//! generation says which `add_host` key verified the copy.
//!
//! [`accept_result`] is the sending host's side of II.4.4: the same checks 1
//! to 6 for an `atem-result` (`atem-result-v1`, `atem-result-seal-v1`), with
//! these differences: the sender must be the recipient host of the outbox row
//! ([`ExpectedResult`]); check 3's messaging and `current` parts don't
//! refuse a result: a result of a host this host may not message, or one
//! this list has removed, is verified (with the key that host last held, a
//! removed host's
//! from [`Membership::removed_host`]) and returned as
//! [`ResultVerdict::NotDelivered`], to be kept as data (II.4.4); step 6's
//! plaintext must be consistent (a reply's `result_id` its task's, else
//! `result_id_mismatch`) and answer the row. A result that doesn't verify is
//! refused.
//! The delivery rule itself (the return grant, route and project) stays in
//! the host.
//!
//! This module only judges. It never marks anything done, stores, counts
//! pending objects or delivers a result.
use crate::domain::SignLabel;
use crate::encoding::{Hash32, hex_decode_array};
use crate::error::Error;
use crate::host_mail::{
    EnvelopePlain, HostRef, MailBody, MailKind, ResultPlain, VerifiedMail, unseal_envelope,
    unseal_result,
};
use crate::host_principal::host_principal;
use crate::keys::{PublicKey, enc_kid_bytes};
use crate::membership::{Action, Membership};
use crate::provider::{KeyId, KeyProvider};
use crate::session::host_work::{MAX_LIFETIME_MS, result_id};
use crate::signed::SignedObject;

/// `created_at` may be at most this far ahead of the host's clock at first
/// acceptance (host-work-v1 §5).
pub const MAX_CREATED_AHEAD_MS: u64 = 60_000;

/// The reasons a verdict names: short, snake_case and stable, except
/// [`NOT_DELIVERED_NO_MESSAGING_PROJECT`] and
/// [`NOT_DELIVERED_SENDER_REMOVED`], which are the return grant's details,
/// quoted. The design names no other; the
/// host reports an authenticated refusal to its sender as `invalid_request`
/// whatever the reason.
pub mod reason {
    /// Check 1: not an envelope or a result, or a body that isn't exactly one.
    pub const MALFORMED: &str = "malformed";
    /// Each object is read by its own reader only: an envelope given to
    /// [`accept_result`](super::accept_result), a result to
    /// [`open_envelope`](super::open_envelope), a native member's
    /// `atem-native-envelope` to either, or a host's `atem-envelope` or
    /// `atem-result` to
    /// [`open_native_envelope`](crate::host_mail::native::open_native_envelope).
    pub const WRONG_KIND: &str = "wrong_kind";
    /// Check 1: `account_id` or `genesis_hash` isn't this list's.
    pub const PIN_MISMATCH: &str = "pin_mismatch";
    /// Check 2: the recipient is another host.
    pub const NOT_FOR_THIS_HOST: &str = "not_for_this_host";
    /// Check 2: the recipient's trust generation isn't this host's current one.
    pub const RECIPIENT_GENERATION: &str = "recipient_generation_not_current";
    /// Check 2: `enc_kid` names none of the keys the caller accepts (a retired
    /// previous key, an older one, or none of this host's), and
    /// `signed_at_head` isn't beyond this head, or the kid is none this host
    /// made (else the object waits: this host's own new key may be in the
    /// entries it lacks).
    pub const ENC_KEY_NOT_ACCEPTED: &str = "enc_key_not_accepted";
    /// Check 3: no `add_host` here names the sender, and `signed_at_head` is
    /// not beyond this head (which would make the object wait).
    pub const UNKNOWN_SENDER: &str = "unknown_sender";
    /// Check 3: the sender was removed. An envelope at the generation it last
    /// held, at any head (after the body's times when the head is beyond this
    /// one: that generation never returns); an envelope or a result claiming
    /// a generation the removed host never had, when `signed_at_head` is not
    /// beyond this head. A removed host's result is otherwise kept as data.
    pub const REMOVED_SENDER: &str = "removed_sender";
    /// Check 3: `sender.host_trust_gen` is below the sender's newest `add_host`.
    pub const STALE_SENDER_GENERATION: &str = "stale_sender_generation";
    /// Check 3: the sender claims a generation this list's entries up to
    /// `signed_at_head.seq` don't hold: above its newest `add_host`, or an
    /// `add_host` that comes after `signed_at_head.seq` (a sender signs at a
    /// head that includes its own `add_host`).
    pub const GENERATION_AHEAD: &str = "generation_ahead";
    /// Check 3: no live project with `messaging` holds the sender and this
    /// host at this list's head (designs/projects.md §6), and
    /// `signed_at_head` is not beyond this head. Only an envelope: such a
    /// host's result is kept as data.
    pub const NO_MESSAGING_PROJECT: &str = "no_messaging_project";
    /// Check 3: this list's entry at `signed_at_head.seq` has another hash.
    pub const SIGNED_AT_HEAD_WRONG_HASH: &str = "signed_at_head_wrong_hash";
    /// A result's sender isn't the host (at the generation) the outbox row
    /// went to.
    pub const NOT_THE_RECIPIENT: &str = "not_the_recipient";
    /// Check 4: the signature isn't the sender's newest `add_host` key's.
    pub const BAD_SIGNATURE: &str = "bad_signature";
    /// Check 5: `expires_at` isn't after `created_at`.
    pub const BAD_TIMES: &str = "bad_times";
    /// Check 5: more than 24 h between `created_at` and `expires_at`.
    pub const LIFETIME_TOO_LONG: &str = "lifetime_too_long";
    /// Check 5: `expires_at` has passed.
    pub const EXPIRED: &str = "expired";
    /// Check 5: `created_at` is more than 60 s ahead of the clock.
    pub const CREATED_TOO_FAR_AHEAD: &str = "created_too_far_ahead";
    /// Check 4: `sealed_hash` doesn't name `enc` and `ct`. The signature never
    /// covered them, so the copy isn't the sender's: refused unauthenticated.
    pub const SEALED_HASH_MISMATCH: &str = "sealed_hash_mismatch";
    /// Check 6: the sealed part doesn't open (another `info`, another key,
    /// tampering).
    pub const OPEN_FAILED: &str = "open_failed";
    /// Check 6: a `null` in the plaintext (R9.1).
    pub const PLAINTEXT_NULL: &str = "plaintext_null";
    /// Check 6: the plaintext is over its bound.
    pub const PLAINTEXT_TOO_LARGE: &str = "plaintext_too_large";
    /// Check 6: the plaintext isn't one of the exact, canonical shapes.
    pub const PLAINTEXT_MALFORMED: &str = "plaintext_malformed";
    /// Check 6: a request's Message id, times or sender differ from the body's.
    pub const PLAINTEXT_MISMATCH: &str = "plaintext_mismatch";
    /// Check 6: a host sender's Message carries a mark or a task with
    /// attachments (none in this version).
    pub const ATTACHMENTS_NOT_ALLOWED: &str = "attachments_not_allowed";
    /// Check 6: any other way the Message isn't one a host sender may send.
    pub const INVALID_MESSAGE: &str = "invalid_message";
    /// A result's plaintext doesn't answer the outbox row.
    pub const DOES_NOT_ANSWER_OUTBOX_ROW: &str = "does_not_answer_outbox_row";
    /// A result's reply whose `result_id` isn't its task's
    /// ([`crate::session::host_work::result_id`]; host-work-v1 §11.5,
    /// "`result_id`"): refused authenticated, nothing reported back.
    pub const RESULT_ID_MISMATCH: &str = "result_id_mismatch";
    /// A verified result of a current host this host may not message (no
    /// live project with `messaging` holds both): kept as data (the return
    /// grant's detail).
    pub const NOT_DELIVERED_NO_MESSAGING_PROJECT: &str =
        "result not delivered: no project with messaging holds both hosts";
    /// A verified result of a host this list has removed: kept as data
    /// (the return grant's detail).
    pub const NOT_DELIVERED_SENDER_REMOVED: &str = "result not delivered: sender removed";

    /// Every reason above, once (the shared vectors have a check for each).
    pub const ALL: [&str; 30] = [
        MALFORMED,
        WRONG_KIND,
        PIN_MISMATCH,
        NOT_FOR_THIS_HOST,
        RECIPIENT_GENERATION,
        ENC_KEY_NOT_ACCEPTED,
        UNKNOWN_SENDER,
        REMOVED_SENDER,
        STALE_SENDER_GENERATION,
        GENERATION_AHEAD,
        NO_MESSAGING_PROJECT,
        SIGNED_AT_HEAD_WRONG_HASH,
        NOT_THE_RECIPIENT,
        BAD_SIGNATURE,
        BAD_TIMES,
        LIFETIME_TOO_LONG,
        EXPIRED,
        CREATED_TOO_FAR_AHEAD,
        SEALED_HASH_MISMATCH,
        OPEN_FAILED,
        PLAINTEXT_NULL,
        PLAINTEXT_TOO_LARGE,
        PLAINTEXT_MALFORMED,
        PLAINTEXT_MISMATCH,
        ATTACHMENTS_NOT_ALLOWED,
        INVALID_MESSAGE,
        DOES_NOT_ANSWER_OUTBOX_ROW,
        RESULT_ID_MISMATCH,
        NOT_DELIVERED_NO_MESSAGING_PROJECT,
        NOT_DELIVERED_SENDER_REMOVED,
    ];
}

use reason::*;

/// This host as the recipient of mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// This host's `host_id`.
    pub host_id: String,
    /// This host's current trust generation: its own, from its pairing
    /// (`pairing/trust_gen`), never one read from its device list, which may
    /// lag behind its own new `add_host` (after `atem pair verify`): every
    /// mail sent to its new generation would be refused
    /// `recipient_generation_not_current` for good.
    pub host_trust_gen: u64,
    /// The keys that may open mail now, each with its `enc_kid`: the current
    /// `enc_key`, and the previous one only while its 24 h window (counted on
    /// this host's clock from when it applied the rotation) is open and the
    /// rotation didn't `retire_previous`. A kid not listed is refused at a
    /// head this host's list holds; beyond it, it waits only when it is in
    /// [`generated`](Self::generated).
    ///
    /// Committed-list authority (agreed with Astation on 2026-11-23, #120
    /// comment 7089435308, replacing the earlier advice to list them too):
    /// the caller lists only keys its committed device list holds, never a
    /// key it generated whose `host_enc_key` entry hasn't applied here (a
    /// rotation's pending key): mail sealed to one waits, beyond this head,
    /// for the list, as [`generated`](Self::generated) says, and opens once
    /// the host has applied the entry and listed the key.
    pub keys: Vec<(KeyId, [u8; 8])>,
    /// Every `enc_kid` this host made at its current trust generation, from
    /// its own record, never from its device list; a kid in
    /// [`keys`](Self::keys) counts as made, listed here or not. Every
    /// `host_enc_key` entry for this host
    /// carries this host's own `enc_sig`, so no other kid can ever be one it
    /// accepts: mail sealed to one is refused `enc_key_not_accepted` even when
    /// signed beyond this head, with no wait. A kid here but not in
    /// [`keys`](Self::keys) waits beyond this head (its `host_enc_key` may be
    /// among the entries this host lacks) and is refused at a head it holds.
    ///
    /// So the host writes each kid to that record durably before it hands the
    /// key out, and keeps it for the generation; a lost record is rebuilt from
    /// the private keys it still holds for that generation (design II.4.1). A
    /// kid the record lacks has its mail refused for good.
    pub generated: Vec<[u8; 8]>,
}

/// What the receiver decides about an envelope.
// An opened request carries a whole Message and the others a few words: a
// verdict lives only until the host has acted on it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeVerdict {
    /// Checks 1 to 6 passed. `sender` is the sender's principal,
    /// `host:<host_id>` ([`host_principal`]). Step 7, the host-work checks of
    /// a message (route, project, ops, target), is the host's.
    Open {
        plain: EnvelopePlain,
        sender: String,
    },
    /// The head the sender signed at is beyond this host's list (and with it,
    /// maybe, the sender's newer generation or the key the object is sealed
    /// to, one this host made), and the body's times passed (and, for a
    /// `(host_id, host_trust_gen)` this list holds, the signature and the
    /// sealed part it names): kept, judged again after each device-list
    /// advance and each change of the keys the caller accepts.
    /// `host_id` and `host_trust_gen` are the *claimed* ones (the pending
    /// bound is per claimed pair).
    Pending {
        host_id: String,
        host_trust_gen: u64,
    },
    /// Refused before the copy was shown to be the sender's (its signature,
    /// and the sealed part it names). Nothing is reported to anyone, and it
    /// claims no id: the host keeps it under `evidence`, [`evidence_hash`] of
    /// the received object.
    Refused {
        reason: &'static str,
        evidence: Hash32,
    },
    /// Refused after the signature verified and the sealed part matched: the
    /// copy is the sender's, so the host reports it (a status naming
    /// `object_id`, II.4.4), and it claims `(sender.host_id, object_id)`
    /// (host-work-v1 §11.5). `sender.host_trust_gen` says which `add_host`
    /// key verified the copy; it is no part of the claim.
    RefusedAuthenticated {
        object_id: String,
        reason: &'static str,
        sender: HostRef,
    },
    /// A local failure, not the sender's, so retryable: the key provider
    /// failed (the key is missing, or isn't the one its kid names, or the
    /// provider's own key is bad).
    /// Nothing is decided; the host doesn't mark the object done and judges it
    /// again later.
    Unavailable { error: Error },
}

/// What a sending host's outbox row expects back (II.4.4): the row for one
/// message to one target host. The delivery rule (the return grant and the
/// route checks) stays in the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedResult {
    /// The host, at the trust generation, the row's envelopes were addressed
    /// to: the only sender whose results it takes.
    pub recipient: HostRef,
    /// The row's request: the Message's `message_id`, which is also its
    /// envelope's `id`. A status names it as `message_id`.
    pub message_id: String,
    /// The `id` of each cancel or complete envelope the row has sent (a
    /// refusal of one names it as `object_id`; a refusal of the request names
    /// `message_id`).
    pub cancel_complete_ids: Vec<String>,
    /// The tasks of this host's recorded resolution for the row: what a
    /// result's `task_id` must be one of.
    pub task_ids: Vec<String>,
}

/// What the sending host decides about a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultVerdict {
    /// Checks 1 to 6 passed, the plaintext answers the row, and the sender is
    /// a current host this host may message. `sender` is `host:<host_id>`.
    /// Whether it is delivered into a session is the host's delivery rule
    /// (the return grant, the route).
    Accepted { plain: ResultPlain, sender: String },
    /// The result verified (with the key its sender last held) and answers the
    /// row, but its sender is a host this host may not message or one this
    /// list has removed: it is **not delivered**, only kept as data (stored
    /// with the outbox row, shown by `atem message status`, never prompted).
    /// `reason` is the return grant's detail:
    /// [`reason::NOT_DELIVERED_SENDER_REMOVED`] for a removed host, else
    /// [`reason::NOT_DELIVERED_NO_MESSAGING_PROJECT`].
    NotDelivered {
        plain: ResultPlain,
        sender: String,
        reason: &'static str,
    },
    /// As [`EnvelopeVerdict::Pending`].
    Pending {
        host_id: String,
        host_trust_gen: u64,
    },
    /// As [`EnvelopeVerdict::Refused`].
    Refused {
        reason: &'static str,
        evidence: Hash32,
    },
    /// As [`EnvelopeVerdict::RefusedAuthenticated`], though nothing is
    /// reported back to the host that ran the work (II.4.4): it tells the
    /// host a verified host sent a result that can't be used.
    RefusedAuthenticated {
        object_id: String,
        reason: &'static str,
        sender: HostRef,
    },
    /// As [`EnvelopeVerdict::Unavailable`]: a local failure, retryable.
    Unavailable { error: Error },
}

/// The hash a refusal keeps as evidence: `SHA-256(enc([jcs(body), sig, enc,
/// ct]))` of the received object (`enc` and `ct` as their raw bytes, empty
/// for an object with no sealed part). Every part is length-framed, so two
/// different objects never share it, and any changed byte of the body, the
/// signature or the sealed part changes it. Also what a host keeps for an
/// id seen again with other bytes, and the object's identity in its
/// mailbox: [`super::object_hash`] is this hash under the mailbox's name.
pub fn evidence_hash(obj: &SignedObject) -> Hash32 {
    let empty: &[u8] = &[];
    let (enc, ct) = obj
        .sealed()
        .map_or((empty, empty), |s| (s.enc.as_slice(), s.ct.as_slice()));
    Hash32::of_enc(&[obj.jcs().as_bytes(), obj.sig(), enc, ct])
}

/// Checks 1 to 6 of II.4.2 for the mailbox's envelope `obj`, from this
/// host's device list `list`, its identity and keys `me`, the provider
/// holding those keys and its clock `now_ms` (I.6.5's). See the module
/// documentation for the order and the verdicts.
pub fn open_envelope(
    obj: &SignedObject,
    list: &Membership,
    me: &Recipient,
    provider: &dyn KeyProvider,
    now_ms: u64,
) -> EnvelopeVerdict {
    let (mail, key) = match admit(MailKind::Envelope, obj, list, me, None, now_ms) {
        Admission::Verified { mail, key, .. } => (mail, key),
        Admission::Pending {
            host_id,
            host_trust_gen,
        } => {
            return EnvelopeVerdict::Pending {
                host_id,
                host_trust_gen,
            };
        }
        Admission::Refused { reason, evidence } => {
            return EnvelopeVerdict::Refused { reason, evidence };
        }
        Admission::RefusedAuthenticated {
            object_id,
            reason,
            sender,
        } => {
            return EnvelopeVerdict::RefusedAuthenticated {
                object_id,
                reason,
                sender,
            };
        }
    };
    let body = mail.body();
    let refuse = |reason| EnvelopeVerdict::RefusedAuthenticated {
        object_id: body.id.clone(),
        reason,
        sender: body.sender.clone(),
    };
    // 6. The open and the plaintext's strict parse (step 4 checked the sealed
    // part is the one `sealed_hash` names).
    let plain = match open_with(&mail, &key, provider, unseal_envelope) {
        Ok(plain) => plain,
        Err(Failed::Refused(reason)) => return refuse(reason),
        Err(Failed::Unavailable(error)) => return EnvelopeVerdict::Unavailable { error },
    };
    // 6. ... and what the plaintext repeats equals the body's.
    if let EnvelopePlain::Request { message } = &plain {
        let sender = host_principal(&body.sender.host_id);
        if message.message_id != body.id
            || message.created_at != body.created_at
            || message.expires_at != body.expires_at
            || message.sender != sender
        {
            return refuse(PLAINTEXT_MISMATCH);
        }
        // No attachments in this version (owner decision 2026-11-07,
        // choice 16): a mark, or a task that carries one.
        if message.mark.is_some()
            || message
                .recipients
                .iter()
                .filter_map(|r| message.task(r))
                .any(|task| !task.attachments.is_empty())
        {
            return refuse(ATTACHMENTS_NOT_ALLOWED);
        }
        if !message.valid_from_host(&body.sender.host_id) {
            return refuse(INVALID_MESSAGE);
        }
    }
    EnvelopeVerdict::Open {
        plain,
        sender: host_principal(&body.sender.host_id),
    }
}

/// The sending host's check of an `atem-result` (II.4.4): checks 1 to 6 as
/// for an envelope (with a result's labels, a result's sender and
/// messaging rule, see the module documentation), then that a result's
/// reply carries its task's `result_id` (`result_id_mismatch` otherwise,
/// host-work-v1 §11.5) and that the plaintext answers `outbox`: a status
/// names its `message_id`, a refusal names the
/// request's or one of its cancel or complete envelopes' ids, a result names
/// a task of the recorded resolution. A verified result of a removed host,
/// or of one this host may not message, is [`ResultVerdict::NotDelivered`]
/// (kept as data), one that doesn't verify is refused. The delivery rule
/// (return grant, route) stays in the host.
pub fn accept_result(
    obj: &SignedObject,
    list: &Membership,
    me: &Recipient,
    outbox: &ExpectedResult,
    provider: &dyn KeyProvider,
    now_ms: u64,
) -> ResultVerdict {
    accept_result_among(
        obj,
        list,
        me,
        std::slice::from_ref(outbox),
        provider,
        now_ms,
    )
    .verdict
}

/// What [`accept_result_among`] decided about a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmongVerdict {
    /// The verdict [`accept_result`] gives against the row it answers.
    pub verdict: ResultVerdict,
    /// The row it answers, by index.
    pub row: Option<usize>,
    /// A result (`kind: "result"`) whose task no row's resolution holds
    /// (`does_not_answer_outbox_row`): the task it names. A host whose
    /// statuses and results arrive in any order may wait for the status
    /// naming it; never set for a status or a refusal.
    pub unanswered_task: Option<String>,
}

/// [`accept_result`] against every outbox row a sending host has to one
/// host at one generation (`rows`, its envelopes' `recipient`, the first
/// row's: a row to another host is never answered): checks 1 to 6 once,
/// then the first row the plaintext answers, its index beside the verdict
/// (none when no row answers: `does_not_answer_outbox_row`, with the task
/// a result named). A host can't tell which of its rows a result answers
/// before it is opened, and it opens it only here. With no row, the copy
/// is still verified and opened as its claimed sender's, and answers
/// none.
pub fn accept_result_among(
    obj: &SignedObject,
    list: &Membership,
    me: &Recipient,
    rows: &[ExpectedResult],
    provider: &dyn KeyProvider,
    now_ms: u64,
) -> AmongVerdict {
    let decided = |verdict, row, unanswered_task| AmongVerdict {
        verdict,
        row,
        unanswered_task,
    };
    let first = rows.first();
    let (mail, key, standing) = match admit(MailKind::Result, obj, list, me, first, now_ms) {
        Admission::Verified {
            mail,
            key,
            standing,
        } => (mail, key, standing),
        Admission::Pending {
            host_id,
            host_trust_gen,
        } => {
            let pending = ResultVerdict::Pending {
                host_id,
                host_trust_gen,
            };
            return decided(pending, None, None);
        }
        Admission::Refused { reason, evidence } => {
            return decided(ResultVerdict::Refused { reason, evidence }, None, None);
        }
        Admission::RefusedAuthenticated {
            object_id,
            reason,
            sender,
        } => {
            let refused = ResultVerdict::RefusedAuthenticated {
                object_id,
                reason,
                sender,
            };
            return decided(refused, None, None);
        }
    };
    let body = mail.body();
    let refuse = |reason| {
        let refused = ResultVerdict::RefusedAuthenticated {
            object_id: body.id.clone(),
            reason,
            sender: body.sender.clone(),
        };
        decided(refused, None, None)
    };
    let plain = match open_with(&mail, &key, provider, unseal_result) {
        Ok(plain) => plain,
        Err(Failed::Refused(reason)) => return refuse(reason),
        Err(Failed::Unavailable(error)) => {
            return decided(ResultVerdict::Unavailable { error }, None, None);
        }
    };
    // A reply names its task: its `result_id` is the task's (host-work-v1
    // §11.5, "`result_id`"), checked with the plaintext, before the row.
    if let ResultPlain::Result { task_id, reply } = &plain
        && reply.result_id != result_id(task_id)
    {
        return refuse(RESULT_ID_MISMATCH);
    }
    let answers = |row: &ExpectedResult| match &plain {
        ResultPlain::Status { message_id, .. } => *message_id == row.message_id,
        ResultPlain::Refusal { object_id, .. } => {
            *object_id == row.message_id || row.cancel_complete_ids.contains(object_id)
        }
        ResultPlain::Result { task_id, .. } => row.task_ids.contains(task_id),
    };
    let Some(answered) = rows
        .iter()
        .position(|row| Some(&row.recipient) == first.map(|f| &f.recipient) && answers(row))
    else {
        let task = match &plain {
            ResultPlain::Result { task_id, .. } => Some(task_id.clone()),
            _ => None,
        };
        return AmongVerdict {
            unanswered_task: task,
            ..refuse(DOES_NOT_ANSWER_OUTBOX_ROW)
        };
    };
    let sender = host_principal(&body.sender.host_id);
    // A result of a removed host, or of one this host may not message,
    // verified, but isn't delivered; it is kept as data.
    let verdict = match standing {
        Standing::Current => ResultVerdict::Accepted { plain, sender },
        Standing::NoMessagingProject => ResultVerdict::NotDelivered {
            plain,
            sender,
            reason: NOT_DELIVERED_NO_MESSAGING_PROJECT,
        },
        Standing::Removed => ResultVerdict::NotDelivered {
            plain,
            sender,
            reason: NOT_DELIVERED_SENDER_REMOVED,
        },
    };
    decided(verdict, Some(answered), None)
}

/// What checks 1 to 5 settle.
// Short-lived, like the verdicts it becomes.
#[allow(clippy::large_enum_variant)]
enum Admission {
    /// The signature verified and the times passed. `key` is the recipient's
    /// key the object is sealed to, with its kid; `standing` is the sender's.
    Verified {
        mail: VerifiedMail,
        key: (KeyId, [u8; 8]),
        standing: Standing,
    },
    Pending {
        host_id: String,
        host_trust_gen: u64,
    },
    Refused {
        reason: &'static str,
        evidence: Hash32,
    },
    /// `sender` is the body's, whose key verified the copy.
    RefusedAuthenticated {
        object_id: String,
        reason: &'static str,
        sender: HostRef,
    },
}

/// A verified sender's standing in this list. Only a result can have another
/// than `Current`: an envelope of a removed host, or of one that may not
/// message this host, is refused.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// A current host that may message this host.
    Current,
    /// A current host no live project with `messaging` holds with this host.
    NoMessagingProject,
    /// Removed.
    Removed,
}

/// Step 5 on a body's times, with the clock `now_ms`.
pub(super) fn check_times(
    created_at: u64,
    expires_at: u64,
    now_ms: u64,
) -> Result<(), &'static str> {
    if expires_at <= created_at {
        Err(BAD_TIMES)
    } else if expires_at - created_at > MAX_LIFETIME_MS {
        Err(LIFETIME_TOO_LONG)
    } else if now_ms >= expires_at {
        Err(EXPIRED)
    } else if created_at > now_ms.saturating_add(MAX_CREATED_AHEAD_MS) {
        Err(CREATED_TOO_FAR_AHEAD)
    } else {
        Ok(())
    }
}

/// The `seq` of the `add_host` entry of `host_id` at exactly `host_trust_gen`
/// (a reverse scan: the newest is usually late in the log).
fn add_host_seq(list: &Membership, host_id: &str, host_trust_gen: u64) -> Option<u64> {
    list.entries()
        .iter()
        .rev()
        .find(|entry| {
            matches!(&entry.action, Action::AddHost { host }
                if host.host_id == host_id && host.host_trust_gen == host_trust_gen)
        })
        .map(|entry| entry.seq)
}

/// Checks 1 to 5 of a mailbox object of `kind` (`expected` is a result's
/// outbox row, `None` for an envelope).
fn admit(
    kind: MailKind,
    obj: &SignedObject,
    list: &Membership,
    me: &Recipient,
    expected: Option<&ExpectedResult>,
    now_ms: u64,
) -> Admission {
    let refuse = |reason| Admission::Refused {
        reason,
        evidence: evidence_hash(obj),
    };

    // 1. Strict parse and pin. A native member's object is another kind
    // (`super::native`): never read as a host's.
    if obj.label() == SignLabel::NativeEnvelope {
        return refuse(WRONG_KIND);
    }
    let Ok((found, body)) = MailBody::from_object(obj) else {
        return refuse(MALFORMED);
    };
    if found != kind {
        return refuse(WRONG_KIND);
    }
    if body.account_id != list.account_id() || body.genesis_hash != list.genesis_hash() {
        return refuse(PIN_MISMATCH);
    }

    // 2. The recipient: this host, its current generation, an accepted key.
    let signed_at = body.signed_at_head;
    // A head beyond this list's can't be judged yet: entries this host lacks
    // may add the sender, re-add it at a newer generation, put it in a
    // project with this host or bring
    // its newer generation, or bring this host's own new `host_enc_key` (the
    // key the object is sealed to), and no sender can know the hash of an
    // entry that doesn't exist. Such an object waits (after step 5 on the
    // body's times; see `wait`). A refusal below is only for what this head
    // settles: at a head this list holds, it knows the list the sender
    // signed at.
    let head_ahead = signed_at.seq > list.head().seq;
    let KeyChoice {
        key,
        may_wait: may_wait_for_key,
    } = match recipient_key(me, &body.recipient, &body.enc_kid, head_ahead) {
        Ok(choice) => choice,
        Err(reason) => return refuse(reason),
    };

    // 3. The sender. A result is only taken from the host the row went to.
    let sender = &body.sender;
    if expected.is_some_and(|row| *sender != row.recipient) {
        return refuse(NOT_THE_RECIPIENT);
    }
    let wait = |key: Option<&PublicKey>| {
        // A `(host_id, host_trust_gen)` this list holds has exactly one key
        // forever (generations only rise), so the copy can be verified now,
        // signed and intact: neither junk nor a variant of the sender's own
        // object can fill a known sender's waiting slots.
        let verify = key.map(|key| move || verify_intact(obj, key).map(drop));
        match may_wait(
            (body.created_at, body.expires_at),
            now_ms,
            verify,
            may_wait_for_key,
        ) {
            Err(reason) => refuse(reason),
            Ok(()) => Admission::Pending {
                host_id: sender.host_id.clone(),
                host_trust_gen: sender.host_trust_gen,
            },
        }
    };
    // The sender's newest `add_host`, current or removed: a removed host's
    // key still verifies what it signed before it left (a result kept as data).
    let (known, removed) = match list.host(&sender.host_id) {
        Some(host) => (Some(host), false),
        None => (list.removed_host(&sender.host_id), true),
    };
    let Some(host) = known else {
        return if head_ahead {
            wait(None)
        } else {
            refuse(UNKNOWN_SENDER)
        };
    };
    if sender.host_trust_gen < host.host_trust_gen {
        return refuse(STALE_SENDER_GENERATION);
    }
    let generation_ahead = sender.host_trust_gen > host.host_trust_gen;
    // designs/projects.md §6, at this list's head; step 2 found the
    // recipient to be this host.
    let may_message = !removed && list.may_message(&sender.host_id, &me.host_id);
    if !head_ahead {
        // This head settles the sender's standing.
        if removed && (kind == MailKind::Envelope || generation_ahead) {
            return refuse(REMOVED_SENDER);
        }
        // Generations rise with `seq`, so a generation above the newest was
        // not in the list the sender signed at.
        if generation_ahead {
            return refuse(GENERATION_AHEAD);
        }
        // Such a host's results are kept as data, not refused.
        if !may_message && kind == MailKind::Envelope {
            return refuse(NO_MESSAGING_PROJECT);
        }
        // A sender signs at a head that includes its own `add_host`: the
        // claimed generation's must be at or before `signed_at_head.seq`.
        if add_host_seq(list, &sender.host_id, sender.host_trust_gen)
            .is_none_or(|added| added > signed_at.seq)
        {
            return refuse(GENERATION_AHEAD);
        }
        if list.entry_hash_at(signed_at.seq) != Some(signed_at.hash) {
            return refuse(SIGNED_AT_HEAD_WRONG_HASH);
        }
    }
    if head_ahead {
        // A removed host's envelope at the generation it last held is
        // settled at any head: generations strictly rise, so no entry this
        // host lacks can bring that one back (a re-add is a newer one). The
        // body's times first, as for every object beyond this head. Its
        // result waits, to be kept as data.
        if removed && kind == MailKind::Envelope && !generation_ahead {
            return match check_times(body.created_at, body.expires_at, now_ms) {
                Err(reason) => refuse(reason),
                Ok(()) => refuse(REMOVED_SENDER),
            };
        }
        // Only a generation this list holds has a known key.
        return wait((!generation_ahead).then_some(&host.host_key));
    }
    // At a head this list holds, check 2's key: deferred above only for a
    // head beyond it.
    let Some(key) = key else {
        return refuse(ENC_KEY_NOT_ACCEPTED);
    };
    let standing = if removed {
        Standing::Removed
    } else if may_message {
        Standing::Current
    } else {
        Standing::NoMessagingProject
    };

    // 4. The signature, with the key of the sender's newest `add_host`, and
    // the sealed part it names: a copy whose `enc` and `ct` the signed
    // `sealed_hash` doesn't name isn't the sender's (the signature never
    // covered them), so it is refused unauthenticated, before any verdict
    // that would claim the object's id.
    let mail = match verify_intact(obj, &host.host_key) {
        Ok(mail) => mail,
        Err(reason) => return refuse(reason),
    };

    // 5. The times; the sender is authenticated now.
    if let Err(reason) = check_times(body.created_at, body.expires_at, now_ms) {
        return Admission::RefusedAuthenticated {
            object_id: body.id,
            reason,
            sender: body.sender,
        };
    }
    Admission::Verified {
        mail,
        key: key.clone(),
        standing,
    }
}

/// Step 4: the signature with `key`, then the sealed part the signed
/// `sealed_hash` names ([`VerifiedMail::verify`] checks both); the reason a
/// copy fails, unauthenticated.
fn verify_intact(obj: &SignedObject, key: &PublicKey) -> Result<VerifiedMail, &'static str> {
    VerifiedMail::verify(obj, key).map_err(intact_reason)
}

/// Why a copy failed step 4, unauthenticated: a sealed part its signed
/// `sealed_hash` doesn't name (`OpenFailed` from the verified types) is
/// `sealed_hash_mismatch`, anything else `bad_signature`.
pub(super) fn intact_reason(error: Error) -> &'static str {
    match error {
        Error::OpenFailed => SEALED_HASH_MISMATCH,
        _ => BAD_SIGNATURE,
    }
}

/// Check 2 of every mailbox object, with this host as [`Recipient`]: the
/// recipient is this host at its current generation (both final), and
/// `enc_kid` names a key it accepts, else, beyond this head
/// (`head_ahead`), the object may wait for a key it made.
pub(super) struct KeyChoice<'a> {
    /// The key the object is sealed to, with its kid, among the keys this
    /// host accepts now.
    pub key: Option<&'a (KeyId, [u8; 8])>,
    /// Whether the object may wait for its key beyond this head: the key is
    /// accepted now, or one this host made (every `host_enc_key` entry for
    /// it carries its own `enc_sig`, so no other kid can ever become one it
    /// accepts).
    pub may_wait: bool,
}

/// Check 2 (see [`KeyChoice`]): a refusal is `not_for_this_host`,
/// `recipient_generation_not_current`, or, at a head this list holds,
/// `enc_key_not_accepted`.
pub(super) fn recipient_key<'a>(
    me: &'a Recipient,
    recipient: &HostRef,
    enc_kid: &str,
    head_ahead: bool,
) -> Result<KeyChoice<'a>, &'static str> {
    if recipient.host_id != me.host_id {
        return Err(NOT_FOR_THIS_HOST);
    }
    if recipient.host_trust_gen != me.host_trust_gen {
        return Err(RECIPIENT_GENERATION);
    }
    // The body's parse checked `enc_kid` is 16 lowercase hex characters.
    let Ok(kid) = hex_decode_array::<8>(enc_kid) else {
        return Err(MALFORMED);
    };
    let key = me.keys.iter().find(|(_, accepted)| *accepted == kid);
    if key.is_none() && !head_ahead {
        return Err(ENC_KEY_NOT_ACCEPTED);
    }
    Ok(KeyChoice {
        key,
        may_wait: key.is_some() || me.generated.contains(&kid),
    })
}

/// What decides an object signed beyond this head: the body's `times`
/// (step 5), then, when the list already holds the sender's one key,
/// `verify` (the copy signed and intact: neither junk nor a variant of the
/// sender's own object can fill a known sender's waiting slots), and only
/// then the key: an object never waits for a key this host never made
/// (`may_wait_for_key`). `Ok` is pending.
pub(super) fn may_wait(
    times: (u64, u64),
    now_ms: u64,
    verify: Option<impl FnOnce() -> Result<(), &'static str>>,
    may_wait_for_key: bool,
) -> Result<(), &'static str> {
    check_times(times.0, times.1, now_ms)?;
    if let Some(verify) = verify {
        verify()?;
    }
    if !may_wait_for_key {
        return Err(ENC_KEY_NOT_ACCEPTED);
    }
    Ok(())
}

/// Why step 6's open didn't give a plaintext.
pub(super) enum Failed {
    /// The sender's doing: the object is refused.
    Refused(&'static str),
    /// Not the sender's: the key provider failed.
    Unavailable(Error),
}

/// Step 6 for a verified, intact object (a [`VerifiedMail`] or a native
/// one; each is made only with a sealed part its `sealed_hash` names): the
/// open and the plaintext's strict parse through `unseal` (the only way to
/// open one).
pub(super) fn open_with<V, T>(
    verified: &V,
    key: &(KeyId, [u8; 8]),
    provider: &dyn KeyProvider,
    unseal: fn(&dyn KeyProvider, &KeyId, &V) -> Result<T, Error>,
) -> Result<T, Failed> {
    // The key the caller named behind its kid must be that key.
    match provider.public_key(&key.0).and_then(|k| enc_kid_bytes(&k)) {
        Ok(ours) if ours == key.1 => {}
        Ok(_) => {
            return Err(Failed::Unavailable(Error::Malformed(
                "the recipient key is not the one its kid names",
            )));
        }
        Err(error) => return Err(Failed::Unavailable(error)),
    }
    unseal(provider, &key.0, verified).map_err(|error| match error {
        // The seal doesn't open: the AEAD, or a low-order `enc`. A bad or
        // weak key is the provider's own, and decides nothing.
        Error::OpenFailed | Error::ZeroSharedSecret => Failed::Refused(OPEN_FAILED),
        Error::NullValue => Failed::Refused(PLAINTEXT_NULL),
        Error::TooLarge => Failed::Refused(PLAINTEXT_TOO_LARGE),
        Error::Strict(_)
        | Error::Canonical(_)
        | Error::Malformed(_)
        | Error::UnknownType
        | Error::ArrayNotCanonical => Failed::Refused(PLAINTEXT_MALFORMED),
        other => Failed::Unavailable(other),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::reason::*;
    use super::*;
    use crate::encoding::{Hash32, b64u};
    use crate::host_mail::test_support::{
        CREATED_AT, ID, ID2, REPLY_ID, message, reply_to, snapshot,
    };
    use crate::host_mail::{
        EnvelopePlain, HostRef, MailBody, MailFields, MailKind, ResultPlain, seal_envelope,
        seal_info, seal_result,
    };
    use crate::hpke;
    use crate::keys::{Alg, PublicKey, enc_kid_bytes};
    use crate::membership::{
        Action, Head, HostNow, HostRecord, Member, MemberKind, Membership, Project, Role, draft_on,
        host_enc_key, project_remove, project_set, sign_entry, sign_host_enc_key,
    };
    use crate::provider::{KeyId, KeyProvider};
    use crate::session::messages::{Delivery, Message, MessageKind, RecipientReceipt, ReplyTo};
    use crate::signed::{SealedPart, SignedObject};
    use crate::software::SoftwareKeys;

    const ACCOUNT: &str = "acct-receive";
    const NOW: u64 = CREATED_AT;
    /// The project every host of a new [`World`] is in, with messaging.
    const PROJECT: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";

    fn now(wall_ms: u64) -> HostNow {
        HostNow {
            wall_ms,
            mono_ms: wall_ms,
            boot_id: "b".into(),
        }
    }

    fn auth() -> KeyId {
        KeyId::new("auth")
    }

    fn host_key_id(host_id: &str, host_trust_gen: u64) -> KeyId {
        KeyId::new(format!("host:{host_id}:{host_trust_gen}"))
    }

    fn enc_key_id(host_id: &str, n: u64) -> KeyId {
        KeyId::new(format!("enc:{host_id}:{n}"))
    }

    /// A device list on one verifier with hosts `host-a`, `host-b` and
    /// `host-c`, each with an `enc_key`, in one project with messaging;
    /// `dev-mac`, a native manager, signs every entry. Every host's host
    /// keys (one per generation) are in `hosts` and every `enc_key` in
    /// `encs`.
    struct World {
        m: Membership,
        mac: SoftwareKeys,
        hosts: SoftwareKeys,
        encs: SoftwareKeys,
        /// `enc_kid` -> the key behind `encs`.
        enc_ids: BTreeMap<[u8; 8], KeyId>,
        /// Every `enc_key` a host made: `(host_id, host_trust_gen, enc_kid)`.
        made: Vec<(String, u64, [u8; 8])>,
        at: u64,
    }

    impl World {
        fn new() -> World {
            let mut mac = SoftwareKeys::new();
            let auth_key = mac.generate(auth(), Alg::Ed25519).unwrap();
            let enc_key = mac.generate(KeyId::new("enc"), Alg::X25519).unwrap();
            let recovery_key = mac.generate(KeyId::new("kit"), Alg::Ed25519).unwrap();
            let body = draft_on(
                ACCOUNT,
                &Hash32([0; 32]),
                1,
                &Hash32([0; 32]),
                "dev-mac",
                NOW,
                &Action::Genesis {
                    member: Member {
                        device_id: "dev-mac".into(),
                        auth_key,
                        kind: MemberKind::Native {
                            enc_key,
                            roles: [Role::Control, Role::Manage, Role::View]
                                .into_iter()
                                .collect(),
                        },
                    },
                    recovery_key,
                },
            );
            let genesis = sign_entry(&mac, &auth(), body).unwrap();
            let m = Membership::from_genesis(ACCOUNT, &genesis.hash(), genesis).unwrap();
            let mut w = World {
                m,
                mac,
                hosts: SoftwareKeys::new(),
                encs: SoftwareKeys::new(),
                enc_ids: BTreeMap::new(),
                made: Vec::new(),
                at: NOW,
            };
            for host in ["host-a", "host-b", "host-c"] {
                w.add_host(host, 1);
            }
            for host in ["host-a", "host-b", "host-c"] {
                w.set_enc_key(host, 1, false);
            }
            w.set_project(&["host-a", "host-b", "host-c"], true);
            w
        }

        fn apply(&mut self, action: Action) {
            self.at += 1;
            let entry = sign_entry(
                &self.mac,
                &auth(),
                self.m.draft("dev-mac", self.at, &action),
            )
            .unwrap();
            let eval = self
                .m
                .evaluate_objects(&[entry.object().clone()], &now(self.at));
            assert_eq!(eval.stop, None, "{action:?}");
            self.m = eval.next;
        }

        /// An `add_host` with a new host key for that generation.
        fn add_host(&mut self, host_id: &str, host_trust_gen: u64) {
            let host_key = self
                .hosts
                .generate(host_key_id(host_id, host_trust_gen), Alg::Ed25519)
                .unwrap();
            self.apply(Action::AddHost {
                host: HostRecord {
                    host_id: host_id.into(),
                    host_trust_gen,
                    host_key,
                    machine: None,
                },
            });
        }

        fn remove_host(&mut self, host_id: &str) {
            self.apply(Action::RemoveHost {
                host_id: host_id.into(),
            });
        }

        /// The project's next state: these hosts, messaging or not.
        fn set_project(&mut self, hosts: &[&str], messaging: bool) {
            let project = Project {
                id: PROJECT.into(),
                name: "Team".into(),
                address: "team".into(),
                hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
                messaging,
                repos_hash: None,
            };
            self.apply(project_set(project, NOW).unwrap());
        }

        fn project_hosts(&self) -> Vec<String> {
            self.m.project(PROJECT).unwrap().hosts.clone()
        }

        /// A `project_set` that leaves the host out.
        fn leave(&mut self, host_id: &str) {
            let hosts = self.project_hosts();
            let rest: Vec<&str> = hosts
                .iter()
                .map(String::as_str)
                .filter(|host| *host != host_id)
                .collect();
            self.set_project(&rest, true);
        }

        /// A `project_set` that puts the host (back) in.
        fn join(&mut self, host_id: &str) {
            let hosts = self.project_hosts();
            let mut all: Vec<&str> = hosts.iter().map(String::as_str).collect();
            all.push(host_id);
            self.set_project(&all, true);
        }

        /// A new `enc_key` for the host, vouched for by its host key of
        /// generation `host_trust_gen`; `n` names it.
        fn set_enc_key(&mut self, host_id: &str, host_trust_gen: u64, retire_previous: bool) {
            let n = self.enc_ids.keys().count() as u64 + 1;
            let id = enc_key_id(host_id, n);
            let key = self.encs.generate(id.clone(), Alg::X25519).unwrap();
            let kid = enc_kid_bytes(&key).unwrap();
            self.enc_ids.insert(kid, id);
            self.made.push((host_id.into(), host_trust_gen, kid));
            let sig = sign_host_enc_key(
                &self.hosts,
                &host_key_id(host_id, host_trust_gen),
                ACCOUNT,
                &self.m.genesis_hash(),
                host_id,
                host_trust_gen,
                key.as_32().unwrap(),
            )
            .unwrap();
            self.apply(
                host_enc_key(host_id, host_trust_gen, &key, &sig, retire_previous, NOW).unwrap(),
            );
        }

        fn head(&self) -> Head {
            self.m.head()
        }

        fn gen_of(&self, host_id: &str) -> u64 {
            self.m.host(host_id).unwrap().host_trust_gen
        }

        /// The host's current `enc_key`.
        fn enc_pub(&self, host_id: &str) -> PublicKey {
            let kid = self.m.host_enc_key(host_id).unwrap().current.kid;
            self.encs.public_key(&self.enc_ids[&kid]).unwrap()
        }

        /// What the host passes as itself: its current key, and its previous
        /// key only while the 24 h window is open and the rotation didn't
        /// retire it; and every key it made at its generation so far.
        fn recipient(&self, host_id: &str, previous_window_open: bool) -> Recipient {
            let keys = self.m.host_enc_key(host_id).unwrap();
            let mut ids = vec![keys.current.kid];
            if let Some(previous) = &keys.previous
                && previous_window_open
                && !previous.retired
            {
                ids.push(previous.key.kid);
            }
            Recipient {
                host_id: host_id.into(),
                host_trust_gen: self.gen_of(host_id),
                keys: ids
                    .into_iter()
                    .map(|kid| (self.enc_ids[&kid].clone(), kid))
                    .collect(),
                generated: self.generated(host_id),
            }
        }

        /// Every `enc_kid` the host made at its current generation.
        fn generated(&self, host_id: &str) -> Vec<[u8; 8]> {
            let generation = self.gen_of(host_id);
            self.made
                .iter()
                .filter(|(host, g, _)| host == host_id && *g == generation)
                .map(|(_, _, kid)| *kid)
                .collect()
        }

        /// A body from `sender` to `recipient`, signed at the head now.
        fn fields(&self, sender: &str, recipient: &str) -> MailFields {
            MailFields {
                account_id: ACCOUNT.into(),
                genesis_hash: self.m.genesis_hash(),
                sender: HostRef {
                    host_id: sender.into(),
                    host_trust_gen: self.gen_of(sender),
                },
                recipient: HostRef {
                    host_id: recipient.into(),
                    host_trust_gen: self.gen_of(recipient),
                },
                enc_kid: crate::keys::enc_kid(&self.enc_pub(recipient)).unwrap(),
                id: ID.into(),
                created_at: NOW - 1_000,
                expires_at: NOW + 3_600_000,
                signed_at_head: self.head(),
            }
        }

        fn sender_key(&self, f: &MailFields) -> KeyId {
            host_key_id(&f.sender.host_id, f.sender.host_trust_gen)
        }

        fn envelope(&self, f: &MailFields, plain: &EnvelopePlain) -> SignedObject {
            seal_envelope(
                &self.hosts,
                &self.sender_key(f),
                f,
                plain,
                &self.enc_pub(&f.recipient.host_id),
            )
            .unwrap()
        }

        fn request(&self, f: &MailFields) -> EnvelopePlain {
            EnvelopePlain::Request {
                message: message(f),
            }
        }

        /// `seal_*` with a plaintext of the sender's own making.
        fn forged(&self, kind: MailKind, f: &MailFields, plaintext: &[u8]) -> SignedObject {
            let to = self.enc_pub(&f.recipient.host_id);
            let sealed =
                hpke::seal(to.as_32().unwrap(), &seal_info(kind, f), b"", plaintext).unwrap();
            let body = MailBody::from_fields(f.clone(), sealed.hash()).to_value(kind);
            SignedObject::sign(&self.hosts, &self.sender_key(f), body)
                .unwrap()
                .with_sealed(SealedPart {
                    enc: sealed.enc.to_vec(),
                    ct: sealed.ct,
                })
        }

        /// `object`'s body replaced by `body_of(old fields)`, signed by `by`,
        /// the sealed part kept.
        fn resigned(
            &self,
            kind: MailKind,
            object: &SignedObject,
            by: &KeyId,
            edit: impl FnOnce(&mut MailFields),
        ) -> SignedObject {
            let (_, old) = MailBody::from_object(object).unwrap();
            let mut f = old.fields();
            edit(&mut f);
            let body = MailBody::from_fields(f, old.sealed_hash).to_value(kind);
            SignedObject::sign(&self.hosts, by, body)
                .unwrap()
                .with_sealed(object.sealed().unwrap().clone())
        }

        fn open(&self, object: &SignedObject, me: &Recipient) -> EnvelopeVerdict {
            open_envelope(object, &self.m, me, &self.encs, NOW)
        }

        fn open_at(&self, object: &SignedObject, me: &Recipient, now_ms: u64) -> EnvelopeVerdict {
            open_envelope(object, &self.m, me, &self.encs, now_ms)
        }
    }

    /// A change to a Message, boxed so a table of them has one type.
    type Edit = Box<dyn Fn(&mut Message)>;

    fn edited(object: &SignedObject, edit: impl FnOnce(&mut serde_json::Value)) -> SignedObject {
        let mut value = object.to_json();
        edit(&mut value);
        SignedObject::from_value(&value).unwrap()
    }

    fn refused(reason: &'static str, object: &SignedObject) -> EnvelopeVerdict {
        EnvelopeVerdict::Refused {
            reason,
            evidence: evidence_hash(object),
        }
    }

    /// Refused authenticated, a copy of host-a at generation 1's.
    fn refused_authenticated(reason: &'static str) -> EnvelopeVerdict {
        refused_authenticated_by(reason, "host-a", 1)
    }

    fn refused_authenticated_by(
        reason: &'static str,
        host_id: &str,
        host_trust_gen: u64,
    ) -> EnvelopeVerdict {
        EnvelopeVerdict::RefusedAuthenticated {
            object_id: ID.into(),
            reason,
            sender: HostRef {
                host_id: host_id.into(),
                host_trust_gen,
            },
        }
    }

    fn pending(host_id: &str, host_trust_gen: u64) -> EnvelopeVerdict {
        EnvelopeVerdict::Pending {
            host_id: host_id.into(),
            host_trust_gen,
        }
    }

    // ------------------------------------------------------------ opening

    #[test]
    fn a_valid_envelope_opens_with_its_sender() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let plains = [
            w.request(&f),
            EnvelopePlain::Cancel {
                task_id: ID2.into(),
            },
            EnvelopePlain::Complete {
                task_id: ID2.into(),
                result: snapshot(0, 100),
            },
        ];
        for plain in plains {
            let object = w.envelope(&f, &plain);
            assert_eq!(
                w.open(&object, &me),
                EnvelopeVerdict::Open {
                    plain,
                    sender: "host:host-a".into(),
                }
            );
        }
    }

    #[test]
    fn evidence_is_a_hash_of_the_received_object() {
        let w = World::new();
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let evidence = evidence_hash(&object);
        // The same object, the same hash; any byte of any part changes it.
        assert_eq!(evidence, evidence_hash(&object));
        let sig = edited(&object, |v| {
            let mut sig = crate::encoding::b64u_decode(v["sig"].as_str().unwrap()).unwrap();
            sig[0] ^= 1;
            v["sig"] = json!(b64u(&sig));
        });
        let ct = edited(&object, |v| {
            let mut ct = crate::encoding::b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[0] ^= 1;
            v["ct"] = json!(b64u(&ct));
        });
        let enc = edited(&object, |v| {
            let mut enc = crate::encoding::b64u_decode(v["enc"].as_str().unwrap()).unwrap();
            enc[0] ^= 1;
            v["enc"] = json!(b64u(&enc));
        });
        let body = edited(&object, |v| v["body"]["created_at"] = json!(1));
        for other in [&sig, &ct, &enc, &body] {
            assert_ne!(evidence_hash(other), evidence);
        }
        // Moving a byte from `enc` to `ct` doesn't collide (framed).
        let a = Hash32::of_enc(&[b"ab", b"c"]);
        let b = Hash32::of_enc(&[b"a", b"bc"]);
        assert_ne!(a, b);
        let verdict = w.open(
            &edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64]))),
            &w.recipient("host-b", true),
        );
        let EnvelopeVerdict::Refused { evidence: e, .. } = verdict else {
            panic!("{verdict:?}");
        };
        assert_ne!(e, evidence);
    }

    #[test]
    fn a_junk_signature_is_refused_before_anything_opens() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        for sig in [b64u(&[1u8; 64]), b64u(&[0u8; 64]), b64u(&[1u8; 63])] {
            let junk = edited(&object, |v| v["sig"] = json!(sig));
            assert_eq!(w.open(&junk, &me), refused(BAD_SIGNATURE, &junk), "{sig}");
        }
    }

    /// HPKE base mode is unauthenticated and `info` is public: whatever
    /// another host (or the Station) seals to the recipient, only the sender's
    /// signature says who sent it.
    #[test]
    fn what_anyone_can_seal_cannot_pass_for_the_sender() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        // Host C seals a cancel to B and says it is from A, signing as C.
        let mut f = w.fields("host-a", "host-b");
        let cancel = EnvelopePlain::Cancel {
            task_id: ID2.into(),
        };
        let forged = seal_envelope(
            &w.hosts,
            &host_key_id("host-c", 1),
            &f,
            &cancel,
            &w.enc_pub("host-b"),
        )
        .unwrap();
        assert_eq!(w.open(&forged, &me), refused(BAD_SIGNATURE, &forged));
        // As itself it is a real envelope of C's.
        f.sender = HostRef {
            host_id: "host-c".into(),
            host_trust_gen: 1,
        };
        let real = w.envelope(&f, &cancel);
        assert!(matches!(w.open(&real, &me), EnvelopeVerdict::Open { .. }));
    }

    // ----------------------------------------------------------- check 1

    #[test]
    fn another_account_or_list_is_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.account_id = "acct-other".into();
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(PIN_MISMATCH, &object));
        let mut f = w.fields("host-a", "host-b");
        f.genesis_hash = Hash32([9; 32]);
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(PIN_MISMATCH, &object));
    }

    #[test]
    fn not_an_envelope_is_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        // A result, an object with no sealed part, another kind of object.
        let f = w.fields("host-a", "host-b");
        let result = seal_result(
            &w.hosts,
            &w.sender_key(&f),
            &f,
            &ResultPlain::Refusal {
                object_id: ID2.into(),
                refused: "invalid_request".into(),
            },
            &w.enc_pub("host-b"),
        )
        .unwrap();
        assert_eq!(w.open(&result, &me), refused(WRONG_KIND, &result));
        let object = w.envelope(&f, &w.request(&f));
        let bare = edited(&object, |v| {
            v.as_object_mut().unwrap().remove("enc");
            v.as_object_mut().unwrap().remove("ct");
        });
        assert_eq!(w.open(&bare, &me), refused(MALFORMED, &bare));
        let seen =
            SignedObject::from_value(&json!({"body": {"type": "atem-seen", "v": 1}, "sig": "AA"}))
                .unwrap();
        assert_eq!(w.open(&seen, &me), refused(MALFORMED, &seen));
        let short = edited(&object, |v| v["body"]["id"] = json!("not-a-uuid"));
        assert_eq!(w.open(&short, &me), refused(MALFORMED, &short));
        // A native member's object is another kind (designs/offline-tasks.md
        // §1.1): never read as a host's, whatever its body holds, and a
        // host's relabelled as a native's isn't one either.
        let relabelled = edited(&object, |v| {
            v["body"]["type"] = json!("atem-native-envelope")
        });
        assert_eq!(w.open(&relabelled, &me), refused(WRONG_KIND, &relabelled));
        let outbox = ExpectedResult {
            recipient: HostRef {
                host_id: "host-a".into(),
                host_trust_gen: 1,
            },
            message_id: ID.into(),
            cancel_complete_ids: vec![],
            task_ids: vec![],
        };
        assert_eq!(
            accept_result(&relabelled, &w.m, &me, &outbox, &w.encs, NOW),
            ResultVerdict::Refused {
                reason: WRONG_KIND,
                evidence: evidence_hash(&relabelled),
            }
        );
    }

    // ----------------------------------------------------------- check 2

    #[test]
    fn redirected_copy_refused() {
        let mut w = World::new();
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        // Another host is handed B's mail.
        let c = w.recipient("host-c", true);
        assert_eq!(w.open(&object, &c), refused(NOT_FOR_THIS_HOST, &object));
        // The body edited to name C (and C's key) breaks the signature.
        let to_c = edited(&object, |v| {
            v["body"]["recipient"]["host_id"] = json!("host-c");
            v["body"]["recipient"]["enc_kid"] =
                json!(crate::keys::enc_kid(&w.enc_pub("host-c")).unwrap());
        });
        assert_eq!(w.open(&to_c, &c), refused(BAD_SIGNATURE, &to_c));
        // Another trust generation of B: only the current one is itself.
        let mut stale = w.recipient("host-b", true);
        stale.host_trust_gen = 2;
        assert_eq!(
            w.open(&object, &stale),
            refused(RECIPIENT_GENERATION, &object)
        );
        // B re-verified: the object for its old generation never opens, and
        // one for the new generation names it.
        w.add_host("host-b", 2);
        w.set_enc_key("host-b", 2, false);
        let me = w.recipient("host-b", true);
        assert_eq!(w.open(&object, &me), refused(RECIPIENT_GENERATION, &object));
    }

    #[test]
    fn retired_previous_key_refused() {
        let mut w = World::new();
        let f = w.fields("host-a", "host-b");
        let to_first = w.envelope(&f, &w.request(&f));
        // A routine rotation: the previous key opens mail in flight while
        // the host's 24 h window is open ...
        w.set_enc_key("host-b", 1, false);
        let f2 = w.fields("host-a", "host-b");
        let to_second = w.envelope(&f2, &w.request(&f2));
        assert!(matches!(
            w.open(&to_first, &w.recipient("host-b", true)),
            EnvelopeVerdict::Open { .. }
        ));
        assert!(matches!(
            w.open(&to_second, &w.recipient("host-b", true)),
            EnvelopeVerdict::Open { .. }
        ));
        // ... and not after it.
        assert_eq!(
            w.open(&to_first, &w.recipient("host-b", false)),
            refused(ENC_KEY_NOT_ACCEPTED, &to_first)
        );
        // A rotation that retires the previous key refuses it at once,
        // whatever the window (the caller passes only the current key).
        w.set_enc_key("host-b", 1, true);
        let me = w.recipient("host-b", true);
        assert_eq!(me.keys.len(), 1);
        assert_eq!(
            w.open(&to_second, &me),
            refused(ENC_KEY_NOT_ACCEPTED, &to_second)
        );
        assert_eq!(
            w.open(&to_first, &me),
            refused(ENC_KEY_NOT_ACCEPTED, &to_first)
        );
    }

    // ----------------------------------------------------------- check 3

    #[test]
    fn stale_generation_refused() {
        let mut w = World::new();
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let me = w.recipient("host-b", true);
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // A re-verified (`atem pair verify`): its newest add_host is gen 2,
        // and the old key's envelopes are refused.
        w.add_host("host-a", 2);
        assert_eq!(
            w.open(&object, &me),
            refused(STALE_SENDER_GENERATION, &object)
        );
    }

    #[test]
    fn newer_generation_pending() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        // A re-verified; its envelope is signed at its own newer head.
        w.add_host("host-a", 2);
        let f = w.fields("host-a", "host-b");
        assert_eq!(f.sender.host_trust_gen, 2);
        let object = w.envelope(&f, &w.request(&f));
        // This host hasn't the new add_host: pending (by the claimed
        // generation, and by the head it names).
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-a", 2)
        );
        // Once its device list advanced, the same object is judged again.
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
    }

    /// II.4.2's reason to wait is that this host may lack the sender's new
    /// `add_host`. At a head this list holds it knows the list the sender
    /// signed at, so a generation it doesn't hold there can't be waited for.
    #[test]
    fn a_generation_the_list_does_not_hold_is_refused_at_a_head_we_hold() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.hosts
            .generate(host_key_id("host-a", 2), Alg::Ed25519)
            .unwrap();
        let mut f = w.fields("host-a", "host-b");
        f.sender.host_trust_gen = 2;
        // At this host's head, and at an older head with its right hash.
        for head in [
            w.head(),
            Head {
                seq: 3,
                hash: w.m.entry_hash_at(3).unwrap(),
            },
        ] {
            f.signed_at_head = head;
            let object = w.envelope(&f, &w.request(&f));
            assert_eq!(
                w.open(&object, &me),
                refused(GENERATION_AHEAD, &object),
                "{head:?}"
            );
        }
        // The same claim past this host's head waits; once the list reaches
        // that head it is refused (the list then holds the head).
        f.signed_at_head = Head {
            seq: w.head().seq + 1,
            hash: Hash32([0x66; 32]),
        };
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), pending("host-a", 2));
        w.add_host("host-c", 2);
        assert_eq!(w.open(&object, &me), refused(GENERATION_AHEAD, &object));
        // A result of the host the row went to: the same.
        let mut w = World::new();
        w.hosts
            .generate(host_key_id("host-b", 2), Alg::Ed25519)
            .unwrap();
        let mut row = expected(&w);
        row.recipient.host_trust_gen = 2;
        let mut f = w.fields("host-b", "host-a");
        f.sender.host_trust_gen = 2;
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept_result(
                &object,
                &w.m,
                &w.recipient("host-a", true),
                &row,
                &w.encs,
                NOW
            ),
            result_refused(GENERATION_AHEAD, &object)
        );
        // The generation is checked before the messaging rule: a claim of
        // one it doesn't hold by a host that left the project.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.hosts
            .generate(host_key_id("host-a", 2), Alg::Ed25519)
            .unwrap();
        let mut f = w.fields("host-a", "host-b");
        f.sender.host_trust_gen = 2;
        w.leave("host-a");
        f.signed_at_head = w.head();
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(GENERATION_AHEAD, &object));
        // A removed host in the same case keeps its removal refusal.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.sender.host_trust_gen = 2;
        w.hosts
            .generate(host_key_id("host-a", 2), Alg::Ed25519)
            .unwrap();
        w.remove_host("host-a");
        f.signed_at_head = w.head();
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(REMOVED_SENDER, &object));
    }

    /// A sender signs at a head that includes its own `add_host`: one signed
    /// at a head before the claimed generation's `add_host` is refused, and
    /// the same bytes get the same verdict at every later head.
    #[test]
    fn a_generation_whose_add_host_follows_the_signed_at_head_is_refused() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before_add = w.head();
        w.add_host("host-a", 2);
        let add_seq = w.head().seq;
        assert_eq!(add_seq, before_add.seq + 1);
        let mut f = w.fields("host-a", "host-b");
        assert_eq!(f.sender.host_trust_gen, 2);
        f.signed_at_head = before_add;
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(GENERATION_AHEAD, &object));
        w.add_host("host-c", 2);
        w.leave("host-c");
        assert_eq!(w.open(&object, &me), refused(GENERATION_AHEAD, &object));
        // Signed at the `add_host` itself: it is judged on its other merits.
        f.signed_at_head = Head {
            seq: add_seq,
            hash: w.m.entry_hash_at(add_seq).unwrap(),
        };
        let object = w.envelope(&f, &w.request(&f));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // A result: the host the row went to re-verified, and signed at a head
        // before its new `add_host`.
        let mut w = World::new();
        let before_add = w.head();
        w.add_host("host-b", 2);
        let mut row = expected(&w);
        row.recipient.host_trust_gen = 2;
        let mut f = w.fields("host-b", "host-a");
        f.signed_at_head = before_add;
        let object = result(&w, &f, &status(ID));
        let judge = |w: &World| {
            accept_result(
                &object,
                &w.m,
                &w.recipient("host-a", true),
                &row,
                &w.encs,
                NOW,
            )
        };
        assert_eq!(judge(&w), result_refused(GENERATION_AHEAD, &object));
        w.add_host("host-c", 2);
        assert_eq!(judge(&w), result_refused(GENERATION_AHEAD, &object));
    }

    /// Exactly one key belongs to a `(host_id, host_trust_gen)` the list
    /// holds, so the signature is checked before the object waits: junk can't
    /// fill a known sender's waiting slots.
    #[test]
    fn a_junk_signature_on_a_waiting_object_of_a_known_generation_is_refused() {
        let junk_sig =
            |object: &SignedObject| edited(object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        // A current host, a head beyond ours.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let real = w.envelope(&f, &w.request(&f));
        let junk = junk_sig(&real);
        let judge = |object: &SignedObject| open_envelope(object, &before, &me, &w.encs, NOW);
        assert_eq!(judge(&junk), refused(BAD_SIGNATURE, &junk));
        assert_eq!(judge(&real), pending("host-a", 1));
        // Another host's signature isn't the sender's either.
        let as_c = w.resigned(MailKind::Envelope, &real, &host_key_id("host-c", 1), |_| {});
        assert_eq!(judge(&as_c), refused(BAD_SIGNATURE, &as_c));
        // Verified means signed and intact: a ciphertext variant of the
        // sender's waiting object is refused, never held.
        let variant = edited(&real, |v| {
            let mut ct = crate::encoding::b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = json!(b64u(&ct));
        });
        assert_eq!(judge(&variant), refused(SEALED_HASH_MISMATCH, &variant));
        // The time checks on the body's times still come first.
        let mut late = f.clone();
        late.expires_at = NOW - 500;
        let object = junk_sig(&w.envelope(&late, &w.request(&late)));
        assert_eq!(judge(&object), refused(EXPIRED, &object));

        // A host out of the project, waiting for the entry that puts it
        // back.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.leave("host-a");
        let before = w.m.clone();
        w.join("host-a");
        let f = w.fields("host-a", "host-b");
        let real = w.envelope(&f, &w.request(&f));
        let junk = junk_sig(&real);
        let judge = |object: &SignedObject| open_envelope(object, &before, &me, &w.encs, NOW);
        assert_eq!(judge(&junk), refused(BAD_SIGNATURE, &junk));
        assert_eq!(judge(&real), pending("host-a", 1));

        // A removed host's result, at the generation it last held (its
        // envelope is refused at any head: that generation never returns).
        let mut w = World::new();
        let outbox = expected(&w);
        let mut f = w.fields("host-b", "host-a");
        w.remove_host("host-b");
        f.signed_at_head = Head {
            seq: w.head().seq + 1,
            hash: Hash32([0x66; 32]),
        };
        let real = result(&w, &f, &status(ID));
        let junk = junk_sig(&real);
        let a = w.recipient("host-a", true);
        let judge = |object: &SignedObject| accept_result(object, &w.m, &a, &outbox, &w.encs, NOW);
        assert_eq!(judge(&junk), result_refused(BAD_SIGNATURE, &junk));
        assert_eq!(
            judge(&real),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );

        // A result from the row's host, a head beyond ours.
        let mut w = World::new();
        let outbox = expected(&w);
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-b", "host-a");
        let real = result(&w, &f, &status(ID));
        let junk = junk_sig(&real);
        let judge = |object: &SignedObject| {
            accept_result(
                object,
                &before,
                &w.recipient("host-a", true),
                &outbox,
                &w.encs,
                NOW,
            )
        };
        assert_eq!(judge(&junk), result_refused(BAD_SIGNATURE, &junk));
        assert_eq!(
            judge(&real),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );

        // Where the key isn't known yet nothing can be checked: a sender the
        // list doesn't name, or a generation above its newest, waits.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-nobody", 1);
        w.add_host("host-a", 2);
        for sender in ["host-nobody", "host-a"] {
            let f = w.fields(sender, "host-b");
            let junk = junk_sig(&w.envelope(&f, &w.request(&f)));
            assert_eq!(
                open_envelope(&junk, &before, &me, &w.encs, NOW),
                pending(sender, f.sender.host_trust_gen),
                "{sender}"
            );
        }
    }

    #[test]
    fn a_head_beyond_ours_is_pending_until_the_list_catches_up() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-a", 1)
        );
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
    }

    #[test]
    fn a_pending_object_still_gets_the_time_checks_first() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-a", 2);
        for (created_at, expires_at, reason) in [
            (NOW - 7_200_000, NOW - 3_600_000, EXPIRED),
            (NOW, NOW, BAD_TIMES),
            (NOW, NOW + 86_400_001, LIFETIME_TOO_LONG),
            (NOW + 60_001, NOW + 3_600_000, CREATED_TOO_FAR_AHEAD),
        ] {
            let mut f = w.fields("host-a", "host-b");
            f.created_at = created_at;
            f.expires_at = expires_at;
            let object = w.envelope(&f, &w.request(&f));
            assert_eq!(
                open_envelope(&object, &before, &me, &w.encs, NOW),
                refused(reason, &object),
                "{reason}"
            );
        }
    }

    /// The messaging rule is judged at this list's head, whatever head the
    /// sender signed at (each side judges by its own committed list): the
    /// same bytes are refused while no project with messaging holds both
    /// hosts and open once one does.
    #[test]
    fn the_messaging_rule_is_judged_at_this_head() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        w.leave("host-a");
        assert_eq!(w.open(&object, &me), refused(NO_MESSAGING_PROJECT, &object));
        w.join("host-a");
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // Signed at the entry that put it back.
        let mut at_join = w.fields("host-a", "host-b");
        at_join.signed_at_head = w.head();
        let object = w.envelope(&at_join, &w.request(&at_join));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
    }

    #[test]
    fn signed_at_head_wrong_hash_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        // The right seq with another entry's hash, with a made-up one, and
        // an old seq with the head's hash.
        for head in [
            Head {
                seq: w.head().seq,
                hash: w.m.entry_hash_at(w.head().seq - 1).unwrap(),
            },
            Head {
                seq: w.head().seq,
                hash: Hash32([0x42; 32]),
            },
            Head {
                seq: w.head().seq - 1,
                hash: w.head().hash,
            },
        ] {
            let mut f = w.fields("host-a", "host-b");
            f.signed_at_head = head;
            let object = w.envelope(&f, &w.request(&f));
            assert_eq!(
                w.open(&object, &me),
                refused(SIGNED_AT_HEAD_WRONG_HASH, &object),
                "{head:?}"
            );
        }
    }

    /// designs/projects.md §6: a sender this host shares no live project
    /// with messaging with is refused, signed before the entry or at it.
    #[test]
    fn a_sender_with_no_messaging_project_is_refused() {
        type Change = fn(&mut World);
        let changes: [(&str, Change); 5] = [
            ("the sender left", |w| w.leave("host-a")),
            ("this host left", |w| w.leave("host-b")),
            ("messaging off", |w| {
                w.set_project(&["host-a", "host-b", "host-c"], false)
            }),
            ("the project removed", |w| {
                w.apply(project_remove(PROJECT, NOW).unwrap())
            }),
            // A host added again after its removal is in no project until a
            // `project_set` lists it.
            ("removed and added again", |w| {
                w.remove_host("host-a");
                w.add_host("host-a", 2);
            }),
        ];
        for (case, change) in changes {
            let mut w = World::new();
            let me = w.recipient("host-b", true);
            let before = w.fields("host-a", "host-b");
            change(&mut w);
            let after = w.fields("host-a", "host-b");
            for f in [before, after] {
                if f.sender.host_trust_gen != w.gen_of("host-a") {
                    continue;
                }
                let object = w.envelope(&f, &w.request(&f));
                assert_eq!(
                    w.open(&object, &me),
                    refused(NO_MESSAGING_PROJECT, &object),
                    "{case}"
                );
            }
        }
        // A second project with messaging that holds both is enough.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.leave("host-a");
        let other = Project {
            id: "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f".into(),
            name: "Other".into(),
            address: "other".into(),
            hosts: vec!["host-a".into(), "host-b".into()],
            messaging: true,
            repos_hash: None,
        };
        w.apply(project_set(other, NOW).unwrap());
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
    }

    /// An entry this host hasn't got yet may put the sender in a project
    /// with it, and a host out of the project may sign for a head that
    /// doesn't exist yet.
    #[test]
    fn a_sender_out_of_the_project_with_a_head_beyond_ours_is_pending() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.leave("host-a");
        let before = w.m.clone();
        w.join("host-a");
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-a", 1)
        );
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // A host that stays out can't know the hash of an entry that
        // doesn't exist yet: its object stays pending, then fails once the
        // list reaches that seq.
        let mut w = World::new();
        w.leave("host-a");
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.signed_at_head = Head {
            seq: w.head().seq + 1,
            hash: Hash32([0x66; 32]),
        };
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), pending("host-a", 1));
        w.add_host("host-c", 2);
        assert_eq!(w.open(&object, &me), refused(NO_MESSAGING_PROJECT, &object));
    }

    #[test]
    fn removed_sender_refused() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.fields("host-a", "host-b");
        w.remove_host("host-a");
        // Signed before the removal, and at it: this head holds the removal.
        let mut at_removal = before.clone();
        at_removal.signed_at_head = w.head();
        for f in [before, at_removal] {
            let object = w.envelope(&f, &w.request(&f));
            assert_eq!(w.open(&object, &me), refused(REMOVED_SENDER, &object));
        }
    }

    /// Entries this host hasn't seen may re-add a removed host (II.4.2), at a
    /// newer generation: its envelope signed at a head beyond ours waits. At
    /// the generation the host last held, it is refused at any head, after
    /// the body's times: generations strictly rise, so that one never returns.
    #[test]
    fn a_removed_sender_at_a_newer_generation_waits_and_at_its_last_one_is_refused() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        w.remove_host("host-a");
        let before = w.m.clone();
        // Re-added at a new generation and put back in the project, then
        // signs.
        w.add_host("host-a", 2);
        w.join("host-a");
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-a", 2)
        );
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // The same claim at its old generation, for a head that doesn't
        // exist yet: refused now, and once the list reaches that seq.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        w.remove_host("host-a");
        f.signed_at_head = Head {
            seq: w.head().seq + 1,
            hash: Hash32([0x66; 32]),
        };
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(w.open(&object, &me), refused(REMOVED_SENDER, &object));
        // A junk signature changes nothing: it is refused before the
        // signature is checked.
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(w.open(&junk, &me), refused(REMOVED_SENDER, &junk));
        w.add_host("host-c", 2);
        assert_eq!(w.open(&object, &me), refused(REMOVED_SENDER, &object));
        // The time checks on the body's times come first.
        let mut late = f.clone();
        late.signed_at_head.seq = w.head().seq + 1;
        late.expires_at = NOW - 500;
        let object = w.envelope(&late, &w.request(&late));
        assert_eq!(w.open(&object, &me), refused(EXPIRED, &object));
        // Re-added: a newer generation, so the old one is stale at any head.
        w.add_host("host-a", 2);
        let mut ahead = f.clone();
        ahead.signed_at_head.seq = w.head().seq + 1;
        let object = w.envelope(&ahead, &w.request(&ahead));
        assert_eq!(
            w.open(&object, &me),
            refused(STALE_SENDER_GENERATION, &object)
        );
    }

    /// Every reason a verdict names is in `reason::ALL`, once.
    #[test]
    fn every_reason_is_listed_once() {
        let all: std::collections::BTreeSet<&str> = ALL.iter().copied().collect();
        assert_eq!(all.len(), ALL.len());
        for reason in [
            MALFORMED,
            WRONG_KIND,
            PIN_MISMATCH,
            NOT_FOR_THIS_HOST,
            RECIPIENT_GENERATION,
            ENC_KEY_NOT_ACCEPTED,
            UNKNOWN_SENDER,
            REMOVED_SENDER,
            STALE_SENDER_GENERATION,
            GENERATION_AHEAD,
            NO_MESSAGING_PROJECT,
            SIGNED_AT_HEAD_WRONG_HASH,
            NOT_THE_RECIPIENT,
            BAD_SIGNATURE,
            BAD_TIMES,
            LIFETIME_TOO_LONG,
            EXPIRED,
            CREATED_TOO_FAR_AHEAD,
            SEALED_HASH_MISMATCH,
            OPEN_FAILED,
            PLAINTEXT_NULL,
            PLAINTEXT_TOO_LARGE,
            PLAINTEXT_MALFORMED,
            PLAINTEXT_MISMATCH,
            ATTACHMENTS_NOT_ALLOWED,
            INVALID_MESSAGE,
            DOES_NOT_ANSWER_OUTBOX_ROW,
            NOT_DELIVERED_NO_MESSAGING_PROJECT,
            NOT_DELIVERED_SENDER_REMOVED,
        ] {
            assert!(all.contains(reason), "{reason}");
        }
    }

    #[test]
    fn an_unknown_sender_refused() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.sender.host_id = "host-nobody".into();
        // It has a key of its own, which no device list names.
        w.hosts
            .generate(host_key_id("host-nobody", 1), Alg::Ed25519)
            .unwrap();
        // At this host's head, and at an older head with its right hash:
        // this head settles it.
        for head in [
            w.head(),
            Head {
                seq: 2,
                hash: w.m.entry_hash_at(2).unwrap(),
            },
        ] {
            f.signed_at_head = head;
            let object = w.envelope(&f, &w.request(&f));
            assert_eq!(w.open(&object, &me), refused(UNKNOWN_SENDER, &object));
        }
    }

    /// Entries this host hasn't seen may add the sender (II.4.2): an unknown
    /// sender's envelope signed at a head beyond ours waits.
    #[test]
    fn an_unknown_sender_with_a_head_beyond_ours_is_pending() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-nobody", 1);
        w.join("host-nobody");
        let f = w.fields("host-nobody", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-nobody", 1)
        );
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // The time checks on the body's times come first.
        let mut late = f.clone();
        late.expires_at = NOW - 500;
        let object = w.envelope(&late, &w.request(&late));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            refused(EXPIRED, &object)
        );
    }

    // ----------------------------------------------------------- check 4

    #[test]
    fn resigned_copy_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let c_key = host_key_id("host-c", 1);
        // C re-signs A's sealed part as its own: the signature is C's and
        // verifies, but the seal's `info` binds A as the sender, so it
        // doesn't open (and C is authenticated, so it is told).
        let as_c = w.resigned(MailKind::Envelope, &object, &c_key, |f| {
            f.sender = HostRef {
                host_id: "host-c".into(),
                host_trust_gen: 1,
            };
        });
        assert_eq!(
            w.open(&as_c, &me),
            refused_authenticated_by(OPEN_FAILED, "host-c", 1)
        );
        // C re-signs and keeps naming A: C's signature isn't A's.
        let still_a = w.resigned(MailKind::Envelope, &object, &c_key, |_| {});
        assert_eq!(w.open(&still_a, &me), refused(BAD_SIGNATURE, &still_a));
        // C names itself but keeps A's signature.
        let kept_sig = edited(&object, |v| {
            v["body"]["sender"]["host_id"] = json!("host-c");
        });
        assert_eq!(w.open(&kept_sig, &me), refused(BAD_SIGNATURE, &kept_sig));
    }

    /// A claim on an id is the authenticated sender's: C's re-signed copy of
    /// A's request, judged first, claims (host-c, id), never A's
    /// (host-a, id), so A's own copy, judged after it, opens on its own.
    #[test]
    fn a_re_signed_copy_does_not_touch_the_senders_id() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let as_c = w.resigned(
            MailKind::Envelope,
            &object,
            &host_key_id("host-c", 1),
            |f| {
                f.sender = HostRef {
                    host_id: "host-c".into(),
                    host_trust_gen: 1,
                };
            },
        );
        assert_eq!(
            w.open(&as_c, &me),
            refused_authenticated_by(OPEN_FAILED, "host-c", 1)
        );
        assert_eq!(
            w.open(&object, &me),
            EnvelopeVerdict::Open {
                plain: w.request(&f),
                sender: "host:host-a".into(),
            }
        );
        // The two claims: the same id and `sealed_hash`, two senders.
        let claim = |o: &SignedObject| {
            let (_, body) = MailBody::from_object(o).unwrap();
            (body.sender.host_id, body.id, body.sealed_hash)
        };
        let (c_sender, c_id, c_sealed) = claim(&as_c);
        let (a_sender, a_id, a_sealed) = claim(&object);
        assert_eq!((c_id, c_sealed), (a_id, a_sealed));
        assert_ne!(c_sender, a_sender);
    }

    #[test]
    fn tampered_sealed_hash_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        // The body's `sealed_hash` changed after the signature.
        let moved = edited(&object, |v| {
            v["body"]["sealed_hash"] = json!("ab".repeat(32))
        });
        assert_eq!(w.open(&moved, &me), refused(BAD_SIGNATURE, &moved));
        // A sealed part changed in transit: the signature is the sender's,
        // the hash names other bytes.
        let flipped = edited(&object, |v| {
            let mut ct = crate::encoding::b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = json!(b64u(&ct));
        });
        // The signature never covered those bytes: the copy isn't the
        // sender's, so it is refused unauthenticated (kept as evidence, not
        // reported, claiming no id).
        assert_eq!(
            w.open(&flipped, &me),
            refused(SEALED_HASH_MISMATCH, &flipped)
        );
        // Intact before any authenticated verdict: a damaged copy that has
        // also expired is still `sealed_hash_mismatch`, never `expired`.
        assert_eq!(
            w.open_at(&flipped, &me, f.expires_at),
            refused(SEALED_HASH_MISMATCH, &flipped)
        );
        // The sender's own copy still opens.
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        // The sender signs a body whose hash names nothing it sealed.
        let (_, old) = MailBody::from_object(&object).unwrap();
        let mut body = old;
        body.sealed_hash = Hash32([0x77; 32]);
        let lying = SignedObject::sign(
            &w.hosts,
            &w.sender_key(&f),
            body.to_value(MailKind::Envelope),
        )
        .unwrap()
        .with_sealed(object.sealed().unwrap().clone());
        assert_eq!(w.open(&lying, &me), refused(SEALED_HASH_MISMATCH, &lying));
    }

    // ----------------------------------------------------------- check 5

    #[test]
    fn expired_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        // The sender is authenticated, so the refusal goes back to it.
        assert!(matches!(
            w.open_at(&object, &me, f.expires_at - 1),
            EnvelopeVerdict::Open { .. }
        ));
        for at in [f.expires_at, f.expires_at + 1, f.expires_at + 3_600_000] {
            assert_eq!(
                w.open_at(&object, &me, at),
                refused_authenticated(EXPIRED),
                "{at}"
            );
        }
    }

    #[test]
    fn created_too_far_ahead_refused() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.created_at = NOW + 60_000;
        f.expires_at = NOW + 3_600_000;
        let object = w.envelope(&f, &w.request(&f));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        f.created_at = NOW + 60_001;
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            w.open(&object, &me),
            refused_authenticated(CREATED_TOO_FAR_AHEAD)
        );
    }

    #[test]
    fn the_lifetime_is_at_most_24_hours_and_positive() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        f.created_at = NOW;
        f.expires_at = NOW + 86_400_000;
        let object = w.envelope(&f, &w.request(&f));
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
        for (expires_at, reason) in [
            (NOW + 86_400_001, LIFETIME_TOO_LONG),
            (NOW, BAD_TIMES),
            (NOW - 1, BAD_TIMES),
        ] {
            f.expires_at = expires_at;
            let object = w.forged(MailKind::Envelope, &f, b"{}");
            assert_eq!(
                w.open(&object, &me),
                refused_authenticated(reason),
                "{expires_at}"
            );
        }
    }

    // ----------------------------------------------------------- check 6

    #[test]
    fn plaintext_ids_mismatch_refused_authenticated() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let edits: [(&str, Edit); 4] = [
            ("message_id", Box::new(|m| m.message_id = ID2.into())),
            ("created_at", Box::new(|m| m.created_at += 1)),
            ("expires_at", Box::new(|m| m.expires_at -= 1)),
            ("sender", Box::new(|m| m.sender = "host:host-c".into())),
        ];
        for (what, edit) in edits {
            let mut m = message(&f);
            edit(&mut m);
            let object = w.envelope(&f, &EnvelopePlain::Request { message: m });
            assert_eq!(
                w.open(&object, &me),
                refused_authenticated(PLAINTEXT_MISMATCH),
                "{what}"
            );
        }
    }

    #[test]
    fn attachments_refused_authenticated() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let mut m = message(&f);
        m.mark = Some(crate::session::mark::MarkTask {
            mark_id: "mark_123".into(),
            url: "http://localhost:3000".into(),
            title: "Page".into(),
            screenshot: crate::session::attachments::Attachment {
                attachment_id: ID2.into(),
                digest: crate::session::host_work::digest(b"png"),
                size: 68,
                media_type: "image/png".into(),
            },
            annotations: vec![],
        });
        let object = w.envelope(&f, &EnvelopePlain::Request { message: m.clone() });
        assert_eq!(
            w.open(&object, &me),
            refused_authenticated(ATTACHMENTS_NOT_ALLOWED)
        );
        // A request whose agent task carries the screenshot (a task's
        // attachments are its message's mark: `Message::task`).
        let host = m.recipients[0].host.clone();
        m.recipients.push(crate::session::messages::Recipient {
            recipient_id: REPLY_ID.replace("-5", "-4"),
            host: host.clone(),
            destination: crate::session::messages::Destination::Agent {
                route_id: "backend".into(),
                route_revision: 1,
                target: crate::session::wire::Target {
                    account_id: host.account_id.clone(),
                    atem_device_id: host.atem_device_id.clone(),
                    host_trust_gen: host.host_trust_gen,
                    session_id: "ses-aaaaaaaaaaaa".into(),
                    process_gen: ID2.into(),
                },
            },
        });
        let task = m.task(&m.recipients[1]).unwrap();
        assert_eq!(task.attachments.len(), 1);
        let object = w.envelope(&f, &EnvelopePlain::Request { message: m });
        assert_eq!(
            w.open(&object, &me),
            refused_authenticated(ATTACHMENTS_NOT_ALLOWED)
        );
        // Anything else `valid_from_host` refuses: the local-only fields, a
        // kind other than request, a message that isn't valid.
        let edits: [(&str, Edit); 4] = [
            (
                "from_session",
                Box::new(|m| m.from_session = Some("ses-abcdefghijkl".into())),
            ),
            (
                "reply_to",
                Box::new(|m| {
                    m.reply_to = Some(ReplyTo {
                        message_id: ID2.into(),
                        task_id: ID2.into(),
                    })
                }),
            ),
            ("kind", Box::new(|m| m.kind = MessageKind::Status)),
            ("blank", Box::new(|m| m.text = " ".into())),
        ];
        for (what, edit) in edits {
            let mut m = message(&f);
            edit(&mut m);
            let object = w.envelope(&f, &EnvelopePlain::Request { message: m });
            assert_eq!(
                w.open(&object, &me),
                refused_authenticated(INVALID_MESSAGE),
                "{what}"
            );
        }
    }

    #[test]
    fn a_plaintext_that_does_not_read_is_refused_authenticated() {
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let cancel = format!(r#"{{"kind":"cancel","task_id":"{ID2}"}}"#);
        let cases: [(&str, String, &str); 6] = [
            (
                "null",
                format!(r#"{{"kind":"cancel","task_id":"{ID2}","extra":null}}"#),
                PLAINTEXT_NULL,
            ),
            (
                "unknown kind",
                r#"{"kind":"shout"}"#.into(),
                PLAINTEXT_MALFORMED,
            ),
            (
                "extra member",
                format!(r#"{{"kind":"cancel","task_id":"{ID2}","extra":1}}"#),
                PLAINTEXT_MALFORMED,
            ),
            (
                "not canonical",
                format!(r#"{{ "kind":"cancel","task_id":"{ID2}" }}"#),
                PLAINTEXT_MALFORMED,
            ),
            ("not json", "cancel".into(), PLAINTEXT_MALFORMED),
            (
                "too large",
                format!(
                    r#"{{"kind":"cancel","task_id":"{}"}}"#,
                    "a".repeat(crate::host_mail::MAX_PLAINTEXT_BYTES + 100)
                ),
                PLAINTEXT_TOO_LARGE,
            ),
        ];
        for (what, plaintext, reason) in cases {
            let object = w.forged(MailKind::Envelope, &f, plaintext.as_bytes());
            assert_eq!(
                w.open(&object, &me),
                refused_authenticated(reason),
                "{what}"
            );
        }
        // The well-formed one, for contrast.
        let object = w.forged(MailKind::Envelope, &f, cancel.as_bytes());
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));
    }

    #[test]
    fn a_key_provider_that_fails_decides_nothing() {
        let w = World::new();
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let mut me = w.recipient("host-b", true);
        // The caller's key id isn't behind the provider.
        me.keys[0].0 = KeyId::new("not-there");
        let verdict = w.open(&object, &me);
        assert!(
            matches!(verdict, EnvelopeVerdict::Unavailable { .. }),
            "{verdict:?}"
        );
        // A key behind the provider that isn't the declared one.
        let mut me = w.recipient("host-b", true);
        me.keys[0].0 = enc_key_id("host-c", 3);
        let verdict = w.open(&object, &me);
        assert!(
            matches!(verdict, EnvelopeVerdict::Unavailable { .. }),
            "{verdict:?}"
        );
    }

    /// Mail sealed to a key this host made and handed out but hasn't applied
    /// yet (its own new `host_enc_key` lies in entries beyond its head): a
    /// kid in `generated` but not in `keys` waits when `signed_at_head` is
    /// beyond this head, after the sender checks, the times and the
    /// signature of a held pair; at a head this list holds it is refused.
    #[test]
    fn a_generated_key_not_yet_applied_still_waits_beyond_the_head() {
        let mut w = World::new();
        let mut old_keys = w.recipient("host-b", true);
        let before = w.m.clone();
        w.set_enc_key("host-b", 1, false);
        // The host made the key before it handed it out.
        old_keys.generated = w.generated("host-b");
        assert_eq!(old_keys.generated.len(), 2);
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        let judge =
            |object: &SignedObject, now| open_envelope(object, &before, &old_keys, &w.encs, now);
        assert_eq!(judge(&object, NOW), pending("host-a", 1));
        // The rotation applied and the keys rebuilt: it opens.
        assert!(matches!(
            w.open(&object, &w.recipient("host-b", true)),
            EnvelopeVerdict::Open { .. }
        ));
        // Applied but not listed: this head settles it, generated or not.
        assert_eq!(
            w.open(&object, &old_keys),
            refused(ENC_KEY_NOT_ACCEPTED, &object)
        );
        // A held pair's copy is verified before waiting.
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(judge(&junk, NOW), refused(BAD_SIGNATURE, &junk));
        // The times first.
        assert_eq!(judge(&object, f.expires_at), refused(EXPIRED, &object));
        // Another host, or another generation of this one, is never pending.
        let other = Recipient {
            host_id: "host-c".into(),
            ..old_keys.clone()
        };
        assert_eq!(
            open_envelope(&object, &before, &other, &w.encs, NOW),
            refused(NOT_FOR_THIS_HOST, &object)
        );
        let regen = Recipient {
            host_trust_gen: 2,
            ..old_keys.clone()
        };
        assert_eq!(
            open_envelope(&object, &before, &regen, &w.encs, NOW),
            refused(RECIPIENT_GENERATION, &object)
        );
        // A sender this list doesn't name yet: it waits unverified.
        let mut w2 = World::new();
        let mut me = w2.recipient("host-b", true);
        let before = w2.m.clone();
        w2.add_host("host-nobody", 1);
        w2.set_enc_key("host-b", 1, false);
        me.generated = w2.generated("host-b");
        let f = w2.fields("host-nobody", "host-b");
        let object = w2.envelope(&f, &w2.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w2.encs, NOW),
            pending("host-nobody", 1)
        );

        // A stale generation is refused at any head, key or not.
        let mut w = World::new();
        let mut old_keys = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        w.add_host("host-a", 2);
        let mid = w.m.clone();
        w.set_enc_key("host-b", 1, false);
        old_keys.generated = w.generated("host-b");
        f.enc_kid = crate::keys::enc_kid(&w.enc_pub("host-b")).unwrap();
        f.signed_at_head = w.head();
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &mid, &old_keys, &w.encs, NOW),
            refused(STALE_SENDER_GENERATION, &object)
        );

        // A result sealed to the asking host's new key: the same.
        let mut w = World::new();
        let outbox = expected(&w);
        let mut old_a = w.recipient("host-a", true);
        let before = w.m.clone();
        w.set_enc_key("host-a", 1, false);
        old_a.generated = w.generated("host-a");
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept_result(&object, &before, &old_a, &outbox, &w.encs, NOW),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );
        assert!(matches!(
            accept(&w, &object, &outbox),
            ResultVerdict::Accepted { .. }
        ));
        assert_eq!(
            accept_result(&object, &w.m, &old_a, &outbox, &w.encs, NOW),
            result_refused(ENC_KEY_NOT_ACCEPTED, &object)
        );
    }

    /// Every `host_enc_key` entry for this host carries this host's own
    /// `enc_sig`, so a kid it never made can never become one it accepts:
    /// mail sealed to one is refused `enc_key_not_accepted` even when signed
    /// beyond this head, with no wait. The checks that settle at any head,
    /// the times and a held pair's signature come first, as for a wait.
    #[test]
    fn a_key_id_never_generated_is_refused_beyond_the_head() {
        let mut w = World::new();
        // The host made only its first key: `recipient` is taken before the
        // rotation.
        let me = w.recipient("host-b", true);
        assert_eq!(me.generated.len(), 1);
        let before = w.m.clone();
        w.set_enc_key("host-b", 1, false);
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        let judge = |object: &SignedObject, now| open_envelope(object, &before, &me, &w.encs, now);
        assert_eq!(judge(&object, NOW), refused(ENC_KEY_NOT_ACCEPTED, &object));
        // At a head that holds the entry, the same.
        assert_eq!(w.open(&object, &me), refused(ENC_KEY_NOT_ACCEPTED, &object));
        // Generated, it would wait.
        let made = Recipient {
            generated: w.generated("host-b"),
            ..me.clone()
        };
        assert_eq!(
            open_envelope(&object, &before, &made, &w.encs, NOW),
            pending("host-a", 1)
        );
        // A held pair's copy is verified first, and the times come first.
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(judge(&junk, NOW), refused(BAD_SIGNATURE, &junk));
        assert_eq!(judge(&object, f.expires_at), refused(EXPIRED, &object));
        // A stale generation is refused at any head, before the key.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let mut f = w.fields("host-a", "host-b");
        w.add_host("host-a", 2);
        let mid = w.m.clone();
        w.set_enc_key("host-b", 1, false);
        f.enc_kid = crate::keys::enc_kid(&w.enc_pub("host-b")).unwrap();
        f.signed_at_head = w.head();
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &mid, &me, &w.encs, NOW),
            refused(STALE_SENDER_GENERATION, &object)
        );

        // A sender this list doesn't name: its copy can't be verified yet,
        // but no entry it could bring makes the key one this host accepts.
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-nobody", 1);
        w.set_enc_key("host-b", 1, false);
        let f = w.fields("host-nobody", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            refused(ENC_KEY_NOT_ACCEPTED, &object)
        );
        // Its times still come first.
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, f.expires_at),
            refused(EXPIRED, &object)
        );

        // A result sealed to a key the asking host never made: the same.
        let mut w = World::new();
        let outbox = expected(&w);
        let old_a = w.recipient("host-a", true);
        let before = w.m.clone();
        w.set_enc_key("host-a", 1, false);
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept_result(&object, &before, &old_a, &outbox, &w.encs, NOW),
            result_refused(ENC_KEY_NOT_ACCEPTED, &object)
        );
    }

    /// A key this host accepts now waits beyond this head whether or not
    /// `generated` lists it: the refusal is for a kid in neither list, so a
    /// record of made keys that lacks the current, applied key never refuses
    /// mail sealed to it.
    #[test]
    fn a_listed_key_not_in_generated_still_waits_beyond_the_head() {
        let mut w = World::new();
        let me = Recipient {
            generated: vec![],
            ..w.recipient("host-b", true)
        };
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-a", "host-b");
        assert!(f.signed_at_head.seq > before.head().seq);
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            open_envelope(&object, &before, &me, &w.encs, NOW),
            pending("host-a", 1)
        );
        // At a head that holds it, it opens.
        assert!(matches!(w.open(&object, &me), EnvelopeVerdict::Open { .. }));

        // A result sealed to the asking host's current key: the same.
        let mut w = World::new();
        let outbox = expected(&w);
        let a = Recipient {
            generated: vec![],
            ..w.recipient("host-a", true)
        };
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept_result(&object, &before, &a, &outbox, &w.encs, NOW),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );
        assert!(matches!(
            accept_result(&object, &w.m, &a, &outbox, &w.encs, NOW),
            ResultVerdict::Accepted { .. }
        ));
    }

    /// For a pair this list holds, `Pending` comes only after the copy
    /// verified, signed and intact, whatever makes it wait: the sender's
    /// standing beyond this head, or a key this host made but hasn't applied
    /// yet. Each change made after signing is refused, never held, and so is
    /// another host's signature over the same body.
    #[test]
    fn pending_still_verifies_before_waiting() {
        let variants = |real: &SignedObject| {
            let flip = |field: &'static str| {
                edited(real, move |v| {
                    let mut bytes =
                        crate::encoding::b64u_decode(v[field].as_str().unwrap()).unwrap();
                    bytes[3] ^= 1;
                    v[field] = json!(b64u(&bytes));
                })
            };
            vec![
                (flip("sig"), BAD_SIGNATURE),
                (
                    edited(real, |v| v["body"]["id"] = json!(ID2)),
                    BAD_SIGNATURE,
                ),
                (flip("enc"), SEALED_HASH_MISMATCH),
                (flip("ct"), SEALED_HASH_MISMATCH),
            ]
        };

        // Sealed to a key host-b made but hasn't applied.
        let mut w = World::new();
        let mut me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.set_enc_key("host-b", 1, false);
        me.generated = w.generated("host-b");
        let f = w.fields("host-a", "host-b");
        let real = w.envelope(&f, &w.request(&f));
        let judge = |object: &SignedObject| open_envelope(object, &before, &me, &w.encs, NOW);
        assert_eq!(judge(&real), pending("host-a", 1));
        for (variant, reason) in variants(&real) {
            assert_eq!(judge(&variant), refused(reason, &variant), "{reason}");
        }
        let as_c = w.resigned(MailKind::Envelope, &real, &host_key_id("host-c", 1), |_| {});
        assert_eq!(judge(&as_c), refused(BAD_SIGNATURE, &as_c));

        // A key it accepts, a head beyond ours (the sender's newer standing
        // may be there).
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let f = w.fields("host-a", "host-b");
        let real = w.envelope(&f, &w.request(&f));
        let judge = |object: &SignedObject| open_envelope(object, &before, &me, &w.encs, NOW);
        assert_eq!(judge(&real), pending("host-a", 1));
        for (variant, reason) in variants(&real) {
            assert_eq!(judge(&variant), refused(reason, &variant), "{reason}");
        }

        // A result sealed to the asking host's key it made but hasn't
        // applied.
        let mut w = World::new();
        let outbox = expected(&w);
        let mut a = w.recipient("host-a", true);
        let before = w.m.clone();
        w.set_enc_key("host-a", 1, false);
        a.generated = w.generated("host-a");
        let f = w.fields("host-b", "host-a");
        let real = result(&w, &f, &status(ID));
        let judge =
            |object: &SignedObject| accept_result(object, &before, &a, &outbox, &w.encs, NOW);
        assert_eq!(
            judge(&real),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );
        for (variant, reason) in variants(&real) {
            assert_eq!(
                judge(&variant),
                result_refused(reason, &variant),
                "{reason}"
            );
        }
    }

    /// An authenticated refusal names the sender whose key verified the
    /// copy, `(host_id, host_trust_gen)`: the claim on the object's id is
    /// keyed by it (host-work-v1 §11.5). A copy another host re-signs as its
    /// own names that host, never the one whose object it carries.
    #[test]
    fn refused_authenticated_names_its_sender() {
        let mut w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        let host = |host_id: &str, host_trust_gen| HostRef {
            host_id: host_id.into(),
            host_trust_gen,
        };
        assert_eq!(
            w.open_at(&object, &me, f.expires_at),
            EnvelopeVerdict::RefusedAuthenticated {
                object_id: ID.into(),
                reason: EXPIRED,
                sender: host("host-a", 1),
            }
        );
        let as_c = w.resigned(
            MailKind::Envelope,
            &object,
            &host_key_id("host-c", 1),
            |f| f.sender = host("host-c", 1),
        );
        assert_eq!(
            w.open(&as_c, &me),
            EnvelopeVerdict::RefusedAuthenticated {
                object_id: ID.into(),
                reason: OPEN_FAILED,
                sender: host("host-c", 1),
            }
        );
        // Re-verified: its newer generation is the one named.
        w.add_host("host-a", 2);
        let f = w.fields("host-a", "host-b");
        assert_eq!(f.sender, host("host-a", 2));
        let object = w.envelope(&f, &w.request(&f));
        assert_eq!(
            w.open_at(&object, &me, f.expires_at),
            EnvelopeVerdict::RefusedAuthenticated {
                object_id: ID.into(),
                reason: EXPIRED,
                sender: host("host-a", 2),
            }
        );
        // A result: the host that ran the work.
        let w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID2));
        assert_eq!(
            accept(&w, &object, &outbox),
            ResultVerdict::RefusedAuthenticated {
                object_id: ID.into(),
                reason: DOES_NOT_ANSWER_OUTBOX_ROW,
                sender: host("host-b", 1),
            }
        );
    }

    /// A provider whose open fails for its own reasons (a bad or weak key of
    /// its own) decides nothing; a seal that doesn't open (the AEAD, or a
    /// low-order `enc`) is the sender's `open_failed`.
    #[test]
    fn only_a_seal_that_does_not_open_is_open_failed() {
        struct FailingOpen<'a> {
            keys: &'a SoftwareKeys,
            error: Error,
        }
        impl KeyProvider for FailingOpen<'_> {
            fn public_key(&self, key: &KeyId) -> Result<PublicKey, Error> {
                self.keys.public_key(key)
            }
            fn sign(&self, key: &KeyId, input: &crate::SigningInput) -> Result<Vec<u8>, Error> {
                self.keys.sign(key, input)
            }
            fn x25519(
                &self,
                key: &KeyId,
                peer: &[u8; 32],
            ) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
                self.keys.x25519(key, peer)
            }
            fn hpke_open(
                &self,
                _: &KeyId,
                _: &[u8],
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
                Err(self.error.clone())
            }
        }
        let w = World::new();
        let me = w.recipient("host-b", true);
        let f = w.fields("host-a", "host-b");
        let object = w.envelope(&f, &w.request(&f));
        for (error, open_failed) in [
            (Error::OpenFailed, true),
            (Error::ZeroSharedSecret, true),
            (Error::BadKey, false),
            (Error::WeakKey, false),
        ] {
            let provider = FailingOpen {
                keys: &w.encs,
                error: error.clone(),
            };
            let verdict = open_envelope(&object, &w.m, &me, &provider, NOW);
            if open_failed {
                assert_eq!(verdict, refused_authenticated(OPEN_FAILED), "{error:?}");
            } else {
                assert!(
                    matches!(verdict, EnvelopeVerdict::Unavailable { .. }),
                    "{error:?}: {verdict:?}"
                );
            }
        }
    }

    // ------------------------------------------------------------ results

    /// B ran the work for A: the result's sender is B, its recipient A, and
    /// A's outbox row expects B's answer to the request `ID`.
    fn expected(w: &World) -> ExpectedResult {
        ExpectedResult {
            recipient: HostRef {
                host_id: "host-b".into(),
                host_trust_gen: w.gen_of("host-b"),
            },
            message_id: ID.into(),
            cancel_complete_ids: vec![ID2.into()],
            task_ids: vec![ID2.into(), REPLY_ID.into()],
        }
    }

    fn result(w: &World, f: &MailFields, plain: &ResultPlain) -> SignedObject {
        seal_result(
            &w.hosts,
            &w.sender_key(f),
            f,
            plain,
            &w.enc_pub(&f.recipient.host_id),
        )
        .unwrap()
    }

    fn status(message_id: &str) -> ResultPlain {
        ResultPlain::Status {
            message_id: message_id.into(),
            recipients: vec![RecipientReceipt {
                recipient_id: ID2.into(),
                delivery: Delivery::Stored {},
            }],
        }
    }

    fn accept(w: &World, object: &SignedObject, outbox: &ExpectedResult) -> ResultVerdict {
        accept_result(
            object,
            &w.m,
            &w.recipient("host-a", true),
            outbox,
            &w.encs,
            NOW,
        )
    }

    fn result_refused(reason: &'static str, object: &SignedObject) -> ResultVerdict {
        ResultVerdict::Refused {
            reason,
            evidence: evidence_hash(object),
        }
    }

    /// Refused authenticated, a copy of host-b at generation 1's.
    fn result_refused_authenticated(reason: &'static str) -> ResultVerdict {
        ResultVerdict::RefusedAuthenticated {
            object_id: ID.into(),
            reason,
            sender: HostRef {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            },
        }
    }

    #[test]
    fn a_result_from_the_recipient_is_accepted() {
        let w = World::new();
        let f = w.fields("host-b", "host-a");
        let outbox = expected(&w);
        let plains = [
            status(ID),
            ResultPlain::Refusal {
                object_id: ID2.into(),
                refused: "invalid_request".into(),
            },
            ResultPlain::Refusal {
                object_id: ID.into(),
                refused: "forbidden".into(),
            },
            ResultPlain::Result {
                task_id: REPLY_ID.into(),
                reply: reply_to(REPLY_ID, 0),
            },
        ];
        for plain in plains {
            let object = result(&w, &f, &plain);
            assert_eq!(
                accept(&w, &object, &outbox),
                ResultVerdict::Accepted {
                    plain,
                    sender: "host:host-b".into(),
                }
            );
        }
    }

    #[test]
    fn result_from_non_recipient_refused() {
        let w = World::new();
        let outbox = expected(&w);
        // Host C is a valid host of the account and signs a well-formed
        // result of its own, but the outbox row went to B.
        let f = w.fields("host-c", "host-a");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused(NOT_THE_RECIPIENT, &object)
        );
        // B at another generation than the one the row went to.
        let mut other_gen = outbox.clone();
        other_gen.recipient.host_trust_gen += 1;
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept(&w, &object, &other_gen),
            result_refused(NOT_THE_RECIPIENT, &object)
        );
        // An envelope isn't a result.
        let env = w.envelope(
            &w.fields("host-b", "host-a"),
            &EnvelopePlain::Cancel {
                task_id: ID2.into(),
            },
        );
        assert_eq!(accept(&w, &env, &outbox), result_refused(WRONG_KIND, &env));
    }

    #[test]
    fn a_result_must_answer_the_outbox_row() {
        let w = World::new();
        let f = w.fields("host-b", "host-a");
        let outbox = expected(&w);
        let other = "8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60";
        let plains = [
            status(other),
            ResultPlain::Refusal {
                object_id: other.into(),
                refused: "busy".into(),
            },
            ResultPlain::Result {
                task_id: other.into(),
                reply: reply_to(other, 0),
            },
        ];
        for plain in plains {
            let object = result(&w, &f, &plain);
            assert_eq!(
                accept(&w, &object, &outbox),
                result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW),
                "{plain:?}"
            );
        }
    }

    /// A sending host has many rows to one host and can't tell which one a
    /// result answers before it opens: `accept_result_among` verifies and
    /// opens it once, then names the first row it answers, with the verdict
    /// `accept_result` gives against that row.
    #[test]
    fn a_result_is_matched_among_a_hosts_rows() {
        let w = World::new();
        let f = w.fields("host-b", "host-a");
        let other = "8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60";
        let first = ExpectedResult {
            message_id: other.into(),
            cancel_complete_ids: vec![],
            task_ids: vec![],
            ..expected(&w)
        };
        let rows = [first.clone(), expected(&w)];
        let among = |object: &SignedObject, rows: &[ExpectedResult]| {
            accept_result_among(
                object,
                &w.m,
                &w.recipient("host-a", true),
                rows,
                &w.encs,
                NOW,
            )
        };
        // (plaintext, the row it answers, the task it names no row holds)
        for (plain, row, unanswered) in [
            (status(ID), Some(1), None),
            (status(other), Some(0), None),
            (status("2c4a9e10-1f3b-4d5e-8a7b-9c0d1e2f3a4b"), None, None),
            (
                ResultPlain::Result {
                    task_id: REPLY_ID.into(),
                    reply: reply_to(REPLY_ID, 0),
                },
                Some(1),
                None,
            ),
            (
                ResultPlain::Result {
                    task_id: other.into(),
                    reply: reply_to(other, 0),
                },
                None,
                Some(other.to_string()),
            ),
        ] {
            let object = result(&w, &f, &plain);
            let judged = among(&object, &rows);
            assert_eq!(judged.row, row, "{plain:?}");
            assert_eq!(judged.unanswered_task, unanswered, "{plain:?}");
            let alone = match row {
                Some(i) => accept(&w, &object, &rows[i]),
                None => result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW),
            };
            assert_eq!(judged.verdict, alone, "{plain:?}");
        }
        // No row at all answers nothing; a row to another host refuses the
        // sender, as `accept_result` does.
        let object = result(&w, &f, &status(ID));
        let none = among(&object, &[]);
        assert_eq!(
            (none.verdict, none.row),
            (
                result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW),
                None
            )
        );
        let mut elsewhere = expected(&w);
        elsewhere.recipient.host_id = "host-c".into();
        let judged = among(&object, &[elsewhere]);
        assert_eq!(
            (judged.verdict, judged.row, judged.unanswered_task),
            (result_refused(NOT_THE_RECIPIENT, &object), None, None)
        );
    }

    #[test]
    fn a_result_is_checked_like_an_envelope() {
        let mut w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        let object = result(&w, &f, &status(ID));
        // Times.
        let late = accept_result(
            &object,
            &w.m,
            &w.recipient("host-a", true),
            &outbox,
            &w.encs,
            f.expires_at,
        );
        assert_eq!(late, result_refused_authenticated(EXPIRED));
        // Another recipient (host-c) is told nothing about it.
        let to_c = accept_result(
            &object,
            &w.m,
            &w.recipient("host-c", true),
            &outbox,
            &w.encs,
            NOW,
        );
        assert_eq!(to_c, result_refused(NOT_FOR_THIS_HOST, &object));
        // A wrong hash at the head it names; a junk signature.
        let mut bad = f.clone();
        bad.signed_at_head.hash = Hash32([5; 32]);
        let object2 = result(&w, &bad, &status(ID));
        assert_eq!(
            accept(&w, &object2, &outbox),
            result_refused(SIGNED_AT_HEAD_WRONG_HASH, &object2)
        );
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(
            accept(&w, &junk, &outbox),
            result_refused(BAD_SIGNATURE, &junk)
        );
        // A sealed part the signature never covered: unauthenticated.
        let flipped = edited(&object, |v| {
            let mut ct = crate::encoding::b64u_decode(v["ct"].as_str().unwrap()).unwrap();
            ct[3] ^= 1;
            v["ct"] = json!(b64u(&ct));
        });
        assert_eq!(
            accept(&w, &flipped, &outbox),
            result_refused(SEALED_HASH_MISMATCH, &flipped)
        );
        // B's head is beyond A's: pending, not refused.
        let before = w.m.clone();
        w.add_host("host-c", 2);
        let ahead = result(&w, &w.fields("host-b", "host-a"), &status(ID));
        assert_eq!(
            accept_result(
                &ahead,
                &before,
                &w.recipient("host-a", true),
                &outbox,
                &w.encs,
                NOW
            ),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );
        assert!(matches!(
            accept(&w, &ahead, &outbox),
            ResultVerdict::Accepted { .. }
        ));
    }

    /// host-work-v1 §11.5, "`result_id`": the sending host takes a result
    /// only when its reply's `result_id` is the derivation from the object's
    /// `task_id`; any other is refused authenticated, `result_id_mismatch`.
    #[test]
    fn a_results_reply_carries_its_tasks_result_id() {
        let mut w = World::new();
        let f = w.fields("host-b", "host-a");
        let outbox = expected(&w);
        // A recipient's UUID v4 task and a selector's UUID v5 task.
        for task in [ID2, REPLY_ID] {
            let plain = ResultPlain::Result {
                task_id: task.into(),
                reply: reply_to(task, 0),
            };
            let object = result(&w, &f, &plain);
            assert_eq!(
                accept(&w, &object, &outbox),
                ResultVerdict::Accepted {
                    plain,
                    sender: "host:host-b".into(),
                }
            );
        }
        // Another task's result_id (one the row holds too), or one of no
        // task of the row.
        let mismatched = |result_id: String| {
            let mut reply = reply_to(REPLY_ID, 0);
            reply.result_id = result_id;
            ResultPlain::Result {
                task_id: REPLY_ID.into(),
                reply,
            }
        };
        for other in [
            crate::session::host_work::result_id(ID2),
            crate::session::host_work::result_id("8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60"),
        ] {
            let object = result(&w, &f, &mismatched(other));
            assert_eq!(
                accept(&w, &object, &outbox),
                result_refused_authenticated(RESULT_ID_MISMATCH)
            );
        }
        // Refused whoever sent it: one of a host out of the project is no
        // data to keep.
        w.leave("host-b");
        let object = result(
            &w,
            &w.fields("host-b", "host-a"),
            &mismatched(crate::session::host_work::result_id(ID2)),
        );
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused_authenticated(RESULT_ID_MISMATCH)
        );
    }

    /// The `result_id` check's place (Atem's reading, agreed with Astation 2026-11-16; host-work-v1 §11.5):
    /// with the plaintext, before the outbox row, whatever the sender's
    /// standing. A result failing both checks is `result_id_mismatch`, and a
    /// removed host's mismatched result is refused, never kept as data.
    #[test]
    fn the_result_id_check_comes_before_the_row_and_the_standing() {
        let mut w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        let outside = "8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60";
        assert!(!outbox.task_ids.iter().any(|t| t == outside));
        let mismatched = |task: &str| {
            let mut reply = reply_to(task, 0);
            reply.result_id = crate::session::host_work::result_id(ID2);
            ResultPlain::Result {
                task_id: task.into(),
                reply,
            }
        };
        // A task outside the row, with another task's result_id: the
        // result_id check speaks first.
        let both = result(&w, &f, &mismatched(outside));
        assert_eq!(
            accept(&w, &both, &outbox),
            result_refused_authenticated(RESULT_ID_MISMATCH)
        );
        // The same task with its own result_id fails the row alone.
        let row_only = result(
            &w,
            &f,
            &ResultPlain::Result {
                task_id: outside.into(),
                reply: reply_to(outside, 0),
            },
        );
        assert_eq!(
            accept(&w, &row_only, &outbox),
            result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW)
        );
        // A removed host's: refused, where a matching one is kept as data.
        w.remove_host("host-b");
        let removed = result(&w, &f, &mismatched(REPLY_ID));
        assert_eq!(
            accept(&w, &removed, &outbox),
            result_refused_authenticated(RESULT_ID_MISMATCH)
        );
        let matching = ResultPlain::Result {
            task_id: REPLY_ID.into(),
            reply: reply_to(REPLY_ID, 0),
        };
        let kept = result(&w, &f, &matching);
        assert_eq!(
            accept(&w, &kept, &outbox),
            ResultVerdict::NotDelivered {
                plain: matching,
                sender: "host:host-b".into(),
                reason: NOT_DELIVERED_SENDER_REMOVED,
            }
        );
    }

    /// A result of a host this host may no longer message is not delivered
    /// but kept as data.
    #[test]
    fn a_result_of_a_host_out_of_the_project_is_kept_as_data() {
        let mut w = World::new();
        let outbox = expected(&w);
        w.leave("host-b");
        let f = w.fields("host-b", "host-a");
        for plain in [
            status(ID),
            ResultPlain::Result {
                task_id: REPLY_ID.into(),
                reply: reply_to(REPLY_ID, 0),
            },
        ] {
            let object = result(&w, &f, &plain);
            assert_eq!(
                accept(&w, &object, &outbox),
                ResultVerdict::NotDelivered {
                    plain,
                    sender: "host:host-b".into(),
                    reason: NOT_DELIVERED_NO_MESSAGING_PROJECT,
                }
            );
        }
        // A bad signature is refused, kept or not.
        let object = result(&w, &f, &status(ID));
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(
            accept(&w, &junk, &outbox),
            result_refused(BAD_SIGNATURE, &junk)
        );
        // Another host's signature isn't the sender's.
        let as_c = w.resigned(MailKind::Result, &object, &host_key_id("host-c", 1), |_| {});
        assert_eq!(
            accept(&w, &as_c, &outbox),
            result_refused(BAD_SIGNATURE, &as_c)
        );
        // It still has to answer the row, and to name a head this list has.
        let object = result(&w, &f, &status("8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60"));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW)
        );
        let mut bad = f.clone();
        bad.signed_at_head.hash = Hash32([5; 32]);
        let object = result(&w, &bad, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused(SIGNED_AT_HEAD_WRONG_HASH, &object)
        );
    }

    /// II.4.4: a result of a removed host is verified with the key it last
    /// held, and is kept as data.
    #[test]
    fn a_removed_hosts_result_is_kept_as_data() {
        let mut w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        w.remove_host("host-b");
        let kept = |plain: ResultPlain| ResultVerdict::NotDelivered {
            plain,
            sender: "host:host-b".into(),
            reason: NOT_DELIVERED_SENDER_REMOVED,
        };
        // Signed before the removal, and at it.
        let mut at_removal = f.clone();
        at_removal.signed_at_head = w.head();
        for f in [&f, &at_removal] {
            let object = result(&w, f, &status(ID));
            assert_eq!(accept(&w, &object, &outbox), kept(status(ID)));
        }
        // A bad signature, or another host's, is refused.
        let object = result(&w, &f, &status(ID));
        let junk = edited(&object, |v| v["sig"] = json!(b64u(&[1u8; 64])));
        assert_eq!(
            accept(&w, &junk, &outbox),
            result_refused(BAD_SIGNATURE, &junk)
        );
        let as_c = w.resigned(MailKind::Result, &object, &host_key_id("host-c", 1), |_| {});
        assert_eq!(
            accept(&w, &as_c, &outbox),
            result_refused(BAD_SIGNATURE, &as_c)
        );
        // The row's other rules hold: the answer, the head's hash.
        let object = result(&w, &f, &status("8b3e4c60-5d9f-4a0c-9e23-4f7b9c1d5e60"));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused_authenticated(DOES_NOT_ANSWER_OUTBOX_ROW)
        );
        let mut bad = f.clone();
        bad.signed_at_head.hash = Hash32([5; 32]);
        let object = result(&w, &bad, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused(SIGNED_AT_HEAD_WRONG_HASH, &object)
        );
        // A generation the list never gave the removed host, at a head the
        // list has: settled (past its head it would wait).
        let mut never = f.clone();
        never.sender.host_trust_gen = 2;
        never.signed_at_head = w.head();
        w.hosts
            .generate(host_key_id("host-b", 2), Alg::Ed25519)
            .unwrap();
        let mut row = outbox.clone();
        row.recipient.host_trust_gen = 2;
        let object = result(&w, &never, &status(ID));
        assert_eq!(
            accept_result(
                &object,
                &w.m,
                &w.recipient("host-a", true),
                &row,
                &w.encs,
                NOW
            ),
            result_refused(REMOVED_SENDER, &object)
        );
        // Out of the project and then removed: removed.
        let mut w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        w.leave("host-b");
        w.remove_host("host-b");
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            ResultVerdict::NotDelivered {
                plain: status(ID),
                sender: "host:host-b".into(),
                reason: NOT_DELIVERED_SENDER_REMOVED,
            }
        );
    }

    /// A removed host, once re-added, is judged by its newest key: a result
    /// with the key it held before the removal is for a generation this list
    /// has replaced.
    #[test]
    fn a_removed_hosts_result_beyond_our_head_waits_and_a_readded_one_is_stale() {
        let mut w = World::new();
        let outbox = expected(&w);
        let f = w.fields("host-b", "host-a");
        w.remove_host("host-b");
        let before = w.m.clone();
        let mut ahead = f.clone();
        w.add_host("host-c", 2);
        ahead.signed_at_head = w.head();
        let object = result(&w, &ahead, &status(ID));
        let verdict = |list: &Membership| {
            accept_result(
                &object,
                list,
                &w.recipient("host-a", true),
                &outbox,
                &w.encs,
                NOW,
            )
        };
        assert_eq!(
            verdict(&before),
            ResultVerdict::Pending {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            }
        );
        assert!(matches!(
            verdict(&w.m),
            ResultVerdict::NotDelivered {
                reason: NOT_DELIVERED_SENDER_REMOVED,
                ..
            }
        ));
        // Re-added at generation 2: the old key's result is stale.
        w.add_host("host-b", 2);
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused(STALE_SENDER_GENERATION, &object)
        );
    }

    #[test]
    fn a_removed_hosts_last_key_is_its_newest_add_host() {
        let mut w = World::new();
        // A current host and a host never named have none.
        assert_eq!(w.m.removed_host("host-a"), None);
        assert_eq!(w.m.removed_host("host-nobody"), None);
        w.add_host("host-a", 2);
        let newest = w.m.host("host-a").unwrap().clone();
        assert_eq!(newest.host_trust_gen, 2);
        w.remove_host("host-a");
        assert_eq!(w.m.host("host-a"), None);
        assert_eq!(w.m.removed_host("host-a"), Some(&newest));
        // The stored form and a replay agree.
        let back = Membership::from_stored(ACCOUNT, &w.m.genesis_hash(), &w.m.to_stored()).unwrap();
        assert_eq!(back.removed_host("host-a"), Some(&newest));
        // A re-add makes it current again, with its new key.
        w.add_host("host-a", 3);
        assert_eq!(w.m.removed_host("host-a"), None);
        assert_eq!(w.m.host("host-a").unwrap().host_trust_gen, 3);
    }

    #[test]
    fn a_results_head_before_the_senders_generation_is_refused() {
        let w = World::new();
        let outbox = expected(&w);
        let mut f = w.fields("host-b", "host-a");
        f.signed_at_head = Head {
            seq: 1,
            hash: w.m.entry_hash_at(1).unwrap(),
        };
        let object = result(&w, &f, &status(ID));
        assert_eq!(
            accept(&w, &object, &outbox),
            result_refused(GENERATION_AHEAD, &object)
        );
    }
}
