//! The host's reading of the Station's answers to its puts
//! (e2e-encryption.md "Unlock custody (#234)", "The host's reading of the
//! answers" and "Order"; agreed with Astation, #120 7727695614). The
//! Station is trusted for availability only, so its answers move nothing
//! unless they carry a copy the host can check.
//!
//! - The host keeps a durable **write log** ([`WriteLog`]): for each copy
//!   it puts, its generation, epoch, kid and `sealed_hash` ([`Written`]),
//!   written before the put. Where it lives is the cred agent's (plan
//!   ruling O1: `cred/state.json`'s custody object); a log pruned to its
//!   running and last complete rotations keeps its highest order
//!   ([`WriteLog::retain`]).
//! - An answer counts only through its `stored` object, and only once that
//!   object verifies under the host's own newest `add_host` key (a read's
//!   steps 1 to 7, at the host's committed head) and is a copy of this host.
//!   An answer without one, with one that doesn't verify, or that refused
//!   the put, changes nothing: the host puts again later ([`AnswerAction::Retry`]).
//! - **Done**: the verified object is in the write log with this
//!   rotation's generation, epoch and kid. That covers `stored`,
//!   `unchanged`, and a `custody_conflict` naming another sealing of the
//!   same rotation (an earlier put whose answer was lost, sealed again by a
//!   restarted runtime). The copy must be for the put's own custodian: an
//!   answer naming this rotation's copy for another custodian is no answer
//!   about this slot, and moves nothing (**Atem's reading, for Astation's
//!   agreement**: "the custodian's put is done"; only a Station that answers
//!   with another slot's copy, or a host that matched an answer to the wrong
//!   put, sees it).
//! - **Its own**: a verified copy is the host's own only if it is in the
//!   write log, or its `key_check` is the one the host computes over a key
//!   it holds ([`HeldKeys`]: the current file's key while unlocked, and
//!   `.next`'s during a rotation). A kid alone proves nothing: kids are in
//!   clear in every stored body.
//! - **The next epoch**: a verified copy of its own that isn't this
//!   rotation starts the rotation again at one more than the larger of the
//!   write log's highest epoch for the generation and that copy's
//!   ([`AnswerAction::NextEpoch`], [`WriteLog::next_epoch`]): `custody_superseded`
//!   after `cred/state.json` came back from a backup, or a
//!   `custody_conflict` naming another kid of its own at this epoch.
//! - **Alarm** ([`AnswerAction::Alarm`]; runtime.log, `atem status`; the
//!   remedy: let running work finish, then `atem unpair`, then `atem pair`,
//!   whose new generation orders above any epoch a forger wrote; owner
//!   decision 2026-12-16, `atem pair verify --again` dropped): a verified
//!   copy it never wrote (its `host_channel_key` leaked); a copy naming a
//!   kid it holds with any other `key_check` (a forgery, such as the current
//!   kid at epoch 2^53−1 with a garbage key), logged or not: a copy the log
//!   holds (its generation, epoch, kid and `sealed_hash`) re-signed under
//!   another `key_check` is the host's own sealed part under a key check
//!   that opens nothing; a next epoch beyond 2^53−1.
//!
//! **What no honest Station answers** moves nothing (**Atem's readings, for
//! Astation's agreement**; host-side, no wire change):
//! - A copy below the put's order ([`Retry::BelowThePut`]): `stored`
//!   carries the put itself, `unchanged` and `custody_conflict` a copy at
//!   its order, `custody_superseded` a higher one. Read as before, the
//!   host's own copy that O1's pruning dropped from the log would raise a
//!   false "never written" alarm, at a Station's will, and a logged one
//!   would restart the rotation for nothing.
//! - A copy of another generation than the put's
//!   ([`Retry::OtherGeneration`]): the put is an older generation's, its
//!   answer read after the host's own `add_host` moved; no epoch is computed
//!   across generations.
//!
//! **For the runtime and the agent (rows 8 and 9).** A rotation the host
//! abandons (restarted at [`AnswerAction::NextEpoch`], or after an alarm)
//! must retire its puts' request ids, so their late answers are drained and
//! never read: such an answer is consistent with its own [`PutRef`], and
//! once the log's pruning dropped that rotation's entries, its copy would
//! read as never written.
use zeroize::Zeroizing;

use super::object::{CustodyBody, CustodyObject, Order, STORAGE_KEY_BYTES};
use super::reader::check_signed;
use super::station::Outcome;
use super::{Code, CustodyResult, Refusal};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::encoding::Hash32;
use crate::membership::Membership;

/// One copy in the write log: what the host wrote before putting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    pub sealed_hash: Hash32,
}

impl Written {
    /// The entry for a copy's body (the agent logs a body it sealed before
    /// the runtime signs it).
    pub fn of(body: &CustodyBody) -> Written {
        Written {
            host_trust_gen: body.rotation.host_trust_gen,
            epoch: body.rotation.epoch,
            storage_kid: body.rotation.storage_kid.clone(),
            sealed_hash: body.sealed_hash,
        }
    }
}

/// The host's write log: every copy it put (or is about to), and the
/// highest order it ever wrote, which pruning keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteLog {
    written: Vec<Written>,
    highest: Option<Order>,
}

impl WriteLog {
    /// Logs a copy (before its put), raising the highest order.
    pub fn write(&mut self, written: Written) {
        self.raise_highest(Order {
            host_trust_gen: written.host_trust_gen,
            epoch: written.epoch,
        });
        if !self.written.contains(&written) {
            self.written.push(written);
        }
    }

    /// The highest order written, which a pruned log keeps (read back from
    /// the host's state): never lowered.
    pub fn raise_highest(&mut self, order: Order) {
        if self.highest.is_none_or(|h| order > h) {
            self.highest = Some(order);
        }
    }

    /// Keeps only the entries `keep` keeps (plan ruling O1: the running
    /// rotation's and the last complete one's), and the highest order.
    pub fn retain(&mut self, keep: impl FnMut(&Written) -> bool) {
        self.written.retain(keep);
    }

    pub fn entries(&self) -> &[Written] {
        &self.written
    }

    pub fn highest(&self) -> Option<Order> {
        self.highest
    }

    /// Whether `body`'s copy is in the log: its generation, epoch, kid and
    /// `sealed_hash`.
    pub fn holds(&self, body: &CustodyBody) -> bool {
        self.written.contains(&Written::of(body))
    }

    /// The highest epoch written for `host_trust_gen` (0: none).
    pub fn highest_epoch(&self, host_trust_gen: u64) -> u64 {
        let kept = self
            .highest
            .filter(|h| h.host_trust_gen == host_trust_gen)
            .map_or(0, |h| h.epoch);
        self.written
            .iter()
            .filter(|w| w.host_trust_gen == host_trust_gen)
            .map(|w| w.epoch)
            .fold(kept, u64::max)
    }

    /// A rotation's epoch in `host_trust_gen` ("Order"): one more than the
    /// larger of the log's highest epoch for the generation and `seen`, the
    /// highest epoch of a copy of its own a Station answer carried. `None`
    /// past 2^53−1: the alarm, not a rotation.
    pub fn next_epoch(&self, host_trust_gen: u64, seen: Option<u64>) -> Option<u64> {
        self.highest_epoch(host_trust_gen)
            .max(seen.unwrap_or(0))
            .checked_add(1)
            .filter(|epoch| *epoch <= MAX_SAFE_INTEGER)
    }
}

/// The storage keys the host holds, by kid: the current file's while
/// unlocked, and `.next`'s during a rotation. Wiped when dropped; its
/// `Debug` names the kids only.
#[derive(Clone, Default)]
pub struct HeldKeys {
    keys: Vec<(String, Zeroizing<[u8; STORAGE_KEY_BYTES]>)>,
}

impl HeldKeys {
    /// Holds `key` under `storage_kid` (replacing a key held under it).
    pub fn hold(&mut self, storage_kid: impl Into<String>, key: &[u8; STORAGE_KEY_BYTES]) {
        let storage_kid = storage_kid.into();
        self.keys.retain(|(kid, _)| *kid != storage_kid);
        self.keys.push((storage_kid, Zeroizing::new(*key)));
    }

    /// Whether a key is held under `storage_kid`.
    pub fn holds(&self, storage_kid: &str) -> bool {
        self.key(storage_kid).is_some()
    }

    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|(kid, _)| kid.as_str())
    }

    fn key(&self, storage_kid: &str) -> Option<&[u8; STORAGE_KEY_BYTES]> {
        self.keys
            .iter()
            .find(|(kid, _)| kid == storage_kid)
            .map(|(_, key)| &**key)
    }

    /// Whether `body`'s `key_check` is the one computed over the key held
    /// under its kid.
    fn checks(&self, body: &CustodyBody) -> bool {
        self.key(&body.rotation.storage_kid)
            .is_some_and(|key| body.rotation.key_check(key) == body.key_check)
    }
}

impl std::fmt::Debug for HeldKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKeys")
            .field("kids", &self.kids().collect::<Vec<_>>())
            .finish()
    }
}

/// The put an answer answers: the host, the rotation (its order and kid)
/// and the custodian whose slot it named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutRef {
    pub host_id: String,
    pub order: Order,
    pub storage_kid: String,
    pub device_id: String,
}

impl PutRef {
    /// The put of `object` (the copy the host put).
    pub fn of(object: &CustodyObject) -> PutRef {
        PutRef::of_body(object.body())
    }

    /// The put of a copy with `body` (the agent knows its bodies).
    pub fn of_body(body: &CustodyBody) -> PutRef {
        PutRef {
            host_id: body.rotation.host_id.clone(),
            order: body.order(),
            storage_kid: body.rotation.storage_kid.clone(),
            device_id: body.custodian.device_id.clone(),
        }
    }
}

/// Why the host raises the alarm: each needs the host paired again (let
/// running work finish, then `atem unpair`, then `atem pair`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alarm {
    /// A verified copy the host never wrote: its `host_channel_key` leaked.
    NeverWritten,
    /// A copy naming a kid the host holds, with another `key_check`: a
    /// forgery.
    ForgedKeyCheck,
    /// The next epoch would pass 2^53−1.
    EpochOverflow,
}

impl Alarm {
    /// A stable code.
    pub const fn code(self) -> &'static str {
        match self {
            Alarm::NeverWritten => "never_written",
            Alarm::ForgedKeyCheck => "forged_key_check",
            Alarm::EpochOverflow => "epoch_overflow",
        }
    }

    /// Why, in words (the vectors' `why`).
    pub const fn why(self) -> &'static str {
        match self {
            Alarm::NeverWritten => {
                "a copy the host never wrote, under its own key: let running work finish, then atem unpair, then atem pair"
            }
            Alarm::ForgedKeyCheck => {
                "forgery: a copy naming a kid the host holds, with another key_check: let running work finish, then atem unpair, then atem pair"
            }
            Alarm::EpochOverflow => {
                "the next epoch would pass 2^53-1: let running work finish, then atem unpair, then atem pair"
            }
        }
    }
}

/// Why an answer moves nothing: the host puts again later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Retry {
    /// The Station refused the put (whatever `stored` it carried).
    Refused(Outcome),
    /// No `stored`, or one that doesn't verify under the host's own newest
    /// key at its committed head, or another host's copy: why.
    Unverified(Refusal),
    /// This rotation's copy of its own, for another custodian than the
    /// put's (Atem's reading).
    OtherCustodian,
    /// A copy below the put's order, which no honest Station answers (Atem's
    /// reading).
    BelowThePut,
    /// A copy of another generation than the put's: the put is an older
    /// generation's (Atem's reading).
    OtherGeneration,
}

/// What the host does with an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerAction {
    /// The custodian's put is done.
    Done,
    /// Start the rotation again at this epoch.
    NextEpoch(u64),
    /// Raise the alarm (runtime.log, `atem status`); the host needs pairing
    /// again (`atem unpair`, then `atem pair`).
    Alarm(Alarm),
    /// Nothing moves: put again later.
    Retry(Retry),
}

impl AnswerAction {
    /// The vectors' `action`.
    pub const fn code(&self) -> &'static str {
        match self {
            AnswerAction::Done => "done",
            AnswerAction::NextEpoch(_) => "next_epoch",
            AnswerAction::Alarm(_) => "alarm",
            AnswerAction::Retry(_) => "retry",
        }
    }

    /// Why, in words (the vectors' `why`).
    pub fn why(&self) -> &str {
        match self {
            AnswerAction::Done => "this rotation's copy, in the write log",
            AnswerAction::NextEpoch(_) => "past its write log and the Station's copy, its own",
            AnswerAction::Alarm(alarm) => alarm.why(),
            AnswerAction::Retry(Retry::Refused(outcome)) => outcome.as_str(),
            AnswerAction::Retry(Retry::Unverified(_)) => {
                "the answer's object doesn't verify: nothing moves"
            }
            AnswerAction::Retry(Retry::OtherCustodian) => {
                "this rotation's copy for another custodian: nothing moves"
            }
            AnswerAction::Retry(Retry::BelowThePut) => {
                "a copy below the put: no Station answers so"
            }
            AnswerAction::Retry(Retry::OtherGeneration) => {
                "an answer to another generation's put: nothing moves"
            }
        }
    }
}

/// The host's reading of a `custody_put_result` (the module docs give the
/// rules): its `outcome` and `stored` (the object's exact bytes, `None`
/// when absent), the put it answers, the host's write log and held keys,
/// and its committed device list `list`.
pub fn read_answer(
    outcome: Outcome,
    stored: Option<&[u8]>,
    put: &PutRef,
    log: &WriteLog,
    held: &HeldKeys,
    list: &Membership,
) -> AnswerAction {
    if !outcome.carries_stored() {
        return AnswerAction::Retry(Retry::Refused(outcome));
    }
    let copy = match verified(stored, put, list) {
        Ok(copy) => copy,
        Err(refusal) => return AnswerAction::Retry(Retry::Unverified(refusal)),
    };
    let body = copy.body();
    if body.rotation.host_trust_gen != put.order.host_trust_gen {
        return AnswerAction::Retry(Retry::OtherGeneration);
    }
    if body.order() < put.order {
        return AnswerAction::Retry(Retry::BelowThePut);
    }
    let kid = &body.rotation.storage_kid;
    if held.holds(kid) && !held.checks(body) {
        return AnswerAction::Alarm(Alarm::ForgedKeyCheck);
    }
    let logged = log.holds(body);
    if logged && body.order() == put.order && *kid == put.storage_kid {
        return if body.custodian.device_id == put.device_id {
            AnswerAction::Done
        } else {
            AnswerAction::Retry(Retry::OtherCustodian)
        };
    }
    // Held kids were judged above: an unlogged copy is its own only by the
    // key it names.
    if !logged && !held.checks(body) {
        return AnswerAction::Alarm(Alarm::NeverWritten);
    }
    match log.next_epoch(put.order.host_trust_gen, Some(body.rotation.epoch)) {
        Some(epoch) => AnswerAction::NextEpoch(epoch),
        None => AnswerAction::Alarm(Alarm::EpochOverflow),
    }
}

/// `stored`, read and verified (a read's steps 1 to 7 at the host's
/// committed head) as a copy of the put's host.
fn verified(
    stored: Option<&[u8]>,
    put: &PutRef,
    list: &Membership,
) -> CustodyResult<CustodyObject> {
    let stored = stored.ok_or_else(|| Refusal::new(Code::Malformed, "no stored object"))?;
    let copy = CustodyObject::parse(stored)?;
    check_signed(&copy, list)?;
    if copy.body().rotation.host_id != put.host_id {
        return Err(Refusal::new(
            Code::NotThisHost,
            format!(
                "a copy of {}, not {}",
                copy.body().rotation.host_id,
                put.host_id
            ),
        ));
    }
    Ok(copy)
}
