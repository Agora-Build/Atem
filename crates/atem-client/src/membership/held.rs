//! A pairing's held tail (#234 item 2, option B; owner decision 2026-12-20).
//!
//! After a Recovery Kit restore where every manager was lost, the
//! kit-restored manager's `recovery_add` is pending on each host for 24 h on
//! that host's own clock (§R9.5), and everything that manager signs is
//! deferred there meanwhile. A new host it pairs then receives a device list
//! whose tail, this host's own `add_host` (and `host_enc_key`) included,
//! waits for that recovery. The host pins the list up to the pending
//! `recovery_add` and **holds** the rest: its own 24 h start at the pin, and
//! once the recovery takes effect there the held entries apply as any
//! carriage would.
//!
//! - [`Membership::check_held`] verifies a held tail as it will apply once
//!   its recovery takes effect: every entry by signature and structure, as
//!   any entry, only the deferral on that recovery allowed. A deferral on
//!   anything else (a `kit: "lost"` `set_recovery_key`, a second recovery),
//!   or an entry that is invalid even then, refuses it.
//! - **A decision behind the held entries** (Atem's reading, for
//!   Astation's agreement; a newly paired, waiting host only): a
//!   `recovery_approve` or `recovery_veto` of the held recovery, signed by a
//!   native manager in effect at this host's committed head (never its
//!   subject, who holds nothing here yet, nor a manager the held entries
//!   add), valid where it stands once the recovery is in effect, and
//!   carried after the held entries, decides the recovery at this head at
//!   once ([`Membership::evaluate_holding`]; only the first decision by such a
//!   manager: if that one isn't valid there, none applies).
//!   **This departs from R9.5's "decisions apply in chain order"** on such a
//!   host: in chain order the decision would wait behind the deferred
//!   entries until the wait ends here, so an approval could never end this
//!   host's wait early, nor a veto cancel it. The owner's decision
//!   (2026-12-20, option B) has the wait end at the host's own 24 hours or
//!   another manager's approval, so the approval half is the owner's; an
//!   approval ends as the wait's end would (the held entries apply; the
//!   approval itself is then a valid entry with no effect). A veto cancels
//!   the recovery here, so its subject's entries, this host's `add_host`
//!   among them, never apply: the host is left unusable (fails closed) and
//!   is paired again once the account is secure. An existing host that
//!   first saw the recovery late still follows chain order: whether to
//!   align it is a separate question for Astation, and nothing here changes
//!   it.
//!
//! Pure, like the rest of the module: the host keeps the held tail durable
//! beside its list and decides when to apply it.
use super::entry::Action;
use super::{
    Check, Effect, Entry, Evaluation, HostNow, Invalid, Membership, RecoveryReason, RecoveryState,
    Stop,
};
use crate::canonical::StrictValue;
use crate::encoding::Hash32;

/// The entries a host holds back behind a `recovery_add` still pending on
/// it (module docs).
#[derive(Debug, Clone, PartialEq)]
pub struct HeldTail {
    /// The pending `recovery_add` they wait for (its `entry_hash`).
    pub on: Hash32,
    /// The held entries, in chain order: the first is the next entry after
    /// the head, deferred on `on`.
    pub entries: Vec<Entry>,
}

impl HeldTail {
    /// The newest held `add_host` of `host_id` (the pairing's own).
    pub fn add_host(&self, host_id: &str) -> Option<&super::entry::HostRecord> {
        self.entries.iter().rev().find_map(|e| match &e.action {
            Action::AddHost { host } if host.host_id == host_id => Some(host),
            _ => None,
        })
    }

    /// Whether `m` holds every held entry (the same entry at its `seq`).
    pub fn applied_in(&self, m: &Membership) -> bool {
        self.entries
            .iter()
            .all(|e| m.entry(e.seq).is_some_and(|ours| ours.hash() == e.hash()))
    }

    /// Whether `m` holds another entry at the `seq` of a held one: the held
    /// entries can never apply there.
    pub fn diverged_in(&self, m: &Membership) -> bool {
        self.entries
            .iter()
            .any(|e| m.entry(e.seq).is_some_and(|ours| ours.hash() != e.hash()))
    }
}

/// Why a tail can't be held ([`Membership::check_held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldRefusal {
    /// The verifier is frozen: nothing is held.
    Frozen,
    /// `on` names no entry pending here.
    NotPending,
    /// `on` is pending but isn't a `recovery_add` (a `kit: "lost"`
    /// `set_recovery_key`): only a recovery's deferral is held.
    NotARecovery,
    /// No entry, or the first one isn't the next entry deferred on `on`.
    NotDeferred,
    /// Entry `index` waits for another pending entry, even once `on` is in
    /// effect.
    DeferredAgain { index: usize, on: Hash32 },
    /// Entry `index` is invalid, even once `on` is in effect.
    Invalid { index: usize, reason: Invalid },
}

impl HeldRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            HeldRefusal::Frozen => "frozen",
            HeldRefusal::NotPending => "not_pending",
            HeldRefusal::NotARecovery => "not_a_recovery",
            HeldRefusal::NotDeferred => "not_deferred",
            HeldRefusal::DeferredAgain { .. } => "deferred_again",
            HeldRefusal::Invalid { .. } => "invalid",
        }
    }
}

impl std::fmt::Display for HeldRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeldRefusal::Frozen => f.write_str("the device list is frozen"),
            HeldRefusal::NotPending => f.write_str("no such recovery is pending"),
            HeldRefusal::NotARecovery => {
                f.write_str("the pending entry isn't a recovery_add (a kit replacement)")
            }
            HeldRefusal::NotDeferred => {
                f.write_str("the first held entry isn't deferred on the recovery")
            }
            HeldRefusal::DeferredAgain { index, .. } => write!(
                f,
                "held entry {index} waits for another pending entry even once the recovery is in effect"
            ),
            HeldRefusal::Invalid { index, reason } => {
                write!(f, "held entry {index} is invalid ({reason})")
            }
        }
    }
}

/// What a held tail will do ([`Membership::check_held`]).
#[derive(Debug, Clone)]
pub struct HeldCheck {
    /// The list as it will stand once the recovery takes effect, every held
    /// entry appended: a preview to read, never to pin or store (its record
    /// of the recovery reads `approved` only so the held entries verify).
    preview: Membership,
    /// The first decision of the recovery among the held entries signed by
    /// a manager in effect at this head: its index and the state it
    /// decides (module docs).
    pub decision: Option<(usize, RecoveryState)>,
}

impl HeldCheck {
    /// The list as it will stand once the recovery takes effect (the
    /// pairing checks read it): never to pin or store.
    pub fn preview(&self) -> &Membership {
        &self.preview
    }

    /// The list a manager's approval among the held entries commits (the
    /// recovery `approved` at this head, every held entry appended): `None`
    /// unless the first decision is an approval.
    pub fn approved(self) -> Option<Membership> {
        matches!(self.decision, Some((_, RecoveryState::Active))).then_some(self.preview)
    }
}

impl Membership {
    /// The pending `recovery_add` `on`'s record index.
    fn held_record(&self, on: &Hash32) -> Result<usize, HeldRefusal> {
        let index = self
            .records
            .iter()
            .position(|r| r.entry_hash == *on && r.state() == RecoveryState::Pending)
            .ok_or(HeldRefusal::NotPending)?;
        let entry = self
            .entry(self.records[index].seq)
            .expect("a record names a stored entry");
        match entry.action {
            Action::RecoveryAdd { .. } => Ok(index),
            _ => Err(HeldRefusal::NotARecovery),
        }
    }

    /// What `entry` decides about the pending recovery `on` here: a
    /// `recovery_approve` or `recovery_veto` of it signed by a native
    /// manager in effect at this head (module docs).
    fn held_decision(&self, on: &Hash32, entry: &Entry) -> Option<RecoveryState> {
        let state = match &entry.action {
            Action::RecoveryApprove { target } if target == on => RecoveryState::Active,
            Action::RecoveryVeto { target } if target == on => RecoveryState::Cancelled,
            _ => return None,
        };
        self.current_manager_key(&entry.signer)
            .is_some()
            .then_some(state)
    }

    /// Verifies `tail` as it will apply once its recovery takes effect here
    /// (module docs): the recovery a `recovery_add` pending here, the first
    /// held entry the next one and deferred on it, and every held entry
    /// valid on the list with the recovery in effect, none deferred on
    /// anything else. `now` is only the clock the preview's records read.
    pub fn check_held(&self, tail: &HeldTail, now: &HostNow) -> Result<HeldCheck, HeldRefusal> {
        if self.frozen.is_some() {
            return Err(HeldRefusal::Frozen);
        }
        let record = self.held_record(&tail.on)?;
        let first = tail.entries.first().ok_or(HeldRefusal::NotDeferred)?;
        match self.check_next(first) {
            Check::Deferred(on) if on == tail.on => {}
            Check::Deferred(on) => return Err(HeldRefusal::DeferredAgain { index: 0, on }),
            Check::Invalid(reason) => return Err(HeldRefusal::Invalid { index: 0, reason }),
            Check::Valid => return Err(HeldRefusal::NotDeferred),
        }
        let mut preview = self.clone();
        let head = preview.head().seq;
        preview.decide(
            record,
            RecoveryState::Active,
            RecoveryReason::Approved,
            head,
            now,
            &mut Vec::new(),
        );
        let mut decision = None;
        for (index, entry) in tail.entries.iter().enumerate() {
            match preview.check_next(entry) {
                Check::Valid => {}
                Check::Deferred(on) => return Err(HeldRefusal::DeferredAgain { index, on }),
                Check::Invalid(reason) => return Err(HeldRefusal::Invalid { index, reason }),
            }
            if decision.is_none() {
                decision = self
                    .held_decision(&tail.on, entry)
                    .map(|state| (index, state));
            }
            preview.append(entry.clone(), now, &mut Vec::new());
        }
        Ok(HeldCheck { preview, decision })
    }

    /// Decides the pending recovery `on` at this head: `Active`
    /// (`approved`) or `Cancelled` (`vetoed`), for a signed decision found
    /// behind its held entries ([`Self::check_held`]; only
    /// [`Self::evaluate_holding`] calls it). Nothing for any other state, or
    /// when `on` isn't a `recovery_add` pending here.
    pub(crate) fn decide_held(
        &mut self,
        on: &Hash32,
        state: RecoveryState,
        now: &HostNow,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let reason = match state {
            RecoveryState::Active => RecoveryReason::Approved,
            RecoveryState::Cancelled => RecoveryReason::Vetoed,
            RecoveryState::Pending => return effects,
        };
        let Ok(record) = self.held_record(on) else {
            return effects;
        };
        let head = self.head().seq;
        self.decide(record, state, reason, head, now, &mut effects);
        effects
    }

    /// [`Membership::evaluate`] for a host holding a tail behind the
    /// pending recovery `on`: a carriage that stops at an entry deferred on
    /// `on` and carries, after it, a decision of `on` by a manager in effect
    /// here (the entries up to it verified as [`Self::check_held`] does)
    /// has that decision applied at the stop, and the carriage evaluated on
    /// from there. Any other carriage is evaluated as is.
    pub fn evaluate_holding(
        &self,
        carried: &[StrictValue],
        on: &Hash32,
        now: &HostNow,
    ) -> Evaluation {
        let eval = self.evaluate(carried, now);
        let Some(Stop::Deferred { index, on: stopped }) = eval.stop.clone() else {
            return eval;
        };
        if stopped != *on {
            return eval;
        }
        let base = &eval.next;
        let tail = &eval.carried[index..];
        let Some(at) = tail
            .iter()
            .position(|entry| base.held_decision(on, entry).is_some())
        else {
            return eval;
        };
        let held = HeldTail {
            on: *on,
            entries: tail[..=at].to_vec(),
        };
        let Some((_, state)) = base.check_held(&held, now).ok().and_then(|c| c.decision) else {
            return eval;
        };
        let mut decided = base.clone();
        let effects = decided.decide_held(on, state, now);
        let rest = decided.evaluate(&carried[index..], now);
        let mut all = eval.effects;
        all.extend(effects);
        all.extend(rest.effects);
        Evaluation {
            next: rest.next,
            carried: eval.carried,
            appended: eval.appended + rest.appended,
            effects: all,
            stop: rest.stop.map(|stop| shifted(stop, index)),
        }
    }
}

/// A stop of a carriage evaluated from `by` on, indexed in the whole one.
fn shifted(stop: Stop, by: usize) -> Stop {
    match stop {
        Stop::Frozen => Stop::Frozen,
        Stop::Invalid { index, reason } => Stop::Invalid {
            index: index + by,
            reason,
        },
        Stop::NeedBefore { index, seq } => Stop::NeedBefore {
            index: index + by,
            seq,
        },
        Stop::Deferred { index, on } => Stop::Deferred {
            index: index + by,
            on,
        },
        Stop::Conflict { index, outcome } => Stop::Conflict {
            index: index + by,
            outcome,
        },
        Stop::UnknownAction { index, unknown } => Stop::UnknownAction {
            index: index + by,
            unknown,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Log L, R7 (the kit's `recovery_add` of dev-newmac) and K7_lost of
    /// `r9-vectors-membership-log`, by label.
    fn vector(label: &str) -> Entry {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../designs/protocol/fixtures/r9-vectors-membership-log.json"
        );
        let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let wire = ["log", "others"]
            .iter()
            .flat_map(|list| file[*list].as_array().unwrap().iter())
            .find(|v| v["label"] == label)
            .map(|v| v["entry"].clone())
            .unwrap();
        Entry::from_strict(&StrictValue::parse(wire.to_string().as_bytes(), usize::MAX).unwrap())
            .unwrap()
    }

    fn list(labels: &[&str]) -> Membership {
        let entries: Vec<Entry> = labels.iter().map(|l| vector(l)).collect();
        Membership::verify_chain("acct-test-1", &entries[0].hash(), &entries, &now())
            .unwrap()
            .membership
    }

    fn now() -> HostNow {
        HostNow {
            wall_ms: 1_793_264_200_000,
            mono_ms: 5_000,
            boot_id: "boot".into(),
        }
    }

    const L: [&str; 6] = ["E1", "E2", "E3", "E4", "E5", "E6"];

    /// A decision found behind the held entries is recorded as a host
    /// records any (`approved` or `vetoed`, at the head), and only on a
    /// `recovery_add` pending here: never a kit replacement, a state that
    /// decides nothing, or a recovery already decided.
    #[test]
    fn decide_held_acts_only_on_a_pending_recovery_add() {
        let mut m = list(&[L.as_slice(), &["K7_lost"]].concat());
        let k7 = vector("K7_lost").hash();
        assert!(m.decide_held(&k7, RecoveryState::Active, &now()).is_empty());
        assert_eq!(m.record(&k7).unwrap().state(), RecoveryState::Pending);
        let mut m = list(&[L.as_slice(), &["R7"]].concat());
        let r7 = vector("R7").hash();
        assert!(
            m.decide_held(&r7, RecoveryState::Pending, &now())
                .is_empty()
        );
        assert!(
            !m.decide_held(&r7, RecoveryState::Cancelled, &now())
                .is_empty()
        );
        let record = m.record(&r7).unwrap();
        assert_eq!(record.state(), RecoveryState::Cancelled);
        assert_eq!(
            record.decision.as_ref().map(|d| (d.reason, d.at_seq)),
            Some((RecoveryReason::Vetoed, 7))
        );
        assert!(m.decide_held(&r7, RecoveryState::Active, &now()).is_empty());
    }

    /// The preview never reads as an approval: without a decision among the
    /// held entries, `approved` gives nothing.
    #[test]
    fn a_preview_without_an_approval_is_never_the_approved_list() {
        let base = list(&[L.as_slice(), &["R7"]].concat());
        let held = HeldTail {
            on: vector("R7").hash(),
            entries: vec![vector("N8")],
        };
        let check = base.check_held(&held, &now()).unwrap();
        assert_eq!(check.decision, None);
        assert_eq!(check.preview().head().seq, 8);
        assert!(check.approved().is_none());
        // The base list is never decided by a check.
        assert_eq!(
            base.record(&held.on).unwrap().state(),
            RecoveryState::Pending
        );
    }
}
