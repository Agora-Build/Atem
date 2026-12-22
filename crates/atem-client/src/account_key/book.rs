//! What a host keeps and what counts (e2e-encryption.md "K rotation v2
//! (#234)", "Pending items" and "What counts on the host"), as pure
//! functions over the host's committed device list: the cred agent keeps
//! the [`KeyBook`] (in `cred/state.json`), offers it each item, and asks it
//! what counts ([`KeyBook::status`]).
//!
//! - **The current kid** is `kids[0]` of the newest `k_backup` at the
//!   committed head; none means **no key yet**: no state counts, and sealed
//!   writes queue, never plain text.
//! - **The counting state** is the applied state naming the current kid,
//!   `on` over `enabling`. A state for another kid never counts (a new
//!   `k_backup` stops the old kid's state counting).
//! - **What was applied stays applied**: an applied state keeps counting for
//!   its kid after its signer is removed or demoted (a signer's authority is
//!   judged once, at the head the host applied it at).
//! - **Pending items** (agreed: at most 8 per account, judged again when the
//!   list moves): kept with their exact bytes; identical bytes already
//!   pending are pending again, no second copy; judged again at every move
//!   of the committed head ([`KeyBook::list_moved`]) and the `locked` grants
//!   at every unlock (the same call, unlocked); a final judgement (applied
//!   or refused) removes them. Atem's readings R-7 and R-8: a ninth drops
//!   the oldest (the hint loop resends, so a dropped item costs a resend,
//!   never a stuck host), and each is kept at most 24 h on the host's wall
//!   clock ([`PENDING_TTL_MS`]).
//!
//! **Retired kids** (Atem's reading R-9, amended after review): when an `on`
//! for kid X applies, every kid the newest `k_backup` lists after X then is
//! retired, durably and for good: it never opens again (and never seals),
//! whatever kid is current later. So a key a removed device holds stays
//! refused through the next rotation, as v1's ring dropped it at `on`.
//!
//! **Seal and keyed hash** only under the current kid, only while its `K`
//! is held, a state counts and the kid isn't retired
//! ([`KeyStatus::may_seal`]). **Open** under a listed kid with its `K`
//! held that isn't retired: the current kid, or another listed kid until
//! the counting state is `on` ([`KeyStatus::may_open`]).
use std::collections::{BTreeSet, VecDeque};

use serde_json::{Value, json};

use super::report::MigrationReport;
use super::statements::{AccountStateV2, KGrantWire, KeyMode, SignedStatement, state_hash};
use super::verify::{CheckedKGrant, HostKeyIdentity, check_k_grant, check_state, listed_kids};
use super::{KeyCode, KeyRefusal};
use crate::encoding::Hash32;
use crate::membership::{Head, Membership};

/// At most this many items are kept pending per account.
pub const MAX_PENDING: usize = 8;
/// A pending item is kept at most this long on the host's wall clock.
pub const PENDING_TTL_MS: u64 = 86_400_000;
/// At most this many applied states are kept: one `enabling` and one `on`
/// for each kid a `k_backup` may list (8).
pub const MAX_APPLIED: usize = 16;
/// At most this many retired kids are kept; past it, the retired kids the
/// newest `k_backup` no longer lists go first (their `K` is wiped and an
/// unlisted kid never opens).
pub const MAX_RETIRED: usize = 256;
/// At most this many dropped items wait for [`KeyBook::take_dropped`] (the
/// oldest forgotten first: they are only logged).
pub const MAX_DROPPED: usize = 64;

/// What the host made of one item: `applied`, `duplicate`, `pending` (kept,
/// with its code) or `refused` (with its code and why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    Duplicate,
    Pending(KeyCode),
    Refused(KeyRefusal),
}

impl Outcome {
    /// A refusal as the host takes it: pending for a pending code, else
    /// refused.
    pub fn of_refusal(refusal: KeyRefusal) -> Outcome {
        if refusal.is_pending() {
            Outcome::Pending(refusal.code)
        } else {
            Outcome::Refused(refusal)
        }
    }

    /// Step 8 on what the cred agent's install did: a new key `applied`,
    /// the same bytes already held `duplicate`, other bytes under the kid
    /// `key_conflict` (Atem's reading R-6: one kid never names two keys).
    pub fn of_installed(installed: Installed) -> Outcome {
        match installed {
            Installed::New => Outcome::Applied,
            Installed::Same => Outcome::Duplicate,
            Installed::Conflict => Outcome::Refused(KeyRefusal::new(
                KeyCode::KeyConflict,
                "the host holds another key under this kid",
            )),
        }
    }

    /// `applied`, `duplicate`, `pending` or `refused`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Applied => "applied",
            Outcome::Duplicate => "duplicate",
            Outcome::Pending(_) => "pending",
            Outcome::Refused(_) => "refused",
        }
    }

    /// The code of a pending or refused item.
    pub fn code(&self) -> Option<KeyCode> {
        match self {
            Outcome::Pending(code) => Some(*code),
            Outcome::Refused(refusal) => Some(refusal.code),
            Outcome::Applied | Outcome::Duplicate => None,
        }
    }
}

/// What the cred agent's install of a granted `K` did (its key ring keyed
/// by kid; the sealed file written before the answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    /// A kid it didn't hold.
    New,
    /// The kid held with the same bytes.
    Same,
    /// The kid held with other bytes: nothing changed.
    Conflict,
}

/// An applied state: its exact wire and what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    pub signed: SignedStatement,
    pub state: AccountStateV2,
}

impl AppliedState {
    /// `SHA-256` of the statement bytes: what a migration report names.
    pub fn state_hash(&self) -> Hash32 {
        state_hash(&self.signed.statement)
    }
}

/// A pending item's exact wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingKind {
    State(SignedStatement),
    Grant(KGrantWire),
}

impl PendingKind {
    fn statement(&self) -> &[u8] {
        match self {
            PendingKind::State(s) => &s.statement,
            PendingKind::Grant(g) => &g.statement,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            PendingKind::State(_) => "state",
            PendingKind::Grant(_) => "grant",
        }
    }

    fn wire(&self) -> Value {
        match self {
            PendingKind::State(s) => s.to_json(),
            PendingKind::Grant(g) => g.to_json(),
        }
    }
}

/// An item kept pending: its wire, its latest pending code, and when it
/// was first kept (host wall clock, ms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    pub item: PendingKind,
    pub code: KeyCode,
    pub kept_at: u64,
}

impl PendingItem {
    /// `SHA-256` of its statement bytes: how the host names it (a state's
    /// `state_hash`).
    pub fn id(&self) -> Hash32 {
        Hash32::of(self.item.statement())
    }
}

/// A grant judged: one to open with the device key (steps 1 to 6 passed),
/// or its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantStep {
    Open(Box<CheckedKGrant>),
    Done(Outcome),
}

/// What [`KeyBook::list_moved`] did with the pending items: each state and
/// grant judged finally (by statement hash), the grants to open now, and
/// the items dropped at the end of their 24 h. A grant to open stays
/// pending until the caller settles it ([`KeyBook::settle_grant`]) once its
/// install is durable or refused: an install that fails loses nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rejudged {
    pub states: Vec<(Hash32, Outcome)>,
    pub grants: Vec<(Hash32, Outcome)>,
    pub grants_to_open: Vec<CheckedKGrant>,
    pub dropped: Vec<Hash32>,
}

/// What a host needs from a manager (the `key_needed` hint's `need`; Atem's
/// reading R-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyNeed {
    /// The current kid's `K` isn't held (agreed).
    Grant,
    /// The `K` is held, no state counts.
    State,
    /// `enabling` counts and this host's migration report for it is ready,
    /// with nothing left (`remaining` 0): while rows are left a manager
    /// can't sign `on` (the Station refuses `migration_incomplete`), so none
    /// is asked.
    On,
}

impl KeyNeed {
    pub const ALL: [KeyNeed; 3] = [KeyNeed::Grant, KeyNeed::State, KeyNeed::On];

    pub const fn as_str(self) -> &'static str {
        match self {
            KeyNeed::Grant => "grant",
            KeyNeed::State => "state",
            KeyNeed::On => "on",
        }
    }

    pub fn of_str(need: &str) -> Option<KeyNeed> {
        KeyNeed::ALL.into_iter().find(|n| n.as_str() == need)
    }
}

/// What counts on a host at its committed head: the current kid and what
/// the host may seal and open with it, what it lacks and needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatus {
    /// The committed head it judges at.
    pub head: Head,
    /// `kids[0]` of the newest `k_backup`; none: no key yet.
    pub current_kid: Option<String>,
    /// Every kid the newest `k_backup` lists, current first.
    pub listed: Vec<String>,
    /// The listed kids an applied `on` retired, in the `k_backup`'s order:
    /// they never open (or seal) again.
    pub retired: Vec<String>,
    /// The counting state's mode (for the current kid).
    pub state: Option<KeyMode>,
    /// The cred agent is locked: nothing held, nothing lacking, no need.
    pub locked: bool,
    /// The listed kids whose `K` the host holds, in the `k_backup`'s order.
    pub held: Vec<String>,
    /// The current kid when its `K` isn't held.
    pub lacking: Option<String>,
    pub need: Option<KeyNeed>,
    /// Items kept pending, 0 to 8.
    pub pending: usize,
}

impl KeyStatus {
    fn has(kids: &[String], kid: &str) -> bool {
        kids.iter().any(|k| k == kid)
    }

    /// Whether the host seals (and hashes) under the current kid now: its
    /// `K` held, a state counting and the kid not retired. Otherwise sealed
    /// writes queue.
    pub fn may_seal(&self) -> bool {
        !self.locked
            && self.state.is_some()
            && self
                .current_kid
                .as_deref()
                .is_some_and(|kid| Self::has(&self.held, kid) && !Self::has(&self.retired, kid))
    }

    /// Whether a field under `kid` opens: a listed kid whose `K` is held
    /// and that no applied `on` retired, and either the current kid or,
    /// until the counting state is `on`, another listed kid.
    pub fn may_open(&self, kid: &str) -> bool {
        if self.locked
            || !Self::has(&self.listed, kid)
            || !Self::has(&self.held, kid)
            || Self::has(&self.retired, kid)
        {
            return false;
        }
        self.current_kid.as_deref() == Some(kid) || self.state != Some(KeyMode::On)
    }

    /// The `{"head", "current_kid", "listed", "retired", "state", "locked",
    /// "held", "lacking", "need", "pending"}` the cred agent answers with.
    pub fn to_json(&self) -> Value {
        json!({
            "head": self.head.to_json(),
            "current_kid": self.current_kid,
            "listed": self.listed,
            "retired": self.retired,
            "state": self.state.map(KeyMode::as_str),
            "locked": self.locked,
            "held": self.held,
            "lacking": self.lacking,
            "need": self.need.map(KeyNeed::as_str),
            "pending": self.pending,
        })
    }

    /// Exactly those fields, strictly, and consistent with each other (a
    /// damaged answer never makes a kid open): every kid 8 lowercase hex,
    /// `listed` at most 8 and each once, `current_kid` its first, `held`
    /// and `retired` in its order; a state only with a current kid; locked:
    /// nothing held or lacking, no need; else `lacking` exactly the current
    /// kid when it isn't held; the need as [`KeyBook::status`] gives it.
    pub fn from_json(value: &Value) -> Option<KeyStatus> {
        let o = value.as_object()?;
        if o.len() != 10 {
            return None;
        }
        let kid = |v: &Value| {
            v.as_str()
                .filter(|k| crate::credentials::statements::kid_ok(k))
                .map(str::to_owned)
        };
        let nullable_kid = |k: &str| match o.get(k)? {
            Value::Null => Some(None),
            v => kid(v).map(Some),
        };
        let kids = |k: &str| {
            let kids = o
                .get(k)?
                .as_array()
                .filter(|a| a.len() <= 8)?
                .iter()
                .map(kid)
                .collect::<Option<Vec<_>>>()?;
            (1..kids.len())
                .all(|i| !kids[..i].contains(&kids[i]))
                .then_some(kids)
        };
        let status = KeyStatus {
            head: Head::from_json(o.get("head")?)?,
            current_kid: nullable_kid("current_kid")?,
            listed: kids("listed")?,
            retired: kids("retired")?,
            state: match o.get("state")? {
                Value::Null => None,
                v => Some(KeyMode::of_str(v.as_str()?)?),
            },
            locked: o.get("locked")?.as_bool()?,
            held: kids("held")?,
            lacking: nullable_kid("lacking")?,
            need: match o.get("need")? {
                Value::Null => None,
                v => Some(KeyNeed::of_str(v.as_str()?)?),
            },
            pending: o
                .get("pending")?
                .as_u64()
                .filter(|n| *n as usize <= MAX_PENDING)? as usize,
        };
        status.consistent().then_some(status)
    }

    /// The rules [`KeyStatus::from_json`] checks.
    fn consistent(&self) -> bool {
        // `held` and `retired`: listed kids, in the listed order.
        let in_order = |kids: &[String]| {
            let mut at = 0;
            kids.iter()
                .all(|k| match self.listed[at..].iter().position(|l| l == k) {
                    Some(i) => {
                        at += i + 1;
                        true
                    }
                    None => false,
                })
        };
        if self.current_kid.as_ref() != self.listed.first()
            || !in_order(&self.held)
            || !in_order(&self.retired)
        {
            return false;
        }
        let Some(current) = &self.current_kid else {
            return self.state.is_none() && self.lacking.is_none() && self.need.is_none();
        };
        if self.locked {
            return self.held.is_empty() && self.lacking.is_none() && self.need.is_none();
        }
        let held = Self::has(&self.held, current);
        if held == self.lacking.is_some() || self.lacking.as_ref().is_some_and(|l| l != current) {
            return false;
        }
        match self.need {
            None => true,
            Some(KeyNeed::Grant) => !held,
            Some(KeyNeed::State) => held && self.state.is_none(),
            Some(KeyNeed::On) => held && self.state == Some(KeyMode::Enabling),
        }
    }
}

/// A host's book for one account: the states it applied, the items it keeps
/// pending, and its migration report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBook {
    account: String,
    applied: Vec<AppliedState>,
    pending: VecDeque<PendingItem>,
    migration: Option<MigrationReport>,
    retired: BTreeSet<String>,
    dropped: VecDeque<Hash32>,
}

impl KeyBook {
    /// An empty book for `account` (the host's list's).
    pub fn new(account: &str) -> KeyBook {
        KeyBook {
            account: account.to_owned(),
            applied: Vec::new(),
            pending: VecDeque::new(),
            migration: None,
            retired: BTreeSet::new(),
            dropped: VecDeque::new(),
        }
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    /// The applied states, oldest first.
    pub fn applied(&self) -> &[AppliedState] {
        &self.applied
    }

    /// The items kept pending, oldest first.
    pub fn pending(&self) -> impl Iterator<Item = &PendingItem> {
        self.pending.iter()
    }

    /// The kids an applied `on` retired (never opened again).
    pub fn retired(&self) -> &BTreeSet<String> {
        &self.retired
    }

    /// The items dropped since the last call, by statement hash: a ninth
    /// item drops the oldest, and an item's 24 h end. The host logs them;
    /// at most [`MAX_DROPPED`] wait, the oldest forgotten first.
    pub fn take_dropped(&mut self) -> Vec<Hash32> {
        std::mem::take(&mut self.dropped).into()
    }

    fn note_dropped(&mut self, id: Hash32) {
        self.dropped.push_back(id);
        while self.dropped.len() > MAX_DROPPED {
            self.dropped.pop_front();
        }
    }

    fn other_account(&self, list: &Membership) -> Option<Outcome> {
        (list.account_id() != self.account).then(|| {
            Outcome::Refused(KeyRefusal::new(
                KeyCode::Mismatch,
                "the host's list is another account's than its book",
            ))
        })
    }

    /// The strongest state applied for `kid` (`on` over `enabling`).
    fn strongest(&self, kid: &str) -> Option<&AppliedState> {
        self.applied
            .iter()
            .filter(|a| a.state.kid == kid)
            .max_by_key(|a| a.state.mode)
    }

    /// The counting state at `list`'s head: the strongest applied for the
    /// current kid.
    pub fn counting_state(&self, list: &Membership) -> Option<&AppliedState> {
        if list.account_id() != self.account {
            return None;
        }
        self.strongest(listed_kids(list).first()?)
    }

    /// The host's migration report while it still answers the counting
    /// state at `list`'s head: an `enabling` for its kid whose statement
    /// hashes to its `state_hash`. Served in `key_info.migration`.
    pub fn migration(&self, list: &Membership) -> Option<&MigrationReport> {
        let report = self.migration.as_ref()?;
        let counting = self.counting_state(list)?;
        (counting.state.mode == KeyMode::Enabling
            && counting.state.kid == report.kid
            && counting.state_hash() == report.state_hash)
            .then_some(report)
    }

    /// Keeps the host's migration report (the cred agent computed it with
    /// the kid's `K` after a successful pass): only for the counting
    /// `enabling` state at `list`'s head (`mismatch` otherwise: a pass under
    /// a replaced kid or state reports nothing). It replaces an earlier one.
    pub fn keep_migration(
        &mut self,
        list: &Membership,
        report: MigrationReport,
    ) -> Result<(), KeyRefusal> {
        let counting = self.counting_state(list).ok_or_else(|| {
            KeyRefusal::new(KeyCode::Mismatch, "no state counts at the host's head")
        })?;
        if counting.state.mode != KeyMode::Enabling
            || counting.state.kid != report.kid
            || counting.state_hash() != report.state_hash
        {
            return Err(KeyRefusal::new(
                KeyCode::Mismatch,
                "the report doesn't answer the counting enabling state",
            ));
        }
        self.migration = Some(report);
        Ok(())
    }

    /// Step 6 at `list`'s head: a state for this kid with this mode or a
    /// stronger one already applied is `duplicate` (whoever signed it); else
    /// it is applied (an identical copy kept pending goes). Only the listed
    /// kids' applied states are kept (at most [`MAX_APPLIED`]). An `on`
    /// retires every kid listed after its own, for good (R-9).
    fn apply(
        &mut self,
        list: &Membership,
        signed: &SignedStatement,
        state: AccountStateV2,
    ) -> Outcome {
        let listed = listed_kids(list);
        self.applied.retain(|a| listed.contains(&a.state.kid));
        self.pending
            .retain(|p| !matches!(&p.item, PendingKind::State(s) if s == signed));
        if self
            .strongest(&state.kid)
            .is_some_and(|a| a.state.mode >= state.mode)
        {
            return Outcome::Duplicate;
        }
        if state.mode == KeyMode::On {
            if self.migration.as_ref().is_some_and(|m| m.kid == state.kid) {
                // `on` answered the report.
                self.migration = None;
            }
            if let Some(at) = listed.iter().position(|k| *k == state.kid) {
                self.retired.extend(listed[at + 1..].iter().cloned());
            }
            if self.retired.len() > MAX_RETIRED {
                // The unlisted go first: their keys are wiped, and an
                // unlisted kid never opens.
                self.retired.retain(|k| listed.contains(k));
            }
        }
        if self.applied.len() >= MAX_APPLIED {
            return Outcome::Refused(KeyRefusal::new(
                KeyCode::Malformed,
                "the book holds as many applied states as its kids allow",
            ));
        }
        self.applied.push(AppliedState {
            signed: signed.clone(),
            state,
        });
        Outcome::Applied
    }

    /// Keeps `item` pending with `code`: an identical item already pending
    /// keeps its place and first time, with this code; a ninth drops the
    /// oldest.
    fn keep(&mut self, item: PendingKind, code: KeyCode, kept_at: u64) -> Outcome {
        debug_assert!(code.is_pending());
        if let Some(kept) = self.pending.iter_mut().find(|p| p.item == item) {
            kept.code = code;
            return Outcome::Pending(code);
        }
        self.pending.push_back(PendingItem {
            item,
            code,
            kept_at,
        });
        while self.pending.len() > MAX_PENDING {
            if let Some(oldest) = self.pending.pop_front() {
                self.note_dropped(oldest.id());
            }
        }
        Outcome::Pending(code)
    }

    fn live(item: &PendingItem, now_ms: u64) -> bool {
        now_ms < item.kept_at.saturating_add(PENDING_TTL_MS)
    }

    /// Drops the pending items kept more than 24 h before `now_ms`.
    fn expire(&mut self, now_ms: u64) {
        let (live, expired): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| Self::live(p, now_ms));
        self.pending = live;
        for p in expired {
            self.note_dropped(p.id());
        }
    }

    /// A state offered (`key_put`'s, or `deviceVerified`'s) at `list`'s
    /// head (the host's committed head) and the host's wall clock `now_ms`.
    pub fn offer_state(
        &mut self,
        list: &Membership,
        signed: &SignedStatement,
        now_ms: u64,
    ) -> Outcome {
        self.expire(now_ms);
        if let Some(refused) = self.other_account(list) {
            return refused;
        }
        match check_state(list, signed) {
            Ok(state) => self.apply(list, signed, state),
            Err(refusal) if refusal.is_pending() => {
                self.keep(PendingKind::State(signed.clone()), refusal.code, now_ms)
            }
            Err(refusal) => Outcome::Refused(refusal),
        }
    }

    /// A grant judged at `list`'s head as `host`, steps 1 to 6 (`locked`:
    /// the cred agent is locked): one to open now, or its outcome. Nothing
    /// is kept: a pending one is [`KeyBook::keep_pending_grant`]'s (or use
    /// [`KeyBook::offer_grant`]).
    pub fn judge_grant(
        &self,
        list: &Membership,
        host: &HostKeyIdentity,
        wire: &KGrantWire,
        locked: bool,
    ) -> GrantStep {
        if let Some(refused) = self.other_account(list) {
            return GrantStep::Done(refused);
        }
        match check_k_grant(list, host, wire) {
            Err(refusal) => GrantStep::Done(Outcome::of_refusal(refusal)),
            Ok(_) if locked => GrantStep::Done(Outcome::Pending(KeyCode::Locked)),
            Ok(checked) => GrantStep::Open(Box::new(checked)),
        }
    }

    /// Keeps a grant pending with its pending `code`; a code that isn't a
    /// pending one keeps nothing (`refused`).
    pub fn keep_pending_grant(&mut self, wire: &KGrantWire, code: KeyCode, now_ms: u64) -> Outcome {
        self.expire(now_ms);
        if !code.is_pending() {
            return Outcome::Refused(KeyRefusal::new(code, "not a pending code"));
        }
        self.keep(PendingKind::Grant(wire.clone()), code, now_ms)
    }

    /// The install of a grant handed to open (by [`KeyBook::offer_grant`]
    /// or [`KeyBook::list_moved`]) settled with `outcome` (applied,
    /// duplicate or refused, the install durable or refused): an identical
    /// grant kept pending goes. Call it only once the install is durable;
    /// until then the pending copy stays, so a failed install loses
    /// nothing.
    pub fn settle_grant(&mut self, wire: &KGrantWire, outcome: &Outcome) {
        if !matches!(outcome, Outcome::Pending(_)) {
            self.pending
                .retain(|p| !matches!(&p.item, PendingKind::Grant(g) if g == wire));
        }
    }

    /// [`KeyBook::judge_grant`], keeping a pending grant. A grant to open
    /// is settled with [`KeyBook::settle_grant`] once its install is.
    pub fn offer_grant(
        &mut self,
        list: &Membership,
        host: &HostKeyIdentity,
        wire: &KGrantWire,
        locked: bool,
        now_ms: u64,
    ) -> GrantStep {
        match self.judge_grant(list, host, wire, locked) {
            GrantStep::Done(Outcome::Pending(code)) => {
                GrantStep::Done(self.keep_pending_grant(wire, code, now_ms))
            }
            step => step,
        }
    }

    /// The committed head moved (or the cred agent unlocked: `locked`
    /// false): every pending item judged again at `list`'s head, oldest
    /// first; the applied states of kids the newest `k_backup` no longer
    /// lists dropped; the items past their 24 h dropped.
    pub fn list_moved(
        &mut self,
        list: &Membership,
        host: &HostKeyIdentity,
        locked: bool,
        now_ms: u64,
    ) -> Rejudged {
        let mut out = Rejudged::default();
        self.expire(now_ms);
        if list.account_id() != self.account {
            out.dropped = self.take_dropped();
            return out;
        }
        let listed = listed_kids(list);
        self.applied.retain(|a| listed.contains(&a.state.kid));
        if self.migration(list).is_none() {
            self.migration = None;
        }
        for item in std::mem::take(&mut self.pending) {
            let id = item.id();
            match &item.item {
                PendingKind::State(signed) => match check_state(list, signed) {
                    Ok(state) => {
                        let outcome = self.apply(list, signed, state);
                        out.states.push((id, outcome));
                    }
                    Err(refusal) if refusal.is_pending() => self.pending.push_back(PendingItem {
                        code: refusal.code,
                        ..item
                    }),
                    Err(refusal) => out.states.push((id, Outcome::Refused(refusal))),
                },
                PendingKind::Grant(wire) => match self.judge_grant(list, host, wire, locked) {
                    GrantStep::Open(checked) => {
                        // Pending until its install settles it.
                        out.grants_to_open.push(*checked);
                        self.pending.push_back(item);
                    }
                    GrantStep::Done(Outcome::Pending(code)) => {
                        self.pending.push_back(PendingItem { code, ..item })
                    }
                    GrantStep::Done(outcome) => out.grants.push((id, outcome)),
                },
            }
        }
        out.dropped = self.take_dropped();
        out
    }

    /// What counts at `list`'s head (the host's committed head), with the
    /// kids whose `K` the cred agent holds (`held`), whether it is `locked`
    /// and the host's wall clock (`pending` counts only the items within
    /// their 24 h). No need is asked while locked (the unlock comes first),
    /// on a frozen list, before the account's first `k_backup`, or when the
    /// current kid is a retired one (nothing a manager signs makes it
    /// count).
    pub fn status(
        &self,
        list: &Membership,
        held: &BTreeSet<String>,
        locked: bool,
        now_ms: u64,
    ) -> KeyStatus {
        let listed = listed_kids(list).to_vec();
        let current_kid = listed.first().cloned();
        let retired: Vec<String> = listed
            .iter()
            .filter(|k| self.retired.contains(*k))
            .cloned()
            .collect();
        let state = self.counting_state(list).map(|a| a.state.mode);
        let (held_kids, lacking) = if locked {
            (Vec::new(), None)
        } else {
            (
                listed
                    .iter()
                    .filter(|k| held.contains(*k))
                    .cloned()
                    .collect(),
                current_kid.clone().filter(|kid| !held.contains(kid)),
            )
        };
        let need = if locked
            || list.frozen().is_some()
            || current_kid
                .as_ref()
                .is_none_or(|kid| self.retired.contains(kid))
        {
            None
        } else if lacking.is_some() {
            Some(KeyNeed::Grant)
        } else if state.is_none() {
            Some(KeyNeed::State)
        } else if self.migration(list).is_some_and(|m| m.remaining == 0) {
            Some(KeyNeed::On)
        } else {
            None
        };
        KeyStatus {
            head: list.head(),
            current_kid,
            listed,
            retired,
            state,
            locked,
            held: held_kids,
            lacking,
            need,
            pending: self
                .pending
                .iter()
                .filter(|p| Self::live(p, now_ms))
                .count(),
        }
    }

    /// `{"v": 1, "account", "applied": [{statement, signature}…],
    /// "pending": [{"kind": "state" | "grant", "item", "code", "kept_at"}…],
    /// "migration": null | {kid, state_hash, remaining, key_proof}, "retired": [kid…]}`:
    /// what the cred agent keeps in `cred/state.json`.
    pub fn to_json(&self) -> Value {
        json!({
            "v": 1,
            "account": self.account,
            "retired": self.retired,
            "applied": self.applied.iter().map(|a| a.signed.to_json()).collect::<Vec<_>>(),
            "pending": self.pending.iter().map(|p| json!({
                "kind": p.item.kind(),
                "item": p.item.wire(),
                "code": p.code.as_str(),
                "kept_at": p.kept_at,
            })).collect::<Vec<_>>(),
            "migration": self.migration.as_ref().map(MigrationReport::to_json),
        })
    }

    /// Exactly that, strictly: every applied state read back (its own
    /// account, one per kid and mode, at most 16), every pending item's
    /// wire, a pending code and a time within 2^53−1 (at most 8), the
    /// retired kids sorted, each once (at most 256). A book that doesn't
    /// read is refused whole (the agent stops `K` only, Atem's reading for
    /// PR B), but for its migration report: one that doesn't read is
    /// dropped (the next pass reports again).
    pub fn from_json(value: &Value) -> Option<KeyBook> {
        let o = value.as_object()?;
        if o.len() != 6 || o.get("v")?.as_u64()? != 1 {
            return None;
        }
        let account = o.get("account")?.as_str().filter(|a| !a.is_empty())?;
        let mut book = KeyBook::new(account);
        let retired = o
            .get("retired")?
            .as_array()
            .filter(|r| r.len() <= MAX_RETIRED)?;
        let retired = retired
            .iter()
            .map(|k| {
                k.as_str()
                    .filter(|k| crate::credentials::statements::kid_ok(k))
                    .map(str::to_owned)
            })
            .collect::<Option<Vec<_>>>()?;
        if retired.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        book.retired = retired.into_iter().collect();
        let applied = o
            .get("applied")?
            .as_array()
            .filter(|a| a.len() <= MAX_APPLIED)?;
        for wire in applied {
            let signed = SignedStatement::from_json(wire).ok()?;
            let state = AccountStateV2::parse(&signed.statement).ok()?;
            if state.account != account
                || book
                    .applied
                    .iter()
                    .any(|a| a.state.kid == state.kid && a.state.mode == state.mode)
            {
                return None;
            }
            book.applied.push(AppliedState { signed, state });
        }
        let pending = o
            .get("pending")?
            .as_array()
            .filter(|p| p.len() <= MAX_PENDING)?;
        for p in pending {
            let p = p.as_object().filter(|p| p.len() == 4)?;
            let item = match p.get("kind")?.as_str()? {
                "state" => PendingKind::State(SignedStatement::from_json(p.get("item")?).ok()?),
                "grant" => PendingKind::Grant(KGrantWire::from_json(p.get("item")?).ok()?),
                _ => return None,
            };
            let code = KeyCode::of_str(p.get("code")?.as_str()?).filter(|c| c.is_pending())?;
            let kept_at = p
                .get("kept_at")?
                .as_u64()
                .filter(|t| *t <= crate::canonical::MAX_SAFE_INTEGER)?;
            if book.pending.iter().any(|kept| kept.item == item) {
                return None;
            }
            book.pending.push_back(PendingItem {
                item,
                code,
                kept_at,
            });
        }
        // A report that doesn't read (one an earlier build kept, before
        // `remaining`) is dropped, never the book: it is derived, and the
        // next pass reports again.
        book.migration = match o.get("migration")? {
            Value::Null => None,
            v => MigrationReport::from_json(v),
        };
        Some(book)
    }
}
