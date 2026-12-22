//! How full a verified log is, and the signer-side guard on service changes
//! (decision D23: no log compaction). The log holds at most
//! [`MAX_ENTRIES`] entries, [`MAX_MEMBERS`] current members and
//! [`MAX_HOSTS`] current hosts (§R9.2); ids
//! are never reused, every renewal and removal takes one entry, and a full
//! log means re-pairing.
//!
//! Advisory only: nothing here changes what a verifier accepts (a valid
//! signed entry stays valid on every host). [`Membership::capacity`] reads
//! the verifier's own counters against its own limits, so the two can't
//! drift; [`check_change`] is what a managing device asks before it drafts
//! an entry, so a bot's renewals can't use up the list, and a host
//! sender's redundant revoke or readmit, a host encryption key set
//! before, or a `k_backup` that drops a key the account still lists,
//! isn't drafted at all.
use super::entry::{Action, MemberKind, RolesChange, Scope};
use super::{HostSenderState, MAX_ENTRIES, MAX_HOSTS, MAX_MEMBERS, MemberStatus, Membership};

/// A limit counts as nearly full from this share of it (%), for each
/// limit: 922 of 1024 entries, 231 of 256 members, 58 of 64 hosts.
pub const NEARLY_FULL_PERCENT: u64 = 90;

/// A product default, not a protocol rule: a signer doesn't widen or renew
/// a service (a `set_roles` that grants anything new, e.g. a later
/// `expires_at`) within 24 h of that service's last grant (its `add`, or a
/// `set_roles` that granted something new; a narrowing doesn't restart the
/// clock, so a mistaken narrowing can be undone at once), measured on the entries' `signed_at` (the signers' own
/// clocks: display only for a verifier, so a host never applies it; the
/// guard is advisory by design). Narrowing and removal are never
/// rate-limited.
pub const SERVICE_CHANGE_MIN_INTERVAL_MS: u64 = 86_400_000;

/// How close a log (or one of its limits) is to full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapacityLevel {
    Ok,
    /// At or above [`NEARLY_FULL_PERCENT`] of a limit.
    NearlyFull,
    /// A limit reached: no entry at all (entries), no `add` (members), or
    /// no `add_host` of a new host (hosts).
    Full,
}

impl CapacityLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            CapacityLevel::Ok => "ok",
            CapacityLevel::NearlyFull => "nearly_full",
            CapacityLevel::Full => "full",
        }
    }

    fn of(used: u64, max: u64) -> CapacityLevel {
        if used >= max {
            CapacityLevel::Full
        } else if used * 100 >= max * NEARLY_FULL_PERCENT {
            CapacityLevel::NearlyFull
        } else {
            CapacityLevel::Ok
        }
    }
}

/// A verified log's use of its limits (§R9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    /// Entries in the log (the head's `seq`).
    pub entries: u64,
    pub max_entries: u64,
    /// Members the verifier's member limit counts: in effect, or the
    /// subject of a `recovery_add` still pending here. Removed and
    /// cancelled ones aren't counted (their ids stay used).
    pub members: u64,
    pub max_members: u64,
    /// Hosts the verifier's host limit counts: current ones (a removed
    /// host frees its place).
    pub hosts: u64,
    pub max_hosts: u64,
    /// The highest of the three limits' levels.
    pub level: CapacityLevel,
}

impl Capacity {
    /// `entries`, `members` and `hosts` against the verifier's limits.
    pub fn of(entries: u64, members: u64, hosts: u64) -> Capacity {
        let mut capacity = Capacity {
            entries,
            max_entries: MAX_ENTRIES,
            members,
            max_members: MAX_MEMBERS as u64,
            hosts,
            max_hosts: MAX_HOSTS as u64,
            level: CapacityLevel::Ok,
        };
        capacity.level = capacity
            .entries_level()
            .max(capacity.members_level())
            .max(capacity.hosts_level());
        capacity
    }

    pub fn entries_level(&self) -> CapacityLevel {
        CapacityLevel::of(self.entries, self.max_entries)
    }

    pub fn members_level(&self) -> CapacityLevel {
        CapacityLevel::of(self.members, self.max_members)
    }

    pub fn hosts_level(&self) -> CapacityLevel {
        CapacityLevel::of(self.hosts, self.max_hosts)
    }
}

impl Membership {
    /// How full this log is, by the verifier's own counts and limits.
    pub fn capacity(&self) -> Capacity {
        Capacity::of(
            self.head().seq,
            self.derived.current_member_count() as u64,
            self.derived.current_hosts() as u64,
        )
    }
}

impl Membership {
    /// Appends `entry` with no verification at all: filler for tests of
    /// long logs (a debug build signs and verifies a thousand entries too
    /// slowly). Never in a shipped build (feature `test-vectors`).
    #[cfg(any(test, feature = "test-vectors"))]
    #[doc(hidden)]
    pub fn append_unchecked_for_tests(&mut self, entry: super::Entry, now: &super::HostNow) {
        self.append(entry, now, &mut Vec::new());
    }
}

/// Why a signer shouldn't draft a change now ([`check_change`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeRefusal {
    /// The log holds [`MAX_ENTRIES`]: no verifier takes another entry, a
    /// removal included; the account needs re-pairing.
    LogFull,
    /// [`MAX_MEMBERS`] members: no `add`, and no `recovery_add` either (a
    /// Recovery Kit can't bring the account back), until one is removed.
    MembersFull,
    /// [`MAX_HOSTS`] current hosts: no `add_host` of a new host until one
    /// is removed (a current host's new key still fits).
    HostsFull,
    /// The service's last grant was signed at `last_signed_at`; a change
    /// that grants anything new waits until `retry_at`
    /// ([`SERVICE_CHANGE_MIN_INTERVAL_MS`]).
    ServiceChangeTooSoon { last_signed_at: u64, retry_at: u64 },
    /// A `host_sender_revoke` of a host already revoked (the verifier
    /// would refuse it, `already_revoked`; II.3.1). "Also interrupt" after
    /// a revoke is a control record, not another revoke.
    AlreadyRevoked,
    /// A `host_sender_readmit` of a host that isn't revoked (the verifier
    /// would refuse it, `not_revoked`; II.3.1).
    NotRevoked,
    /// A `host_enc_key` of a key already set for that host since its newest
    /// `add_host` (the verifier would refuse it, `enc_key_reused`; II.4.1):
    /// e.g. two managers handed the same key, the second redrafting after
    /// the relay's compare-and-swap failure.
    EncKeyReused,
    /// A `k_backup` whose `kids` leave out `kid`, which the newest
    /// committed `k_backup` lists (and the caller didn't declare pruned,
    /// [`check_k_backup_prune`]): hosts still open rows under it, and a
    /// Recovery Kit restores only the kids the newest backup lists, so
    /// dropping it rolls the account's keys back (#234 7964779752: a
    /// `k_backup` naming only the old kid while the account migrated to the
    /// new one).
    KBackupDropsKid { kid: String },
    /// A `k_backup` whose current kid (`kids[0]`), `kid`, a committed
    /// `k_backup` listed before, isn't the newest one's current kid: the
    /// current kid stays the newest backup's, or is a new key's.
    KBackupOlderKidFirst { kid: String },
    /// [`check_k_backup_prune`] was told `kid` is pruned, but it isn't a
    /// trailing kid of the newest committed `k_backup` after its current
    /// one (every kid listed after it pruned too), or the action isn't a
    /// `k_backup`.
    KBackupPruneNotTrailing { kid: String },
    /// A `k_backup` whose `kids` put `kid` out of order: a kid the newest
    /// committed `k_backup` lists, kept but moved against the others it
    /// keeps (a later prune would then judge "trailing" on the moved list);
    /// a kid no committed `k_backup` listed anywhere but first; or a
    /// re-listed kid (one an earlier committed `k_backup` listed, the newest
    /// doesn't) before a kept one.
    KBackupOutOfOrder { kid: String },
}

impl ChangeRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            ChangeRefusal::LogFull => "log_full",
            ChangeRefusal::MembersFull => "members_full",
            ChangeRefusal::HostsFull => "hosts_full",
            ChangeRefusal::ServiceChangeTooSoon { .. } => "service_change_too_soon",
            ChangeRefusal::AlreadyRevoked => "already_revoked",
            ChangeRefusal::NotRevoked => "not_revoked",
            ChangeRefusal::EncKeyReused => "enc_key_reused",
            ChangeRefusal::KBackupDropsKid { .. } => "k_backup_drops_kid",
            ChangeRefusal::KBackupOlderKidFirst { .. } => "k_backup_older_kid_first",
            ChangeRefusal::KBackupPruneNotTrailing { .. } => "k_backup_prune_not_trailing",
            ChangeRefusal::KBackupOutOfOrder { .. } => "k_backup_out_of_order",
        }
    }
}

impl std::fmt::Display for ChangeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ChangeRefusal {}

/// Whether a signer should draft `action` as the next entry of `log` at
/// `now_ms` (the signer's clock, as its `signed_at` would be). Advisory
/// and deterministic; it judges capacity, pace, a host sender's redundant
/// drafts and a reused host encryption key only (the verifier still judges
/// the entry itself):
///
/// - a full log ([`MAX_ENTRIES`]) refuses every action;
/// - full members refuse `add` and `recovery_add`;
/// - full hosts refuse an `add_host` of a host that isn't current;
/// - a service's `set_roles` that grants anything new (a later
///   `expires_at`, a host, op, project or session it didn't have, or a
///   list it was restricted by dropped) within
///   [`SERVICE_CHANGE_MIN_INTERVAL_MS`] of that service's last grant (its
///   `add` or a `set_roles` that granted something new) is refused; one
///   that only narrows is never rate-limited, nor is `remove`. A last grant
///   signed after `now_ms` counts as within the interval;
/// - project entries (`project_set`, `project_remove`, delegated host-work
///   II.2.2) take one entry each and are never paced: a project adds no
///   member or host;
/// - a host sender's revoke and readmit (II.3.1) are never paced (both are
///   rare, and a revoke must never wait), but a revoke of a host already
///   revoked is refused ([`ChangeRefusal::AlreadyRevoked`]) and a readmit of
///   one that isn't revoked ([`ChangeRefusal::NotRevoked`], a host never
///   added included): the drafting guard, so a manager doesn't sign an
///   entry every verifier refuses. A revoke of a host never added isn't
///   refused here: the verifier refuses it (`unknown_host`);
/// - a host's encryption key (`host_enc_key`, II.4.1) takes one entry per
///   host and rotation and is never paced: the key a host gets after
///   `atem pair verify` must not wait (it gets no host-sender mail until
///   the entry lands), nor must a rotation with `retire_previous` after a
///   suspected compromise; it adds no member or host. Each is signed by a
///   manager with a fresh confirmation, so nothing drafts them in bulk.
///   A key already set for that host since its newest `add_host` is
///   refused ([`ChangeRefusal::EncKeyReused`]): the drafting guard for the
///   verifier's `enc_key_reused`. The rest of the entry's validity (a
///   current host, its newest generation, the host's `enc_sig`) is the
///   verifier's to judge;
/// - a `k_backup` (R9.5) is never paced, but its `kids` must keep the
///   account's keys in order against the newest committed `k_backup`:
///   every kid it lists stays listed ([`ChangeRefusal::KBackupDropsKid`]),
///   the current kid (`kids[0]`) is its current kid or one no committed
///   `k_backup` listed, a new key
///   ([`ChangeRefusal::KBackupOlderKidFirst`]), and the kept kids stay in
///   its order, a new kid only first and a re-listed kid (one an earlier
///   committed `k_backup` listed, a kid dropped by mistake) only after them
///   ([`ChangeRefusal::KBackupOutOfOrder`]). A manager drops a kid only
///   once `on` for a newer kid retired it, which the list can't show: it
///   declares the kids it prunes with [`check_k_backup_prune`]. With no
///   committed `k_backup` (the account's first key) any `kids` go;
/// - every other action (genesis, a native's roles, removals, recovery and
///   kit entries) is never paced.
///
/// Scope lists are compared as the verifier holds them: canonical (sorted,
/// unique), as every parsed entry and the bindings' `action_json` are. A
/// Rust caller building an [`Action`] by hand must sort them too, or an
/// identical re-grant reads as a narrowing and isn't paced.
pub fn check_change(log: &Membership, action: &Action, now_ms: u64) -> Result<(), ChangeRefusal> {
    let capacity = log.capacity();
    if capacity.entries_level() == CapacityLevel::Full {
        return Err(ChangeRefusal::LogFull);
    }
    // Exhaustive, no wildcard: each action's pacing is a conscious choice.
    match action {
        Action::Add { .. } | Action::RecoveryAdd { .. } => {
            if capacity.members_level() == CapacityLevel::Full {
                Err(ChangeRefusal::MembersFull)
            } else {
                Ok(())
            }
        }
        Action::AddHost { host } => {
            if capacity.hosts_level() == CapacityLevel::Full && log.host(&host.host_id).is_none() {
                Err(ChangeRefusal::HostsFull)
            } else {
                Ok(())
            }
        }
        Action::SetRoles {
            device_id,
            change:
                RolesChange::Service {
                    scope: new_scope,
                    expires_at: new_expiry,
                },
        } => {
            let Some(state) = log.member(device_id) else {
                return Ok(());
            };
            let MemberKind::Service { scope, expires_at } = &state.member.kind else {
                return Ok(());
            };
            if matches!(
                state.status,
                MemberStatus::Removed | MemberStatus::Cancelled
            ) || narrows(scope, *expires_at, new_scope, *new_expiry)
            {
                return Ok(());
            }
            match last_grant(log, device_id) {
                Some(at) if now_ms < at.saturating_add(SERVICE_CHANGE_MIN_INTERVAL_MS) => {
                    Err(ChangeRefusal::ServiceChangeTooSoon {
                        last_signed_at: at,
                        retry_at: at.saturating_add(SERVICE_CHANGE_MIN_INTERVAL_MS),
                    })
                }
                _ => Ok(()),
            }
        }
        Action::Genesis { .. }
        | Action::SetRoles {
            change: RolesChange::Native(_),
            ..
        }
        | Action::Remove { .. }
        | Action::RemoveHost { .. }
        | Action::SetRecoveryKey { .. }
        | Action::RecoveryApprove { .. }
        | Action::RecoveryVeto { .. } => Ok(()),
        Action::KBackup(record) => k_backup_order(log, &record.kids, &[]),
        Action::ProjectSet { .. } | Action::ProjectRemove { .. } => Ok(()),
        Action::HostSenderRevoke { host_id, .. } => match log.host_sender_state(host_id) {
            Some(HostSenderState::Revoked { .. }) => Err(ChangeRefusal::AlreadyRevoked),
            Some(HostSenderState::Authorized { .. }) | None => Ok(()),
        },
        Action::HostSenderReadmit { host_id } => match log.host_sender_state(host_id) {
            Some(HostSenderState::Revoked { .. }) => Ok(()),
            Some(HostSenderState::Authorized { .. }) | None => Err(ChangeRefusal::NotRevoked),
        },
        Action::HostEncKey {
            host_id, enc_key, ..
        } => {
            if log.derived.host_enc_keys.was_set(host_id, enc_key) {
                Err(ChangeRefusal::EncKeyReused)
            } else {
                Ok(())
            }
        }
    }
}

/// [`check_change`] for a `k_backup` that drops kids on purpose: the same
/// answer, except that the kids in `pruned` may be left out of its `kids`.
/// Each must be a trailing kid of the newest committed `k_backup` after its
/// current one, every kid listed after it pruned too (the oldest go first;
/// the current kid never), else [`ChangeRefusal::KBackupPruneNotTrailing`].
/// A manager prunes a kid only once `on` for a newer kid retired it
/// (account-trust.md "The order of `K`"), which the list can't show, so it
/// says which here. `pruned` empty is `check_change`; with any other action
/// `pruned` must be empty.
pub fn check_k_backup_prune(
    log: &Membership,
    action: &Action,
    now_ms: u64,
    pruned: &[String],
) -> Result<(), ChangeRefusal> {
    if log.capacity().entries_level() == CapacityLevel::Full {
        return Err(ChangeRefusal::LogFull);
    }
    match (action, pruned.first()) {
        (Action::KBackup(record), _) => k_backup_order(log, &record.kids, pruned),
        (_, Some(kid)) => Err(ChangeRefusal::KBackupPruneNotTrailing { kid: kid.clone() }),
        (_, None) => check_change(log, action, now_ms),
    }
}

/// A `k_backup`'s `kids` against the newest committed `k_backup`'s
/// (`newest`): `pruned` only trailing kids of `newest` after its current
/// one; every other kid of `newest` kept; the new current kid `newest`'s,
/// or one no committed `k_backup` ever listed; the kept kids in `newest`'s
/// order, a never-listed kid only first, and a re-listed one (a kid an
/// earlier committed `k_backup` listed, `newest` doesn't) only after every
/// kept kid. In that order, each naming the first kid it finds. With no
/// committed `k_backup` (the account's first key), any `kids`.
fn k_backup_order(
    log: &Membership,
    kids: &[String],
    pruned: &[String],
) -> Result<(), ChangeRefusal> {
    let newest: &[String] = log.k_backup().map_or(&[], |record| &record.kids);
    let listed_before = |kid: &String| {
        log.entries().iter().any(
            |entry| matches!(&entry.action, Action::KBackup(record) if record.kids.contains(kid)),
        )
    };
    for kid in pruned {
        let trailing = newest
            .iter()
            .position(|listed| listed == kid)
            .is_some_and(|at| {
                at > 0 && newest[at + 1..].iter().all(|later| pruned.contains(later))
            });
        if !trailing {
            return Err(ChangeRefusal::KBackupPruneNotTrailing { kid: kid.clone() });
        }
    }
    if let Some(kid) = newest
        .iter()
        .find(|listed| !kids.contains(listed) && !pruned.contains(listed))
    {
        return Err(ChangeRefusal::KBackupDropsKid { kid: kid.clone() });
    }
    let Some(current) = kids.first() else {
        return Ok(());
    };
    if newest.first() != Some(current) && listed_before(current) {
        return Err(ChangeRefusal::KBackupOlderKidFirst {
            kid: current.clone(),
        });
    }
    if newest.is_empty() {
        return Ok(());
    }
    // The kids `newest` lists that stay, in its order.
    let kept: Vec<&String> = newest.iter().filter(|kid| kids.contains(kid)).collect();
    let (mut next, mut relisting) = (0, false);
    for (at, kid) in kids.iter().enumerate() {
        let in_order = match kept.iter().position(|listed| *listed == kid) {
            Some(position) => {
                next += 1;
                !relisting && position + 1 == next
            }
            // A new current kid (never listed: checked above).
            None if at == 0 => true,
            None => {
                relisting = true;
                listed_before(kid)
            }
        };
        if !in_order {
            return Err(ChangeRefusal::KBackupOutOfOrder { kid: kid.clone() });
        }
    }
    Ok(())
}

/// How long a routine previous key is kept (II.4.1: 24 h on the host's
/// own clock from when it applied the entry); the advisory compares it
/// with the entries' `signed_at`.
pub const PREVIOUS_KEY_WINDOW_MS: u64 = 24 * 3_600_000;

/// What a signer should be told about a change [`check_change`] lets
/// through ([`check_change_advisories`]): never a refusal. The signer
/// shows it and asks for an explicit confirmation; it bypasses neither
/// `check_change`'s refusals nor the signing gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeAdvisory {
    /// A `host_enc_key` for a host whose previous key isn't retired in the
    /// derived state and was replaced by an entry signed less than 24 h
    /// before this one (the routine rotation, agreed with Astation on
    /// 2026-11-23, #120 comment 7089435308): the list keeps one previous
    /// key only, so this rotation, routine or `retire_previous`, ends the
    /// window in which the host still opens mail sealed to `previous_kid`
    /// (24 h on the host's own clock from when it applied the entry at
    /// `replaced_at_seq`), and mail still in flight to it is refused. A
    /// routine early second rotation needs the owner's explicit
    /// confirmation that it shortens that window; a compromise rotation
    /// stays possible at once. Approximate (optimistic) and advisory: the
    /// signers' clocks (`signed_at`) stand in for the host's application,
    /// which only comes later, so a window the host opened late may still
    /// be open after 24 h of signing time, and then goes unreported.
    PreviousKeyWindow {
        host_id: String,
        /// The previous key's `enc_kid` (its hex is the 16-character id).
        previous_kid: [u8; 8],
        /// The `seq` of the entry that made it the previous key.
        replaced_at_seq: u64,
        /// That entry's `signed_at` (its signer's clock: display only), so
        /// a UI can say how long ago the rotation was.
        replaced_signed_at: u64,
    },
}

impl ChangeAdvisory {
    pub fn code(&self) -> &'static str {
        match self {
            ChangeAdvisory::PreviousKeyWindow { .. } => "previous_key_window",
        }
    }
}

/// [`check_change`], then what the signer should be told about a change it
/// lets through ([`ChangeAdvisory`]): a refusal stands as `Err` with no
/// advisory, so an advisory never bypasses one. Advisory and
/// deterministic, from the derived state and the entries' `signed_at`
/// only (`now_ms` is the `signed_at` the change would carry):
/// `PreviousKeyWindow` only while `now_ms` is less than 24 h after the
/// `signed_at` of the entry that made the previous key.
pub fn check_change_advisories(
    log: &Membership,
    action: &Action,
    now_ms: u64,
) -> Result<Vec<ChangeAdvisory>, ChangeRefusal> {
    check_change(log, action, now_ms)?;
    let mut advisories = Vec::new();
    if let Action::HostEncKey { host_id, .. } = action
        && let Some(keys) = log.host_enc_key(host_id)
        && let Some(previous) = &keys.previous
        && !previous.retired
        && let Some(replaced) = log.entry(previous.replaced_at_seq)
        && now_ms < replaced.signed_at.saturating_add(PREVIOUS_KEY_WINDOW_MS)
    {
        advisories.push(ChangeAdvisory::PreviousKeyWindow {
            host_id: host_id.clone(),
            previous_kid: previous.key.kid,
            replaced_at_seq: previous.replaced_at_seq,
            replaced_signed_at: replaced.signed_at,
        });
    }
    Ok(advisories)
}

/// `signed_at` of the service's last entry that granted something: its
/// `add`, or a `set_roles` that didn't only narrow what it had then.
fn last_grant(log: &Membership, device_id: &str) -> Option<u64> {
    let mut held: Option<(&Scope, u64)> = None;
    let mut last = None;
    for entry in log.entries() {
        if entry.subject() != Some(device_id) {
            continue;
        }
        match &entry.action {
            Action::Add { member } => {
                if let MemberKind::Service { scope, expires_at } = &member.kind {
                    held = Some((scope, *expires_at));
                    last = Some(entry.signed_at);
                }
            }
            Action::SetRoles {
                change: RolesChange::Service { scope, expires_at },
                ..
            } => {
                let narrowed = held.is_some_and(|(cur, exp)| narrows(cur, exp, scope, *expires_at));
                if !narrowed {
                    last = Some(entry.signed_at);
                }
                held = Some((scope, *expires_at));
            }
            _ => {}
        }
    }
    last
}

/// The new scope and expiry grant nothing the current ones don't, and
/// differ from them (the same grant again would only use an entry).
pub(crate) fn narrows(scope: &Scope, expires_at: u64, new: &Scope, new_expiry: u64) -> bool {
    let within = |new: &[String], cur: &[String]| new.iter().all(|i| cur.contains(i));
    let list_within = |new: &Option<Vec<String>>, cur: &Option<Vec<String>>| match (new, cur) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(n), Some(c)) => within(n, c),
    };
    let grants_nothing_new = new_expiry <= expires_at
        && within(&new.hosts, &scope.hosts)
        && within(&new.ops, &scope.ops)
        && list_within(&new.projects, &scope.projects)
        && list_within(&new.sessions, &scope.sessions);
    grants_nothing_new && (new != scope || new_expiry != expires_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Hash32;
    use crate::kit::RecoveryKit;
    use crate::membership::Entry;
    use crate::membership::entry::{HostRecord, KBackupRecord, Member, Role};
    use crate::membership::{HostNow, RECOVERY_SIGNER, draft, sign_entry};
    use crate::provider::KeyProvider;

    const ALL: [Role; 3] = [Role::Control, Role::Manage, Role::View];
    const DAY: u64 = SERVICE_CHANGE_MIN_INTERVAL_MS;
    const T0: u64 = 1_800_000_000_000;

    fn keys(seed: u8) -> RecoveryKit {
        RecoveryKit::make(&[seed; 32], "acct", Hash32([0; 32]))
    }

    fn native(id: &str, keys: &RecoveryKit, roles: &[Role]) -> Member {
        Member {
            device_id: id.into(),
            auth_key: keys.recovery_key(),
            kind: MemberKind::Native {
                enc_key: keys.public_key(&RecoveryKit::x25519_id()).unwrap(),
                roles: roles.iter().copied().collect(),
            },
        }
    }

    fn scope(ops: &[&str], projects: Option<&[&str]>) -> Scope {
        Scope {
            hosts: vec!["host-a".into()],
            projects: projects.map(|p| p.iter().map(|s| s.to_string()).collect()),
            sessions: None,
            ops: ops.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn service(id: &str, keys: &RecoveryKit, expires_at: u64) -> Member {
        Member {
            device_id: id.into(),
            auth_key: keys.recovery_key(),
            kind: MemberKind::Service {
                scope: scope(&["prompt", "view"], None),
                expires_at,
            },
        }
    }

    fn now(wall: u64) -> HostNow {
        HostNow {
            wall_ms: wall,
            mono_ms: 0,
            boot_id: "b".into(),
        }
    }

    /// A log whose genesis member `mac` signs everything.
    struct Log {
        m: Membership,
        mac: RecoveryKit,
    }

    impl Log {
        fn new() -> Log {
            let mac = keys(1);
            let body = draft::draft_on(
                "acct",
                &Hash32([0; 32]),
                1,
                &Hash32([0; 32]),
                "mac",
                T0,
                &Action::Genesis {
                    member: native("mac", &mac, &ALL),
                    recovery_key: keys(9).recovery_key(),
                },
            );
            let genesis = sign_entry(&mac, &RecoveryKit::sign_id(), body).unwrap();
            let m = Membership::from_genesis("acct", &genesis.hash(), genesis).unwrap();
            Log { m, mac }
        }

        /// Signed and checked as a verifier would; appended in place (a
        /// long log without cloning it per entry).
        fn push(&mut self, action: Action, at: u64) {
            let body = self.m.draft("mac", at, &action);
            let entry = sign_entry(&self.mac, &RecoveryKit::sign_id(), body).unwrap();
            assert_eq!(self.m.check_next(&entry), super::super::Check::Valid);
            self.m.append(entry, &now(at), &mut Vec::new());
        }

        /// Filler: parsed as a verifier would, appended unsigned (a debug
        /// build signs and verifies a thousand entries too slowly; `push`
        /// and `sign_check` keep the real checks where they matter).
        fn push_unsigned(&mut self, action: Action, at: u64) {
            let body = self.m.draft("mac", at, &action);
            let wire = serde_json::json!({"body": body, "sig": crate::encoding::b64u(&[0u8; 64])});
            let entry = Entry::parse_bytes(wire.to_string().as_bytes()).unwrap();
            assert_eq!(entry.seq, self.m.head().seq + 1);
            self.m.append(entry, &now(at), &mut Vec::new());
        }

        fn sign_check(&self, action: &Action, at: u64) -> super::super::Check {
            let body = self.m.draft("mac", at, action);
            let entry = sign_entry(&self.mac, &RecoveryKit::sign_id(), body).unwrap();
            self.m.check_next(&entry)
        }

        /// `n` more entries, toggling a native member's roles.
        fn fill(&mut self, n: u64) {
            let phone = keys(2);
            if self.m.member("phone").is_none() {
                self.push(
                    Action::Add {
                        member: native("phone", &phone, &[Role::View]),
                    },
                    T0,
                );
                return self.fill(n - 1);
            }
            for i in 0..n {
                let roles = if i % 2 == 0 {
                    [Role::Control, Role::View].into()
                } else {
                    [Role::View].into()
                };
                self.push_unsigned(
                    Action::SetRoles {
                        device_id: "phone".into(),
                        change: RolesChange::Native(roles),
                    },
                    T0,
                );
            }
        }
    }

    fn renew(id: &str, expires_at: u64) -> Action {
        Action::SetRoles {
            device_id: id.into(),
            change: RolesChange::Service {
                scope: scope(&["prompt", "view"], None),
                expires_at,
            },
        }
    }

    fn add_service(id: &str) -> Action {
        Action::Add {
            member: service(id, &keys(3), T0 + 30 * DAY),
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// A `k_backup` of `kids` (current first) at `version`, for the
    /// genesis's kit.
    fn backup(version: u64, kids: &[&str]) -> Action {
        Action::KBackup(KBackupRecord {
            blob_version: version,
            kids: strings(kids),
            recovery_key: keys(9).recovery_key(),
            backup_hash: Hash32([version as u8; 32]),
        })
    }

    fn drops(kid: &str) -> Result<(), ChangeRefusal> {
        Err(ChangeRefusal::KBackupDropsKid { kid: kid.into() })
    }

    fn not_trailing(kid: &str) -> Result<(), ChangeRefusal> {
        Err(ChangeRefusal::KBackupPruneNotTrailing { kid: kid.into() })
    }

    #[test]
    fn a_genesis_log_is_far_from_full() {
        let log = Log::new();
        let c = log.m.capacity();
        assert_eq!(
            c,
            Capacity {
                entries: 1,
                max_entries: 1024,
                members: 1,
                max_members: 256,
                hosts: 0,
                max_hosts: 64,
                level: CapacityLevel::Ok,
            }
        );
    }

    #[test]
    fn entries_are_nearly_full_from_90_percent_and_full_at_the_verifiers_limit() {
        let mut log = Log::new();
        // 921 entries: 89.9 %.
        log.fill(920);
        assert_eq!(log.m.capacity().entries, 921);
        assert_eq!(log.m.capacity().level, CapacityLevel::Ok);
        log.fill(1);
        assert_eq!(log.m.capacity().level, CapacityLevel::NearlyFull);
        assert_eq!(check_change(&log.m, &add_service("svc"), T0), Ok(()));
        log.fill(MAX_ENTRIES - 922);
        let c = log.m.capacity();
        assert_eq!((c.entries, c.level), (MAX_ENTRIES, CapacityLevel::Full));
        // The verifier agrees: nothing more, a removal included.
        let remove = Action::Remove {
            device_id: "phone".into(),
        };
        assert_eq!(
            log.sign_check(&remove, T0),
            super::super::Check::Invalid(super::super::Invalid::LogFull)
        );
        for action in [remove, add_service("svc"), renew("svc", T0)] {
            assert_eq!(
                check_change(&log.m, &action, T0 + 9 * DAY),
                Err(ChangeRefusal::LogFull)
            );
        }
        assert_eq!(
            check_k_backup_prune(&log.m, &backup(1, &["aaaa0001"]), T0, &[]),
            Err(ChangeRefusal::LogFull)
        );
    }

    #[test]
    fn members_count_as_the_verifiers_member_limit_does() {
        let mut log = Log::new();
        let k = keys(4);
        for i in 1..MAX_MEMBERS {
            log.push_unsigned(
                Action::Add {
                    member: native(&format!("dev-{i}"), &k, &[Role::View]),
                },
                T0,
            );
            if i == 229 {
                // 230 of 256: 89.8 %.
                assert_eq!(log.m.capacity().members_level(), CapacityLevel::Ok);
            }
            if i == 230 {
                assert_eq!(log.m.capacity().level, CapacityLevel::NearlyFull);
            }
        }
        let c = log.m.capacity();
        assert_eq!((c.members, c.level), (256, CapacityLevel::Full));
        assert_eq!(c.entries_level(), CapacityLevel::Ok);
        let add = Action::Add {
            member: native("one-more", &k, &[Role::View]),
        };
        assert_eq!(
            log.sign_check(&add, T0),
            super::super::Check::Invalid(super::super::Invalid::LogFull)
        );
        assert_eq!(
            check_change(&log.m, &add, T0),
            Err(ChangeRefusal::MembersFull)
        );
        let recovery_add = Action::RecoveryAdd {
            member: native("rec", &k, &ALL),
        };
        assert_eq!(
            check_change(&log.m, &recovery_add, T0),
            Err(ChangeRefusal::MembersFull)
        );
        // A removed member frees its place (its id stays used); entries and
        // other changes go on.
        let remove = Action::Remove {
            device_id: "dev-1".into(),
        };
        assert_eq!(check_change(&log.m, &remove, T0), Ok(()));
        log.push(remove, T0);
        assert_eq!(log.m.capacity().members, 255);
        assert_eq!(check_change(&log.m, &add, T0), Ok(()));
        assert_eq!(log.sign_check(&add, T0), super::super::Check::Valid);
    }

    #[test]
    fn hosts_count_as_the_verifiers_host_limit_does() {
        let mut log = Log::new();
        let add_host = |id: &str, trust_gen: u64| Action::AddHost {
            host: HostRecord {
                host_id: id.into(),
                host_trust_gen: trust_gen,
                host_key: keys(7).recovery_key(),
            },
        };
        for i in 0..MAX_HOSTS {
            log.push_unsigned(add_host(&format!("host-{i}"), 1), T0);
            if i == 56 {
                // 57 of 64: 89.1 %.
                assert_eq!(log.m.capacity().hosts_level(), CapacityLevel::Ok);
            }
            if i == 57 {
                assert_eq!(log.m.capacity().level, CapacityLevel::NearlyFull);
            }
        }
        let c = log.m.capacity();
        assert_eq!((c.hosts, c.level), (64, CapacityLevel::Full));
        assert_eq!(
            (c.entries_level(), c.members_level()),
            (CapacityLevel::Ok, CapacityLevel::Ok)
        );
        // A new host: the verifier and the guard refuse it.
        let new_host = add_host("host-new", 1);
        assert_eq!(
            log.sign_check(&new_host, T0),
            super::super::Check::Invalid(super::super::Invalid::LogFull)
        );
        assert_eq!(
            check_change(&log.m, &new_host, T0),
            Err(ChangeRefusal::HostsFull)
        );
        // A current host's new key still fits; members and other entries go on.
        let rekey = add_host("host-3", 2);
        assert_eq!(log.sign_check(&rekey, T0), super::super::Check::Valid);
        assert_eq!(check_change(&log.m, &rekey, T0), Ok(()));
        assert_eq!(check_change(&log.m, &add_service("svc"), T0), Ok(()));
        // A removed host frees its place.
        log.push(
            Action::RemoveHost {
                host_id: "host-0".into(),
            },
            T0,
        );
        assert_eq!(log.m.capacity().hosts, 63);
        assert_eq!(check_change(&log.m, &new_host, T0), Ok(()));
        assert_eq!(log.sign_check(&new_host, T0), super::super::Check::Valid);
    }

    #[test]
    fn a_pending_recovery_add_counts_as_a_member() {
        let mut log = Log::new();
        let kit = keys(9);
        let body = log.m.draft(
            RECOVERY_SIGNER,
            T0,
            &Action::RecoveryAdd {
                member: native("newmac", &keys(5), &ALL),
            },
        );
        let entry = sign_entry(&kit, &RecoveryKit::sign_id(), body).unwrap();
        log.m.append(entry, &now(T0), &mut Vec::new());
        assert!(matches!(
            log.m.member("newmac").unwrap().status,
            MemberStatus::Pending { .. }
        ));
        assert_eq!(log.m.capacity().members, 2);
    }

    #[test]
    fn a_service_renewal_waits_24_h_after_its_last_entry() {
        let mut log = Log::new();
        log.push(add_service("svc"), T0);
        let renewal = renew("svc", T0 + 40 * DAY);
        let too_soon = Err(ChangeRefusal::ServiceChangeTooSoon {
            last_signed_at: T0,
            retry_at: T0 + DAY,
        });
        assert_eq!(check_change(&log.m, &renewal, T0 + DAY - 1), too_soon);
        // A clock behind the last entry is within the interval too.
        assert_eq!(check_change(&log.m, &renewal, T0 - 5), too_soon);
        assert_eq!(check_change(&log.m, &renewal, T0 + DAY), Ok(()));
        log.push(renewal, T0 + DAY);
        // The renewal is the last entry now: a second one waits again.
        let again = renew("svc", T0 + 50 * DAY);
        assert_eq!(
            check_change(&log.m, &again, T0 + DAY + 3_600_000),
            Err(ChangeRefusal::ServiceChangeTooSoon {
                last_signed_at: T0 + DAY,
                retry_at: T0 + 2 * DAY,
            })
        );
        // Another service's entries don't count.
        log.push(add_service("svc-2"), T0 + DAY + 1);
        assert_eq!(check_change(&log.m, &again, T0 + 2 * DAY), Ok(()));
        // The same grant again only uses an entry: rate-limited too.
        assert!(check_change(&log.m, &renew("svc-2", T0 + 30 * DAY), T0 + DAY + 2).is_err());
    }

    #[test]
    fn a_narrowing_doesnt_restart_the_clock() {
        let mut log = Log::new();
        log.push(add_service("svc"), T0);
        // Narrowed by mistake two hours later...
        let narrow = Action::SetRoles {
            device_id: "svc".into(),
            change: RolesChange::Service {
                scope: scope(&["view"], None),
                expires_at: T0 + 30 * DAY,
            },
        };
        log.push(narrow, T0 + 2 * 3_600_000);
        // ...restored within 24 h of the narrowing, a day after the add.
        let restore = renew("svc", T0 + 30 * DAY);
        assert_eq!(check_change(&log.m, &restore, T0 + DAY), Ok(()));
        // Before a day since the add (the last grant), it waits for that.
        assert_eq!(
            check_change(&log.m, &restore, T0 + DAY - 1),
            Err(ChangeRefusal::ServiceChangeTooSoon {
                last_signed_at: T0,
                retry_at: T0 + DAY,
            })
        );
        // The restore is a grant: the clock runs from it.
        log.push(restore, T0 + DAY);
        assert!(check_change(&log.m, &renew("svc", T0 + 40 * DAY), T0 + DAY + 1).is_err());
    }

    #[test]
    fn narrowing_and_removal_are_never_rate_limited() {
        let mut log = Log::new();
        log.push(add_service("svc"), T0);
        let soon = T0 + 60_000;
        let narrow = |ops: &[&str], projects: Option<&[&str]>, expires_at: u64| Action::SetRoles {
            device_id: "svc".into(),
            change: RolesChange::Service {
                scope: scope(ops, projects),
                expires_at,
            },
        };
        let project = "h1.k1.".to_string() + &"ab".repeat(32);
        for action in [
            narrow(&["view"], None, T0 + 30 * DAY),
            narrow(&["prompt", "view"], None, T0 + DAY),
            narrow(
                &["prompt", "view"],
                Some(&[project.as_str()]),
                T0 + 30 * DAY,
            ),
            Action::Remove {
                device_id: "svc".into(),
            },
        ] {
            assert_eq!(check_change(&log.m, &action, soon), Ok(()), "{action:?}");
        }
        // Widening is a change like a renewal.
        assert!(
            check_change(&log.m, &narrow(&["prompt", "stop", "view"], None, T0), soon).is_err()
        );
        // Once restricted to a project, dropping the restriction widens.
        log.push(
            narrow(
                &["prompt", "view"],
                Some(&[project.as_str()]),
                T0 + 30 * DAY,
            ),
            soon,
        );
        assert!(check_change(&log.m, &narrow(&["prompt", "view"], None, T0), soon + 1).is_err());
        // Native role changes and other actions aren't paced.
        let phone = Action::Add {
            member: native("phone", &keys(2), &[Role::View]),
        };
        assert_eq!(check_change(&log.m, &phone, soon), Ok(()));
    }

    #[test]
    fn a_k_backup_keeps_every_kid_the_newest_one_lists() {
        let mut log = Log::new();
        // The account's first key: any kids.
        assert_eq!(check_change(&log.m, &backup(1, &["b982533d"]), T0), Ok(()));
        log.push(backup(1, &["b982533d"]), T0);
        // A rotation lists the new kid first and keeps the old one.
        let rotation = backup(2, &["180bd286", "b982533d"]);
        assert_eq!(check_change(&log.m, &rotation, T0), Ok(()));
        assert_eq!(
            check_change(&log.m, &backup(2, &["180bd286"]), T0),
            drops("b982533d")
        );
        log.push(rotation, T0 + 1);
        // #234 7964779752: a backup naming only the old kid while the
        // account migrates to the new one.
        let rollback = backup(3, &["b982533d"]);
        assert_eq!(check_change(&log.m, &rollback, T0 + 2), drops("180bd286"));
        assert_eq!(
            log.sign_check(&rollback, T0 + 2),
            super::super::Check::Valid
        );
        // The same kids again (a new kit, a lost race) go; never paced.
        let again = backup(3, &["180bd286", "b982533d"]);
        assert_eq!(check_change(&log.m, &again, T0 + 2), Ok(()));
        assert_eq!(check_change(&log.m, &again, T0 - DAY), Ok(()));
        // An older kid first, every kid kept.
        assert_eq!(
            check_change(&log.m, &backup(3, &["b982533d", "180bd286"]), T0 + 2),
            Err(ChangeRefusal::KBackupOlderKidFirst {
                kid: "b982533d".into()
            })
        );
        // The next rotation.
        assert_eq!(
            check_change(
                &log.m,
                &backup(3, &["7a3c9e10", "180bd286", "b982533d"]),
                T0 + 2
            ),
            Ok(())
        );
        assert_eq!(
            check_change_advisories(&log.m, &rollback, T0 + 2),
            drops("180bd286").map(|()| Vec::new())
        );
    }

    #[test]
    fn a_k_backup_prunes_only_declared_trailing_kids() {
        let mut log = Log::new();
        log.push(backup(1, &["aaaa0001"]), T0);
        log.push(backup(2, &["aaaa0002", "aaaa0001"]), T0);
        log.push(backup(3, &["aaaa0003", "aaaa0002", "aaaa0001"]), T0);
        let prune = |log: &Log, kids: &[&str], pruned: &[&str]| {
            check_k_backup_prune(&log.m, &backup(4, kids), T0, &strings(pruned))
        };
        // Undeclared, a drop is refused: `check_change` never prunes.
        let pruning = backup(4, &["aaaa0003", "aaaa0002"]);
        assert_eq!(check_change(&log.m, &pruning, T0), drops("aaaa0001"));
        assert_eq!(
            check_k_backup_prune(&log.m, &pruning, T0, &[]),
            drops("aaaa0001")
        );
        // The oldest, then every kid after the current one (after an
        // `on`), declared in any order; a rotation that prunes too.
        assert_eq!(
            prune(&log, &["aaaa0003", "aaaa0002"], &["aaaa0001"]),
            Ok(())
        );
        assert_eq!(
            prune(&log, &["aaaa0003"], &["aaaa0002", "aaaa0001"]),
            Ok(())
        );
        assert_eq!(
            prune(&log, &["aaaa0003"], &["aaaa0001", "aaaa0002"]),
            Ok(())
        );
        assert_eq!(
            prune(&log, &["aaaa0004", "aaaa0003"], &["aaaa0002", "aaaa0001"]),
            Ok(())
        );
        // Declared and kept anyway.
        assert_eq!(
            prune(&log, &["aaaa0003", "aaaa0002", "aaaa0001"], &["aaaa0001"]),
            Ok(())
        );
        // Not trailing (a kid after it is kept), the current kid, a kid
        // the newest backup doesn't list.
        assert_eq!(
            prune(&log, &["aaaa0003", "aaaa0001"], &["aaaa0002"]),
            not_trailing("aaaa0002")
        );
        assert_eq!(
            prune(&log, &["aaaa0002", "aaaa0001"], &["aaaa0003"]),
            not_trailing("aaaa0003")
        );
        assert_eq!(
            prune(&log, &["aaaa0003", "aaaa0002", "aaaa0001"], &["ffff0000"]),
            not_trailing("ffff0000")
        );
        // One kid pruned, another dropped.
        assert_eq!(prune(&log, &["aaaa0003"], &["aaaa0001"]), drops("aaaa0002"));
        // Once pruned, a kid never comes back as the current one.
        log.push(backup(4, &["aaaa0003"]), T0);
        assert_eq!(
            check_change(&log.m, &backup(5, &["aaaa0001", "aaaa0003"]), T0),
            Err(ChangeRefusal::KBackupOlderKidFirst {
                kid: "aaaa0001".into()
            })
        );
        assert_eq!(
            check_change(&log.m, &backup(5, &["aaaa0005", "aaaa0003"]), T0),
            Ok(())
        );
        // Another action prunes nothing; no committed backup, nothing to prune.
        let remove = Action::Remove {
            device_id: "phone".into(),
        };
        assert_eq!(check_k_backup_prune(&log.m, &remove, T0, &[]), Ok(()));
        assert_eq!(
            check_k_backup_prune(&log.m, &remove, T0, &strings(&["aaaa0003"])),
            not_trailing("aaaa0003")
        );
        assert_eq!(
            check_k_backup_prune(
                &Log::new().m,
                &backup(1, &["aaaa0001"]),
                T0,
                &strings(&["aaaa0009"])
            ),
            not_trailing("aaaa0009")
        );
        assert_eq!(drops("x").unwrap_err().code(), "k_backup_drops_kid");
        assert_eq!(
            not_trailing("x").unwrap_err().code(),
            "k_backup_prune_not_trailing"
        );
        assert_eq!(
            ChangeRefusal::KBackupOlderKidFirst { kid: "x".into() }.to_string(),
            "k_backup_older_kid_first"
        );
    }

    #[test]
    fn a_k_backup_keeps_the_order_and_relists_only_after_the_kept_kids() {
        let mut log = Log::new();
        log.push(backup(1, &["b982533d"]), T0);
        log.push(backup(2, &["180bd286", "b982533d"]), T0);
        // #234 7964779752's rollback, signed without the guard: the verifier
        // takes it.
        log.push(backup(3, &["b982533d"]), T0);
        let out_of_order = |kid: &str| Err(ChangeRefusal::KBackupOutOfOrder { kid: kid.into() });
        // The repair: a new current kid, the kept kids, the dropped kid
        // re-listed after them; or re-listed under the same current kid.
        let repair = backup(4, &["d0d0d0d0", "b982533d", "180bd286"]);
        assert_eq!(check_change(&log.m, &repair, T0), Ok(()));
        assert_eq!(
            check_change(&log.m, &backup(4, &["b982533d", "180bd286"]), T0),
            Ok(())
        );
        // Never the dropped kid as the current one again.
        assert_eq!(
            check_change(&log.m, &backup(4, &["180bd286", "b982533d"]), T0),
            Err(ChangeRefusal::KBackupOlderKidFirst {
                kid: "180bd286".into()
            })
        );
        // A re-listed kid only after the kept ones, a never-listed kid only
        // first.
        assert_eq!(
            check_change(
                &log.m,
                &backup(4, &["d0d0d0d0", "180bd286", "b982533d"]),
                T0
            ),
            out_of_order("b982533d")
        );
        assert_eq!(
            check_change(&log.m, &backup(4, &["b982533d", "e0e0e0e0"]), T0),
            out_of_order("e0e0e0e0")
        );
        // The kept kids in the newest one's order: a reorder would make a
        // later prune judge "trailing" on the moved list.
        log.push(repair, T0);
        assert_eq!(
            check_change(
                &log.m,
                &backup(5, &["d0d0d0d0", "180bd286", "b982533d"]),
                T0
            ),
            out_of_order("180bd286")
        );
        assert_eq!(
            check_k_backup_prune(
                &log.m,
                &backup(5, &["d0d0d0d0", "b982533d"]),
                T0,
                &strings(&["180bd286"])
            ),
            Ok(())
        );
        assert_eq!(
            ChangeRefusal::KBackupOutOfOrder { kid: "x".into() }.code(),
            "k_backup_out_of_order"
        );
    }
}
