//! The device check's requirement for one unsigned entry body
//! (designs/projects.md §9).
//!
//! Before an app signs a `project_set` or `project_remove`, or a service's
//! `add` or `set_roles` whose scope holds `launch`, `message` or `notify`,
//! every verifier of the account must have confirmed that it knows the
//! entry's action at a version at least the first that accepts the entry:
//! [`VERIFIER_VERSION`](super::VERIFIER_VERSION) 3 for every action. No
//! other entry waits for the check; a `host_enc_key` waits only with the
//! project entry of its batch, on that entry's requirement.
//!
//! The actions are classified by an exhaustive match, the scope ops by
//! `OP_CHECKED`, one entry per op of [`OPS`] in its order: a new action or
//! op doesn't build, or fails `the_op_table_classifies_every_op`, until it
//! is classified here.
use super::entry::OPS;
use super::{Action, Invalid, MemberKind, RolesChange, Scope, check_body};
use crate::canonical::StrictValue;
use crate::signed::MAX_OBJECT_BYTES;

/// What a verifier must have confirmed before a signer signs the entry: the
/// entry's `action` and the first version that accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierRequirement {
    pub action: &'static str,
    pub minimum_version: u32,
}

/// The first version that accepts an entry the device check covers.
const CHECKED_SINCE: u32 = 3;

/// Each scope op of [`OPS`], in its order, with whether a service scope
/// holding it waits for the device check. Its length is `OPS`'s, so an op
/// added there doesn't build until it is classified here, and
/// `the_op_table_classifies_every_op` checks the names.
const OP_CHECKED: [(&str, bool); OPS.len()] = [
    ("approval", false),
    ("interrupt", false),
    ("launch", true),
    ("message", true),
    ("notify", true),
    ("prompt", false),
    ("rule_revoke", false),
    ("stop", false),
    ("terminal", false),
    ("view", false),
];

/// The requirement of one unsigned membership-entry body, for the device
/// check: `None` for an entry that doesn't wait for it, else the action and
/// the first version that accepts the entry.
///
/// `body_json` is the body as JSON text (not the `{body, sig}` object). It
/// is read strictly (strict I-JSON, at most 16 KiB, no duplicate key at any
/// depth, integers only), then given the same `SignedObject`/`Entry` parse
/// as a received entry, after JCS ([`check_body`]): the body bound, the
/// canonical sets, every key's algorithm and the action's own fields and
/// rules. A body that doesn't parse is refused, never `None`.
///
/// This checks neither the signature nor the chain (a body of the right
/// shape may still be refused on its chain), authenticates no verifier and
/// grants no signing authority.
///
/// # Errors
///
/// The [`Invalid`] the verifier gives an entry of that shape: `malformed`
/// for text that isn't strict JSON (more than 16 KiB of it included) or a
/// missing or mistyped field, `too_large` for a body over 4,096 bytes of
/// JCS, `unknown_field`, `array_not_canonical`, `wrong_alg`, `bad_key`,
/// `bad_scope`, `bad_roles`, `bad_project`, …. An action this build doesn't
/// know is `Invalid::Malformed("unknown action")`, code `malformed` like
/// any other malformed field: to tell a newer action from a damaged body,
/// compare the body's `action` with [`known_actions`](super::known_actions).
/// The bindings throw it as `Membership{code: "membership_invalid", detail:
/// <the code>}`.
pub fn required_version(body_json: &[u8]) -> Result<Option<VerifierRequirement>, Invalid> {
    let body = StrictValue::parse(body_json, MAX_OBJECT_BYTES).map_err(crate::Error::from)?;
    let entry = check_body(body.value())?;
    let checked = match &entry.action {
        Action::ProjectSet { .. } | Action::ProjectRemove { .. } => true,
        Action::Add { member } => match &member.kind {
            MemberKind::Service { scope, .. } => scope_checked(scope)?,
            MemberKind::Native { .. } => false,
        },
        Action::SetRoles { change, .. } => match change {
            RolesChange::Service { scope, .. } => scope_checked(scope)?,
            RolesChange::Native(_) => false,
        },
        Action::Genesis { .. }
        | Action::Remove { .. }
        | Action::AddHost { .. }
        | Action::RemoveHost { .. }
        | Action::RecoveryAdd { .. }
        | Action::SetRecoveryKey { .. }
        | Action::RecoveryApprove { .. }
        | Action::RecoveryVeto { .. }
        | Action::KBackup(_)
        | Action::HostEncKey { .. } => false,
    };
    Ok(checked.then(|| VerifierRequirement {
        action: entry.action.name(),
        minimum_version: CHECKED_SINCE,
    }))
}

/// Whether any of the scope's ops waits for the check. An op [`OP_CHECKED`]
/// doesn't list can't get here (`Entry::parse` refuses an op outside
/// [`OPS`]), and is refused rather than read as needing nothing.
fn scope_checked(scope: &Scope) -> Result<bool, Invalid> {
    let mut checked = false;
    for op in &scope.ops {
        let (_, op_checked) = OP_CHECKED
            .iter()
            .find(|(name, _)| name == op)
            .ok_or(Invalid::BadScope)?;
        checked |= *op_checked;
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::VERIFIER_VERSION;

    fn scope(ops: &[&str]) -> Scope {
        Scope {
            hosts: vec!["host-a".into()],
            projects: None,
            sessions: None,
            ops: ops.iter().map(|op| (*op).to_owned()).collect(),
        }
    }

    /// The table names exactly the verifier's ops, in their order: an op
    /// renamed in [`OPS`] fails here (one added there doesn't build) until
    /// the table classifies it.
    #[test]
    fn the_op_table_classifies_every_op() {
        let names: Vec<&str> = OP_CHECKED.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, OPS);
    }

    /// The ops that wait for the check are exactly section 9's three.
    #[test]
    fn only_launch_message_and_notify_wait() {
        let checked: Vec<&str> = OP_CHECKED
            .iter()
            .filter(|(_, checked)| *checked)
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(checked, ["launch", "message", "notify"]);
    }

    /// No entry asks for more than this verifier reports.
    #[test]
    fn no_requirement_is_above_this_verifier() {
        assert_eq!(CHECKED_SINCE, VERIFIER_VERSION);
    }

    /// A scope waits when any of its ops does; an op outside the table is
    /// refused, never read as needing nothing.
    #[test]
    fn a_scope_waits_for_any_checked_op() {
        assert_eq!(scope_checked(&scope(&["view"])), Ok(false));
        assert_eq!(scope_checked(&scope(&OPS[..2])), Ok(false));
        assert_eq!(scope_checked(&scope(&OPS)), Ok(true));
        assert_eq!(
            scope_checked(&scope(&["interrupt", "notify", "view"])),
            Ok(true)
        );
        assert_eq!(
            scope_checked(&scope(&["task", "view"])),
            Err(Invalid::BadScope)
        );
    }
}
