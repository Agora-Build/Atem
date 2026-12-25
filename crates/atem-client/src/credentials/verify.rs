//! One statement against the reader's committed device list
//! (e2e-encryption.md "Credentials formats (build step 5)", "What a reader
//! refuses", and "Reading", "Signers"; owner decision 2026-12-13, #236
//! question 2: any current manager by the device list signs).
//!
//! Every reader (a host, a manager, the Station) refuses, before using
//! anything from a statement, in this order (#236 re-review N-M2), the first
//! check that fails deciding the outcome:
//!
//! 1. the parse ([`super::statements`]): `malformed`, exit 6;
//! 2. the signer's class at the reader's committed head: first, a frozen
//!    list (a fork, §R9.4) verifies nothing, `list_frozen`, exit 5, as the
//!    core's verifiers that admit or authorize refuse on a frozen list (a
//!    custody copy's reader is the exception: it judges at the committed
//!    head, `custody::reader`, Atem's reading for Astation's agreement);
//!    absent, `signer_unknown`, exit 1 (the list may be behind); removed, a
//!    service, a host (current or removed), the recovery key, or no
//!    `manage`, `signer_not_manager`, and so (Atem's reading, for
//!    Astation's confirmation) the subject of a `recovery_add` still
//!    pending or cancelled, since the list isn't behind; a current manager
//!    whose `auth_key` isn't P-256, `signer_not_p256`; these exit 6;
//! 3. the signature: not 64 bytes, a high S, or not verifying with the
//!    signer's `auth_key` over the statement's exact bytes:
//!    `bad_signature`, exit 6;
//! 4. the account (the device list's) and, for a grant, the device
//!    (`device_id` and `device_pub` the host's own pinned ones; a grant is
//!    never verified without them: [`verify_grant_any_device`] is the
//!    Station's separate entry): `mismatch`, exit 6; for a row given its
//!    value's `c1.` text, that text's kid is the row's and `ct_hash` is its
//!    SHA-256.
//!
//! So an absent signer with a bad signature is exit 1, and a malformed
//! statement by an absent signer exit 6. A grant refused at any step is
//! ignored by the read rather than failing it.
use super::statements::{Directory, Grant, Manifest, Row, Statement, StatementKind};
use super::value::{C1, ct_hash};
use super::{CredResult, Refusal, RefusalClass};
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::dec;
use crate::keys::{Alg, PublicKey};
use crate::membership::{MemberStatus, Membership, RECOVERY_SIGNER};

/// A host's own identity, as a grant must name it: its `atem_device_id`
/// (its device-list `host_id`) and its pinned X25519 device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub device_id: String,
    pub device_pub: [u8; 32],
}

/// The `auth_key` of `signer` if it may sign credential statements at the
/// list's head: a current native member holding `manage` whose key is
/// P-256. Otherwise, in this order: `list_frozen` (the list is frozen: it
/// judges no signer), `signer_unknown` (absent), `signer_not_manager`
/// (removed, pending or cancelled, a service, a host current or removed,
/// the recovery key, no `manage`) or `signer_not_p256`.
pub fn signer_key(list: &Membership, signer: &str) -> CredResult<PublicKey> {
    if list.frozen().is_some() {
        return Err(Refusal::new(
            RefusalClass::ListFrozen,
            "the device list is frozen (a fork): it verifies nothing",
        ));
    }
    signer_key_at_head(list, signer)
}

/// [`signer_key`] at the list's committed head whatever the list's state:
/// no `list_frozen`. For the one reader that judges on a frozen list too,
/// the host's own check of a host lock statement.
pub(super) fn signer_key_at_head(list: &Membership, signer: &str) -> CredResult<PublicKey> {
    let not_manager = || {
        Refusal::new(
            RefusalClass::SignerNotManager,
            "the signer isn't a current member holding manage",
        )
    };
    let Some(state) = list.member(signer) else {
        // In the list, but never a member: a host or the recovery key.
        if signer == RECOVERY_SIGNER
            || list.host(signer).is_some()
            || list.removed_host(signer).is_some()
        {
            return Err(not_manager());
        }
        return Err(Refusal::new(
            RefusalClass::SignerUnknown,
            "the signer isn't in this host's committed device list",
        ));
    };
    if state.status != MemberStatus::Active || !state.member.is_manager() {
        return Err(not_manager());
    }
    if state.member.auth_key.alg() != Alg::P256 {
        return Err(Refusal::new(
            RefusalClass::SignerNotP256,
            "the signer's auth_key isn't P-256",
        ));
    }
    Ok(state.member.auth_key.clone())
}

/// A signature of the statement's exact bytes (`statement`, as received,
/// whose first field is `label`: its own signing input) by `key`: 64
/// bytes, low S, verifying (`bad_signature` otherwise).
pub(super) fn check_signature(
    key: &PublicKey,
    label: SignLabel,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<()> {
    if signature.len() != 64 {
        return Err(Refusal::new(
            RefusalClass::BadSignature,
            "a signature is 64 bytes",
        ));
    }
    let fields = dec(statement).map_err(|_| Refusal::malformed("truncated"))?;
    let input = SigningInput::fields(label, &fields[1..]);
    debug_assert_eq!(input.as_bytes(), statement);
    key.verify(&input, signature).map_err(|_| {
        Refusal::new(
            RefusalClass::BadSignature,
            "the signature doesn't verify with the signer's auth_key (low S)",
        )
    })
}

/// [`verify_statement`]'s context beyond the list: the host's own device
/// (a grant must name it; a grant without it is refused) and, for a row,
/// its value's `c1.` text as received (its kid must be the row's,
/// `ct_hash` its SHA-256).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context<'a> {
    pub device: Option<&'a Device>,
    pub value_c1: Option<&'a str>,
}

/// `statement` of `kind` with its `signature`, against `list` at its head:
/// the parse, the signer's class, the signature, then the account (the
/// list's) and the context. A grant needs the host's own device in
/// `context` (`mismatch` without it); [`verify_grant`] gives the
/// [`VerifiedGrant`] a key is opened from.
pub fn verify_statement(
    list: &Membership,
    kind: StatementKind,
    statement: &[u8],
    signature: &[u8],
    context: &Context<'_>,
) -> CredResult<Statement> {
    verify_inner(list, kind, statement, signature, context, false)
}

fn verify_inner(
    list: &Membership,
    kind: StatementKind,
    statement: &[u8],
    signature: &[u8],
    context: &Context<'_>,
    any_device: bool,
) -> CredResult<Statement> {
    let parsed = Statement::parse(kind, statement)?;
    let key = signer_key(list, parsed.signer())?;
    check_signature(&key, kind.label(), statement, signature)?;
    if parsed.account() != list.account_id() {
        return Err(Refusal::mismatch("another account"));
    }
    match &parsed {
        Statement::Grant(g) => match context.device {
            Some(device) => {
                if g.device_id != device.device_id || g.device_pub != device.device_pub {
                    return Err(Refusal::mismatch("a grant for another device"));
                }
            }
            None if any_device => {}
            None => {
                return Err(Refusal::mismatch(
                    "a grant is verified for this host's own device_id and device_pub",
                ));
            }
        },
        Statement::Row(r) => {
            if let Some(text) = context.value_c1 {
                if C1::parse(text)?.kid() != r.kid {
                    return Err(Refusal::mismatch("the value's c1. kid isn't the row's kid"));
                }
                if ct_hash(text) != r.ct_hash {
                    return Err(Refusal::mismatch(
                        "ct_hash isn't the SHA-256 of the value's c1. text",
                    ));
                }
            }
        }
        Statement::Manifest(_) | Statement::Directory(_) => {}
    }
    Ok(parsed)
}

/// A row, with its value's `c1.` text when the reader has it.
pub fn verify_row(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
    value_c1: Option<&str>,
) -> CredResult<Row> {
    let context = Context {
        device: None,
        value_c1,
    };
    match verify_statement(list, StatementKind::Row, statement, signature, &context)? {
        Statement::Row(r) => Ok(r),
        _ => unreachable!("a row parses as a row"),
    }
}

/// A manifest.
pub fn verify_manifest(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<Manifest> {
    match verify_statement(
        list,
        StatementKind::Manifest,
        statement,
        signature,
        &Context::default(),
    )? {
        Statement::Manifest(m) => Ok(m),
        _ => unreachable!("a manifest parses as a manifest"),
    }
}

/// A directory (its floor is [`super::floor::Floor`]'s).
pub fn verify_directory(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<Directory> {
    match verify_statement(
        list,
        StatementKind::Directory,
        statement,
        signature,
        &Context::default(),
    )? {
        Statement::Directory(d) => Ok(d),
        _ => unreachable!("a directory parses as a directory"),
    }
}

/// A grant verified for one host's device: only [`verify_grant`] makes
/// one, so a key is only ever opened from a grant whose signer, signature,
/// account and device were checked ([`super::grant::open_grant`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    grant: Grant,
    device: Device,
}

impl VerifiedGrant {
    /// The grant statement's fields.
    pub fn grant(&self) -> &Grant {
        &self.grant
    }

    /// The device it was verified for (the grant names exactly it).
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// A grant judged without this module's checks: the grant module's own
    /// tests only.
    #[cfg(test)]
    pub(crate) fn assume_verified(grant: Grant, device: Device) -> VerifiedGrant {
        VerifiedGrant { grant, device }
    }
}

impl std::ops::Deref for VerifiedGrant {
    type Target = Grant;

    fn deref(&self) -> &Grant {
        &self.grant
    }
}

/// A grant for `device` (a refused one is ignored by the read).
pub fn verify_grant(
    list: &Membership,
    device: &Device,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<VerifiedGrant> {
    let context = Context {
        device: Some(device),
        value_c1: None,
    };
    match verify_statement(list, StatementKind::Grant, statement, signature, &context)? {
        Statement::Grant(grant) => Ok(VerifiedGrant {
            grant,
            device: device.clone(),
        }),
        _ => unreachable!("a grant parses as a grant"),
    }
}

/// A grant's parse, signer, signature and account, **for any device**: the
/// Station's check of the grants it stores for every host. Never a host's
/// read (a host verifies with [`verify_grant`], for its own device), and
/// nothing opens from it.
pub fn verify_grant_any_device(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<Grant> {
    match verify_inner(
        list,
        StatementKind::Grant,
        statement,
        signature,
        &Context::default(),
        true,
    )? {
        Statement::Grant(g) => Ok(g),
        _ => unreachable!("a grant parses as a grant"),
    }
}
