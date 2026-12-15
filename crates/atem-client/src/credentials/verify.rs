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
//! 2. the signer's class at the reader's committed head: absent,
//!    `signer_unknown`, exit 1 (the list may be behind); removed (or a
//!    `recovery_add` still pending or cancelled), a service, or no
//!    `manage`, `signer_not_manager`; a current manager whose `auth_key`
//!    isn't P-256, `signer_not_p256`; both exit 6;
//! 3. the signature: not 64 bytes, a high S, or not verifying with the
//!    signer's `auth_key` over the statement's exact bytes:
//!    `bad_signature`, exit 6;
//! 4. the account (the device list's) and, for a grant, the device
//!    (`device_id` and `device_pub` the host's own pinned ones): `mismatch`,
//!    exit 6; for a row given its value's `c1.` text, that text's kid is the
//!    row's and `ct_hash` is its SHA-256.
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
use crate::membership::{MemberStatus, Membership};

/// A host's own identity, as a grant must name it: its `atem_device_id`
/// (its device-list `host_id`) and its pinned X25519 device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub device_id: String,
    pub device_pub: [u8; 32],
}

/// The `auth_key` of `signer` if it may sign credential statements at the
/// list's head: a current native member holding `manage` whose key is
/// P-256. Otherwise `signer_unknown` (absent), `signer_not_manager`
/// (removed, pending or cancelled, a service, no `manage`) or
/// `signer_not_p256`, in that order.
pub fn signer_key(list: &Membership, signer: &str) -> CredResult<PublicKey> {
    let Some(state) = list.member(signer) else {
        return Err(Refusal::new(
            RefusalClass::SignerUnknown,
            "the signer isn't in this host's committed device list",
        ));
    };
    if state.status != MemberStatus::Active || !state.member.is_manager() {
        return Err(Refusal::new(
            RefusalClass::SignerNotManager,
            "the signer isn't a current member holding manage",
        ));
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
fn check_signature(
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
/// (a grant must name it) and, for a row, its value's `c1.` text as
/// received (its kid must be the row's, `ct_hash` its SHA-256).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context<'a> {
    pub device: Option<&'a Device>,
    pub value_c1: Option<&'a str>,
}

/// `statement` of `kind` with its `signature`, against `list` at its head:
/// the parse, the signer's class, the signature, then the account (the
/// list's) and the context. A host always passes its own device for a
/// grant ([`verify_grant`] requires it).
pub fn verify_statement(
    list: &Membership,
    kind: StatementKind,
    statement: &[u8],
    signature: &[u8],
    context: &Context<'_>,
) -> CredResult<Statement> {
    let parsed = Statement::parse(kind, statement)?;
    let key = signer_key(list, parsed.signer())?;
    check_signature(&key, kind.label(), statement, signature)?;
    if parsed.account() != list.account_id() {
        return Err(Refusal::mismatch("another account"));
    }
    match &parsed {
        Statement::Grant(g) => {
            if let Some(device) = context.device
                && (g.device_id != device.device_id || g.device_pub != device.device_pub)
            {
                return Err(Refusal::mismatch("a grant for another device"));
            }
        }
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

/// A grant for `device` (a refused one is ignored by the read).
pub fn verify_grant(
    list: &Membership,
    device: &Device,
    statement: &[u8],
    signature: &[u8],
) -> CredResult<Grant> {
    let context = Context {
        device: Some(device),
        value_c1: None,
    };
    match verify_statement(list, StatementKind::Grant, statement, signature, &context)? {
        Statement::Grant(g) => Ok(g),
        _ => unreachable!("a grant parses as a grant"),
    }
}
