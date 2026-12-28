//! A group's repos document (`atem_client::group_repos`;
//! designs/groups.md §3): what a manager's app writes when a group's
//! repos change, and what a host or an app takes for a signed group entry.
//!
//! - `group_repos_build` (a fresh salt every time) gives the exact bytes
//!   and their `repos_hash`, which the `group_set` names;
//!   `group_repos_read` reads bytes strictly, `group_repos_hash` hashes
//!   them. A document's bytes are never encoded again.
//! - `group_repos_seal` seals those bytes under an account key (the same
//!   bytes again when the key changes: the digest stays);
//!   `group_repos_open` opens a sealed copy for a group.
//! - `group_repos_accept` is the check of an opened document against its
//!   entry, before anything of it is used.
//!
//! A refused document is `AtemError::Repos{code, detail}`:
//! `digest_mismatch`, `malformed` (not strict JSON, no integer `v`; in
//! version 1, not exactly the fields within their rules),
//! `unsupported_version` (any other integer `v`, whatever else it holds: a
//! later version, so say "update"), `wrong_group`; a refused seal or open is `AtemError::Field{code,
//! detail}` ([`crate::field_seal`]).
use atem_client::encoding::Hash32;
use atem_client::group_repos as core;
use atem_client::group_repos::{ReposDocument, ReposRefusal};

use crate::error::{AtemError, Result};
use crate::field_seal::account_key;

impl From<ReposRefusal> for AtemError {
    fn from(refused: ReposRefusal) -> Self {
        AtemError::Repos {
            code: refused.code().into(),
            detail: refused.reason.into(),
        }
    }
}

record! {
    /// A repos document with its exact bytes.
    pub struct GroupReposData {
        /// The group's id (a lowercase UUID v4).
        pub group_id: String,
        /// The repo keys (`github.com/agora-build/atem`), sorted by bytes:
        /// compare with these.
        pub repos: Vec<String>,
        /// The repos as the document spells them
        /// (`github.com/Agora-Build/Atem`), sorted by bytes: show these. The
        /// order can differ from `repos`'s; a label's key is the label in
        /// ASCII lowercase.
        pub labels: Vec<String>,
        /// The exact bytes, as built or read: what is hashed and sealed.
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub document: Vec<u8>,
        /// Lowercase hex SHA-256 of `document`: the entry's `repos_hash`.
        pub repos_hash: String,
    }
}

impl From<ReposDocument> for GroupReposData {
    fn from(document: ReposDocument) -> Self {
        GroupReposData {
            group_id: document.group_id().to_owned(),
            repos: document.repos().to_vec(),
            labels: document.labels().to_vec(),
            repos_hash: document.repos_hash().to_hex(),
            document: document.bytes().to_vec(),
        }
    }
}

/// A new document of `group_id` with `labels` (repos as their remotes
/// spell them, or repo keys; none holding `@`, `:`, `?` or `#`, any order,
/// each repo once, 1 to 256) and a fresh random salt.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_build(group_id: String, labels: Vec<String>) -> Result<GroupReposData> {
    Ok(ReposDocument::build(&group_id, &labels)?.into())
}

/// `group_repos_build` with a given salt (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_build_with_salt(
    group_id: String,
    salt: Vec<u8>,
    labels: Vec<String>,
) -> Result<GroupReposData> {
    Ok(ReposDocument::build_with_salt(&group_id, &salt, &labels)?.into())
}

/// Reads a document's bytes strictly and keeps them as they are.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_read(document: Vec<u8>) -> Result<GroupReposData> {
    Ok(ReposDocument::read(&document)?.into())
}

/// Lowercase hex SHA-256 of a document's exact bytes (they aren't read).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_hash(document: Vec<u8>) -> String {
    core::repos_hash(&document).to_hex()
}

/// Seals a document's exact bytes under the 32-byte account key `kid` names,
/// as the group the document itself names: the `e1.` text the Station
/// keeps. The bytes are read strictly first; a later version's document,
/// which this reader refuses, is sealed again with `field_seal` (record the
/// group's id, field `atem-group-repos-v1`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_seal(kid: String, account_key: Vec<u8>, document: Vec<u8>) -> Result<String> {
    let key = self::account_key(account_key)?;
    Ok(ReposDocument::read(&document)?.seal(&kid, &key)?)
}

/// `group_repos_seal` with a given nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_seal_with_nonce(
    kid: String,
    account_key: Vec<u8>,
    document: Vec<u8>,
    nonce: Vec<u8>,
) -> Result<String> {
    let key = self::account_key(account_key)?;
    let nonce = crate::field_seal::nonce24(&nonce)?;
    let document = ReposDocument::read(&document)?;
    Ok(atem_client::field_seal::seal_field_with_nonce(
        &kid,
        &key,
        document.group_id(),
        core::REPOS_FIELD,
        document.bytes(),
        &nonce,
    )?)
}

/// Opens the sealed copy of `group_id`'s document with the account key
/// `kid` names: its bytes, for `group_repos_accept`. A text over 131,072
/// bytes is `Field{too_long}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_open(
    kid: String,
    account_key: Vec<u8>,
    group_id: String,
    text: String,
) -> Result<Vec<u8>> {
    let key = self::account_key(account_key)?;
    let mut document = core::open(|k| (k == kid).then_some(&*key), &group_id, &text)?;
    Ok(std::mem::take(&mut *document))
}

/// An opened document checked against its signed group entry
/// (`repos_hash`, 64 lowercase hex, else `Invalid`; `group_id` the entry's
/// `id`), in the contract's order: the digest, strict JSON of at most 65,536
/// bytes with an integer `v`, `v` being 1, the fields, the group.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_repos_accept(
    document: Vec<u8>,
    repos_hash: String,
    group_id: String,
) -> Result<GroupReposData> {
    let entry_hash = Hash32::from_hex(&repos_hash)?;
    Ok(core::accept(&document, &entry_hash, &group_id)?.into())
}
