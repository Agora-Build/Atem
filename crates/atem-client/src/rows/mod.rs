//! Memory, skill and vault rows (designs/memory-and-vault-scopes.md): what a
//! row's sealed texts are bound to and its keyed hashes, built and opened in
//! one place, so an app writes rows every host opens and the other way
//! round. Over [`crate::field_seal`] and [`crate::repo`]; no new
//! cryptography.
//!
//! | Row | Sealed (record, field) | Keyed hashes |
//! |---|---|---|
//! | [`fact`] | `content` (the fact's id, `content`) | `content_hash`, of the content |
//! | [`skill`] | each path (`<scope>:<name>:<version>`, `path`), each file (the same record, `file:<the path's sealed text>`; an empty file is `""`) | `content_hash`, of the files' SHA-256 |
//! | [`vault`] | the summary (the vault's id, `summary`), each entry (the vault's id, `content`) | |
//! | [`directory`] | the vault [`directory::SUMMARY`]; each entry is one repo's label | the hash a `repo` scope names it by |
//!
//! [`scope::RowScope`] is the four scope fields every row carries.
//! [`reseal`] seals a stored row again under a new key.
//!
//! `K` stays where the caller keeps it, borrowed for the call, and an opened
//! text is wiped when dropped. Whether a row's scope is the one its writer
//! gave it is Station's word: nothing here is bound to a scope but a skill's
//! record id, to its name.
use zeroize::{Zeroize, Zeroizing};

use crate::credentials::statements::kid_ok;
use crate::field_seal::FieldRefusal;

pub mod directory;
pub mod fact;
pub mod reseal;
pub mod scope;
pub mod skill;
pub mod vault;

/// Why a row isn't built or doesn't open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowRefusal {
    /// One of its texts doesn't seal or open.
    Field(FieldRefusal),
    /// The row is malformed, and why.
    BadRow(&'static str),
}

impl RowRefusal {
    /// The stable code (the vectors' and the bindings' `code`): the field
    /// seal's own, or `bad_row`.
    pub const fn code(&self) -> &'static str {
        match self {
            RowRefusal::Field(refused) => refused.code(),
            RowRefusal::BadRow(_) => "bad_row",
        }
    }
}

impl std::fmt::Display for RowRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RowRefusal::Field(refused) => refused.fmt(f),
            RowRefusal::BadRow(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for RowRefusal {}

impl From<FieldRefusal> for RowRefusal {
    fn from(refused: FieldRefusal) -> Self {
        RowRefusal::Field(refused)
    }
}

/// `h1.<kid>.<hex HMAC-SHA256(key, value)>`, for a kid a sealed text can
/// name.
fn keyed_hash(kid: &str, key: &[u8; 32], value: &[u8]) -> Result<String, RowRefusal> {
    if !kid_ok(kid) {
        return Err(FieldRefusal::BadKid.into());
    }
    Ok(crate::repo::keyed_hash(kid, key, value).expect("8 hex characters are a hash's kid"))
}

/// An opened text as UTF-8, else `bad_row` (its bytes wiped).
fn utf8(mut plain: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, RowRefusal> {
    String::from_utf8(std::mem::take(&mut *plain))
        .map(Zeroizing::new)
        .map_err(|error| {
            error.into_bytes().zeroize();
            RowRefusal::BadRow("an opened text isn't UTF-8")
        })
}
