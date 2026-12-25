//! A memory fact: its `content` sealed as the fact's id and `content`, and
//! `content_hash`, the keyed hash of that content.
use zeroize::Zeroizing;

use super::scope::RowScope;
use super::{RowRefusal, keyed_hash, utf8};
use crate::field_seal::{open_field, seal_field};

const FIELD: &str = "content";

/// What a fact's row carries of its text and its scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFact {
    pub scope: RowScope,
    /// The `e1.` text.
    pub content: String,
    /// `h1.<kid>.<hex HMAC-SHA256(K, content)>`.
    pub content_hash: String,
}

/// Seals the fact `id`'s `content` under `key`, the `K` generation `kid`.
/// Empty content is refused: a fact has text.
pub fn seal(
    kid: &str,
    key: &[u8; 32],
    id: &str,
    scope: &RowScope,
    content: &str,
) -> Result<SealedFact, RowRefusal> {
    if content.is_empty() {
        return Err(RowRefusal::BadRow("a fact has text"));
    }
    Ok(SealedFact {
        scope: scope.clone(),
        content: seal_field(kid, key, id, FIELD, content.as_bytes())?,
        content_hash: keyed_hash(kid, key, content.as_bytes())?,
    })
}

/// Opens the fact `id`'s sealed `content` with the key `key_of` gives for
/// its kid. A deleted fact's blank content opens to `""`.
pub fn open<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    id: &str,
    content: &str,
) -> Result<Zeroizing<String>, RowRefusal> {
    utf8(open_field(key_of, id, FIELD, content)?)
}

/// Whether a row's `content_hash` is its own plain `content`'s, under `key`,
/// the `K` generation `kid`.
pub fn hash_matches(
    kid: &str,
    key: &[u8; 32],
    content: &str,
    content_hash: &str,
) -> Result<bool, RowRefusal> {
    Ok(keyed_hash(kid, key, content.as_bytes())? == content_hash)
}

/// Whether two facts, each its scope and its `content_hash`, are the same
/// fact.
pub fn same(a: (&RowScope, &str), b: (&RowScope, &str)) -> bool {
    a == b
}
