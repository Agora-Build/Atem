//! A vault: its `summary` and each entry's `content`, sealed as the vault's
//! id and that field. Neither is bound to the vault's scope or the entry's
//! number. An empty text stays `""`.
use zeroize::Zeroizing;

use super::{RowRefusal, utf8};
use crate::field_seal::{open_field, seal_field};

const SUMMARY: &str = "summary";
const CONTENT: &str = "content";

/// The sealed summary of the vault `id` (which Station gave it).
pub fn seal_summary(
    kid: &str,
    key: &[u8; 32],
    id: &str,
    summary: &str,
) -> Result<String, RowRefusal> {
    Ok(seal_field(kid, key, id, SUMMARY, summary.as_bytes())?)
}

pub fn open_summary<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    id: &str,
    text: &str,
) -> Result<Zeroizing<String>, RowRefusal> {
    utf8(open_field(key_of, id, SUMMARY, text)?)
}

/// The sealed content of an entry of the vault `id`.
pub fn seal_entry(
    kid: &str,
    key: &[u8; 32],
    id: &str,
    content: &str,
) -> Result<String, RowRefusal> {
    Ok(seal_field(kid, key, id, CONTENT, content.as_bytes())?)
}

pub fn open_entry<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    id: &str,
    text: &str,
) -> Result<Zeroizing<String>, RowRefusal> {
    utf8(open_field(key_of, id, CONTENT, text)?)
}
