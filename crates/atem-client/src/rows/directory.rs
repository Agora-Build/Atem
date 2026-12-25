//! The directory of repo names (memory-and-vault-scopes.md): the reserved
//! `global` vault whose summary opens to [`SUMMARY`], each entry one repo
//! key ([`is_repo_key`]). It is what names the hash a `repo` scope carries.
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::vault::{open_entry, seal_entry};
use super::{RowRefusal, keyed_hash};
use crate::repo::is_repo_key;

/// The reserved vault's summary.
pub const SUMMARY: &str = "atem.repos";

/// The sealed content of the entry that holds `repo_key` in the directory
/// vault `id`.
pub fn seal_name(
    kid: &str,
    key: &[u8; 32],
    id: &str,
    repo_key: &str,
) -> Result<String, RowRefusal> {
    if !is_repo_key(repo_key) {
        return Err(RowRefusal::BadRow("a directory entry holds one repo key"));
    }
    seal_entry(kid, key, id, repo_key)
}

/// The directory as read.
#[derive(Default)]
pub struct RepoNames {
    /// Each repo key by its hash.
    pub names: BTreeMap<String, Zeroizing<String>>,
    /// The entries skipped: they don't open or hold no repo key.
    pub skipped: usize,
}

/// The repo keys in the sealed `entries` of the directory vault `id`: each
/// opened with the key `key_of` gives for its kid, and hashed under `key`,
/// the `K` generation `kid` whose hashes the caller has to name.
pub fn read<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    kid: &str,
    key: &[u8; 32],
    id: &str,
    entries: &[impl AsRef<str>],
) -> Result<RepoNames, RowRefusal> {
    let mut read = RepoNames::default();
    for entry in entries {
        match open_entry(&key_of, id, entry.as_ref()) {
            Ok(repo_key) if is_repo_key(&repo_key) => {
                read.names
                    .insert(keyed_hash(kid, key, repo_key.as_bytes())?, repo_key);
            }
            _ => read.skipped += 1,
        }
    }
    Ok(read)
}
