//! The directory of repo names (memory-and-vault-scopes.md): the reserved
//! `global` vault whose summary opens to [`SUMMARY`], each entry one repo's
//! label ([`is_repo_label`]), its name as Git spells it. It is what names the
//! hash a `repo` scope carries.
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use zeroize::Zeroizing;

use super::vault::{open_entry, seal_entry};
use super::{RowRefusal, keyed_hash};
use crate::repo::{is_repo_label, spells_better};

/// The reserved vault's summary.
pub const SUMMARY: &str = "atem.repos";

/// The sealed content of the entry that holds `label` in the directory
/// vault `id`.
pub fn seal_name(kid: &str, key: &[u8; 32], id: &str, label: &str) -> Result<String, RowRefusal> {
    if !is_repo_label(label) {
        return Err(RowRefusal::BadRow("a directory entry holds one repo label"));
    }
    seal_entry(kid, key, id, label)
}

/// The directory as read.
#[derive(Default)]
pub struct RepoNames {
    /// Each repo's label by the hash of its repo key; of several, the one
    /// that [`spells_better`].
    pub names: BTreeMap<String, Zeroizing<String>>,
    /// The entries skipped: they don't open or hold no label.
    pub skipped: usize,
}

/// The labels in the sealed `entries` of the directory vault `id`: each
/// opened with the key `key_of` gives for its kid, and its repo key hashed
/// under `key`, the `K` generation `kid` whose hashes the caller has to name.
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
            Ok(label) if is_repo_label(&label) => {
                let repo_key = Zeroizing::new(label.to_ascii_lowercase());
                match read.names.entry(keyed_hash(kid, key, repo_key.as_bytes())?) {
                    Entry::Vacant(new) => {
                        new.insert(label);
                    }
                    Entry::Occupied(mut held) if spells_better(&label, held.get()) => {
                        held.insert(label);
                    }
                    Entry::Occupied(_) => {}
                }
            }
            _ => read.skipped += 1,
        }
    }
    Ok(read)
}
