//! The directory of repo names (memory-and-vault-scopes.md): the reserved
//! `global` vault whose summary opens to [`SUMMARY`], each entry one repo
//! key. It is what names the hash a `repo` scope carries.
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::vault::{open_entry, seal_entry};
use super::{RowRefusal, keyed_hash};
use crate::host_route::service_text_ok;

/// The reserved vault's summary.
pub const SUMMARY: &str = "atem.repos";

/// The longest key an entry holds.
pub const MAX_NAME_BYTES: usize = 1024;

/// Whether an opened `summary` is the directory's.
pub fn is_directory(summary: &str) -> bool {
    summary == SUMMARY
}

/// Whether an entry may hold `name`: a key of one of the two forms Atem
/// makes ([`crate::repo`]), at most [`MAX_NAME_BYTES`] bytes. A remote's
/// `<host>/<path>`, with no ASCII capital and no white space, each segment
/// plain text ([`service_text_ok`]); or `local:<folder>`, the folder's name
/// plain text with no `/` and no outer white space. Never an `h1.` text.
pub fn name_ok(name: &str) -> bool {
    if name.len() > MAX_NAME_BYTES || name.starts_with("h1.") {
        return false;
    }
    if let Some(folder) = name.strip_prefix("local:") {
        return folder.trim() == folder && !folder.contains('/') && service_text_ok(folder);
    }
    name.contains('/')
        && !name.bytes().any(|b| b.is_ascii_uppercase())
        && !name.chars().any(char::is_whitespace)
        && name.split('/').all(service_text_ok)
}

/// The sealed content of the entry that names `name` in the directory vault
/// `id`.
pub fn seal_name(kid: &str, key: &[u8; 32], id: &str, name: &str) -> Result<String, RowRefusal> {
    if !name_ok(name) {
        return Err(RowRefusal::BadRow("a directory entry holds one repo key"));
    }
    seal_entry(kid, key, id, name)
}

/// The directory as read.
#[derive(Default)]
pub struct RepoNames {
    /// Each key by its hash.
    pub names: BTreeMap<String, Zeroizing<String>>,
    /// The entries skipped: they don't open or hold no name.
    pub skipped: usize,
}

/// The names in the sealed `entries` of the directory vault `id`: each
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
            Ok(name) if name_ok(&name) => {
                read.names
                    .insert(keyed_hash(kid, key, name.as_bytes())?, name);
            }
            _ => read.skipped += 1,
        }
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_an_entry_may_hold() {
        for name in [
            "github.com/agora-build/atem",
            "gitlab.example/a/b/c",
            "gh/org/repo",
            "local:scratch",
            "local:My Project",
            "local:Scratch",
            "local:プロジェクト",
        ] {
            assert!(name_ok(name), "{name}");
        }
        for name in [
            "",
            " github.com/a/b",
            "github.com/a/b\n",
            "github.com/a\u{0}b",
            "github.com/Agora/atem",
            "github.com/a b/c",
            "github.com//c",
            "github.com/a\u{202e}b",
            "atem",
            "plain sentence",
            "h1.0123abcd.00",
            "h1.0123abcd/x",
            "local:",
            "local: x",
            "local:a/b",
            "local:a\u{2028}b",
            "local:a\u{200b}b",
        ] {
            assert!(!name_ok(name), "{name:?}");
        }
        let long = |bytes: usize| {
            let mut name = "h/".to_owned() + &"a/".repeat(bytes / 2);
            name.truncate(bytes - 1);
            name + "a"
        };
        assert!(name_ok(&long(MAX_NAME_BYTES)));
        assert!(!name_ok(&long(MAX_NAME_BYTES + 1)));
    }
}
