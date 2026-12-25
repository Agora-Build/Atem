//! A skill version (memory-and-vault-scopes.md; atem-memory.md "Relay API",
//! the skill file transport): its files sealed as an `e1-text` row carries
//! them, and its `content_hash`.
//!
//! The record is `<scope>:<name>:<version>`, so a version is sealed again
//! for another scope or version. Each path is sealed as the field `path`;
//! each file as the field `file:<the path's sealed text>`, so a file belongs
//! to the one entry it was sealed for. An empty file is `""`, its path still
//! sealed.
use std::borrow::Borrow;
use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::scope::RowScope;
use super::{RowRefusal, keyed_hash, utf8};
use crate::credentials::statements::kid_ok;
use crate::encoding::hex;
use crate::field_seal::{open_field, seal_field};

/// The `files_encoding` a row, a `push` and a `rewrite` name for
/// [`SealedFiles`].
pub const FILES_ENCODING: &str = "e1-text";

/// One plain file of a skill.
#[derive(Clone, PartialEq, Eq)]
pub struct SkillFile {
    pub path: Zeroizing<String>,
    pub bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SkillFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SkillFile({} bytes)", self.bytes.len())
    }
}

/// The `files` of an `e1-text` row: each sealed path with its sealed file,
/// or `""` for an empty one. It serializes as that object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SealedFiles(BTreeMap<String, String>);

impl SealedFiles {
    /// A row's `files`, read strictly: every path is an `e1.` text, every
    /// file one too or `""`. Whether they open is [`open`]'s to say.
    pub fn read(files: BTreeMap<String, String>) -> Result<Self, RowRefusal> {
        let sealed = |(path, file): (&String, &String)| {
            is_sealed(path) && (file.is_empty() || is_sealed(file))
        };
        if !files.iter().all(sealed) {
            return Err(RowRefusal::BadRow(
                "an e1-text row holds a file that isn't sealed",
            ));
        }
        Ok(SealedFiles(files))
    }

    /// Each sealed path and its sealed file.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(path, file)| (&**path, &**file))
    }
}

/// A skill version's files, sealed, and its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSkill {
    pub files: SealedFiles,
    /// `h1.<kid>.<hex HMAC-SHA256(K, digest)>`, `digest` the lowercase hex
    /// SHA-256 over the files by path, each its path, a zero byte, its
    /// length (8 bytes, little-endian) and its bytes. It depends on neither
    /// the scope nor the version.
    pub content_hash: String,
}

/// Whether `text` has the form of an `e1.` text: a kid and standard base64
/// of at least a nonce and a tag.
fn is_sealed(text: &str) -> bool {
    text.strip_prefix("e1.")
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(kid, payload)| {
            kid_ok(kid) && STANDARD.decode(payload).is_ok_and(|p| p.len() >= 40)
        })
}

fn record(scope: &RowScope, name: &str, version: u64) -> String {
    format!("{}:{name}:{version}", scope.scope())
}

/// The files by path; refused: an empty path, a path twice.
fn by_path<F: Borrow<SkillFile>>(mut files: Vec<F>) -> Result<Vec<F>, RowRefusal> {
    files.sort_unstable_by(|a, b| a.borrow().path.cmp(&b.borrow().path));
    if files.first().is_some_and(|f| f.borrow().path.is_empty()) {
        return Err(RowRefusal::BadRow("a skill's file has no path"));
    }
    if files
        .windows(2)
        .any(|pair| pair[0].borrow().path == pair[1].borrow().path)
    {
        return Err(RowRefusal::BadRow("a skill holds a path twice"));
    }
    Ok(files)
}

fn digest(files: &[&SkillFile]) -> String {
    let mut hash = Sha256::new();
    for file in files {
        hash.update(file.path.as_bytes());
        hash.update([0]);
        hash.update((file.bytes.len() as u64).to_le_bytes());
        hash.update(&*file.bytes);
    }
    hex(&hash.finalize())
}

/// Seals the files of the skill `name` at `version` under `key`, the `K`
/// generation `kid`.
pub fn seal(
    kid: &str,
    key: &[u8; 32],
    scope: &RowScope,
    name: &str,
    version: u64,
    files: &[SkillFile],
) -> Result<SealedSkill, RowRefusal> {
    let files = by_path(files.iter().collect::<Vec<_>>())?;
    let record = record(scope, name, version);
    let mut sealed = BTreeMap::new();
    for file in &files {
        let path = seal_field(kid, key, &record, "path", file.path.as_bytes())?;
        let bytes = seal_field(kid, key, &record, &format!("file:{path}"), &file.bytes)?;
        sealed.insert(path, bytes);
    }
    Ok(SealedSkill {
        files: SealedFiles(sealed),
        content_hash: keyed_hash(kid, key, digest(&files).as_bytes())?,
    })
}

/// Opens the files of the skill `name` at `version`, by path, with the key
/// `key_of` gives for each text's kid. Refused: a text that doesn't open, a
/// path that opens twice.
pub fn open<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    scope: &RowScope,
    name: &str,
    version: u64,
    files: &SealedFiles,
) -> Result<Vec<SkillFile>, RowRefusal> {
    let record = record(scope, name, version);
    let opened = files
        .iter()
        .map(|(path, file)| {
            Ok(SkillFile {
                path: utf8(open_field(&key_of, &record, "path", path)?)?,
                bytes: open_field(&key_of, &record, &format!("file:{path}"), file)?,
            })
        })
        .collect::<Result<Vec<_>, RowRefusal>>()?;
    by_path(opened)
}
