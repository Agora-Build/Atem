//! Memory, skill and vault rows (`atem_client::rows`;
//! designs/memory-and-vault-scopes.md): what an app writes and reads of a
//! row's sealed texts, its keyed hashes and its four scope fields.
//!
//! - `row_scope_*` make a [`RowScopeData`], the four members of a row as
//!   they travel; `row_scope_check` reads a row's strictly. Every call that
//!   takes one reads it so.
//! - `fact_seal`, `fact_open`, `fact_hash_matches`, `same_fact`: a memory
//!   fact.
//! - `skill_seal`, `skill_open`: a skill version's files, in the `e1-text`
//!   form (`files_encoding`), and its hash. The scope and the version are
//!   part of what a file is sealed for: seal the files again for another.
//! - `vault_summary_seal`, `vault_summary_open`, `vault_entry_seal`,
//!   `vault_entry_open`: a vault's texts, sealed for the vault's id.
//! - `repo_directory_summary`, `is_repo_directory`,
//!   `repo_directory_entry_seal`, `repo_directory_read`: the reserved
//!   global vault that names the hashes `repo` scopes carry.
//!
//! The `Vec` a key arrives in and every plain argument are wiped before the
//! call returns; an opened text is the app's to wipe. Every refusal is
//! `AtemError::Field{code, detail}`: the field seal's own codes
//! ([`crate::field_seal`]), or `bad_row` for a row that is malformed.
use std::collections::HashMap;

use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{SealedFiles, SkillFile};
use atem_client::rows::{RowRefusal, directory, fact, skill, vault};
use zeroize::Zeroizing;

use crate::error::{AtemError, Result};
use crate::field_seal::account_key;

impl From<RowRefusal> for AtemError {
    fn from(refused: RowRefusal) -> Self {
        AtemError::Field {
            code: refused.code().into(),
            detail: refused.to_string(),
        }
    }
}

io_record! {
    /// A row's four scope fields: the one `scope` names is set, the others
    /// are `""`.
    pub struct RowScopeData {
        /// `global`, `host`, `project` or `repo`.
        pub scope: String,
        /// A host's `atem_id`.
        pub host: String,
        /// A project's id (a lowercase UUID v4).
        pub project: String,
        /// `h1.<kid>.<64 hex>`, a repo key's keyed hash.
        pub repo: String,
    }
}

impl From<RowScope> for RowScopeData {
    fn from(scope: RowScope) -> Self {
        RowScopeData {
            scope: scope.scope().into(),
            host: scope.host().into(),
            project: scope.project().into(),
            repo: scope.repo().into(),
        }
    }
}

impl RowScopeData {
    fn read(&self) -> Result<RowScope> {
        Ok(RowScope::read(
            &self.scope,
            &self.host,
            &self.project,
            &self.repo,
        )?)
    }
}

record! {
    /// What a fact's row carries of its text and its scope.
    pub struct SealedFactData {
        pub scope: RowScopeData,
        /// The `e1.` text.
        pub content: String,
        /// `h1.<kid>.<64 hex>` of the plain content.
        pub content_hash: String,
    }
}

io_record! {
    /// One plain file of a skill.
    pub struct SkillFileData {
        pub path: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub bytes: Vec<u8>,
    }
}

record! {
    /// A skill version's files as an `e1-text` row carries them.
    pub struct SealedSkillData {
        /// The row's `files`: each sealed path with its sealed file, or
        /// `""` for an empty one.
        pub files: HashMap<String, String>,
        /// `h1.<kid>.<64 hex>` of the plain files; the same in every scope
        /// and version.
        pub content_hash: String,
    }
}

record! {
    /// The directory of repo names as read.
    pub struct RepoDirectoryData {
        /// Each repo key (or a `local:` folder's) by its hash, the `repo`
        /// of a scope.
        pub names: HashMap<String, String>,
        /// The entries skipped: they don't open or hold no name.
        pub skipped: u32,
    }
}

/// The scope every host reads.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_global() -> RowScopeData {
    RowScope::global().into()
}

/// One host's scope, by its `atem_id`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_host(atem_id: String) -> Result<RowScopeData> {
    Ok(RowScope::for_host(&atem_id)?.into())
}

/// One project's scope, by its id.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_project(project_id: String) -> Result<RowScopeData> {
    Ok(RowScope::for_project(&project_id)?.into())
}

/// One repo's scope, by its repo key (`github.com/agora-build/atem`; a
/// `local:` key names no repo) hashed under the 32-byte account key `kid`
/// names.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_repo(kid: String, account_key: Vec<u8>, repo_key: String) -> Result<RowScopeData> {
    let key = self::account_key(account_key)?;
    Ok(RowScope::for_repo(&kid, &key, &repo_key)?.into())
}

/// One repo's scope, by the hash another row or the directory of repo names
/// gives.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_repo_hash(repo: String) -> Result<RowScopeData> {
    Ok(RowScope::for_repo_hash(&repo)?.into())
}

/// Reads a row's four scope fields strictly.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn row_scope_check(scope: RowScopeData) -> Result<()> {
    scope.read().map(drop)
}

/// Seals the fact `id`'s `content` (never empty) with a fresh random nonce,
/// and hashes it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn fact_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    scope: RowScopeData,
    content: String,
) -> Result<SealedFactData> {
    let content = Zeroizing::new(content);
    let key = self::account_key(account_key)?;
    let sealed = fact::seal(&kid, &key, &id, &scope.read()?, &content)?;
    Ok(SealedFactData {
        scope: sealed.scope.into(),
        content: sealed.content,
        content_hash: sealed.content_hash,
    })
}

/// Opens the fact `id`'s sealed `content`; a deleted fact's blank content is
/// `""`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn fact_open(kid: String, account_key: Vec<u8>, id: String, content: String) -> Result<String> {
    let key = self::account_key(account_key)?;
    let mut plain = fact::open(|k| (k == kid).then_some(&*key), &id, &content)?;
    Ok(std::mem::take(&mut *plain))
}

/// Whether a row's `content_hash` is its own plain `content`'s.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn fact_hash_matches(
    kid: String,
    account_key: Vec<u8>,
    content: String,
    content_hash: String,
) -> Result<bool> {
    let content = Zeroizing::new(content);
    let key = self::account_key(account_key)?;
    Ok(fact::hash_matches(&kid, &key, &content, &content_hash)?)
}

/// Whether two facts' rows are the same fact: equal scope fields and
/// `content_hash`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn same_fact(
    scope: RowScopeData,
    content_hash: String,
    other_scope: RowScopeData,
    other_content_hash: String,
) -> Result<bool> {
    let (scope, other_scope) = (scope.read()?, other_scope.read()?);
    Ok(fact::same(
        (&scope, &content_hash),
        (&other_scope, &other_content_hash),
    ))
}

/// Seals the files of the skill `name` at `version`, each path and each
/// file with a fresh random nonce, and hashes them.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn skill_seal(
    kid: String,
    account_key: Vec<u8>,
    scope: RowScopeData,
    name: String,
    version: u64,
    files: Vec<SkillFileData>,
) -> Result<SealedSkillData> {
    let files: Vec<SkillFile> = files
        .into_iter()
        .map(|file| SkillFile {
            path: file.path.into(),
            bytes: file.bytes.into(),
        })
        .collect();
    let key = self::account_key(account_key)?;
    let sealed = skill::seal(&kid, &key, &scope.read()?, &name, version, &files)?;
    Ok(SealedSkillData {
        files: sealed
            .files
            .iter()
            .map(|(path, file)| (path.into(), file.into()))
            .collect(),
        content_hash: sealed.content_hash,
    })
}

/// Opens the `files` of an `e1-text` row, the skill `name` at `version`: the
/// plain files, by path.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn skill_open(
    kid: String,
    account_key: Vec<u8>,
    scope: RowScopeData,
    name: String,
    version: u64,
    files: HashMap<String, String>,
) -> Result<Vec<SkillFileData>> {
    let key = self::account_key(account_key)?;
    let files = SealedFiles::read(files.into_iter().collect())?;
    let key_of = |k: &str| (k == kid).then_some(&*key);
    let opened = skill::open(key_of, &scope.read()?, &name, version, &files)?;
    Ok(opened
        .into_iter()
        .map(|mut file| SkillFileData {
            path: std::mem::take(&mut *file.path),
            bytes: std::mem::take(&mut *file.bytes),
        })
        .collect())
}

/// Seals the summary of the vault `id`, which the Station gave it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn vault_summary_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    summary: String,
) -> Result<String> {
    let summary = Zeroizing::new(summary);
    let key = self::account_key(account_key)?;
    Ok(vault::seal_summary(&kid, &key, &id, &summary)?)
}

/// Opens the sealed summary of the vault `id`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn vault_summary_open(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    text: String,
) -> Result<String> {
    let key = self::account_key(account_key)?;
    let mut plain = vault::open_summary(|k| (k == kid).then_some(&*key), &id, &text)?;
    Ok(std::mem::take(&mut *plain))
}

/// Seals the content of an entry of the vault `id`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn vault_entry_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    content: String,
) -> Result<String> {
    let content = Zeroizing::new(content);
    let key = self::account_key(account_key)?;
    Ok(vault::seal_entry(&kid, &key, &id, &content)?)
}

/// Opens the sealed content of an entry of the vault `id`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn vault_entry_open(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    text: String,
) -> Result<String> {
    let key = self::account_key(account_key)?;
    let mut plain = vault::open_entry(|k| (k == kid).then_some(&*key), &id, &text)?;
    Ok(std::mem::take(&mut *plain))
}

/// The summary of the reserved global vault that is the directory of repo
/// names (`atem.repos`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn repo_directory_summary() -> String {
    directory::SUMMARY.into()
}

/// Whether an opened `summary` is the directory's.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn is_repo_directory(summary: String) -> bool {
    directory::is_directory(&summary)
}

/// Seals the directory's entry for one repo key (a remote's `host/path`, or
/// a `local:` folder's), `id` the directory vault's.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn repo_directory_entry_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    repo_key: String,
) -> Result<String> {
    let repo_key = Zeroizing::new(repo_key);
    let key = self::account_key(account_key)?;
    Ok(directory::seal_name(&kid, &key, &id, &repo_key)?)
}

/// Reads the directory vault `id`'s sealed `entries`: each name by its hash
/// under the account key `kid` names. An entry that doesn't open or holds no
/// name is skipped and counted.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn repo_directory_read(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    entries: Vec<String>,
) -> Result<RepoDirectoryData> {
    let key = self::account_key(account_key)?;
    let key_of = |k: &str| (k == kid).then_some(&*key);
    let read = directory::read(key_of, &kid, &key, &id, &entries)?;
    Ok(RepoDirectoryData {
        names: read
            .names
            .into_iter()
            .map(|(hash, mut name)| (hash, std::mem::take(&mut *name)))
            .collect(),
        skipped: read.skipped as u32,
    })
}
