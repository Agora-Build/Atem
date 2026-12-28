//! Memory, skill and vault rows (`atem_client::rows`;
//! designs/memory-and-vault-scopes.md): what an app writes and reads of a
//! row's sealed texts, its keyed hashes and its four scope fields.
//!
//! - `row_scope_*` make a [`RowScopeData`], the four members of a row as
//!   they travel; `row_scope_check` reads a row's strictly. Every call that
//!   takes one reads it so.
//! - `fact_seal`, `fact_open`: a memory fact.
//! - `skill_seal`, `skill_open`: a skill version's files, in the `e1-text`
//!   form (`files_encoding`), and its hash. The scope and the version are
//!   part of what a file is sealed for: seal the files again for another.
//! - `vault_summary_seal`, `vault_summary_open`, `vault_entry_seal`,
//!   `vault_entry_open`: a vault's texts, sealed for the vault's id.
//! - `repo_directory_summary`, `repo_directory_entry_seal`,
//!   `repo_directory_read`: the reserved global vault that names the hashes
//!   `repo` scopes carry.
//! - `fact_reseal`, `skill_reseal`, `vault_reseal`: a stored row sealed again
//!   when the account key changes: the body of the call that replaces it.
//!
//! The `Vec` a key arrives in and every plain argument are wiped before the
//! call returns; an opened text is the app's to wipe. Every refusal is
//! `AtemError::Field{code, detail}`: the field seal's own codes
//! ([`crate::field_seal`]), `bad_row` for a row that is malformed, or a
//! reseal's `key_conflict`: a kid given twice with different keys.
use std::collections::HashMap;

use atem_client::rows::reseal::{self, EntryRow, FactRow, Resealed, SkillRow, VaultRow};
use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{SealedFiles, SkillFile};
use atem_client::rows::{RowRefusal, directory, fact, skill, vault};
use zeroize::Zeroizing;

use crate::error::{AtemError, Result};
use crate::field_seal::account_key;
use crate::types::AccountKey;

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
        /// Each repo's label (`github.com/Agora-Build/Atem`) by the hash of
        /// its repo key, the `repo` of a scope.
        pub names: HashMap<String, String>,
        /// The entries skipped: they don't open or hold no label.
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

/// Seals the directory's entry for one repo, `id` the directory vault's:
/// `label` is `<host>/<path>` as Git spells it (`github.com/Agora-Build/Atem`),
/// or the repo key where the spelling isn't known.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn repo_directory_entry_seal(
    kid: String,
    account_key: Vec<u8>,
    id: String,
    label: String,
) -> Result<String> {
    let label = Zeroizing::new(label);
    let key = self::account_key(account_key)?;
    Ok(directory::seal_name(&kid, &key, &id, &label)?)
}

/// Reads the directory vault `id`'s sealed `entries`: each repo's label by the
/// hash of its repo key under the account key `kid` names. Of two labels of
/// one repo it gives the lesser by bytes, so one with capitals. An entry that
/// doesn't open or holds no label is skipped and counted.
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

io_record! {
    /// A stored fact: these members of its row.
    pub struct StoredFactData {
        pub id: String,
        pub scope: RowScopeData,
        /// The `e1.` text, `""` for a deleted fact.
        pub content: String,
        pub content_hash: String,
    }
}

io_record! {
    /// A stored skill version: these members of its row (an `e1-text` one).
    pub struct StoredSkillData {
        pub scope: RowScopeData,
        pub name: String,
        pub version: u64,
        /// Each sealed path with its sealed file; none for a deleted
        /// version.
        pub files: HashMap<String, String>,
        pub content_hash: String,
    }
}

io_record! {
    /// One version of an entry of a stored vault, as its history lists it.
    pub struct StoredVaultEntryData {
        pub entry_no: u32,
        pub version: u32,
        pub content: String,
    }
}

io_record! {
    /// A stored vault with versions of its entries, in the history's order:
    /// all of them, or a part when all would make a call too large. Each part
    /// has the vault's stored summary, read again just before the part, and
    /// the parts are sent one after the other.
    pub struct StoredVaultData {
        pub id: String,
        pub scope: RowScopeData,
        pub summary: String,
        pub entries: Vec<StoredVaultEntryData>,
    }
}

data_enum! {
    /// What sealing a stored row again comes to.
    pub enum ResealedRowData {
        /// The row is under the new key: nothing to send.
        Unchanged,
        /// `body`, JSON, replaces the row.
        Rewrite { body: String },
        /// None of the repo keys has the row's repo hash, so it can't be
        /// hashed again: the row stays under the older key. Count it.
        UnnamedRepo,
    }
}

impl From<Resealed> for ResealedRowData {
    fn from(resealed: Resealed) -> Self {
        match resealed {
            Resealed::Unchanged => ResealedRowData::Unchanged,
            Resealed::Rewrite(body) => ResealedRowData::Rewrite {
                body: body.to_string(),
            },
            Resealed::UnnamedRepo => ResealedRowData::UnnamedRepo,
        }
    }
}

/// The account keys a reseal is given. Each stays in the `Vec` it came in,
/// which is wiped when this is dropped.
struct ResealKeys(Vec<(String, Zeroizing<Vec<u8>>)>);

impl ResealKeys {
    fn read(keys: Vec<AccountKey>) -> Result<Self> {
        // All are taken, and so wiped, before one is refused.
        let keys = keys.into_iter().map(|key| (key.kid, Zeroizing::new(key.k)));
        let given = ResealKeys(keys.collect());
        if given.0.iter().any(|(_, key)| key.len() != 32) {
            return Err(refused("bad_key", "an account key is 32 bytes"));
        }
        for (kid, key) in &given.0 {
            if given.key_of(kid).is_some_and(|first| first[..] != key[..]) {
                return Err(refused("key_conflict", "one kid names two account keys"));
            }
        }
        Ok(given)
    }

    fn key_of(&self, kid: &str) -> Option<&[u8; 32]> {
        let (_, key) = self.0.iter().find(|(given, _)| given == kid)?;
        key.as_slice().try_into().ok()
    }
}

fn refused(code: &str, detail: &str) -> AtemError {
    AtemError::Field {
        code: code.into(),
        detail: detail.into(),
    }
}

/// Seals the stored fact `row` again under the account key `kid` names. `keys`
/// is that key and each older one that no `on` has retired. Never give a
/// retired one: a removed device may have forged the row under it, and every
/// host would trust the row under the new key. `body` is an op of
/// `POST /api/memory/batch` (`{"ops": […]}`). `repo_keys` are the names of the
/// directory of repo names (`repo_directory_read` under each of `keys`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn fact_reseal(
    keys: Vec<AccountKey>,
    kid: String,
    repo_keys: Vec<String>,
    row: StoredFactData,
) -> Result<ResealedRowData> {
    let repo_keys = Zeroizing::new(repo_keys);
    let keys = ResealKeys::read(keys)?;
    let row = FactRow {
        id: &row.id,
        scope: &row.scope.read()?,
        content: &row.content,
        content_hash: &row.content_hash,
    };
    let key_of = |kid: &str| keys.key_of(kid);
    Ok(reseal::fact(key_of, &kid, &repo_keys, &row)?.into())
}

/// Seals the stored skill version `row` again, as `fact_reseal`. `body` is an
/// op of `POST /api/skills/batch`. When the Station answers it `ok: false`, read
/// the row again: `Unchanged` means that it was done already.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn skill_reseal(
    keys: Vec<AccountKey>,
    kid: String,
    repo_keys: Vec<String>,
    row: StoredSkillData,
) -> Result<ResealedRowData> {
    let repo_keys = Zeroizing::new(repo_keys);
    let keys = ResealKeys::read(keys)?;
    let row = SkillRow {
        scope: &row.scope.read()?,
        name: &row.name,
        version: row.version,
        files: &SealedFiles::read(row.files.into_iter().collect())?,
        content_hash: &row.content_hash,
    };
    let key_of = |kid: &str| keys.key_of(kid);
    Ok(reseal::skill(key_of, &kid, &repo_keys, &row)?.into())
}

/// Seals the stored vault `row` again, as `fact_reseal`: its summary, and
/// those of the entry versions given that aren't under `kid`. `body` is the
/// whole body of `POST /api/vault/<id>/encryption`. The directory of repo
/// names is a vault as any other.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn vault_reseal(
    keys: Vec<AccountKey>,
    kid: String,
    repo_keys: Vec<String>,
    row: StoredVaultData,
) -> Result<ResealedRowData> {
    let repo_keys = Zeroizing::new(repo_keys);
    let keys = ResealKeys::read(keys)?;
    let entries: Vec<EntryRow> = row
        .entries
        .iter()
        .map(|entry| EntryRow {
            entry_no: entry.entry_no,
            version: entry.version,
            content: &entry.content,
        })
        .collect();
    let row = VaultRow {
        id: &row.id,
        scope: &row.scope.read()?,
        summary: &row.summary,
        entries: &entries,
    };
    let key_of = |kid: &str| keys.key_of(kid);
    Ok(reseal::vault(key_of, &kid, &repo_keys, &row)?.into())
}
