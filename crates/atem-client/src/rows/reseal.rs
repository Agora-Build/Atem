//! A stored row sealed again under a new account key (e2e-encryption.md "K
//! rotation v2"; memory-and-vault-scopes.md "Changing the account key"): one
//! row in, the body of the call that replaces it out.
//!
//! [`fact_body`], [`skill_body`] and [`vault_body`] are the one definition of
//! those bodies. A host seals through its cred agent and calls them with what
//! it got; an app that holds the keys calls [`fact`], [`skill`] and
//! [`vault`], which open the row, seal it and give the body.
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::scope::RowScope;
use super::skill::{FILES_ENCODING, SealedFiles};
use super::{RowRefusal, keyed_hash};
use crate::field_seal::{FieldRefusal, field_kid};
use crate::repo::kid_of_repo_key_hash;

/// What a fact's row carries of its scope and its text.
#[derive(Debug, Clone, Copy)]
pub struct FactRow<'a> {
    pub id: &'a str,
    pub scope: &'a RowScope,
    /// Its sealed text; `""` for a deleted fact.
    pub content: &'a str,
    pub content_hash: &'a str,
}

/// What a skill version's row carries of its scope and its files.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SkillRow<'a> {
    #[serde(flatten)]
    pub scope: &'a RowScope,
    pub name: &'a str,
    pub version: u64,
    /// None for a deleted version.
    pub files: &'a SealedFiles,
    pub content_hash: &'a str,
}

/// A vault, the directory of repo names too, with versions of its entries:
/// all of its history, or the part one call is to carry.
#[derive(Debug, Clone, Copy)]
pub struct VaultRow<'a> {
    pub id: &'a str,
    pub scope: &'a RowScope,
    /// Its sealed summary, or `""`.
    pub summary: &'a str,
    pub entries: &'a [EntryRow<'a>],
}

/// One version of an entry of a vault.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct EntryRow<'a> {
    pub entry_no: u32,
    pub version: u32,
    pub content: &'a str,
}

/// The op of `POST /api/memory/batch` that replaces the stored fact with
/// `row`.
pub fn fact_body(row: &FactRow) -> Value {
    json!({
        "op": "rewrite",
        "id": row.id,
        "repo": row.scope.repo(),
        "content": row.content,
        "content_hash": row.content_hash,
    })
}

/// The op of `POST /api/skills/batch` that replaces the stored version with
/// `row`, `old_repo` the `repo` it is stored under.
pub fn skill_body(old_repo: &str, row: &SkillRow) -> Value {
    let mut op = json!(row);
    op["op"] = "rewrite".into();
    op["old_repo"] = old_repo.into();
    op["files_encoding"] = FILES_ENCODING.into();
    op
}

/// The body of `POST /api/vault/<id>/encryption` that replaces the vault's
/// summary, its repo's hash when its scope is a repo, and the entry versions
/// `row` lists. The Station keeps the versions it doesn't list.
pub fn vault_body(row: &VaultRow) -> Value {
    let mut body = json!({"summary": row.summary, "entries": row.entries});
    if !row.scope.repo().is_empty() {
        body["repo"] = row.scope.repo().into();
    }
    body
}

/// What sealing a stored row again comes to.
#[derive(Debug, Clone, PartialEq)]
pub enum Resealed {
    /// The row names no other key than the new one: nothing to send.
    Unchanged,
    /// The body that replaces it.
    Rewrite(Value),
    /// Its scope is a repo none of the given repo keys names, so its hash
    /// can't be made again: the row stays under the older key.
    UnnamedRepo,
}

/// Whether an `e1.` text is under `kid`; an empty one is under every key.
fn text_under(kid: &str, text: &str) -> bool {
    text.is_empty() || field_kid(text) == Ok(kid)
}

/// Whether an `h1.` hash is under `kid`; an empty one is under every key.
fn hash_under(kid: &str, hash: &str) -> bool {
    hash.is_empty() || kid_of_repo_key_hash(hash) == Some(kid)
}

/// `scope` with a repo's hash made again under `key`, from the one of `repos`
/// (repo keys or labels) whose key has the stored hash (`None`: none has it).
fn rescoped<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    kid: &str,
    key: &[u8; 32],
    repos: &[impl AsRef<str>],
    scope: &RowScope,
) -> Result<Option<RowScope>, RowRefusal> {
    let old = match kid_of_repo_key_hash(scope.repo()) {
        Some(old) if old != kid => old,
        _ => return Ok(Some(scope.clone())),
    };
    let old_key = key_of(old).ok_or(FieldRefusal::UnavailableKid)?;
    repos
        .iter()
        .map(|repo| Zeroizing::new(repo.as_ref().to_ascii_lowercase()))
        .find(|repo_key| {
            keyed_hash(old, old_key, repo_key.as_bytes()).is_ok_and(|hash| hash == scope.repo())
        })
        .map(|repo_key| RowScope::for_repo(kid, key, &repo_key))
        .transpose()
}

/// The fact `row` sealed again under the key `kid` names. `key_of` gives that
/// key and each older one that no `on` has retired. It never gives a retired
/// one: a removed device may have forged the row under it, and every host would
/// trust the row under the new key. `repo_keys` are the names in the directory
/// of repo names ([`super::directory::read`]).
pub fn fact<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    kid: &str,
    repo_keys: &[impl AsRef<str>],
    row: &FactRow,
) -> Result<Resealed, RowRefusal> {
    let key = key_of(kid).ok_or(FieldRefusal::UnavailableKid)?;
    if hash_under(kid, row.scope.repo())
        && hash_under(kid, row.content_hash)
        && text_under(kid, row.content)
    {
        return Ok(Resealed::Unchanged);
    }
    let Some(scope) = rescoped(&key_of, kid, key, repo_keys, row.scope)? else {
        return Ok(Resealed::UnnamedRepo);
    };
    let text = super::fact::open(&key_of, row.id, row.content)?;
    let (content, content_hash) = if text.is_empty() {
        Default::default()
    } else {
        let sealed = super::fact::seal(kid, key, row.id, &scope, &text)?;
        (sealed.content, sealed.content_hash)
    };
    Ok(Resealed::Rewrite(fact_body(&FactRow {
        id: row.id,
        scope: &scope,
        content: &content,
        content_hash: &content_hash,
    })))
}

/// The skill version `row` sealed again, as [`fact`].
pub fn skill<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    kid: &str,
    repo_keys: &[impl AsRef<str>],
    row: &SkillRow,
) -> Result<Resealed, RowRefusal> {
    let key = key_of(kid).ok_or(FieldRefusal::UnavailableKid)?;
    let mut files = row.files.iter();
    if hash_under(kid, row.scope.repo())
        && hash_under(kid, row.content_hash)
        && files.all(|(path, file)| text_under(kid, path) && text_under(kid, file))
    {
        return Ok(Resealed::Unchanged);
    }
    let Some(scope) = rescoped(&key_of, kid, key, repo_keys, row.scope)? else {
        return Ok(Resealed::UnnamedRepo);
    };
    let files = super::skill::open(&key_of, row.scope, row.name, row.version, row.files)?;
    let sealed = super::skill::seal(kid, key, &scope, row.name, row.version, &files)?;
    let row_again = SkillRow {
        scope: &scope,
        files: &sealed.files,
        content_hash: &sealed.content_hash,
        ..*row
    };
    Ok(Resealed::Rewrite(skill_body(row.scope.repo(), &row_again)))
}

/// The vault `row` sealed again, as [`fact`]: its summary, and those of its
/// entry versions that aren't under `kid`.
pub fn vault<'a>(
    key_of: impl Fn(&str) -> Option<&'a [u8; 32]>,
    kid: &str,
    repo_keys: &[impl AsRef<str>],
    row: &VaultRow,
) -> Result<Resealed, RowRefusal> {
    let key = key_of(kid).ok_or(FieldRefusal::UnavailableKid)?;
    let entries = row.entries.iter();
    let older: Vec<&EntryRow> = entries.filter(|e| !text_under(kid, e.content)).collect();
    if hash_under(kid, row.scope.repo()) && text_under(kid, row.summary) && older.is_empty() {
        return Ok(Resealed::Unchanged);
    }
    let Some(scope) = rescoped(&key_of, kid, key, repo_keys, row.scope)? else {
        return Ok(Resealed::UnnamedRepo);
    };
    let summary = super::vault::open_summary(&key_of, row.id, row.summary)?;
    let summary = super::vault::seal_summary(kid, key, row.id, &summary)?;
    let contents = older
        .iter()
        .map(|entry| {
            let text = super::vault::open_entry(&key_of, row.id, entry.content)?;
            super::vault::seal_entry(kid, key, row.id, &text)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let sealed = older.iter().zip(&contents);
    let entries: Vec<EntryRow> = sealed
        .map(|(entry, content)| EntryRow { content, ..**entry })
        .collect();
    Ok(Resealed::Rewrite(vault_body(&VaultRow {
        id: row.id,
        scope: &scope,
        summary: &summary,
        entries: &entries,
    })))
}
