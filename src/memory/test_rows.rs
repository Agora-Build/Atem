//! Test only: rows as a Station keeps them, sealed under one test key, and
//! the plain rows they stand for; a verified client that holds that key; and
//! the plainest ops of a `Crypt` request.
use std::collections::BTreeMap;
use std::sync::Arc;

use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::SkillFile;
use zeroize::Zeroizing;

use crate::memory::account_keys::{AccountKeys, on_status};
use crate::memory::api::KnowledgeClient;
use crate::memory::cred_agent::{CredAgentApi, KeyReport, Reply, Request};
use crate::memory::device_keys::DeviceKeys;
use crate::memory::fake_astation::{ACCOUNT, DEVICE_ID, pin_for_account};
use crate::memory::model::{Memory, Scope, Skill, WireMemory, content_hash};
use crate::memory::row_ops::{CryptOp, CryptOut, VaultField};
use crate::memory::skill_wire::WireSkill;
use crate::memory::statements::FakeAstation;
use crate::paths::CredPaths;

pub(crate) const KID: &str = "0123abcd";
pub(crate) const KEY: [u8; 32] = [7; 32];

fn key_of(kid: &str) -> Option<&'static [u8; 32]> {
    (kid == KID).then_some(&KEY)
}

/// `scope` as a row carries it under [`KEY`].
pub(crate) fn row_scope(scope: &Scope) -> RowScope {
    scope
        .row(|repo| Ok(RowScope::for_repo(KID, &KEY, repo).unwrap()))
        .unwrap()
}

/// The hash of repo key `repo` under [`KEY`].
pub(crate) fn repo_hash(repo: &str) -> String {
    RowScope::for_repo(KID, &KEY, repo).unwrap().repo().into()
}

pub(crate) fn seal_memory(m: Memory) -> WireMemory {
    let scope = row_scope(&m.scope);
    if m.content.is_empty() {
        return m.with(scope, String::new(), String::new());
    }
    let sealed =
        atem_client::rows::fact::seal(KID, &KEY, &m.id, &scope, &m.content).expect("a fact seals");
    m.with(scope, sealed.content, sealed.content_hash)
}

/// A repo stays the hash the row carries.
pub(crate) fn open_memory(m: WireMemory) -> Memory {
    let scope = Scope::from(&m.scope);
    if m.content.is_empty() {
        return m.with(scope, String::new(), String::new());
    }
    let text = atem_client::rows::fact::open(key_of, &m.id, &m.content).expect("a fact opens");
    let hash = content_hash(&text);
    m.with(scope, text.to_string(), hash)
}

pub(crate) fn seal_skill(skill: Skill) -> WireSkill {
    let scope = row_scope(&skill.scope);
    let files: Vec<SkillFile> = skill
        .files
        .iter()
        .map(|(path, bytes)| SkillFile {
            path: Zeroizing::new(path.clone()),
            bytes: Zeroizing::new(bytes.clone()),
        })
        .collect();
    let version = skill.version as u64;
    let sealed = atem_client::rows::skill::seal(KID, &KEY, &scope, &skill.name, version, &files)
        .expect("a skill seals");
    let hash = match files.is_empty() {
        true => String::new(),
        false => sealed.content_hash,
    };
    WireSkill::sealed(skill, scope, sealed.files, hash)
}

/// A repo stays the hash the row carries.
pub(crate) fn open_skill(row: WireSkill) -> Skill {
    let version = row.version as u64;
    let files = atem_client::rows::skill::open(key_of, &row.scope, &row.name, version, &row.files)
        .expect("a skill opens");
    let files: BTreeMap<String, Vec<u8>> = files
        .into_iter()
        .map(|file| (file.path.to_string(), file.bytes.to_vec()))
        .collect();
    let scope = Scope::from(&row.scope);
    let mut skill = row.opened(scope, files);
    if skill.files.is_empty() {
        skill.content_hash.clear();
    }
    skill
}

/// Holds [`KEY`] as the account's current one, its state `on`: what a
/// client's seals and opens ask, and nothing else.
struct KeyHolder {
    keys: AccountKeys,
    /// The client's profile, as long as the client.
    _profile: tempfile::TempDir,
}

impl CredAgentApi for KeyHolder {
    fn call(&self, request: Request) -> anyhow::Result<Reply> {
        let status = on_status(KID);
        Ok(match request {
            Request::KeyStatus => Reply::KeyStatus(Box::new(
                KeyReport {
                    status,
                    migration: None,
                    retired_by_on: Vec::new(),
                    device_id: DEVICE_ID.into(),
                    device_pub: [3; 32],
                }
                .to_wire(),
            )),
            Request::Crypt { ops, .. } => Reply::Crypted {
                results: self.keys.crypt(ACCOUNT, &status, ops)?,
            },
            _ => anyhow::bail!("a test client's agent only seals and opens rows"),
        })
    }
}

/// A verified client of the relay at `base`, paired with Astation `account`,
/// in a profile of its own, that holds [`KEY`].
pub(crate) fn client(base: &str, account: &str) -> KnowledgeClient {
    let profile = tempfile::tempdir().unwrap();
    let paths = CredPaths::in_dir(profile.path());
    let keys = DeviceKeys::generate();
    pin_for_account(&paths, account, &FakeAstation::new(), &keys, true, ACCOUNT);
    let mut held = AccountKeys::default();
    held.install(ACCOUNT, KID, Zeroizing::new(KEY));
    KnowledgeClient::new(base.into(), DEVICE_ID.into(), "sess".into(), account.into())
        .with_encryption(
            paths,
            Arc::new(KeyHolder {
                keys: held,
                _profile: profile,
            }),
        )
}

/// A seal of `text` as the entry of vault `id`.
pub(crate) fn seal_op(id: &str, text: &str) -> CryptOp {
    CryptOp::SealVault {
        id: id.into(),
        field: VaultField::Entry,
        text: Zeroizing::new(text.into()),
    }
}

/// The open of [`seal_op`]'s result.
pub(crate) fn open_op(id: &str, sealed: &str) -> CryptOp {
    CryptOp::OpenVault {
        id: id.into(),
        field: VaultField::Entry,
        text: sealed.into(),
    }
}

/// `repo`'s hash, under the current key or the one `kid` names.
pub(crate) fn repo_op(repo: &str, kid: Option<&str>) -> CryptOp {
    CryptOp::RowScope {
        scope: Scope::Repo(repo.into()),
        kid: kid.map(str::to_string),
    }
}

/// The text of the one result of a [`seal_op`], an [`open_op`] or a
/// [`repo_op`] (the hash).
pub(crate) fn text_of(results: Vec<CryptOut>) -> String {
    let [result] = <[CryptOut; 1]>::try_from(results).ok().expect("one result");
    match result {
        CryptOut::Sealed { text } => text,
        CryptOut::Opened { text } => text.to_string(),
        CryptOut::RowScope { scope } => scope.repo().into(),
        _ => panic!("not a vault's text nor a repo's hash"),
    }
}
