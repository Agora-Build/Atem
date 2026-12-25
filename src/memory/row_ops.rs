//! What a `Crypt` request asks the cred agent for: memory, skill and vault
//! rows (designs/memory-and-vault-scopes.md) sealed, opened and hashed with
//! the account keys the agent holds, each by the shared core
//! (`atem_client::rows`, the one definition of those formats). A caller
//! never sees a key. An op travels in a binary frame (agent_frame.rs).
use anyhow::{Result, anyhow, bail};
use atem_client::account_key::KeyStatus;
use atem_client::field_seal::FieldRefusal;
use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{SealedFiles, SkillFile};
use atem_client::rows::{RowRefusal, directory, fact, skill, vault};
use zeroize::Zeroizing;

use crate::memory::account_keys::{AccountKeys, NOT_RETAINED};
use crate::memory::model::Scope;

/// A sealed text under a kid this host holds no key for: a rotation it
/// hasn't received, or a key older than the current one once the counting
/// state is `on` (Atem's reading R-9). The whole request fails, and a pull
/// stops there. Any other text that doesn't open is [`CryptOut::Unopened`].
pub const UNAVAILABLE_KID: &str = "encrypted field uses an unavailable key id";

/// Which text of a vault an op seals or opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultField {
    Summary,
    Entry,
    /// An entry of the directory of repo names: one repo key.
    RepoName,
}

/// One operation of a `Crypt` request.
pub enum CryptOp {
    SealFact {
        id: String,
        scope: Scope,
        content: Zeroizing<String>,
    },
    OpenFact {
        id: String,
        content: String,
    },
    SealSkill {
        scope: Scope,
        name: String,
        version: u64,
        files: Vec<SkillFile>,
    },
    OpenSkill {
        scope: RowScope,
        name: String,
        version: u64,
        files: SealedFiles,
    },
    SealVault {
        id: String,
        field: VaultField,
        text: Zeroizing<String>,
    },
    OpenVault {
        id: String,
        field: VaultField,
        text: String,
    },
    /// `scope` as a row carries it: under the current key, or under the
    /// held key `kid` names.
    RowScope {
        scope: Scope,
        kid: Option<String>,
    },
}

/// One result of a `Crypt` request, in the order of the ops.
pub enum CryptOut {
    Fact {
        scope: RowScope,
        content: String,
        content_hash: String,
    },
    Skill {
        scope: RowScope,
        files: SealedFiles,
        content_hash: String,
    },
    RowScope {
        scope: RowScope,
    },
    /// A vault's sealed text.
    Sealed {
        text: String,
    },
    /// A fact's or a vault's opened text.
    Opened {
        text: Zeroizing<String>,
    },
    /// A skill's opened files.
    Files {
        files: Vec<SkillFile>,
    },
    /// The row doesn't open whatever key this host gets (it fails to
    /// authenticate, or is malformed), and why.
    Unopened {
        why: String,
    },
}

/// Roughly what a sealed text of `sealed` bytes adds to a request and its
/// reply, whichever of them carries it sealed.
fn text_len(sealed: usize) -> usize {
    sealed * 2 + 96
}

/// The length of the `e1.` text of `plain` bytes; an empty one stays empty.
fn sealed_len(plain: usize) -> usize {
    match plain {
        0 => 0,
        n => "e1.01234567.".len() + (24 + n + 16).div_ceil(3) * 4,
    }
}

/// [`CryptOp::wire_len`] of a seal of texts of these lengths.
pub fn seal_len(plain: impl IntoIterator<Item = usize>) -> usize {
    open_len(plain.into_iter().map(sealed_len))
}

/// [`CryptOp::wire_len`] of an open of sealed texts of these lengths.
pub fn open_len(sealed: impl IntoIterator<Item = usize>) -> usize {
    sealed.into_iter().fold(160, |sum, len| sum + text_len(len))
}

impl CryptOp {
    /// Roughly what this op adds to a request and its reply, for batching.
    pub fn wire_len(&self) -> usize {
        match self {
            Self::SealFact { content, .. } => seal_len([content.len()]),
            Self::OpenFact { content, .. } => open_len([content.len()]),
            Self::SealSkill { files, .. } => {
                seal_len(files.iter().flat_map(|f| [f.path.len(), f.bytes.len()]))
            }
            Self::OpenSkill { files, .. } => open_len(
                files
                    .iter()
                    .flat_map(|(path, file)| [path.len(), file.len()]),
            ),
            Self::SealVault { text, .. } => seal_len([text.len()]),
            Self::OpenVault { text, .. } => open_len([text.len()]),
            Self::RowScope { scope, .. } => open_len([scope.id().len()]),
        }
    }
}

/// What a row that isn't sealed says.
fn unsealed(why: RowRefusal) -> anyhow::Error {
    anyhow!("a row can't be sealed: {why}")
}

fn opened<T>(row: Result<T, RowRefusal>, out: impl FnOnce(T) -> CryptOut) -> Result<CryptOut> {
    match row {
        Ok(row) => Ok(out(row)),
        Err(RowRefusal::Field(FieldRefusal::UnavailableKid)) => bail!(UNAVAILABLE_KID),
        Err(why) => Ok(CryptOut::Unopened {
            why: why.to_string(),
        }),
    }
}

impl AccountKeys {
    /// Runs `ops` for `account` under `status` (the agent's, at its
    /// committed head), results in order. A seal, a hash and a directory
    /// entry use the current kid while it may seal
    /// ([`KeyStatus::may_seal`]); an open the kid its text names while that
    /// may open ([`KeyStatus::may_open`]: an older listed kid only until
    /// `on`); a scope under a named kid any kid the newest `k_backup` lists
    /// that this host holds and hasn't retired.
    pub fn crypt(
        &self,
        account: &str,
        status: &KeyStatus,
        ops: Vec<CryptOp>,
    ) -> Result<Vec<CryptOut>> {
        ops.into_iter()
            .map(|op| self.row_op(account, status, op))
            .collect()
    }

    fn row_op(&self, account: &str, status: &KeyStatus, op: CryptOp) -> Result<CryptOut> {
        let key_of = |kid: &str| {
            let key = self.key(account, kid)?;
            status.may_open(kid).then_some(&*key.key)
        };
        let current = || {
            let key = self.sealing(account, status)?;
            Ok::<_, anyhow::Error>((key.kid.as_str(), &*key.key))
        };
        let row = |scope: &Scope, kid: &str, key: &[u8; 32]| {
            scope.row(|repo| RowScope::for_repo(kid, key, repo).map_err(unsealed))
        };
        Ok(match op {
            CryptOp::SealFact { id, scope, content } => {
                let (kid, key) = current()?;
                let scope = row(&scope, kid, key)?;
                let sealed = fact::seal(kid, key, &id, &scope, &content).map_err(unsealed)?;
                CryptOut::Fact {
                    scope,
                    content: sealed.content,
                    content_hash: sealed.content_hash,
                }
            }
            CryptOp::OpenFact { id, content } => {
                return opened(fact::open(key_of, &id, &content), |text| CryptOut::Opened {
                    text,
                });
            }
            CryptOp::SealSkill {
                scope,
                name,
                version,
                files,
            } => {
                let (kid, key) = current()?;
                let scope = row(&scope, kid, key)?;
                let sealed =
                    skill::seal(kid, key, &scope, &name, version, &files).map_err(unsealed)?;
                CryptOut::Skill {
                    scope,
                    files: sealed.files,
                    content_hash: sealed.content_hash,
                }
            }
            CryptOp::OpenSkill {
                scope,
                name,
                version,
                files,
            } => {
                return opened(
                    skill::open(key_of, &scope, &name, version, &files),
                    |files| CryptOut::Files { files },
                );
            }
            CryptOp::SealVault { id, field, text } => {
                let (kid, key) = current()?;
                let sealed = match field {
                    VaultField::Summary => vault::seal_summary(kid, key, &id, &text),
                    VaultField::Entry => vault::seal_entry(kid, key, &id, &text),
                    VaultField::RepoName => directory::seal_name(kid, key, &id, &text),
                };
                CryptOut::Sealed {
                    text: sealed.map_err(unsealed)?,
                }
            }
            CryptOp::OpenVault { id, field, text } => {
                let row = match field {
                    VaultField::Summary => vault::open_summary(key_of, &id, &text),
                    VaultField::Entry => vault::open_entry(key_of, &id, &text),
                    VaultField::RepoName => {
                        let (kid, key) = current()?;
                        directory::read(key_of, kid, key, &id, &[text]).and_then(|read| {
                            let name = read.names.into_values().next();
                            name.ok_or(RowRefusal::BadRow("the entry holds no repo key"))
                        })
                    }
                };
                return opened(row, |text| CryptOut::Opened { text });
            }
            CryptOp::RowScope { scope, kid } => {
                let (kid, key) = match kid.as_deref() {
                    None => current()?,
                    Some(kid) => {
                        let held = status.held.iter().any(|held| held == kid)
                            && !status.retired.iter().any(|retired| retired == kid);
                        let key = held.then(|| self.key(account, kid)).flatten();
                        let key = key.ok_or_else(|| anyhow!("{NOT_RETAINED} {kid}"))?;
                        (kid, &*key.key)
                    }
                };
                CryptOut::RowScope {
                    scope: row(&scope, kid, key)?,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::account_keys::{MISSING_KEY, NO_KEY_YET, WAITING_FOR_STATE};
    use atem_client::account_key::KeyMode;
    use atem_client::encoding::Hash32;
    use atem_client::membership::Head;

    const KID: &str = "0123abcd";
    const NEXT: &str = "89abcdef";
    const REPO: &str = "github.com/agora/atem";
    /// `h1.` of [`REPO`] under K = [7; 32].
    const REPO_HASH: &str =
        "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6";

    fn keys() -> AccountKeys {
        let mut keys = AccountKeys::default();
        keys.install("acct", KID, Zeroizing::new([7; 32]));
        keys
    }

    /// What counts at a head whose newest `k_backup` lists `listed`
    /// (current first), with `state` counting and `held` kids held.
    fn status(listed: &[&str], state: Option<KeyMode>, held: &[&str]) -> KeyStatus {
        let names = |kids: &[&str]| kids.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        KeyStatus {
            head: Head {
                seq: 9,
                hash: Hash32([9; 32]),
            },
            lacking: None,
            current_kid: names(listed).first().cloned(),
            listed: names(listed),
            retired: Vec::new(),
            state,
            locked: false,
            held: names(held),
            need: None,
            pending: 0,
        }
    }

    fn on() -> KeyStatus {
        status(&[KID], Some(KeyMode::On), &[KID])
    }

    fn one(keys: &AccountKeys, status: &KeyStatus, op: CryptOp) -> Result<CryptOut> {
        keys.crypt("acct", status, vec![op])
            .map(|mut out| out.remove(0))
    }

    fn seal_fact(scope: Scope) -> CryptOp {
        CryptOp::SealFact {
            id: "mem_1".into(),
            scope,
            content: Zeroizing::new("use port 27183".into()),
        }
    }

    #[test]
    fn a_fact_is_sealed_under_each_scope_and_opens_for_its_id_only() {
        let project = "3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e";
        for (scope, row) in [
            (Scope::Global, RowScope::global()),
            (
                Scope::Host("h-1".into()),
                RowScope::for_host("h-1").unwrap(),
            ),
            (
                Scope::Project(project.into()),
                RowScope::for_project(project).unwrap(),
            ),
            (
                Scope::Repo(REPO.into()),
                RowScope::read("repo", "", "", REPO_HASH).unwrap(),
            ),
            // One this host can't name goes back as the hash it came as.
            (
                Scope::Repo(REPO_HASH.into()),
                RowScope::read("repo", "", "", REPO_HASH).unwrap(),
            ),
        ] {
            let Ok(CryptOut::Fact {
                scope,
                content,
                content_hash,
            }) = one(&keys(), &on(), seal_fact(scope))
            else {
                panic!("not a fact")
            };
            assert_eq!(scope, row);
            assert!(content_hash.starts_with("h1.0123abcd."));
            let open = |id: &str| {
                let op = CryptOp::OpenFact {
                    id: id.into(),
                    content: content.clone(),
                };
                one(&keys(), &on(), op).unwrap()
            };
            assert!(
                matches!(open("mem_1"), CryptOut::Opened { text } if *text == "use port 27183")
            );
            assert!(matches!(open("mem_2"), CryptOut::Unopened { .. }));
        }
        let unkeyed = one(&keys(), &on(), seal_fact(Scope::Repo("local:x".into())));
        assert!(unkeyed.err().unwrap().to_string().contains("repo key"));
    }

    #[test]
    fn a_skill_opens_for_its_scope_name_and_version_only() {
        let file = |path: &str, bytes: &[u8]| SkillFile {
            path: Zeroizing::new(path.into()),
            bytes: Zeroizing::new(bytes.to_vec()),
        };
        let files = vec![file("SKILL.md", b"# hi"), file("a/empty", b"")];
        let seal = CryptOp::SealSkill {
            scope: Scope::Global,
            name: "demo".into(),
            version: 2,
            files: files.clone(),
        };
        let Ok(CryptOut::Skill {
            scope,
            files: sealed,
            ..
        }) = one(&keys(), &on(), seal)
        else {
            panic!("not a skill")
        };
        let open = |version: u64| {
            let op = CryptOp::OpenSkill {
                scope: scope.clone(),
                name: "demo".into(),
                version,
                files: sealed.clone(),
            };
            one(&keys(), &on(), op).unwrap()
        };
        assert!(matches!(open(2), CryptOut::Files { files: opened } if opened == files));
        assert!(matches!(open(3), CryptOut::Unopened { .. }));
    }

    #[test]
    fn a_vault_text_opens_as_its_own_field_and_a_directory_entry_holds_a_repo_key() {
        let seal = |field, text: &str| {
            let op = CryptOp::SealVault {
                id: "v-1".into(),
                field,
                text: Zeroizing::new(text.into()),
            };
            one(&keys(), &on(), op)
        };
        let open = |field, sealed: &CryptOut| {
            let CryptOut::Sealed { text } = sealed else {
                panic!("not sealed")
            };
            let op = CryptOp::OpenVault {
                id: "v-1".into(),
                field,
                text: text.clone(),
            };
            match one(&keys(), &on(), op).unwrap() {
                CryptOut::Opened { text } => Some(text.to_string()),
                _ => None,
            }
        };
        let entry = seal(VaultField::Entry, "hello").unwrap();
        assert_eq!(open(VaultField::Entry, &entry).as_deref(), Some("hello"));
        assert_eq!(open(VaultField::Summary, &entry), None);
        assert_eq!(open(VaultField::RepoName, &entry), None, "no repo key");
        let name = seal(VaultField::RepoName, REPO).unwrap();
        assert_eq!(open(VaultField::RepoName, &name).as_deref(), Some(REPO));
        assert!(seal(VaultField::RepoName, "hello").is_err());
        let empty = seal(VaultField::Summary, "").unwrap();
        assert_eq!(open(VaultField::Summary, &empty).as_deref(), Some(""));
    }

    /// Sealing needs the current kid's `K` and a counting state; each gap
    /// has its own refusal, and each leaves a write queued.
    #[test]
    fn a_seal_needs_the_current_key_and_a_counting_state() {
        let refused = |status: &KeyStatus| {
            one(&keys(), status, seal_fact(Scope::Global))
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(refused(&on()), None);
        assert_eq!(
            refused(&status(&[KID], Some(KeyMode::Enabling), &[KID])),
            None
        );
        assert_eq!(refused(&status(&[], None, &[])).unwrap(), NO_KEY_YET);
        let older = status(&[NEXT, KID], Some(KeyMode::On), &[KID]);
        assert_eq!(refused(&older).unwrap(), MISSING_KEY, "never an older kid");
        assert_eq!(
            refused(&status(&[KID], None, &[KID])).unwrap(),
            WAITING_FOR_STATE
        );
    }

    /// Atem's reading R-9: an older listed kid opens until the counting
    /// state is `on`; one not listed never. Such a text fails the request:
    /// it isn't one that never opens.
    #[test]
    fn older_listed_keys_open_until_the_state_is_on() {
        let Ok(CryptOut::Fact { content, .. }) = one(&keys(), &on(), seal_fact(Scope::Global))
        else {
            panic!("not a fact")
        };
        let mut keys = keys();
        keys.install("acct", NEXT, Zeroizing::new([8; 32]));
        let open = |status: &KeyStatus| {
            let op = CryptOp::OpenFact {
                id: "mem_1".into(),
                content: content.clone(),
            };
            one(&keys, status, op)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        let both = [NEXT, KID];
        assert_eq!(open(&status(&both, Some(KeyMode::Enabling), &both)), Ok(()));
        for status in [
            status(&both, Some(KeyMode::On), &both),
            status(&[NEXT], Some(KeyMode::Enabling), &[NEXT]),
        ] {
            assert_eq!(open(&status).unwrap_err(), UNAVAILABLE_KID);
        }
    }

    /// A row's repo under an older kid is named by hashing under that kid:
    /// one the newest `k_backup` lists that this host holds, whatever the
    /// state.
    #[test]
    fn a_repo_is_hashed_under_a_named_kid() {
        let mut keys = keys();
        keys.install("acct", NEXT, Zeroizing::new([8; 32]));
        let hash = |status: &KeyStatus, kid: Option<&str>| {
            let op = CryptOp::RowScope {
                scope: Scope::Repo(REPO.into()),
                kid: kid.map(str::to_string),
            };
            match one(&keys, status, op) {
                Ok(CryptOut::RowScope { scope }) => Ok(scope.repo().to_string()),
                Ok(_) => panic!("not a scope"),
                Err(e) => Err(e.to_string()),
            }
        };
        let at = status(&[NEXT, KID], Some(KeyMode::On), &[NEXT, KID]);
        assert_eq!(hash(&at, Some(KID)).unwrap(), REPO_HASH);
        assert_eq!(hash(&at, None), hash(&at, Some(NEXT)));
        let waiting = status(&[NEXT, KID], None, &[NEXT, KID]);
        assert_eq!(hash(&waiting, Some(KID)).unwrap(), REPO_HASH);
        assert_eq!(hash(&waiting, None).unwrap_err(), WAITING_FOR_STATE);
        let dropped = status(&[NEXT], Some(KeyMode::On), &[NEXT]);
        assert_eq!(
            hash(&dropped, Some(KID)).unwrap_err(),
            format!("{NOT_RETAINED} {KID}")
        );
    }
}
