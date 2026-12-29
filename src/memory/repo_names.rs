//! `~/.config/atem/cred/repo_names.json`: the readable repo key each `h1.`
//! repo hash on the relay stands for, per account. The relay sees only
//! the hash (keyed by `K`, which never leaves the cred agent); atem keeps the
//! names locally to show and filter by them. Beside it, each repo's label:
//! the key as Git spells it (`github.com/Agora-Build/Atem`), for display.
//! No secrets, still 0600 and written atomically. See
//! designs/e2e-encryption.md "What each side stores".
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atem_client::membership::Membership;
use atem_client::repo::{is_repo_label, spells_better};

use crate::paths::CredPaths;
use crate::runtime::group_documents::kept_documents;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RepoNames {
    #[serde(default = "version_one")]
    version: u8,
    #[serde(default)]
    accounts: BTreeMap<String, BTreeMap<String, String>>,
    /// Per account, a repo's label by its key: of the checkouts used here.
    #[serde(default)]
    labels: BTreeMap<String, BTreeMap<String, String>>,
}

fn version_one() -> u8 {
    1
}

impl RepoNames {
    pub fn load_from(path: &Path) -> Result<Self> {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    version: 1,
                    ..Self::default()
                });
            }
            Err(error) => return Err(error.into()),
        };
        let names: Self = serde_json::from_slice(&raw)
            .with_context(|| format!("{} is unreadable", path.display()))?;
        if names.version != 1 {
            bail!("unsupported repo_names.json version {}", names.version);
        }
        Ok(names)
    }

    /// For the writers: a file that doesn't parse holds only names (no
    /// secrets), so it is moved aside and the writer starts empty. A version
    /// other than 1 stays an error (downgrade guard).
    fn load_for_write(path: &Path) -> Result<Self> {
        match Self::load_from(path) {
            Ok(names) => Ok(names),
            Err(error) if error.to_string().contains("is unreadable") => {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let mut aside = path.as_os_str().to_owned();
                aside.push(format!(".corrupt-{stamp}"));
                std::fs::rename(path, &aside)
                    .with_context(|| format!("moving {} aside", path.display()))?;
                eprintln!(
                    "{} was unreadable; moved it to {}",
                    path.display(),
                    Path::new(&aside).display()
                );
                Ok(Self {
                    version: 1,
                    ..Self::default()
                })
            }
            Err(error) => Err(error),
        }
    }

    fn save_to(&mut self, path: &Path) -> Result<()> {
        self.version = 1;
        crate::memory::crypto::write_private(path, &serde_json::to_vec_pretty(self)?)
    }

    pub fn name(&self, account: &str, hash: &str) -> Option<&str> {
        self.accounts
            .get(account)
            .and_then(|names| names.get(hash))
            .map(String::as_str)
    }

    /// Every `(kid, repo)` `account` records a hash for: what
    /// `EncryptionContext::learn_names` skips, built once per call.
    pub fn hashed(&self, account: &str) -> std::collections::HashSet<(String, String)> {
        self.accounts
            .get(account)
            .map(|names| {
                names
                    .iter()
                    .filter_map(|(hash, name)| {
                        atem_client::repo::kid_of_repo_key_hash(hash)
                            .map(|kid| (kid.to_owned(), name.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every repo key `account` records, each once: those with a hash and
    /// those with a label.
    pub fn repos(&self, account: &str) -> BTreeSet<&str> {
        let hashed = self.accounts.get(account).into_iter().flat_map(BTreeMap::values);
        let labeled = self.labels.get(account).into_iter().flat_map(BTreeMap::keys);
        hashed.chain(labeled).map(String::as_str).collect()
    }

    #[cfg(test)]
    pub fn len(&self, account: &str) -> usize {
        self.accounts.get(account).map_or(0, BTreeMap::len)
    }
}

/// The recorded labels of `account` by repo key: how its repos are shown.
/// None from a file that can't be read, so each shows as its key.
pub fn labels_of(path: &Path, account: &str) -> BTreeMap<String, String> {
    let names = RepoNames::load_from(path).unwrap_or_default();
    names.labels.get(account).cloned().unwrap_or_default()
}

/// How host `host_id` of `list` shows a repo, by its key: as recorded here or
/// as a repos document of its groups spells it, whichever spells better.
pub fn labels_here(cred: &CredPaths, list: &Membership, host_id: &str) -> BTreeMap<String, String> {
    let mut labels = labels_of(&cred.repo_names, list.account_id());
    for label in group_labels(cred, list, host_id) {
        let shown = labels.entry(label.to_ascii_lowercase()).or_insert_with(|| label.clone());
        if spells_better(&label, shown) {
            *shown = label;
        }
    }
    labels
}

/// The repos of the groups of `list` that host `host_id` is in, as the
/// groups' repos documents kept here spell them.
pub fn group_labels(cred: &CredPaths, list: &Membership, host_id: &str) -> Vec<String> {
    let documents = kept_documents(&crate::runtime::state_dir(cred.profile_dir()), list, host_id);
    let documents = list.host_groups(host_id).into_iter().filter_map(|group| documents.of(group));
    documents.flat_map(|document| document.labels()).cloned().collect()
}

/// Records `hash → name` pairs for `account`: a read-modify-write under an
/// `flock` on `repo_names.lock` (the helper cred/state.json uses), so the
/// cred agent and other atem commands keep each other's names. Writes only
/// when something is new.
pub fn remember(
    path: &Path,
    account: &str,
    pairs: impl IntoIterator<Item = (String, String)>,
) -> Result<()> {
    let pairs: Vec<(String, String)> = pairs.into_iter().collect();
    if pairs.is_empty() {
        return Ok(());
    }
    update(path, |names| {
        let entry = names.accounts.entry(account.into()).or_default();
        let mut changed = false;
        for (hash, name) in pairs {
            if entry.get(&hash) != Some(&name) {
                entry.insert(hash, name);
                changed = true;
            }
        }
        changed
    })
}

/// Records each of `labels` as its repo's for `account`, unless the one
/// recorded spells it better (`spells_better`). What is no label (a folder's
/// `local:` key) is left out.
pub fn record_labels(path: &Path, account: &str, labels: Vec<String>) -> Result<()> {
    if labels.is_empty() {
        return Ok(());
    }
    update(path, |names| {
        let held = names.labels.entry(account.into()).or_default();
        let mut changed = false;
        for label in labels.into_iter().filter(|label| is_repo_label(label)) {
            let key = label.to_ascii_lowercase();
            if held.get(&key).is_none_or(|held| spells_better(&label, held)) {
                held.insert(key, label);
                changed = true;
            }
        }
        changed
    })
}

/// A read-modify-write under the lock; saved when `change` says so.
fn update(path: &Path, change: impl FnOnce(&mut RepoNames) -> bool) -> Result<()> {
    let _lock = crate::memory::trust::TrustStore::lock(path)?;
    let mut names = RepoNames::load_for_write(path)?;
    if change(&mut names) {
        names.save_to(path)?;
    }
    Ok(())
}

/// Forgets every name of `account` (a first verification drops what the
/// unauthenticated path may have stored). A missing file stays missing.
pub fn forget_account_at(path: &Path, account: &str) -> Result<()> {
    let _lock = crate::memory::trust::TrustStore::lock(path)?;
    match path.symlink_metadata() {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let mut names = RepoNames::load_for_write(path)?;
    let hashed = names.accounts.remove(account).is_some();
    if names.labels.remove(account).is_some() || hashed {
        names.save_to(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(hash: &str, name: &str) -> (String, String) {
        (hash.to_string(), name.to_string())
    }

    #[test]
    fn names_round_trip_per_account_in_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        assert_eq!(RepoNames::load_from(&path).unwrap().len("acct"), 0);
        remember(
            &path,
            "acct",
            [pair("h1.0123abcd.aa", "github.com/agora/atem")],
        )
        .unwrap();
        remember(
            &path,
            "other",
            [pair("h1.0123abcd.bb", "github.com/agora/dialf")],
        )
        .unwrap();
        let names = RepoNames::load_from(&path).unwrap();
        assert_eq!(
            names.name("acct", "h1.0123abcd.aa"),
            Some("github.com/agora/atem")
        );
        assert_eq!(
            names.name("acct", "h1.0123abcd.bb"),
            None,
            "names are per account"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        forget_account_at(&path, "acct").unwrap();
        let names = RepoNames::load_from(&path).unwrap();
        assert_eq!(names.len("acct"), 0);
        assert_eq!(names.len("other"), 1);
    }

    /// A label counts as a recorded repo, the one with capitals stays, and
    /// a forget drops an account's labels with its names.
    #[test]
    fn labels_are_kept_by_repo_key_and_the_better_spelling_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        let record = |label: &str| record_labels(&path, "acct", vec![label.into()]).unwrap();
        let repos = || {
            let names = RepoNames::load_from(&path).unwrap();
            names.repos("acct").into_iter().map(str::to_string).collect::<Vec<_>>()
        };
        let labels = || labels_of(&path, "acct").into_values().collect::<Vec<_>>();
        let (atem, dialf) = ("github.com/agora/atem", "github.com/agora/dialf");
        remember(&path, "acct", [pair("h1.0123abcd.aa", atem), pair("h1.89abcdef.bb", atem)]).unwrap();
        assert_eq!((repos(), labels().len()), (vec![atem.to_string()], 0), "no label yet");
        record("github.com/Agora/DialF");
        record("local:Scratch");
        assert_eq!(repos(), [atem, dialf]);
        assert_eq!(labels(), ["github.com/Agora/DialF"]);
        record("github.com/Agora/Atem");
        record(atem);
        let names = RepoNames::load_from(&path).unwrap();
        assert_eq!(labels(), ["github.com/Agora/Atem", "github.com/Agora/DialF"]);
        assert_eq!(repos(), [atem, dialf]);
        assert_eq!(names.name("acct", "h1.0123abcd.aa"), Some(atem), "a row's repo is its key");
        forget_account_at(&path, "acct").unwrap();
        assert!(labels().is_empty() && repos().is_empty());
    }

    #[test]
    fn nothing_new_writes_nothing_and_nothing_is_created_by_a_forget() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        remember(&path, "acct", Vec::new()).unwrap();
        forget_account_at(&path, "acct").unwrap();
        assert!(!path.exists());
        remember(&path, "acct", [pair("h1.x.aa", "a")]).unwrap();
        let before = std::fs::read(&path).unwrap();
        remember(&path, "acct", [pair("h1.x.aa", "a")]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn an_unreadable_file_is_an_error_naming_it_for_direct_readers() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        crate::paths::write_test_file(&path, b"not json");
        let error = format!("{:#}", RepoNames::load_from(&path).err().unwrap());
        assert!(error.contains("repo_names.json"), "{error}");
    }

    #[test]
    fn a_corrupt_file_is_moved_aside_by_the_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        crate::paths::write_test_file(&path, b"not json");
        remember(&path, "acct", [pair("h1.x.aa", "a")]).unwrap();
        let names = RepoNames::load_from(&path).unwrap();
        assert_eq!(names.len("acct"), 1);
        assert_eq!(names.name("acct", "h1.x.aa"), Some("a"));
        let prefix = format!("{}.corrupt-", path.file_name().unwrap().to_string_lossy());
        let aside: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&prefix))
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        crate::paths::write_test_file(&path, b"not json");
        forget_account_at(&path, "acct").unwrap();
        assert!(RepoNames::load_from(&path).is_ok());
    }

    #[test]
    fn a_newer_version_stays_an_error_for_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        crate::paths::write_test_file(&path, br#"{"version":2,"accounts":{}}"#);
        assert!(remember(&path, "acct", [pair("h1.x.aa", "a")]).is_err());
        assert!(path.exists());
    }

    #[test]
    fn concurrent_writers_keep_each_others_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::paths::CredPaths::in_dir(dir.path()).repo_names;
        let writers: Vec<_> = (0..4)
            .map(|writer| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for n in 0..25 {
                        remember(&path, "acct", [pair(&format!("h1.x.{writer}-{n}"), "p")])
                            .unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        assert_eq!(RepoNames::load_from(&path).unwrap().len("acct"), 100);
    }
}
