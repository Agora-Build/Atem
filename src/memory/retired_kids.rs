//! The account keys an applied `on` retired, kept outside the key book (K
//! rotation v2, #234; PR A's re-review A-M1): `cred/retired_kids.json`,
//! `{"version": 1, "accounts": {"<account>": ["<kid>", …]}, "rebuilt":
//! {"<account>": ["<kid>", …]}}`, each account's kids sorted, each once, at
//! most [`MAX_KEPT`]; `rebuilt` (absent when empty) the kids a rebuild after
//! damage put there, a subset of the account's, which no `on` retired: they
//! fail closed like the others but are no evidence the account was ever
//! encrypted (re-review 2 of PR B, M-1), until an applied `on` retires them.
//!
//! The key book in `cred/state.json` records the kids an `on` retired, and
//! the shared core never opens them again; but the book alone would be the
//! only barrier, and a book rolled back to before the `on`, lost, or
//! replaced fresh would open such a kid again while the cred agent still
//! holds its `K`. So the host keeps two more:
//!
//! - this file, a floor beside `state.json` and under its lock, only ever
//!   grown: written (atomically, `write_private`) before a book whose
//!   retired kids grew, raised again from the book whenever the book holds
//!   a kid it lacks, and read with every book (what the host treats as
//!   retired is the union). It survives every rotation and no command
//!   lowers it; `atem unpair` removes it with the book (the next pairing
//!   draws fresh device keys and starts both fresh). One whose content
//!   doesn't read is rebuilt failing closed (every listed kid but the
//!   current one retired), never taken for empty; one that can't be read
//!   (an I/O error) fails what would write it (a put, a raise: tried
//!   again), writes and wipes nothing, is evidence of nothing (a migration
//!   fails: `crypto::FLOOR_UNREAD`), and meanwhile `KeyStatus` and `Crypt`
//!   are served failing closed (every listed kid but the current one
//!   retired, no plain text read);
//! - the cred agent wipes a retired kid's `K` from its sealed file as soon
//!   as it holds it unlocked (rows under it were migrated before the `on`
//!   that retired it), so the flag is never the only barrier.
//!
//! A whole `cred/` directory restored from an older backup is same-user
//! tampering, out of scope (as `pairing/revoked_floor` says for revoked
//! grants).
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;

/// At most this many kids are kept per account (the key book's own bound,
/// `atem_client::account_key::MAX_RETIRED`); past it, the kids the newest
/// `k_backup` no longer lists go first (an unlisted kid never opens).
pub const MAX_KEPT: usize = 256;

/// Each account's retired kids, as the file keeps them.
pub type Retired = BTreeMap<String, BTreeSet<String>>;

/// The floor as read: each account's retired kids, and those of them a
/// rebuild after damage put there (no `on` retired them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Floor {
    pub kids: Retired,
    pub rebuilt: Retired,
}

impl Floor {
    /// `account`'s retired kids.
    pub fn get(&self, account: &str) -> Option<&BTreeSet<String>> {
        self.kids.get(account)
    }

    /// Whether an applied `on` retired a kid of `account` here: a kid the
    /// floor keeps that no rebuild put there (evidence the account was
    /// encrypted before, re-review 2 of PR B, M-1).
    pub fn retired_by_on(&self, account: &str) -> bool {
        let rebuilt = self.rebuilt.get(account);
        self.get(account).is_some_and(|kids| {
            kids.iter()
                .any(|kid| rebuilt.is_none_or(|r| !r.contains(kid)))
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RetiredFile {
    version: u8,
    accounts: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rebuilt: BTreeMap<String, Vec<String>>,
}

/// Why the file couldn't be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorError {
    /// It couldn't be read (an I/O error other than its absence): the
    /// request fails and is tried again, nothing written or wiped (review
    /// 1 of PR B, M1).
    Unread(String),
    /// Its content doesn't read: rebuilt failing closed ([`raise`]).
    Damaged(String),
}

/// The file at `path` (empty when there is none), or why it couldn't be
/// read, or why its content doesn't read: another version, a kid that isn't
/// 8 lowercase hex, a kid list not sorted or not each once, more than
/// [`MAX_KEPT`] kids of an account, a rebuilt kid the account doesn't keep.
pub fn load(path: &std::path::Path) -> std::result::Result<Floor, FloorError> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Floor::default()),
        Err(error) => {
            return Err(FloorError::Unread(format!(
                "{} can't be read: {error}",
                path.display()
            )));
        }
    };
    let unreadable =
        |why: &str| FloorError::Damaged(format!("{} doesn't read: {why}", path.display()));
    let file: RetiredFile =
        serde_json::from_slice(&raw).map_err(|error| unreadable(&error.to_string()))?;
    if file.version != 1 {
        return Err(unreadable(&format!("version {}", file.version)));
    }
    let read = |accounts: BTreeMap<String, Vec<String>>| {
        let mut retired = Retired::new();
        for (account, kids) in accounts {
            if kids.len() > MAX_KEPT
                || kids
                    .iter()
                    .any(|kid| !atem_client::credentials::statements::kid_ok(kid))
                || kids.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(unreadable(&format!(
                    "{account}'s kids aren't 8 lowercase hex, sorted, each once, at most {MAX_KEPT}"
                )));
            }
            retired.insert(account, kids.into_iter().collect());
        }
        Ok(retired)
    };
    let floor = Floor {
        kids: read(file.accounts)?,
        rebuilt: read(file.rebuilt)?,
    };
    for (account, rebuilt) in &floor.rebuilt {
        if floor
            .get(account)
            .is_none_or(|kids| !rebuilt.is_subset(kids))
        {
            return Err(unreadable(&format!(
                "{account}'s rebuilt kids aren't among its retired ones"
            )));
        }
    }
    Ok(floor)
}

/// Adds `kids` (an applied `on`'s: the book's) to `account`'s retired kids,
/// no longer counting any of them as rebuilt, under `state.lock`, unless
/// the file has them all already that way: written atomically before this
/// returns. A file that
/// can't be read fails it (nothing written: tried again); one whose content
/// doesn't read is replaced by one naming `account`'s `fail_closed` kids
/// (every listed kid but the current one), marked rebuilt (re-review 2 of
/// PR B, M-1: no `on` retired them), with `kids`, every other
/// account's dropped (their keys are wiped anyway: the cred agent keeps
/// only the device list's account). Over [`MAX_KEPT`], the kids not in
/// `listed` go first. Never call the cred agent while this runs.
pub fn raise(
    paths: &CredPaths,
    account: &str,
    kids: &BTreeSet<String>,
    listed: &[String],
    fail_closed: &BTreeSet<String>,
) -> Result<()> {
    let _lock = TrustStore::lock(&paths.trust)?;
    let (mut floor, rebuilt) = match load(&paths.retired_kids) {
        Ok(floor) => (floor, false),
        Err(FloorError::Unread(why)) => bail!("{why}"),
        Err(FloorError::Damaged(why)) => {
            eprintln!(
                "cred agent: {why}; rebuilt with every listed account key but the current one retired (marked rebuilt: no evidence of an on)"
            );
            let kept = Retired::from([(account.to_owned(), fail_closed.clone())]);
            (
                Floor {
                    kids: kept.clone(),
                    rebuilt: kept,
                },
                true,
            )
        }
    };
    let marked = floor
        .rebuilt
        .get(account)
        .is_some_and(|marked| !marked.is_disjoint(kids));
    let kept = floor.kids.entry(account.to_owned()).or_default();
    if !rebuilt && !marked && kids.is_subset(kept) {
        return Ok(());
    }
    kept.extend(kids.iter().cloned());
    if kept.len() > MAX_KEPT {
        kept.retain(|kid| listed.contains(kid));
    }
    if kept.len() > MAX_KEPT {
        bail!("more than {MAX_KEPT} listed kids retired");
    }
    let kept = kept.clone();
    if let Some(marked) = floor.rebuilt.get_mut(account) {
        marked.retain(|kid| !kids.contains(kid) && kept.contains(kid));
    }
    floor.rebuilt.retain(|_, marked| !marked.is_empty());
    let as_lists = |retired: Retired| {
        retired
            .into_iter()
            .map(|(account, kids)| (account, kids.into_iter().collect()))
            .collect()
    };
    let file = RetiredFile {
        version: 1,
        accounts: as_lists(floor.kids),
        rebuilt: as_lists(floor.rebuilt),
    };
    crate::memory::crypto::write_private(
        &paths.retired_kids,
        &serde_json::to_vec_pretty(&file).context("the retired kids")?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(kids: &[&str]) -> BTreeSet<String> {
        kids.iter().map(|k| k.to_string()).collect()
    }

    fn listed(kids: &[&str]) -> Vec<String> {
        kids.iter().map(|k| k.to_string()).collect()
    }

    /// Kept per account, only ever grown, written only when it grows; a
    /// file that doesn't read is never taken for empty: a raise rebuilds it
    /// failing closed.
    #[test]
    fn the_floor_only_grows_and_a_damaged_one_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        std::fs::create_dir_all(&paths.dir).unwrap();
        assert_eq!(load(&paths.retired_kids).unwrap(), Floor::default());
        let all = listed(&["0123abcd", "89abcdef", "fedcba98"]);
        raise(&paths, "acct", &set(&["89abcdef"]), &all, &set(&[])).unwrap();
        raise(&paths, "other", &set(&["11111111"]), &all, &set(&[])).unwrap();
        let written = std::fs::metadata(&paths.retired_kids)
            .unwrap()
            .modified()
            .unwrap();
        raise(&paths, "acct", &set(&["89abcdef"]), &all, &set(&[])).unwrap();
        assert_eq!(
            std::fs::metadata(&paths.retired_kids)
                .unwrap()
                .modified()
                .unwrap(),
            written,
            "nothing new: not written"
        );
        raise(&paths, "acct", &set(&["fedcba98"]), &all, &set(&[])).unwrap();
        let kept = load(&paths.retired_kids).unwrap().kids;
        assert_eq!(kept["acct"], set(&["89abcdef", "fedcba98"]));
        assert_eq!(kept["other"], set(&["11111111"]));
        // Damaged: refused, then rebuilt failing closed.
        for damage in [
            &b"{"[..],
            br#"{"version":2,"accounts":{}}"#,
            br#"{"version":1,"accounts":{"acct":["b","a"]}}"#,
            br#"{"version":1,"accounts":{"acct":["a","a"]}}"#,
            br#"{"version":1,"accounts":{"acct":[""]}}"#,
            br#"{"version":1,"accounts":{"acct":["89abcdef"]},"rebuilt":{"acct":["fedcba98"]}}"#,
        ] {
            std::fs::write(&paths.retired_kids, damage).unwrap();
            assert!(load(&paths.retired_kids).is_err(), "{damage:?}");
        }
        raise(
            &paths,
            "acct",
            &set(&[]),
            &all,
            &set(&["89abcdef", "fedcba98"]),
        )
        .unwrap();
        let kept = Retired::from([("acct".into(), set(&["89abcdef", "fedcba98"]))]);
        let floor = load(&paths.retired_kids).unwrap();
        assert_eq!(
            floor,
            Floor {
                kids: kept.clone(),
                rebuilt: kept,
            },
            "rebuilt: marked so (re-review 2 of PR B, M-1)"
        );
        assert!(!floor.retired_by_on("acct"));
        // An applied `on` retiring one of them: no longer counted as
        // rebuilt.
        raise(&paths, "acct", &set(&["89abcdef"]), &all, &set(&[])).unwrap();
        let floor = load(&paths.retired_kids).unwrap();
        assert_eq!(floor.kids["acct"], set(&["89abcdef", "fedcba98"]));
        assert_eq!(floor.rebuilt["acct"], set(&["fedcba98"]));
        assert!(floor.retired_by_on("acct"));
        // One that can't be read (here a directory) fails the raise and is
        // left as it is: tried again, never rebuilt (review 1 of PR B, M1).
        std::fs::remove_file(&paths.retired_kids).unwrap();
        std::fs::create_dir(&paths.retired_kids).unwrap();
        assert!(matches!(
            load(&paths.retired_kids),
            Err(FloorError::Unread(_))
        ));
        assert!(raise(&paths, "acct", &set(&["89abcdef"]), &all, &set(&[])).is_err());
        assert!(paths.retired_kids.is_dir());
        std::fs::remove_dir(&paths.retired_kids).unwrap();
    }
}
