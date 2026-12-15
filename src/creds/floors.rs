//! Account Credentials' floor, one per data account (e2e-encryption.md
//! "Floors"; #236 question 1, review I1): `(counter, hash or none)`,
//! `(0, none)` until a read raises it, kept in `cred/cred_floors.json`.
//!
//! A file of its own, beside `cred/state.json` and under its lock
//! (`state.lock`): no atem build before it reads or writes this file, so an
//! older build still running after an upgrade (a runtime, a cred agent)
//! that rewrites `state.json` can't drop the floor. Written atomically
//! (`write_private`: a temp, fsync, rename), and only ever raised: a step
//! writes only a higher counter, or the hash of the directory accepted at
//! a counter that recorded none. It survives `atem unpair` and every key
//! rotation (nothing removes it), and there is no command that lowers it.
//! A kept floor that doesn't read is refused, never taken for `(0, none)`:
//! there is no local reset (#236 re-review N-I1).
use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use atem_client::credentials::{CredResult, Floor, Refusal, RefusalClass};
use atem_client::encoding::Hash32;
use serde::{Deserialize, Serialize};

use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;

/// One account's floor as the file keeps it: the counter and, once a
/// directory was accepted at it, the SHA-256 of that directory's statement
/// (64 lowercase hex characters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptFloor {
    pub counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FloorsFile {
    #[serde(default = "version_one")]
    version: u8,
    #[serde(default)]
    floors: BTreeMap<String, KeptFloor>,
    /// Fields a later build wrote, kept as read.
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

fn version_one() -> u8 {
    1
}

fn load(path: &std::path::Path) -> Result<FloorsFile> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FloorsFile {
                version: 1,
                ..FloorsFile::default()
            });
        }
        Err(error) => return Err(error.into()),
    };
    let file: FloorsFile = serde_json::from_slice(&raw)
        .with_context(|| format!("{} is unreadable", path.display()))?;
    if file.version != 1 {
        bail!("unsupported {} version {}", path.display(), file.version);
    }
    Ok(file)
}

/// A kept floor read back (`malformed` when it doesn't read).
fn floor_of(kept: Option<&KeptFloor>) -> CredResult<Floor> {
    let Some(kept) = kept else {
        return Ok(Floor::START);
    };
    let hash = match kept.hash.as_deref() {
        None => None,
        Some(text) => Some(
            Hash32::from_hex(text)
                .ok()
                .filter(|h| h.to_hex() == text)
                .ok_or_else(|| {
                    Refusal::new(
                        RefusalClass::Malformed,
                        "cred/cred_floors.json: a floor's hash isn't 64 lowercase hex characters",
                    )
                })?,
        ),
    };
    Floor::new(kept.counter, hash)
        .map_err(|r| Refusal::new(r.class, format!("cred/cred_floors.json: {}", r.reason)))
}

/// Whether `next` raises `kept`: a higher counter, or a directory's hash at
/// a counter that recorded none. Anything else is never written.
fn raises(kept: Floor, next: Floor) -> bool {
    next.counter() > kept.counter()
        || (next.counter() == kept.counter() && kept.hash().is_none() && next.hash().is_some())
}

/// `account`'s floor as kept (`(0, none)` when none). The outer error is
/// the file's (it can't be read); the inner, a kept floor that doesn't
/// read.
#[cfg(test)]
pub fn kept(paths: &CredPaths, account: &str) -> Result<CredResult<Floor>> {
    let file = load(&paths.cred_floors)?;
    Ok(floor_of(file.floors.get(account)))
}

/// One step of a read on `account`'s floor, under `state.lock`: `step`
/// takes the kept floor and gives the floor after it with its outcome; a
/// floor it raised is written (atomically) before this returns, so nothing
/// from a directory is used before its floor is durable. Never call the
/// cred agent from `step`.
pub fn advance<T>(
    paths: &CredPaths,
    account: &str,
    step: impl FnOnce(Floor) -> (Floor, T),
) -> Result<CredResult<T>> {
    let _lock = TrustStore::lock(&paths.trust)?;
    let mut file = load(&paths.cred_floors)?;
    let kept = match floor_of(file.floors.get(account)) {
        Ok(floor) => floor,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let (next, out) = step(kept);
    if raises(kept, next) {
        file.version = 1;
        file.floors.insert(
            account.into(),
            KeptFloor {
                counter: next.counter(),
                hash: next.hash().map(|h| h.to_hex()),
            },
        );
        crate::memory::crypto::write_private(
            &paths.cred_floors,
            &serde_json::to_vec_pretty(&file)?,
        )?;
    }
    Ok(Ok(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn paths() -> (tempfile::TempDir, CredPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        (dir, paths)
    }

    /// One floor per account, `(0, none)` until raised, written only when
    /// it rises, never lowered, beside `state.json` and kept whatever is
    /// done to it (an older build's rewrite, `atem unpair`'s forget).
    #[test]
    fn the_floor_is_kept_per_account_and_only_rises() {
        let (_dir, paths) = paths();
        let read = |account: &str| kept(&paths, account).unwrap().unwrap();
        assert_eq!(read("acct-1"), Floor::START);
        let h = Hash32([7; 32]);
        let seen = advance(&paths, "acct-1", |f| {
            let f = f.after_grant(7).unwrap();
            (f.accept_directory(7, h).unwrap(), f.counter())
        })
        .unwrap()
        .unwrap();
        assert_eq!(seen, 7);
        assert_eq!(read("acct-1"), Floor::new(7, Some(h)).unwrap());
        assert_eq!(read("acct-2"), Floor::START);
        // Nothing moves: nothing is written.
        let before = std::fs::metadata(&paths.cred_floors)
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        advance(&paths, "acct-1", |f| (f.after_grant(3).unwrap(), ()))
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::metadata(&paths.cred_floors)
                .unwrap()
                .modified()
                .unwrap(),
            before
        );
        // Below, or the hash dropped at the same counter: never written.
        for lower in [Floor::new(2, None).unwrap(), Floor::new(7, None).unwrap()] {
            advance(&paths, "acct-1", |_| (lower, ())).unwrap().unwrap();
            assert_eq!(read("acct-1"), Floor::new(7, Some(h)).unwrap());
        }
        // A grant above clears the hash; the directory at it records one.
        advance(&paths, "acct-1", |f| (f.after_grant(9).unwrap(), ()))
            .unwrap()
            .unwrap();
        assert_eq!(read("acct-1"), Floor::new(9, None).unwrap());
        advance(&paths, "acct-1", |f| {
            (f.accept_directory(9, h).unwrap(), ())
        })
        .unwrap()
        .unwrap();
        assert_eq!(read("acct-1"), Floor::new(9, Some(h)).unwrap());
        // `state.json` rewritten as an older build would (no floor in it):
        // the floor stays; so does the forget of a revocation.
        crate::paths::write_test_file(&paths.trust, json!({"version": 1}).to_string());
        TrustStore::update(&paths.trust, |store| {
            store.record_revoked("astation-1", 1);
            store.forget_revoked_keys();
            Ok(())
        })
        .unwrap();
        assert_eq!(read("acct-1"), Floor::new(9, Some(h)).unwrap());
        let text = std::fs::read_to_string(&paths.cred_floors).unwrap();
        assert!(text.contains(&h.to_hex()), "{text}");
        assert!(
            !std::fs::read_to_string(&paths.trust)
                .unwrap()
                .contains("floor")
        );
    }

    /// A kept floor that doesn't read is refused, never taken for `(0,
    /// none)`; fields a later build wrote are kept.
    #[test]
    fn a_damaged_floor_is_refused_and_later_fields_kept() {
        let (_dir, paths) = paths();
        for (floor, reason) in [
            (
                json!({"counter": 4611686018427387905u64}),
                "cred/cred_floors.json: a floor's counter is above 2^62",
            ),
            (
                json!({"counter": 3, "hash": "AB"}),
                "cred/cred_floors.json: a floor's hash isn't 64 lowercase hex characters",
            ),
            (
                json!({"counter": 3, "hash": "A".repeat(64)}),
                "cred/cred_floors.json: a floor's hash isn't 64 lowercase hex characters",
            ),
            (
                json!({"counter": 0, "hash": "a".repeat(64)}),
                "cred/cred_floors.json: a floor at 0 records no hash",
            ),
        ] {
            crate::paths::write_test_file(
                &paths.cred_floors,
                json!({"version": 1, "floors": {"acct-1": floor}}).to_string(),
            );
            let refused = kept(&paths, "acct-1").unwrap().unwrap_err();
            assert_eq!(
                (refused.code(), refused.reason.as_str()),
                ("malformed", reason)
            );
            let stepped = advance(&paths, "acct-1", |f| (f, ())).unwrap();
            assert_eq!(stepped.unwrap_err().reason, reason);
        }
        crate::paths::write_test_file(&paths.cred_floors, "not json");
        assert!(kept(&paths, "acct-1").is_err());
        crate::paths::write_test_file(
            &paths.cred_floors,
            json!({"version": 1, "floors": {}, "later": [1, 2]}).to_string(),
        );
        advance(&paths, "acct-1", |f| (f.after_grant(4).unwrap(), ()))
            .unwrap()
            .unwrap();
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&paths.cred_floors).unwrap()).unwrap();
        assert_eq!(file["later"], json!([1, 2]));
        assert_eq!(file["floors"]["acct-1"]["counter"], 4);
    }
}
