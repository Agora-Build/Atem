//! The account keys `K` as the cred agent holds them, per account, by kid;
//! what it does with them for callers that never see them is `row_ops`.
//! Which kid counts is the host's committed device list's
//! (K rotation v2, e2e-encryption.md "K rotation v2 (#234)": `kids[0]` of
//! the newest `k_backup`, the agent's [`KeyStatus`]), never this ring's
//! order. See designs/e2e-encryption.md "Keys on disk (atem)".
use anyhow::{Result, anyhow, bail};
use atem_client::account_key::{Installed, KeyStatus};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

use crate::memory::crypto::valid_kid;
use crate::memory::device_keys::decode32;

/// This host lacks the account's current key (`kids[0]` of the newest
/// `k_backup` at its committed head): sealed writes queue, never in plain
/// text, never under an older kid, until a manager's grant arrives (its
/// `key_needed` hint asks the managers).
pub const MISSING_KEY: &str = "this host lacks the account's current key; Atem's runtime asks the managers while it runs, and one online sends it over the host's channel (see `atem status`)";

/// The account has no key yet (its device list holds no `k_backup`): no
/// state counts, and sealed writes queue, never in plain text.
pub const NO_KEY_YET: &str =
    "the account has no key yet (no K backup in the device list); a manager creates it";

/// The current kid is one an applied `on` retired (never sealed or opened
/// again): sealed writes queue until a manager rotates to a new key.
pub const KEY_RETIRED: &str =
    "the account's current key was retired; sealed writes wait for a manager's new key";

/// The current key is held but no manager's signed state for it counts yet
/// (`enabling` or `on`): sealed writes queue.
pub const WAITING_FOR_STATE: &str = "waiting for a manager's signed state for the account's current key, which Atem's runtime asks for while it runs";

/// The agent's refusal of a kid it doesn't hold (neither current nor a
/// retained previous generation): `"<NOT_RETAINED> <kid>"`.
pub const NOT_RETAINED: &str = "no retained key";

#[derive(Clone)]
pub struct AccountKey {
    pub kid: String,
    pub key: Zeroizing<[u8; 32]>,
}

/// Each account's keys by kid, the newest installed first. One kid never
/// names two keys ([`Installed::Conflict`]).
#[derive(Clone, Default)]
pub struct AccountKeys {
    rings: BTreeMap<String, Vec<AccountKey>>,
}

impl AccountKeys {
    pub fn is_empty(&self) -> bool {
        self.rings.values().all(Vec::is_empty)
    }

    /// The kids held for `account`.
    pub fn held(&self, account: &str) -> BTreeSet<String> {
        self.rings
            .get(account)
            .map(|ring| ring.iter().map(|key| key.kid.clone()).collect())
            .unwrap_or_default()
    }

    /// `account`'s key under `kid`.
    pub(crate) fn key(&self, account: &str, kid: &str) -> Option<&AccountKey> {
        self.rings.get(account)?.iter().find(|key| key.kid == kid)
    }

    /// The kids held for `account`, the newest installed first (tests).
    #[cfg(test)]
    pub fn kids(&self, account: &str) -> Vec<String> {
        self.rings
            .get(account)
            .map(|ring| ring.iter().map(|key| key.kid.clone()).collect())
            .unwrap_or_default()
    }

    /// Keeps `key` under `kid` for `account`: [`Installed::New`] for a kid
    /// not held, [`Installed::Same`] for the same bytes, and
    /// [`Installed::Conflict`] for other bytes under a kid held (nothing
    /// changes: one kid never names two keys, Atem's reading R-6).
    pub fn install(&mut self, account: &str, kid: &str, key: Zeroizing<[u8; 32]>) -> Installed {
        let ring = self.rings.entry(account.into()).or_default();
        if let Some(held) = ring.iter().find(|held| held.kid == kid) {
            return if *held.key == *key {
                Installed::Same
            } else {
                Installed::Conflict
            };
        }
        ring.insert(
            0,
            AccountKey {
                kid: kid.into(),
                key,
            },
        );
        Installed::New
    }

    /// Drops what the device list retired: every other account's keys, and
    /// `account`'s keys whose kid the newest `k_backup` no longer lists
    /// (`listed`, its `kids`; none, before the account's first `k_backup`:
    /// nothing of `account` goes, and nothing it holds counts). Returns
    /// whether anything changed.
    pub fn reconcile(&mut self, account: &str, listed: Option<&[String]>) -> bool {
        let before = self.shape();
        self.rings.retain(|held, _| held == account);
        if let (Some(listed), Some(ring)) = (listed, self.rings.get_mut(account)) {
            ring.retain(|key| listed.contains(&key.kid));
        }
        self.rings.retain(|_, ring| !ring.is_empty());
        before != self.shape()
    }

    /// Drops `account`'s keys under `kids` (retired for good, A-M1).
    pub fn forget(&mut self, account: &str, kids: &BTreeSet<String>) {
        if let Some(ring) = self.rings.get_mut(account) {
            ring.retain(|key| !kids.contains(&key.kid));
        }
        self.rings.retain(|_, ring| !ring.is_empty());
    }

    fn shape(&self) -> Vec<(String, Vec<String>)> {
        self.rings
            .iter()
            .map(|(account, ring)| {
                (
                    account.clone(),
                    ring.iter().map(|key| key.kid.clone()).collect(),
                )
            })
            .collect()
    }

    /// The key a seal or an unnamed keyed hash uses (e2e-encryption.md "K
    /// rotation v2 (#234)", "What counts on the host"): the current kid's,
    /// only while its `K` is held and a state counts; else why not
    /// ([`NO_KEY_YET`], [`MISSING_KEY`], [`WAITING_FOR_STATE`]), and the
    /// write queues.
    pub(super) fn sealing(&self, account: &str, status: &KeyStatus) -> Result<&AccountKey> {
        let current = status
            .current_kid
            .as_deref()
            .ok_or_else(|| anyhow!(NO_KEY_YET))?;
        if status.retired.iter().any(|kid| kid == current) {
            bail!(KEY_RETIRED);
        }
        if !status.held.iter().any(|kid| kid == current) {
            bail!(MISSING_KEY);
        }
        if status.state.is_none() {
            bail!(WAITING_FOR_STATE);
        }
        self.key(account, current)
            .ok_or_else(|| anyhow!(MISSING_KEY))
    }

    /// The form stored inside the sealed payload of `device_keys.sealed`
    /// (unchanged since build step 2b: each account's newest key as `kid`,
    /// the others as `previous`), so a file written before K rotation v2
    /// reads, and one written after reads in a build before it.
    pub fn to_wire(&self) -> AccountKeysWire {
        self.rings
            .iter()
            .filter_map(|(account, ring)| {
                let (first, rest) = ring.split_first()?;
                Some((
                    account.clone(),
                    RingWire {
                        kid: first.kid.clone(),
                        key: Zeroizing::new(STANDARD.encode(&first.key[..])),
                        previous: rest
                            .iter()
                            .map(|key| KeyWire {
                                kid: key.kid.clone(),
                                key: Zeroizing::new(STANDARD.encode(&key.key[..])),
                            })
                            .collect(),
                    },
                ))
            })
            .collect()
    }

    pub fn from_wire(wire: AccountKeysWire) -> Result<Self> {
        let mut rings = BTreeMap::new();
        for (account, ring) in wire {
            let mut keys = vec![key_from_wire(ring.kid, &ring.key)?];
            for key in ring.previous {
                let key = key_from_wire(key.kid, &key.key)?;
                // A kid twice keeps its first (newest) key.
                if !keys.iter().any(|held: &AccountKey| held.kid == key.kid) {
                    keys.push(key);
                }
            }
            rings.insert(account, keys);
        }
        Ok(Self { rings })
    }
}

/// One stored key: base64, wiped when dropped.
#[derive(Serialize, Deserialize)]
pub struct KeyWire {
    kid: String,
    key: Zeroizing<String>,
}

/// One account's keys inside the sealed payload.
#[derive(Serialize, Deserialize)]
pub struct RingWire {
    kid: String,
    key: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous: Vec<KeyWire>,
}

pub type AccountKeysWire = BTreeMap<String, RingWire>;

/// What counts for a test whose only kid `kid` is current, its `K` held and
/// its state `on` (a sealed field's round trip).
#[cfg(test)]
pub(crate) fn on_status(kid: &str) -> KeyStatus {
    KeyStatus {
        head: atem_client::membership::Head {
            seq: 2,
            hash: atem_client::encoding::Hash32([2; 32]),
        },
        current_kid: Some(kid.into()),
        listed: vec![kid.into()],
        retired: Vec::new(),
        state: Some(atem_client::account_key::KeyMode::On),
        locked: false,
        held: vec![kid.into()],
        lacking: None,
        need: None,
        pending: 0,
    }
}

fn key_from_wire(kid: String, key: &str) -> Result<AccountKey> {
    if !valid_kid(&kid) {
        bail!("a sealed account key id is invalid");
    }
    Ok(AccountKey {
        kid,
        key: decode32(key, "sealed account key")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KID: &str = "0123abcd";

    fn keys_with(kid: &str, byte: u8) -> AccountKeys {
        let mut keys = AccountKeys::default();
        assert_eq!(
            keys.install("acct", kid, Zeroizing::new([byte; 32])),
            Installed::New
        );
        keys
    }

    /// One kid never names two keys; a repeat changes nothing; the newest
    /// install comes first in the ring.
    #[test]
    fn install_reports_new_same_and_conflict() {
        let mut keys = keys_with(KID, 1);
        assert_eq!(
            keys.install("acct", KID, Zeroizing::new([1; 32])),
            Installed::Same
        );
        assert_eq!(
            keys.install("acct", KID, Zeroizing::new([9; 32])),
            Installed::Conflict
        );
        assert_eq!(*keys.key("acct", KID).unwrap().key, [1; 32], "kept");
        assert_eq!(
            keys.install("acct", "89abcdef", Zeroizing::new([2; 32])),
            Installed::New
        );
        assert_eq!(keys.kids("acct"), ["89abcdef", KID]);
        assert_eq!(
            keys.held("acct"),
            BTreeSet::from(["89abcdef".to_string(), KID.to_string()])
        );
    }

    /// The newest `k_backup` retires a kid it no longer lists, and every
    /// other account; before the first `k_backup` nothing of the account
    /// goes.
    #[test]
    fn reconcile_drops_what_the_device_list_retired() {
        let mut keys = keys_with(KID, 1);
        keys.install("acct", "89abcdef", Zeroizing::new([2; 32]));
        keys.install("gone", "11112222", Zeroizing::new([3; 32]));
        assert!(keys.reconcile("acct", None), "another account goes");
        assert!(keys.held("gone").is_empty());
        assert_eq!(keys.kids("acct"), ["89abcdef", KID], "no k_backup yet");
        let listed = vec!["89abcdef".to_string(), KID.to_string()];
        assert!(!keys.reconcile("acct", Some(&listed)));
        assert!(keys.reconcile("acct", Some(&listed[..1])));
        assert_eq!(keys.kids("acct"), ["89abcdef"]);
        assert!(keys.reconcile("acct", Some(&[])));
        assert!(keys.is_empty());
    }

    /// The sealed payload's wire is build step 2b's (`RingWire`): a file of
    /// a build before K rotation v2 reads, every kid it names held.
    #[test]
    fn the_wire_form_round_trips_and_is_checked() {
        let mut keys = keys_with("0123abcd", 1);
        keys.install("acct", "89abcdef", Zeroizing::new([2; 32]));
        let json = serde_json::to_string(&keys.to_wire()).unwrap();
        assert!(
            json.contains(r#""kid":"89abcdef""#) && json.contains(r#""previous":"#),
            "{json}"
        );
        let back = AccountKeys::from_wire(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.kids("acct"), ["89abcdef", "0123abcd"]);
        assert_eq!(*back.key("acct", "0123abcd").unwrap().key, [1; 32]);
        // An older build's file: current and previous.
        let older = format!(
            r#"{{"acct":{{"kid":"0123abcd","key":"{}","previous":[{{"kid":"4567cdef","key":"{}"}}]}}}}"#,
            STANDARD.encode([5; 32]),
            STANDARD.encode([6; 32])
        );
        let read = AccountKeys::from_wire(serde_json::from_str(&older).unwrap()).unwrap();
        assert_eq!(read.kids("acct"), ["0123abcd", "4567cdef"]);
        let bad_kid =
            r#"{"acct":{"kid":"XYZ","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}"#;
        assert!(AccountKeys::from_wire(serde_json::from_str(bad_kid).unwrap()).is_err());
        let short_key = r#"{"acct":{"kid":"0123abcd","key":"AAAA"}}"#;
        assert!(AccountKeys::from_wire(serde_json::from_str(short_key).unwrap()).is_err());
    }
}
