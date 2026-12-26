//! A host's migration report (e2e-encryption.md "K rotation v2 (#234)",
//! "The migration report"; Atem's reading R-16, replacing
//! `encryptionMigrationComplete` and `atem-migration-complete-v1`): after a
//! successful migration pass under the counting `enabling` state, the host
//! keeps a report, serves it in `key_info.migration` and hints `need:
//! "on"`; a custodian holding `K` checks it ([`verify_migration_report`])
//! and signs `on` for the kid.
//!
//! ```text
//! proof_input = enc("atem-migration-complete-v2", account, device_id, kid, state_hash,
//!                   u64(MIGRATION_STORES), u64(remaining))
//! key_proof   = HMAC-SHA256(HKDF-SHA256(K_kid, salt = "", info = "atem-migration-proof-v1", 32), proof_input)
//! ```
//!
//! `state_hash` is SHA-256 of the applied `enabling` statement's bytes;
//! [`MIGRATION_STORES`] (7) names the stores migrated, fixed in a report;
//! `remaining` the rows the pass left (memory rows and skill versions under
//! a project the host can't name: it never rewrites or drops one, and a
//! host that can name them, or the project-name directory, finishes them;
//! 0 to 2^53−1). A custodian takes `remaining` as given; the Station
//! refuses `on` while a field under an older kid remains. The channel
//! authenticates the host (its `host_channel_key`), so there is no device
//! signature; the proof shows possession of `K`. The HKDF step is v1's
//! (`AccountKeys::migration_proof`): only the input moved.
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::credentials::statements::kid_ok;
use crate::domain::{MIGRATION_COMPLETE_V2, MIGRATION_PROOF};
use crate::encoding::{Hash32, ct_eq, enc, hex, hex_decode_array, u64_field};

/// The stores a migration report covers, as bits: memory facts
/// ([`STORE_MEMORY`]), skills with their history ([`STORE_SKILLS`]) and the
/// vault with its history ([`STORE_VAULT`]), all three: 7. v1's
/// `atem-migration-complete-v1` carried the same value as `stores`.
pub const MIGRATION_STORES: u64 = STORE_MEMORY | STORE_SKILLS | STORE_VAULT;

/// Memory facts, in [`MIGRATION_STORES`].
pub const STORE_MEMORY: u64 = 1;

/// Skill versions with their history, in [`MIGRATION_STORES`].
pub const STORE_SKILLS: u64 = 2;

/// Vault entries with their history, in [`MIGRATION_STORES`].
pub const STORE_VAULT: u64 = 4;

/// The most rows a report can say are left: 2^53−1, so every reader,
/// JavaScript's included, holds the number exactly.
pub const MAX_REMAINING: u64 = crate::canonical::MAX_SAFE_INTEGER;

/// A host's report that every protected field is under `kid`, but for the
/// `remaining` rows it left (under a project it can't name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub kid: String,
    /// SHA-256 of the applied `enabling` statement's bytes.
    pub state_hash: Hash32,
    /// The memory rows and skill versions the pass left, 0 to
    /// [`MAX_REMAINING`].
    pub remaining: u64,
    pub key_proof: [u8; 32],
}

impl MigrationReport {
    /// `{"kid", "state_hash", "remaining", "key_proof"}`, hashes as 64
    /// lowercase hex.
    pub fn to_json(&self) -> Value {
        json!({
            "kid": self.kid,
            "state_hash": self.state_hash.to_hex(),
            "remaining": self.remaining,
            "key_proof": hex(&self.key_proof),
        })
    }

    /// Exactly those fields, strictly (`remaining` an integer within
    /// [`MAX_REMAINING`]).
    pub fn from_json(value: &Value) -> Option<MigrationReport> {
        let o = value.as_object().filter(|o| o.len() == 4)?;
        let kid = o.get("kid")?.as_str().filter(|k| kid_ok(k))?;
        Some(MigrationReport {
            kid: kid.to_owned(),
            state_hash: Hash32::from_hex(o.get("state_hash")?.as_str()?).ok()?,
            remaining: o
                .get("remaining")?
                .as_u64()
                .filter(|n| *n <= MAX_REMAINING)?,
            key_proof: hex_decode_array(o.get("key_proof")?.as_str()?).ok()?,
        })
    }
}

/// `enc(["atem-migration-complete-v2", account, device_id, kid,
/// state_hash, u64(MIGRATION_STORES), u64(remaining)])`.
pub fn migration_proof_input(
    account: &str,
    device_id: &str,
    kid: &str,
    state_hash: &Hash32,
    remaining: u64,
) -> Vec<u8> {
    enc(&[
        MIGRATION_COMPLETE_V2.as_bytes(),
        account.as_bytes(),
        device_id.as_bytes(),
        kid.as_bytes(),
        state_hash.as_bytes(),
        &u64_field(MIGRATION_STORES),
        &u64_field(remaining),
    ])
}

/// `HMAC-SHA256(HKDF-SHA256(K, salt = empty, info =
/// "atem-migration-proof-v1", 32), input)`.
pub fn migration_proof(k: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut derived = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, k)
        .expand(MIGRATION_PROOF.as_bytes(), &mut *derived)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&*derived).expect("HMAC takes any key length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

/// The host's report for `kid` under the applied `enabling` state whose
/// statement hashes to `state_hash`, with that kid's `K`, saying it left
/// `remaining` rows (at most [`MAX_REMAINING`]: more is said as that).
pub fn migration_report(
    k: &[u8; 32],
    account: &str,
    device_id: &str,
    kid: &str,
    state_hash: &Hash32,
    remaining: u64,
) -> MigrationReport {
    let remaining = remaining.min(MAX_REMAINING);
    MigrationReport {
        kid: kid.to_owned(),
        state_hash: *state_hash,
        remaining,
        key_proof: migration_proof(
            k,
            &migration_proof_input(account, device_id, kid, state_hash, remaining),
        ),
    }
}

/// A custodian's check of a host's report with `K` of `kid` (constant
/// time): the report answers exactly the `enabling` the custodian expects
/// (its `kid` and the statement hashing to `state_hash`, from `key_info.state`
/// or the custodian's own record of what it signed), and its proof is the
/// one that `K` gives for this account and host and the report's own
/// `remaining`, which the custodian takes as given (the Station refuses
/// `on` while a field under an older kid remains). Sign `on` only after it
/// holds, and once `remaining` is 0 (a host asks `on` only then: `need:
/// "on"`) or the app has sealed or deleted the rows it left.
pub fn verify_migration_report(
    k: &[u8; 32],
    account: &str,
    device_id: &str,
    kid: &str,
    state_hash: &Hash32,
    report: &MigrationReport,
) -> bool {
    if report.kid != kid || report.state_hash != *state_hash {
        return false;
    }
    if report.remaining > MAX_REMAINING {
        return false;
    }
    let expected = migration_report(k, account, device_id, kid, state_hash, report.remaining);
    ct_eq(&expected.key_proof, &report.key_proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known answers computed with Python's `cryptography` (HKDF with no
    /// salt, then HMAC-SHA256), the HKDF step v1's `migration_proof` used.
    #[test]
    fn the_proof_matches_a_known_answer() {
        let k = [0x11; 32];
        let state_hash = Hash32::of(b"a state");
        let input = migration_proof_input("acct-test-1", "host-a", "7a3c9e10", &state_hash, 0);
        assert_eq!(
            hex(&input),
            "0000001a6174656d2d6d6967726174696f6e2d636f6d706c6574652d76320000000b616363742d746573742d3100000006686f73742d61000000083761336339653130000000201b1c710d2a8092f41088d53fd665c74ec0048ee40c6411264ce927b450785c2a000000080000000000000007000000080000000000000000"
        );
        assert_eq!(
            hex(&migration_proof(&k, &input)),
            "c6dcc2335faa5d843250a31165bc15253dee2010c0a1a54bf38f8cb2aab6fd40"
        );
        // 37 rows left: only the last field moves.
        let left = migration_proof_input("acct-test-1", "host-a", "7a3c9e10", &state_hash, 37);
        assert_eq!(hex(&left[..left.len() - 1]), hex(&input[..input.len() - 1]));
        assert_eq!(left[left.len() - 1], 0x25);
        assert_eq!(
            hex(&migration_proof(&k, &left)),
            "2cd084f21fd0d111e2ee7e8bb9e878eddd3e8bd8e6610eaae771995247383600"
        );
        // The HKDF step alone, over another input (v1's step).
        assert_eq!(
            hex(&migration_proof(&k, b"x")),
            "ae0fd95526aabf0f314645e134794fd489e8a1bfa9ecc133657f4f51aca713d2"
        );
        let report = migration_report(&k, "acct-test-1", "host-a", "7a3c9e10", &state_hash, 0);
        let check = |k: &[u8; 32], account: &str, device: &str, kid: &str, hash: &Hash32, r| {
            verify_migration_report(k, account, device, kid, hash, r)
        };
        assert!(check(
            &k,
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &report
        ));
        // Another K, host, account.
        assert!(!check(
            &[0x12; 32],
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &report
        ));
        assert!(!check(
            &k,
            "acct-test-1",
            "host-b",
            "7a3c9e10",
            &state_hash,
            &report
        ));
        assert!(!check(
            &k,
            "acct-other",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &report
        ));
        // A report of another state or kid than the custodian expects, even
        // with a proof that K gives for what it names.
        let other_hash = Hash32([1; 32]);
        let of_other_state =
            migration_report(&k, "acct-test-1", "host-a", "7a3c9e10", &other_hash, 0);
        assert!(!check(
            &k,
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &of_other_state
        ));
        let of_other_kid =
            migration_report(&k, "acct-test-1", "host-a", "b982533d", &state_hash, 0);
        assert!(!check(
            &k,
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &of_other_kid
        ));
        // The fields changed under the same proof.
        let other_state = MigrationReport {
            state_hash: other_hash,
            ..report.clone()
        };
        assert!(!check(
            &k,
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &other_hash,
            &other_state
        ));
        let other_kid = MigrationReport {
            kid: "b982533d".into(),
            ..report.clone()
        };
        assert!(!check(
            &k,
            "acct-test-1",
            "host-a",
            "b982533d",
            &state_hash,
            &other_kid
        ));
        // `remaining` is taken as given, but bound by the proof: a report
        // that left rows checks with its own count, never with another.
        let left = migration_report(&k, "acct-test-1", "host-a", "7a3c9e10", &state_hash, 37);
        assert_eq!(left.remaining, 37);
        assert!(check(
            &k,
            "acct-test-1",
            "host-a",
            "7a3c9e10",
            &state_hash,
            &left
        ));
        for remaining in [0, 36, 38, MAX_REMAINING, MAX_REMAINING + 1, u64::MAX] {
            let edited = MigrationReport {
                remaining,
                ..left.clone()
            };
            assert!(
                !verify_migration_report(
                    &k,
                    "acct-test-1",
                    "host-a",
                    "7a3c9e10",
                    &state_hash,
                    &edited
                ),
                "{remaining}"
            );
        }
        // More than a reader holds is said as the bound.
        let most = migration_report(&k, "acct", "host-a", "7a3c9e10", &state_hash, u64::MAX);
        assert_eq!(most.remaining, MAX_REMAINING);
        assert!(check(&k, "acct", "host-a", "7a3c9e10", &state_hash, &most));
    }

    #[test]
    fn a_report_reads_back_exactly() {
        let report = migration_report(
            &[0x11; 32],
            "acct",
            "host-a",
            "7a3c9e10",
            &Hash32([3; 32]),
            5,
        );
        let v = report.to_json();
        assert_eq!(v["state_hash"], "03".repeat(32));
        assert_eq!(v["remaining"], 5);
        assert_eq!(MigrationReport::from_json(&v), Some(report));
        let most = json!({"kid": "7a3c9e10", "state_hash": "03".repeat(32), "remaining": MAX_REMAINING, "key_proof": "00".repeat(32)});
        assert_eq!(
            MigrationReport::from_json(&most).unwrap().remaining,
            MAX_REMAINING
        );
        let (h, p) = ("03".repeat(32), "00".repeat(32));
        for bad in [
            json!({"kid": "7A3C9E10", "state_hash": h, "remaining": 0, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": "03".repeat(31), "remaining": 0, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": 0, "key_proof": "00".repeat(33)}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": 0}),
            json!({"kid": "7a3c9e10", "state_hash": h, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": -1, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": 1.5, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": "1", "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": null, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": true, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": MAX_REMAINING + 1, "key_proof": p}),
            json!({"kid": "7a3c9e10", "state_hash": h, "remaining": 0, "key_proof": p, "x": 1}),
            json!(null),
        ] {
            assert_eq!(MigrationReport::from_json(&bad), None, "{bad}");
        }
    }
}
