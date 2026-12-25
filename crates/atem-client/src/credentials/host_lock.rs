//! The host lock statement (designs/credentials.md "Unlock", the part "Lock
//! by hand, and the off switch"): a manager locks a host by hand, or
//! switches its automatic unlock off, with one signed statement.
//!
//! ```text
//! atem-host-lock-v1 = enc(label, account, signer, host_id, u64(counter),
//!                         locked, auto, u64(time))
//! ```
//!
//! `locked` and `auto` are one byte each, `0x00` or `0x01`: `locked` set
//! means the host is locked by hand, `auto` set that automatic unlock is
//! allowed. `counter` is 1 to 2^62, one above the host's previous
//! statement; `time` is when it was signed, in ms. The statement is its
//! own signing input, signed and put on the wire (`{"statement",
//! "signature"}`) as a credential statement is: P-256 ECDSA over SHA-256
//! of its exact bytes by the signer's `auth_key`, 64-byte `r‖s` with low
//! S.
//!
//! **A manager signs it** through [`host_lock_request`], which sets the
//! counter and says which confirmation the statement asks: none
//! ([`Confirmation::Routine`]) when no flag moves toward access against
//! the host's previous statement, the owner's fresh one
//! ([`Confirmation::Fresh`]) when one does. With no previous statement the
//! host counts as not locked by hand with automatic unlock allowed
//! (`locked` clear, `auto` set). So setting `locked`, clearing `auto`, or
//! signing both flags as they were is routine; clearing `locked` or
//! setting `auto` asks.
//!
//! **Two verifiers.** [`verify_host_lock`] is a Station's and a
//! custodian's: the statement's signer is a current manager with a P-256
//! `auth_key` at the list's head, and its counter exactly one above the
//! one held. [`verify_host_lock_for_host`] is the host's own: the
//! statement names it, its counter is above the last one the host applied,
//! and its signer is a current manager or, only for a statement that takes
//! access away (`locked` set or `auto` clear), a device that held `manage`
//! at an earlier entry of the list. Each refuses in a fixed order, the
//! first check that fails deciding the outcome, as the credential
//! verifiers do ([`super::verify`]): the parse, the signer's class (a
//! frozen list first), the signature, the account, the host (the host's
//! verifier only), then the counter.
//!
//! Vectors: `designs/protocol/fixtures/credentials/host-lock-v1.json`
//! (`scripts/gen-host-lock-vectors.py`), over the credentials vectors'
//! device list.
use super::commit::Confirmation;
use super::statements::{id, id_ok, label, number, signing_input, statement_fields, text};
use super::verify::{check_signature, signer_key};
use super::{COUNTER_MAX, CredResult, Refusal, RefusalClass};
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::{enc, u64_field};
use crate::keys::{Alg, PublicKey, normalize_signature};
use crate::membership::Membership;
use crate::provider::{KeyId, KeyProvider};

/// `atem-host-lock-v1`: one host's lock by hand and its automatic unlock's
/// off switch, at one counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLock {
    pub account: String,
    /// The manager that signed it (its device-list `device_id`).
    pub signer: String,
    /// The host it is for (its device-list `host_id`).
    pub host_id: String,
    /// 1 to 2^62, one above the host's previous statement.
    pub counter: u64,
    /// The host is locked by hand.
    pub locked: bool,
    /// Automatic unlock is allowed.
    pub auto: bool,
    /// When it was signed, in ms.
    pub time: u64,
}

fn flag_field(on: bool) -> [u8; 1] {
    [u8::from(on)]
}

/// One byte, `0x00` or `0x01`.
fn flag(field: &[u8], what: &str) -> CredResult<bool> {
    match field {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Refusal::malformed(format!(
            "{what} isn't one byte, 0x00 or 0x01"
        ))),
    }
}

/// A time: 8 bytes, any value.
fn time(field: &[u8]) -> CredResult<u64> {
    let bytes: [u8; 8] = field
        .try_into()
        .map_err(|_| Refusal::malformed("time isn't 8 bytes"))?;
    Ok(u64::from_be_bytes(bytes))
}

impl HostLock {
    /// The exact bytes.
    pub fn encode(&self) -> Vec<u8> {
        enc(&[
            SignLabel::HostLock.as_str().as_bytes(),
            self.account.as_bytes(),
            self.signer.as_bytes(),
            self.host_id.as_bytes(),
            &u64_field(self.counter),
            &flag_field(self.locked),
            &flag_field(self.auto),
            &u64_field(self.time),
        ])
    }

    /// The strict reader. Refused (`malformed`), in this order: a statement
    /// over 256 KiB; one that isn't `enc` (`truncated`); another label;
    /// another number of fields than 8; then each field in the statement's
    /// order: an account that isn't UTF-8 or is empty, a `signer` or
    /// `host_id` outside the id rule, a `counter` that isn't 8 bytes, is 0
    /// or above 2^62, a `locked` or `auto` that isn't one byte `0x00` or
    /// `0x01`, a `time` that isn't 8 bytes.
    pub fn parse(statement: &[u8]) -> CredResult<HostLock> {
        let f = statement_fields(statement)?;
        label(&f, SignLabel::HostLock)?;
        if f.len() != 8 {
            return Err(Refusal::malformed(format!(
                "a host lock has 8 fields, not {}",
                f.len()
            )));
        }
        Ok(HostLock {
            account: text(f[1], "account")?,
            signer: id(f[2], "signer")?,
            host_id: id(f[3], "host_id")?,
            counter: number(f[4], "counter", true)?,
            locked: flag(f[5], "locked")?,
            auto: flag(f[6], "auto")?,
            time: time(f[7])?,
        })
    }

    /// This statement, checked by the reader's own parse.
    pub fn new(lock: HostLock) -> CredResult<HostLock> {
        HostLock::parse(&lock.encode())
    }

    /// What its signer signs: the statement itself, under its label.
    pub fn signing_input(&self) -> SigningInput {
        signing_input(SignLabel::HostLock, &self.encode())
    }

    /// Whether the statement only takes access away: `locked` set or
    /// `auto` clear. Such a statement the host also takes from a device
    /// that was a manager at an earlier entry of its list.
    pub fn takes_access_away(&self) -> bool {
        self.locked || !self.auto
    }
}

/// Which confirmation a statement with `locked` and `auto` asks after
/// `previous` (the host's newest statement; none counts as `locked` clear
/// and `auto` set): the owner's fresh one when a flag moves toward access
/// (`locked` set to clear, or `auto` clear to set), none otherwise.
fn confirmation(previous: Option<&HostLock>, locked: bool, auto: bool) -> Confirmation {
    let (was_locked, was_auto) = previous.map_or((false, true), |p| (p.locked, p.auto));
    if (was_locked && !locked) || (!was_auto && auto) {
        Confirmation::Fresh
    } else {
        Confirmation::Routine
    }
}

/// A host lock statement waiting for its signature: built against the
/// signer's list, held as its exact bytes with the confirmation it asks.
/// Nothing changes the held statement.
#[derive(Debug, Clone)]
pub struct HostLockRequest {
    lock: HostLock,
    bytes: Vec<u8>,
    key: PublicKey,
    confirmation: Confirmation,
}

/// The request for the next statement of `host_id` with `locked` and
/// `auto`, signed at `time` (ms) by `signer` (this app's device-list
/// `device_id`), against the app's `list` at its head. `previous` is the
/// host's newest statement (its exact bytes, one the app verified), or
/// none when the host has none: the counter is one above it, or 1, and the
/// confirmation is decided against its flags (none: `locked` clear, `auto`
/// set).
///
/// Refused, in this order: a `host_id` outside the id rule, then a
/// `previous` that doesn't parse (`malformed`, the reader's reason); a
/// frozen list (`list_frozen`), a signer absent from the list
/// (`signer_unknown`), not a current member holding `manage`
/// (`signer_not_manager`) or whose `auth_key` isn't P-256
/// (`signer_not_p256`); a `previous` of another account, then of another
/// host (`mismatch`); a `previous` at counter 2^62, which no statement
/// follows (`counter_refused`).
pub fn host_lock_request(
    list: &Membership,
    signer: &str,
    host_id: &str,
    locked: bool,
    auto: bool,
    time: u64,
    previous: Option<&[u8]>,
) -> CredResult<HostLockRequest> {
    if !id_ok(host_id) {
        return Err(Refusal::malformed("host_id is outside the id rule"));
    }
    let previous = previous.map(HostLock::parse).transpose()?;
    let key = signer_key(list, signer)?;
    if let Some(previous) = &previous {
        if previous.account != list.account_id() {
            return Err(Refusal::mismatch(
                "the previous statement is another account's",
            ));
        }
        if previous.host_id != host_id {
            return Err(Refusal::mismatch(
                "the previous statement is another host's",
            ));
        }
        if previous.counter >= COUNTER_MAX {
            return Err(Refusal::new(
                RefusalClass::CounterRefused,
                "the previous statement's counter is 2^62: no statement follows it",
            ));
        }
    }
    let confirmation = confirmation(previous.as_ref(), locked, auto);
    let lock = HostLock::new(HostLock {
        account: list.account_id().to_owned(),
        signer: signer.to_owned(),
        host_id: host_id.to_owned(),
        counter: previous.map_or(1, |p| p.counter + 1),
        locked,
        auto,
        time,
    })?;
    Ok(HostLockRequest {
        bytes: lock.encode(),
        lock,
        key,
        confirmation,
    })
}

impl HostLockRequest {
    /// The held statement, for the confirmation.
    pub fn statement(&self) -> &HostLock {
        &self.lock
    }

    /// Its exact bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Which confirmation the signer's key provider is asked: none
    /// (`Routine`) when no flag moves toward access against the previous
    /// statement, the owner's fresh one (`Fresh`) when one does.
    pub fn confirmation(&self) -> Confirmation {
        self.confirmation
    }

    /// What the signer's key signs: the statement under its label.
    pub fn signing_input(&self) -> SigningInput {
        self.lock.signing_input()
    }

    /// The signature as a reader accepts it: `signature` (64-byte `r‖s`,
    /// either S) normalized to low S, once it verifies under the signer's
    /// key over the held statement; `bad_signature` otherwise (another
    /// statement, another key).
    pub fn finish(&self, signature: &[u8]) -> CredResult<Vec<u8>> {
        let bad = || {
            Refusal::new(
                RefusalClass::BadSignature,
                "the signature doesn't verify with the signer's auth_key (low S)",
            )
        };
        if signature.len() != 64 {
            return Err(Refusal::new(
                RefusalClass::BadSignature,
                "a signature is 64 bytes",
            ));
        }
        let low = normalize_signature(self.key.alg(), signature.to_vec()).map_err(|_| bad())?;
        self.key
            .verify(&self.signing_input(), &low)
            .map_err(|_| bad())?;
        Ok(low)
    }
}

/// Signs the request at once with `key` through `provider` (the owner's
/// fresh confirmation, when the request asks one, is the provider's): the
/// signature, or `signing_failed` when the provider declines or fails,
/// `bad_signature` when `key` isn't the signer's key in the list.
pub fn sign_host_lock(
    provider: &dyn KeyProvider,
    key: &KeyId,
    request: &HostLockRequest,
) -> CredResult<Vec<u8>> {
    let signature = provider
        .sign(key, &request.signing_input())
        .map_err(|e| Refusal::new(RefusalClass::SigningFailed, e.to_string()))?;
    request.finish(&signature)
}

fn other_account(list: &Membership, lock: &HostLock) -> CredResult<()> {
    if lock.account != list.account_id() {
        return Err(Refusal::mismatch("another account"));
    }
    Ok(())
}

/// A Station's and a custodian's check of a host lock statement, against
/// `list` at its head, holding `held_counter` for the statement's host (0
/// when it holds none). Refused, in this order, the first check that fails
/// deciding the outcome:
///
/// 1. the parse ([`HostLock::parse`]): `malformed`;
/// 2. the signer's class, a credential statement's: a frozen list
///    (`list_frozen`), an absent signer (`signer_unknown`), one that isn't
///    a current member holding `manage` (`signer_not_manager`), a current
///    manager whose `auth_key` isn't P-256 (`signer_not_p256`);
/// 3. the signature over the statement's exact bytes: `bad_signature`;
/// 4. the account, the list's: `mismatch`;
/// 5. the counter, exactly one above `held_counter`: `counter_refused`.
pub fn verify_host_lock(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
    held_counter: u64,
) -> CredResult<HostLock> {
    let lock = HostLock::parse(statement)?;
    let key = signer_key(list, &lock.signer)?;
    check_signature(&key, SignLabel::HostLock, statement, signature)?;
    other_account(list, &lock)?;
    if held_counter.checked_add(1) != Some(lock.counter) {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            format!(
                "counter {} isn't one above the held counter {held_counter}",
                lock.counter
            ),
        ));
    }
    Ok(lock)
}

/// The key a host checks `lock`'s signature with: its signer's `auth_key`
/// if it is a current manager with a P-256 key ([`signer_key`]), or, only
/// for a statement that takes access away, if it held `manage` at an
/// earlier entry of the list: the key the list recorded for it (ids are
/// never reused and no entry changes a member's key, so there is one),
/// which must be P-256 (`signer_not_p256`).
fn host_signer_key(list: &Membership, lock: &HostLock) -> CredResult<PublicKey> {
    let refusal = match signer_key(list, &lock.signer) {
        Ok(key) => return Ok(key),
        Err(refusal) => refusal,
    };
    let past_manager = refusal.class == RefusalClass::SignerNotManager
        && lock.takes_access_away()
        && list.was_manager(&lock.signer);
    if !past_manager {
        return Err(refusal);
    }
    let Some((_, key)) = list.keys_ever(&lock.signer).pop() else {
        return Err(refusal);
    };
    if key.alg() != Alg::P256 {
        return Err(Refusal::new(
            RefusalClass::SignerNotP256,
            "the signer's auth_key isn't P-256",
        ));
    }
    Ok(key)
}

/// The host's own check of a host lock statement, against its committed
/// `list`: `host_id` is the host's own id, `applied_counter` the counter
/// of the last statement it applied (0 when it applied none). Refused, in
/// this order, the first check that fails deciding the outcome:
///
/// 1. the parse ([`HostLock::parse`]): `malformed`;
/// 2. the signer's class: as [`verify_host_lock`]'s, but a statement that
///    takes access away (`locked` set or `auto` clear) is also taken from
///    a device that held `manage` at an earlier entry of the list (removed
///    or without `manage` since), under the `auth_key` the list recorded
///    for it (`signer_not_p256` when that key isn't P-256);
/// 3. the signature over the statement's exact bytes: `bad_signature`;
/// 4. the account, the list's: `mismatch`;
/// 5. the host, this one: `mismatch`;
/// 6. the counter, above `applied_counter`: `counter_refused`.
pub fn verify_host_lock_for_host(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
    host_id: &str,
    applied_counter: u64,
) -> CredResult<HostLock> {
    let lock = HostLock::parse(statement)?;
    let key = host_signer_key(list, &lock)?;
    check_signature(&key, SignLabel::HostLock, statement, signature)?;
    other_account(list, &lock)?;
    if lock.host_id != host_id {
        return Err(Refusal::mismatch("a lock statement for another host"));
    }
    if lock.counter <= applied_counter {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            format!(
                "counter {} isn't above the last applied counter {applied_counter}",
                lock.counter
            ),
        ));
    }
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> HostLock {
        HostLock {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            host_id: "dev-1".into(),
            counter: 1,
            locked: true,
            auto: true,
            time: 1_800_000_050_000,
        }
    }

    #[test]
    fn a_statement_is_written_and_read_exactly() {
        let lock = lock();
        let bytes = lock.encode();
        // enc: a 4-byte length before each of the 8 fields.
        let fields = crate::encoding::dec(&bytes).unwrap();
        assert_eq!(fields.len(), 8);
        assert_eq!(fields[0], b"atem-host-lock-v1");
        assert_eq!(fields[4], 1u64.to_be_bytes());
        assert_eq!(fields[5], [1]);
        assert_eq!(fields[6], [1]);
        assert_eq!(fields[7], 1_800_000_050_000u64.to_be_bytes());
        assert_eq!(HostLock::parse(&bytes).unwrap(), lock);
        assert_eq!(lock.signing_input().as_bytes(), bytes.as_slice());
        assert_eq!(lock.signing_input().label(), SignLabel::HostLock);
        for (locked, auto) in [(false, false), (false, true), (true, false), (true, true)] {
            let lock = HostLock {
                locked,
                auto,
                ..lock.clone()
            };
            assert_eq!(HostLock::new(lock.clone()).unwrap(), lock);
            assert_eq!(lock.takes_access_away(), locked || !auto);
        }
    }

    #[test]
    fn the_counter_is_1_to_2_to_the_62_and_the_time_any() {
        for counter in [1, 2, COUNTER_MAX] {
            let lock = HostLock { counter, ..lock() };
            assert_eq!(HostLock::new(lock.clone()).unwrap(), lock);
        }
        for (counter, reason) in [
            (0, "counter is 0"),
            (COUNTER_MAX + 1, "counter is above 2^62"),
        ] {
            let r = HostLock::new(HostLock { counter, ..lock() }).unwrap_err();
            assert_eq!((r.code(), r.reason.as_str()), ("malformed", reason));
        }
        for time in [0, 1, u64::MAX] {
            let lock = HostLock { time, ..lock() };
            assert_eq!(HostLock::new(lock.clone()).unwrap(), lock);
        }
    }

    #[test]
    fn a_flag_is_one_byte_0_or_1() {
        let bytes = lock().encode();
        let fields = crate::encoding::dec(&bytes).unwrap();
        for index in [5, 6] {
            let what = if index == 5 { "locked" } else { "auto" };
            for bad in [&b""[..], b"\x02", b"\xff", b"\x00\x00", b"\x01\x01", b"1"] {
                let mut fields = fields.clone();
                fields[index] = bad;
                let r = HostLock::parse(&enc(&fields)).unwrap_err();
                assert_eq!(r.code(), "malformed");
                assert_eq!(r.reason, format!("{what} isn't one byte, 0x00 or 0x01"));
            }
        }
    }

    #[test]
    fn the_ids_follow_the_id_rule() {
        for (signer, host_id, reason) in [
            ("mgr 1", "dev-1", "signer is outside the id rule"),
            ("", "dev-1", "signer is empty"),
            ("mgr-1", "dev/1", "host_id is outside the id rule"),
            ("mgr-1", "", "host_id is empty"),
            // The first field that fails decides.
            ("mgr 1", "dev/1", "signer is outside the id rule"),
        ] {
            let r = HostLock::new(HostLock {
                signer: signer.into(),
                host_id: host_id.into(),
                ..lock()
            })
            .unwrap_err();
            assert_eq!((r.code(), r.reason.as_str()), ("malformed", reason));
        }
        let long = "h".repeat(128);
        assert!(
            HostLock::new(HostLock {
                host_id: long.clone(),
                ..lock()
            })
            .is_ok()
        );
        assert!(
            HostLock::new(HostLock {
                host_id: long + "h",
                ..lock()
            })
            .is_err()
        );
    }

    /// The confirmation, for every previous state and every next one: the
    /// owner's fresh confirmation exactly when a flag moves toward access.
    #[test]
    fn only_a_flag_moving_toward_access_asks() {
        let states = [(false, true), (true, true), (false, false), (true, false)];
        let previous = |locked: bool, auto: bool| HostLock {
            locked,
            auto,
            ..lock()
        };
        for (locked, auto) in states {
            // No previous statement: `locked` clear and `auto` set, so
            // nothing a first statement says moves toward access.
            assert_eq!(confirmation(None, locked, auto), Confirmation::Routine);
            assert_eq!(
                confirmation(Some(&previous(false, true)), locked, auto),
                Confirmation::Routine
            );
        }
        let table = [
            // (was locked, was auto), (locked, auto), asks
            ((true, true), (true, true), false),
            ((true, true), (true, false), false),
            ((true, true), (false, true), true),
            ((true, true), (false, false), true),
            ((false, false), (false, false), false),
            ((false, false), (true, false), false),
            ((false, false), (false, true), true),
            ((false, false), (true, true), true),
            ((true, false), (true, false), false),
            ((true, false), (false, false), true),
            ((true, false), (true, true), true),
            ((true, false), (false, true), true),
        ];
        for ((was_locked, was_auto), (locked, auto), asks) in table {
            let got = confirmation(Some(&previous(was_locked, was_auto)), locked, auto);
            let expect = if asks {
                Confirmation::Fresh
            } else {
                Confirmation::Routine
            };
            assert_eq!(got, expect, "{was_locked} {was_auto} -> {locked} {auto}");
        }
    }
}
