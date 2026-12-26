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
//! allowed. `counter` is 1 to 2^53-1, one above the host's previous
//! statement; `time` is when it was signed, in ms. The statement is its
//! own signing input, signed and put on the wire (`{"statement",
//! "signature"}`) as a credential statement is: P-256 ECDSA over SHA-256
//! of its exact bytes by the signer's `auth_key`, 64-byte `r‖s` with low
//! S.
//!
//! **A manager signs it** through [`host_lock_request`], which takes the
//! host's previous statement as a Station gave it (its bytes and its
//! signature, never verified or parsed by the app first), checks it
//! itself, sets the counter one above it and says which confirmation the
//! statement asks: none ([`Confirmation::Routine`]) when no flag moves
//! toward access against the previous statement, the owner's fresh one
//! ([`Confirmation::Fresh`]) when one does. With no previous statement the
//! host counts as not locked by hand with automatic unlock allowed
//! (`locked` clear, `auto` set). So setting `locked`, clearing `auto`, or
//! signing both flags as they were is routine; clearing `locked` or
//! setting `auto` asks. A previous statement whose signer isn't a current
//! manager with a P-256 `auth_key` at the list's head can't be checked:
//! its flags aren't trusted, so every statement after it asks the fresh
//! confirmation but the one that sets `locked` and clears `auto`.
//!
//! **Three verifiers**, one per reader, over one body
//! (the signer's key, the signature, the account). [`verify_host_lock`] is
//! a Station's: the statement's signer is a current manager with a P-256
//! `auth_key` at the list's head, and its counter exactly one above the one
//! the Station holds. [`verify_host_lock_for_custodian`] is a custodian's,
//! reading the host's statement from a Station: the same signer rule, and a
//! counter not below the highest this custodian has seen (the statement it
//! saw already, read again, is fine). [`verify_host_lock_for_host`] is the
//! host's own: the statement names it, its counter is above the last one
//! the host applied, and its signer is a current manager or, only for a
//! statement that takes access away (`locked` set or `auto` clear), a
//! device that held `manage` at an earlier entry of the list; the host
//! judges at its committed head whatever the list's state, a frozen list
//! too. Each refuses in a fixed order, the first check that fails deciding
//! the outcome, as the credential verifiers do ([`super::verify`]): the
//! parse, the signer's class (for a Station and a custodian a frozen list
//! first), the signature, the account, the host (the host's verifier
//! only), then the counter.
//!
//! Vectors: `designs/protocol/fixtures/credentials/host-lock-v1.json`
//! (`scripts/gen-host-lock-vectors.py`), over the credentials vectors'
//! device list.
use super::commit::Confirmation;
use super::read::Signed;
use super::statements::{id, id_ok, label, number, signing_input, statement_fields, text};
use super::verify::{check_signature, signer_key, signer_key_at_head};
use super::{CredResult, Refusal, RefusalClass};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::{enc, u64_field};
use crate::keys::{Alg, PublicKey, normalize_signature};
use crate::membership::Membership;
use crate::provider::{KeyId, KeyProvider};

/// The highest counter of a lock statement: the ops and the sealed state
/// carry it as a JSON integer.
pub const LOCK_COUNTER_MAX: u64 = MAX_SAFE_INTEGER;

/// `atem-host-lock-v1`: one host's lock by hand and its automatic unlock's
/// off switch, at one counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLock {
    pub account: String,
    /// The manager that signed it (its device-list `device_id`).
    pub signer: String,
    /// The host it is for (its device-list `host_id`).
    pub host_id: String,
    /// 1 to 2^53-1, one above the host's previous statement.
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

/// A counter: 8 bytes, 1 to [`LOCK_COUNTER_MAX`].
fn counter(field: &[u8]) -> CredResult<u64> {
    let n = number(field, "counter", false)?;
    if n > LOCK_COUNTER_MAX {
        return Err(Refusal::malformed("counter is above 2^53-1"));
    }
    Ok(n)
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
    /// or above 2^53-1, a `locked` or `auto` that isn't one byte `0x00` or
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
            counter: counter(f[4])?,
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

/// The host's state a new statement is compared with: `locked` and `auto`
/// as its previous statement left them.
type Flags = (bool, bool);

/// With no previous statement: not locked by hand, automatic unlock
/// allowed.
const NO_STATEMENT: Flags = (false, true);

/// After a previous statement that can't be checked, whose flags aren't
/// trusted: the state from which every flag that could move toward access
/// does, locked by hand with automatic unlock off.
const UNCHECKED: Flags = (true, false);

/// Which confirmation a statement with `locked` and `auto` asks when the
/// host was at `before`: the owner's fresh one when a flag moves toward
/// access (`locked` set to clear, or `auto` clear to set), none otherwise.
fn confirmation((was_locked, was_auto): Flags, locked: bool, auto: bool) -> Confirmation {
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
/// host's newest statement as a Station gave it, its exact bytes and its
/// signature, or none when the host has none: the app passes it through
/// and the builder checks it. The counter is one above the previous
/// statement's, or 1. The confirmation:
///
/// - no previous statement: decided against `locked` clear and `auto`
///   set, so every first statement is routine;
/// - a previous statement by a current manager with a P-256 `auth_key`
///   at the list's head: decided against its flags;
/// - a previous statement by any other signer the list recorded a P-256
///   `auth_key` for (removed, or without `manage`), its signature
///   verifying under that key: the statement can't be checked, so its
///   flags aren't trusted, and every statement asks the fresh confirmation
///   but one with `locked` set and `auto` clear, which is routine.
///
/// Refused, in this order, the first check that fails deciding the
/// outcome:
///
/// 1. a `host_id` outside the id rule: `malformed`;
/// 2. a `previous` whose statement doesn't parse: `malformed`, the
///    reader's reason;
/// 3. the signer's class, a credential statement's: a frozen list
///    (`list_frozen`), a signer absent from the list (`signer_unknown`),
///    not a current member holding `manage` (`signer_not_manager`) or
///    whose `auth_key` isn't P-256 (`signer_not_p256`);
/// 4. the previous statement's signer, when it isn't a current manager
///    with a P-256 `auth_key`: absent from the list (`signer_unknown`), in
///    the list with no `auth_key` recorded for it (`signer_not_manager`:
///    a host, the recovery key, a recovery not in effect), or with one
///    that isn't P-256 (`signer_not_p256`, a current manager's too);
/// 5. the previous statement's signature over its exact bytes, under its
///    signer's key: `bad_signature`;
/// 6. the previous statement's account, the list's: `mismatch`;
/// 7. the previous statement's host, `host_id`: `mismatch`;
/// 8. a previous statement at counter 2^53-1, which no statement follows:
///    `counter_refused`.
///
/// Steps 4 to 6 are the verifiers' own body ([`verify_host_lock`]), with
/// no counter rule; their reasons begin `the previous statement:`.
pub fn host_lock_request(
    list: &Membership,
    signer: &str,
    host_id: &str,
    locked: bool,
    auto: bool,
    time: u64,
    previous: Option<&Signed>,
) -> CredResult<HostLockRequest> {
    if !id_ok(host_id) {
        return Err(Refusal::malformed("host_id is outside the id rule"));
    }
    let previous = previous
        .map(|signed| HostLock::parse(&signed.statement).map(|lock| (lock, signed)))
        .transpose()?;
    let key = signer_key(list, signer)?;
    let mut before = NO_STATEMENT;
    let mut counter = 1;
    if let Some((previous, signed)) = &previous {
        check(
            list,
            previous,
            &signed.statement,
            &signed.signature,
            recorded_key,
        )
        .map_err(of_previous)?;
        if previous.host_id != host_id {
            return Err(Refusal::mismatch(
                "the previous statement is another host's",
            ));
        }
        if previous.counter >= LOCK_COUNTER_MAX {
            return Err(Refusal::new(
                RefusalClass::CounterRefused,
                "the previous statement's counter is 2^53-1: no statement follows it",
            ));
        }
        before = if current_manager_key(list, previous).is_ok() {
            (previous.locked, previous.auto)
        } else {
            UNCHECKED
        };
        counter = previous.counter + 1;
    }
    let lock = HostLock::new(HostLock {
        account: list.account_id().to_owned(),
        signer: signer.to_owned(),
        host_id: host_id.to_owned(),
        counter,
        locked,
        auto,
        time,
    })?;
    Ok(HostLockRequest {
        bytes: lock.encode(),
        lock,
        key,
        confirmation: confirmation(before, locked, auto),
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
    /// statement, the owner's fresh one (`Fresh`) when one does, or when
    /// the previous statement can't be checked and this one isn't `locked`
    /// set with `auto` clear.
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

/// The one body of every check of a parsed statement, in this order, the
/// first that fails deciding: the signer's key, as `key_of` judges the
/// signer against the list; the signature over the statement's exact
/// bytes; the account, the list's. Each reader then adds its own rules.
fn check(
    list: &Membership,
    lock: &HostLock,
    statement: &[u8],
    signature: &[u8],
    key_of: fn(&Membership, &HostLock) -> CredResult<PublicKey>,
) -> CredResult<()> {
    let key = key_of(list, lock)?;
    check_signature(&key, SignLabel::HostLock, statement, signature)?;
    other_account(list, lock)
}

/// A Station's and a custodian's signer rule, a credential statement's
/// ([`signer_key`]): a current manager with a P-256 `auth_key`, on a list
/// that isn't frozen.
fn current_manager_key(list: &Membership, lock: &HostLock) -> CredResult<PublicKey> {
    signer_key(list, &lock.signer)
}

/// The `auth_key` the list recorded for `signer` at the entry that gave it
/// one (ids are never reused and no entry changes a member's key, so there
/// is at most one), whatever happened to the member since; none when no
/// entry gave it one.
fn key_ever(list: &Membership, signer: &str) -> Option<PublicKey> {
    list.keys_ever(signer).pop().map(|(_, key)| key)
}

fn not_p256() -> Refusal {
    Refusal::new(
        RefusalClass::SignerNotP256,
        "the signer's auth_key isn't P-256",
    )
}

/// A Station's check of a host lock statement, against `list` at its head,
/// holding `held_counter` for the statement's host (0 when it holds none).
/// Refused, in this order, the first check that fails deciding the outcome:
///
/// 1. the parse ([`HostLock::parse`]): `malformed`;
/// 2. the signer's class, a credential statement's: a frozen list
///    (`list_frozen`), an absent signer (`signer_unknown`), one that isn't
///    a current member holding `manage` (`signer_not_manager`), a current
///    manager whose `auth_key` isn't P-256 (`signer_not_p256`);
/// 3. the signature over the statement's exact bytes: `bad_signature`;
/// 4. the account, the list's: `mismatch`;
/// 5. the counter, exactly one above `held_counter`: `counter_refused`.
///
/// A custodian's check is [`verify_host_lock_for_custodian`]: its counter
/// rule is another.
pub fn verify_host_lock(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
    held_counter: u64,
) -> CredResult<HostLock> {
    let lock = HostLock::parse(statement)?;
    check(list, &lock, statement, signature, current_manager_key)?;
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

/// A custodian's check of the host lock statement it read from a Station
/// (automatic unlock's condition 2), against `list` at its head:
/// `highest_seen` is the highest counter this custodian has seen for the
/// statement's host (0 when it has seen none). Refused, in this order, the
/// first check that fails deciding the outcome:
///
/// 1. to 4. as [`verify_host_lock`]: the parse, the signer's class (a
///    frozen list first), the signature, the account;
/// 5. the counter, not below `highest_seen`: `counter_refused`. A counter
///    equal to it is the statement the custodian saw already.
pub fn verify_host_lock_for_custodian(
    list: &Membership,
    statement: &[u8],
    signature: &[u8],
    highest_seen: u64,
) -> CredResult<HostLock> {
    let lock = HostLock::parse(statement)?;
    check(list, &lock, statement, signature, current_manager_key)?;
    if lock.counter < highest_seen {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            format!(
                "counter {} is below the highest seen counter {highest_seen}",
                lock.counter
            ),
        ));
    }
    Ok(lock)
}

/// The key a host checks `lock`'s signature with, at the list's committed
/// head whatever the list's state (no `list_frozen`): its signer's
/// `auth_key` if it is a current manager with a P-256 key, or, only for a
/// statement that takes access away, if it held `manage` at an earlier
/// entry of the list: the key the list recorded for it, which must be
/// P-256 (`signer_not_p256`).
fn host_signer_key(list: &Membership, lock: &HostLock) -> CredResult<PublicKey> {
    let refusal = match signer_key_at_head(list, &lock.signer) {
        Ok(key) => return Ok(key),
        Err(refusal) => refusal,
    };
    let past_manager = refusal.class == RefusalClass::SignerNotManager
        && lock.takes_access_away()
        && list.was_manager(&lock.signer);
    if !past_manager {
        return Err(refusal);
    }
    let Some(key) = key_ever(list, &lock.signer) else {
        return Err(refusal);
    };
    if key.alg() != Alg::P256 {
        return Err(not_p256());
    }
    Ok(key)
}

/// The key a manager's builder checks the host's previous statement with:
/// its signer's `auth_key` if it is a current manager with a P-256 key, or
/// else the key the list recorded for it, whatever its standing since,
/// which must be P-256 (`signer_not_p256`). A signer the list recorded no
/// `auth_key` for is refused as a verifier refuses it: `signer_unknown`
/// when it is absent, `signer_not_manager` when it is in the list (a host,
/// the recovery key, a recovery not in effect).
fn recorded_key(list: &Membership, previous: &HostLock) -> CredResult<PublicKey> {
    let refusal = match current_manager_key(list, previous) {
        Ok(key) => return Ok(key),
        Err(refusal) => refusal,
    };
    if refusal.class != RefusalClass::SignerNotManager {
        return Err(refusal);
    }
    let Some(key) = key_ever(list, &previous.signer) else {
        return Err(Refusal::new(
            RefusalClass::SignerNotManager,
            "the device list records no auth_key for the signer",
        ));
    };
    if key.alg() != Alg::P256 {
        return Err(not_p256());
    }
    Ok(key)
}

/// A refusal of the host's previous statement, by a verifier's code.
fn of_previous(refusal: Refusal) -> Refusal {
    Refusal::new(
        refusal.class,
        format!("the previous statement: {}", refusal.reason),
    )
}

/// The host's own check of a host lock statement, against its committed
/// `list`, at its committed head whatever the list's state (a frozen list
/// too: this check has no `list_frozen`): `host_id` is the host's own id,
/// `applied_counter` the counter of the last statement it applied (0 when
/// it applied none). Refused, in this order, the first check that fails
/// deciding the outcome:
///
/// 1. the parse ([`HostLock::parse`]): `malformed`;
/// 2. the signer's class: an absent signer (`signer_unknown`), one that
///    isn't a current member holding `manage` (`signer_not_manager`), a
///    current manager whose `auth_key` isn't P-256 (`signer_not_p256`);
///    but a statement that takes access away (`locked` set or `auto`
///    clear) is also taken from a device that held `manage` at an earlier
///    entry of the list (removed or without `manage` since), under the
///    `auth_key` the list recorded for it (`signer_not_p256` when that key
///    isn't P-256);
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
    check(list, &lock, statement, signature, host_signer_key)?;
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
    fn the_counter_is_1_to_2_to_the_53_less_1_and_the_time_any() {
        for counter in [1, 2, LOCK_COUNTER_MAX] {
            let lock = HostLock { counter, ..lock() };
            assert_eq!(HostLock::new(lock.clone()).unwrap(), lock);
        }
        for (counter, reason) in [
            (0, "counter is 0"),
            (LOCK_COUNTER_MAX + 1, "counter is above 2^53-1"),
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
        for (locked, auto) in states {
            // No previous statement: `locked` clear and `auto` set, so
            // nothing a first statement says moves toward access.
            assert_eq!(
                confirmation(NO_STATEMENT, locked, auto),
                Confirmation::Routine
            );
            assert_eq!(
                confirmation((false, true), locked, auto),
                Confirmation::Routine
            );
            // After a statement that can't be checked: everything asks but
            // `locked` set with `auto` clear.
            let expect = if (locked, auto) == (true, false) {
                Confirmation::Routine
            } else {
                Confirmation::Fresh
            };
            assert_eq!(confirmation(UNCHECKED, locked, auto), expect);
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
        for (before, (locked, auto), asks) in table {
            let got = confirmation(before, locked, auto);
            let expect = if asks {
                Confirmation::Fresh
            } else {
                Confirmation::Routine
            };
            assert_eq!(got, expect, "{before:?} -> {locked} {auto}");
        }
    }
}
