//! A custodian's read of a copy (e2e-encryption.md "Unlock custody
//! (#234)", "What a custodian checks when it reads a copy"; agreed with
//! Astation, #120 7727695614), in the design's order; the first check that
//! fails decides:
//!
//! 1. `malformed` ([`CustodyObject::parse`]);
//! 2. `binding`: `account_id` or `genesis_hash` isn't its list's;
//! 3. `list_behind`: `signed_at_head.seq` is beyond its head, before
//!    anything the head decides (a host paired at seq 12 is unknown to a
//!    custodian at 11); unauthenticated, it only triggers a fetch of the
//!    list, at most once a minute per host, then a new read;
//! 4. `host_not_current`: no `add_host` of `host_id` in effect at its head;
//! 5. `host_trust_gen_not_current`: not the host's newest generation;
//! 6. `bad_signature`: not by that `add_host`'s `host_key`;
//! 7. `head_mismatch`: its entry at `signed_at_head.seq` has another hash;
//! 8. `not_for_this_device`; 9. `not_a_custodian` (at its own head);
//! 10. `not_for_this_key` (its `enc_key`'s `enc_kid` in its list);
//! 11. `bad_sealed`; 12. `created_in_future` (more than 5 minutes ahead of
//!     its clock); 13. `stale` or `conflict` (its floor for the host);
//! 14. `open_failed` (the seal doesn't open, or not 32 bytes);
//! 15. `key_check_mismatch`.
//!
//! The app opens the seal itself (the Mac's `enc_key` is derived from a
//! Secure Enclave key), so the read has two phases: [`check_copy`] runs 2
//! to 13 on a parsed object and gives the `info` to open with (an empty
//! AAD); [`CheckedCopy::finish_open`] takes the plaintext and runs 14 and
//! 15. [`read_copy`] does all of it, opening through a [`KeyProvider`].
//!
//! A custodian's clock is the larger of its wall clock and a durable
//! high-water mark it raises at every reading ([`custodian_now`]), so a
//! clock set back doesn't reopen a window. Its floor ([`Floor`]) is per
//! host: the floor a check takes is the reader's floor for the copy's own
//! `host_id` (the caller reads it from the parsed body, and keeps the new
//! one under it). After an accepted read the floor is the copy's
//! ([`Opened::floor`]); a refused read leaves it as it was.
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::custodians::{Standing, custodian, standing};
use super::object::{CustodyObject, Order, STORAGE_KEY_BYTES};
use super::{Code, CustodyResult, Refusal};
use crate::encoding::Hash32;
use crate::error::Error;
use crate::keys::enc_kid;
use crate::membership::Membership;
use crate::provider::{KeyId, KeyProvider};

/// A copy dated more than this ahead of a custodian's clock is refused
/// `created_in_future` (5 minutes; exactly 5 minutes still reads).
pub const FUTURE_MS: u64 = 300_000;

/// A custodian's clock: the larger of its wall clock and its durable
/// high-water mark. The caller stores the result as its new high-water mark
/// before it acts on the reading.
pub fn custodian_now(wall_ms: u64, high_water_ms: u64) -> u64 {
    wall_ms.max(high_water_ms)
}

/// A custodian's floor for one host, kept durably: the order and
/// `SHA-256(jcs(body))` of the newest copy it read and opened ("Order").
/// A copy below it is `stale`, one at it with another body `conflict`, one
/// at it with the same body reads again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub body_hash: Hash32,
}

impl Floor {
    /// The floor a read of `object` leaves.
    pub fn of(object: &CustodyObject) -> Floor {
        let order = object.order();
        Floor {
            host_trust_gen: order.host_trust_gen,
            epoch: order.epoch,
            body_hash: object.body_hash(),
        }
    }

    pub fn order(&self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }

    /// `{"host_trust_gen", "epoch", "body_hash"}` (the vectors' form).
    pub fn to_json(&self) -> Value {
        json!({
            "host_trust_gen": self.host_trust_gen,
            "epoch": self.epoch,
            "body_hash": self.body_hash.to_hex(),
        })
    }

    /// Exactly those three fields: both integers from 1, a hash of 64
    /// lowercase hex.
    pub fn from_json(value: &Value) -> Option<Floor> {
        let o = value.as_object().filter(|o| o.len() == 3)?;
        Some(Floor {
            host_trust_gen: o.get("host_trust_gen")?.as_u64().filter(|n| *n >= 1)?,
            epoch: o.get("epoch")?.as_u64().filter(|n| *n >= 1)?,
            body_hash: Hash32::from_hex(o.get("body_hash")?.as_str()?).ok()?,
        })
    }
}

/// Steps 2 to 7, at `list`'s head: the binding, the head before anything
/// it decides, the host and its newest generation, the signature with that
/// `add_host`'s key, the head's hash. The Station runs them at its head
/// (row 2, step 3 read as `head_unknown`) and the host on the Station's
/// answers (row 2).
pub(crate) fn check_signed(object: &CustodyObject, list: &Membership) -> CustodyResult<()> {
    let r = &object.body().rotation;
    if r.account_id != list.account_id() || r.genesis_hash != list.genesis_hash() {
        return Err(Refusal::new(
            Code::Binding,
            "another account or genesis than the list's",
        ));
    }
    let head = list.head();
    if r.signed_at_head.seq > head.seq {
        return Err(Refusal::new(
            Code::ListBehind,
            format!(
                "signed at seq {}, beyond the list's head {}: fetch the list, then read again",
                r.signed_at_head.seq, head.seq
            ),
        ));
    }
    let host = list.host(&r.host_id).ok_or_else(|| {
        Refusal::new(
            Code::HostNotCurrent,
            format!("no add_host of {} in effect at the list's head", r.host_id),
        )
    })?;
    if r.host_trust_gen != host.host_trust_gen {
        return Err(Refusal::new(
            Code::HostTrustGenNotCurrent,
            format!(
                "generation {}, not the host's newest ({})",
                r.host_trust_gen, host.host_trust_gen
            ),
        ));
    }
    if !object.verify(&host.host_key) {
        return Err(Refusal::new(
            Code::BadSignature,
            "the signature doesn't verify with the host's newest key",
        ));
    }
    if list.entry(r.signed_at_head.seq).map(|e| e.hash()) != Some(r.signed_at_head.hash) {
        return Err(Refusal::new(
            Code::HeadMismatch,
            format!(
                "the list's entry at seq {} has another hash",
                r.signed_at_head.seq
            ),
        ));
    }
    Ok(())
}

/// Step 9 for `device_id` at `list`'s head.
pub(crate) fn require_custodian(list: &Membership, device_id: &str) -> CustodyResult<()> {
    match standing(list, device_id) {
        Standing::Custodian => Ok(()),
        other => Err(Refusal::new(
            Code::NotACustodian,
            format!("{device_id} isn't a custodian ({})", other.as_str()),
        )),
    }
}

/// Step 10: the copy is sealed to `device_id`'s `enc_key` in `list`.
pub(crate) fn require_its_key(
    object: &CustodyObject,
    list: &Membership,
    device_id: &str,
) -> CustodyResult<()> {
    let ours = custodian(list, device_id).map(|c| c.enc_kid);
    if ours.as_deref() != Some(object.body().custodian.enc_kid.as_str()) {
        return Err(Refusal::new(
            Code::NotForThisKey,
            format!("not sealed to {device_id}'s enc_key"),
        ));
    }
    Ok(())
}

/// Step 11.
pub(crate) fn require_sealed(object: &CustodyObject) -> CustodyResult<()> {
    if !object.sealed_ok() {
        return Err(Refusal::new(
            Code::BadSealed,
            "sealed_hash names another sealed part",
        ));
    }
    Ok(())
}

/// Step 12.
pub(crate) fn require_not_future(object: &CustodyObject, now_ms: u64) -> CustodyResult<()> {
    let created_at = object.body().rotation.created_at;
    if created_at > now_ms.saturating_add(FUTURE_MS) {
        return Err(Refusal::new(
            Code::CreatedInFuture,
            format!(
                "created {} ms ahead of the custodian's clock",
                created_at - now_ms
            ),
        ));
    }
    Ok(())
}

/// Step 13's `stale`.
pub(crate) fn require_not_below(
    object: &CustodyObject,
    floor: Option<&Floor>,
) -> CustodyResult<()> {
    if let Some(floor) = floor
        && object.order() < floor.order()
    {
        return Err(Refusal::new(Code::Stale, "below the floor for the host"));
    }
    Ok(())
}

/// A copy that passed checks 1 to 13: what the app opens (the seal's
/// `info`, `enc` and `ct`, with an empty AAD), then hands the plaintext to
/// [`CheckedCopy::finish_open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCopy {
    object: CustodyObject,
    info: Vec<u8>,
}

impl CheckedCopy {
    pub fn object(&self) -> &CustodyObject {
        &self.object
    }

    /// The seal's HPKE `info`, to open with an empty AAD.
    pub fn info(&self) -> &[u8] {
        &self.info
    }

    pub fn enc(&self) -> &[u8] {
        self.object.enc()
    }

    pub fn ct(&self) -> &[u8] {
        self.object.ct()
    }

    /// Steps 14 and 15 on what the seal opened to: exactly 32 bytes
    /// (`open_failed` otherwise), whose `key_check` is the body's
    /// (`key_check_mismatch` otherwise). A seal that doesn't open is
    /// `open_failed` too, the app's own verdict. On a copy whose signature
    /// verified, either means the host wrote a copy that doesn't open: the
    /// app reports it to the owner.
    pub fn finish_open(&self, plaintext: &[u8]) -> CustodyResult<Opened> {
        if plaintext.len() != STORAGE_KEY_BYTES {
            return Err(Refusal::new(
                Code::OpenFailed,
                format!("the plaintext is {} bytes, not 32", plaintext.len()),
            ));
        }
        // Straight into the wiped buffer: no other copy of the key.
        let mut storage_key = Zeroizing::new([0u8; STORAGE_KEY_BYTES]);
        storage_key.copy_from_slice(plaintext);
        let body = self.object.body();
        if body.rotation.key_check(&*storage_key) != body.key_check {
            return Err(Refusal::new(
                Code::KeyCheckMismatch,
                "key_check isn't the opened key's",
            ));
        }
        Ok(Opened {
            storage_key,
            floor: Floor::of(&self.object),
        })
    }
}

/// An accepted read: the storage key (wiped when dropped) and the reader's
/// new floor for the host.
pub struct Opened {
    pub storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
    pub floor: Floor,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("storage_key", &"<32 bytes>")
            .field("floor", &self.floor)
            .finish()
    }
}

/// Checks 2 to 13 of a read by `reader` (its device id) at `list`'s head,
/// with its `floor` for the copy's host (none before its first read of the
/// host) and its clock `now_ms` ([`custodian_now`]).
pub fn check_copy(
    object: &CustodyObject,
    list: &Membership,
    reader: &str,
    floor: Option<&Floor>,
    now_ms: u64,
) -> CustodyResult<CheckedCopy> {
    check_signed(object, list)?;
    let body = object.body();
    if body.custodian.device_id != reader {
        return Err(Refusal::new(
            Code::NotForThisDevice,
            format!("sealed for {}, not {reader}", body.custodian.device_id),
        ));
    }
    require_custodian(list, reader)?;
    require_its_key(object, list, reader)?;
    require_sealed(object)?;
    require_not_future(object, now_ms)?;
    require_not_below(object, floor)?;
    if let Some(floor) = floor
        && object.order() == floor.order()
        && object.body_hash() != floor.body_hash
    {
        return Err(Refusal::new(
            Code::Conflict,
            "at the floor for the host with another body",
        ));
    }
    Ok(CheckedCopy {
        object: object.clone(),
        info: body.seal_info(),
    })
}

/// A whole read, checks 1 to 15: the wire bytes, then [`check_copy`], the
/// open with `reader`'s `enc_key` behind `provider` (`enc_key`), then
/// [`CheckedCopy::finish_open`]. A key provider that fails other than with
/// a seal that doesn't open, or whose key isn't the `enc_key` `list` names
/// for the reader, is `unavailable`: nothing is decided about the copy.
#[allow(clippy::too_many_arguments)]
pub fn read_copy(
    bytes: &[u8],
    list: &Membership,
    reader: &str,
    floor: Option<&Floor>,
    now_ms: u64,
    provider: &dyn KeyProvider,
    enc_key: &KeyId,
) -> CustodyResult<Opened> {
    let object = CustodyObject::parse(bytes)?;
    let checked = check_copy(&object, list, reader, floor, now_ms)?;
    let unavailable = |e: Error| Refusal::new(Code::Unavailable, format!("key provider: {e}"));
    let ours = provider
        .public_key(enc_key)
        .and_then(|key| enc_kid(&key))
        .map_err(unavailable)?;
    if ours != object.body().custodian.enc_kid {
        return Err(Refusal::new(
            Code::Unavailable,
            "the provider's enc_key isn't the one the list names for the reader",
        ));
    }
    let plaintext =
        match provider.hpke_open(enc_key, checked.enc(), checked.ct(), checked.info(), b"") {
            Ok(plaintext) => plaintext,
            Err(Error::OpenFailed) => {
                return Err(Refusal::new(Code::OpenFailed, "the seal doesn't open"));
            }
            Err(e) => return Err(unavailable(e)),
        };
    checked.finish_open(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_floor_reads_back_exactly() {
        let floor = Floor {
            host_trust_gen: 1,
            epoch: 2,
            body_hash: Hash32([0xab; 32]),
        };
        let v = floor.to_json();
        assert_eq!(
            v,
            json!({"host_trust_gen": 1, "epoch": 2, "body_hash": "ab".repeat(32)})
        );
        assert_eq!(Floor::from_json(&v), Some(floor.clone()));
        assert_eq!(
            floor.order(),
            Order {
                host_trust_gen: 1,
                epoch: 2
            }
        );
        for bad in [
            json!({"host_trust_gen": 0, "epoch": 2, "body_hash": "ab".repeat(32)}),
            json!({"host_trust_gen": 1, "epoch": 0, "body_hash": "ab".repeat(32)}),
            json!({"host_trust_gen": 1, "epoch": 2, "body_hash": "AB".repeat(32)}),
            json!({"host_trust_gen": 1, "epoch": 2}),
            json!({"host_trust_gen": 1, "epoch": 2, "body_hash": "ab".repeat(32), "x": 1}),
            json!(null),
        ] {
            assert_eq!(Floor::from_json(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_clock_is_the_larger_of_wall_and_mark() {
        assert_eq!(custodian_now(5, 9), 9);
        assert_eq!(custodian_now(9, 5), 9);
        assert_eq!(custodian_now(0, 0), 0);
        assert_eq!(FUTURE_MS, 5 * 60 * 1000);
    }
}
