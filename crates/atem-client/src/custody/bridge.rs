//! The bridge while a host is locked (e2e-encryption.md "Unlock custody
//! (#234)", "The bridge while locked"; Astation's note, #120 7645289934): a
//! later manager handoff may carry, per host, the custody object the
//! handing manager verified, verbatim, and the 32-byte key it opened. The
//! handoff's format is Astation's; this is the receiving manager's check.
//!
//! The object is checked as at a read, except that `custodian` names the
//! handing manager, which must be a custodian at the receiver's head, and
//! the receiver must be one too. The key is checked against the object's
//! `key_check` (the host signed it), not opened. Then the receiver takes the
//! object's order as its floor and answers requests for that kid until a
//! copy of its own replaces it. The host accepts its grant as any
//! custodian's: by its standing at the host's head, not by who sealed to it.
//!
//! The order of the checks: a read's 2 to 7; `not_for_this_device` (the
//! copy isn't sealed to the handing manager); `not_a_custodian` (the
//! handing manager, then the receiver); `not_for_this_key` (not sealed to
//! the handing manager's `enc_key`, as at a read's step 10: Atem's reading
//! of "as at a read", for Astation's agreement; no vector reaches it yet);
//! `bad_sealed`; `created_in_future`; `stale` against the receiver's floor
//! (never `conflict`: at the same order the receiver's own copy has another
//! body, its custodian); `key_check_mismatch`.
//!
//! The floor a bridge leaves names the handing manager's copy. If the
//! receiver later reads a copy of its own at that same order (host and
//! receiver may disagree for a while on a kit-restored manager's
//! standing), that read is `conflict`: harmless, since it is the same kid
//! and key, which the receiver answers from the bridged key until a copy of
//! a higher order replaces it.
use super::object::{CustodyObject, STORAGE_KEY_BYTES};
use super::reader::{
    Floor, check_signed, require_custodian, require_its_key, require_not_below, require_not_future,
    require_sealed,
};
use super::{Code, CustodyResult, Refusal};
use crate::membership::Membership;

/// The receiving manager's check of a handed-over copy and key: `object`
/// sealed to `handing`, read by `receiver` at `list`'s head, with its
/// `floor` for the copy's host and its clock `now_ms`
/// ([`super::custodian_now`]). Gives the receiver's new floor for the host.
pub fn check_bridge(
    object: &CustodyObject,
    list: &Membership,
    handing: &str,
    receiver: &str,
    floor: Option<&Floor>,
    now_ms: u64,
    storage_key: &[u8; STORAGE_KEY_BYTES],
) -> CustodyResult<Floor> {
    check_signed(object, list)?;
    let body = object.body();
    if body.custodian.device_id != handing {
        return Err(Refusal::new(
            Code::NotForThisDevice,
            format!(
                "sealed for {}, not the handing {handing}",
                body.custodian.device_id
            ),
        ));
    }
    require_custodian(list, handing)?;
    require_custodian(list, receiver)?;
    require_its_key(object, list, handing)?;
    require_sealed(object)?;
    require_not_future(object, now_ms)?;
    require_not_below(object, floor)?;
    if body.rotation.key_check(storage_key) != body.key_check {
        return Err(Refusal::new(
            Code::KeyCheckMismatch,
            "key_check isn't the handed key's",
        ));
    }
    Ok(Floor::of(object))
}
