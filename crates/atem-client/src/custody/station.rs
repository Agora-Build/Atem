//! The Station's custody rule (e2e-encryption.md "Unlock custody (#234)",
//! "The Station"; agreed with Astation, #120 7727695614): what a Station
//! does with a host's `custody_put`, and which stored copies it deletes. The
//! Station links this crate (its put check is [`put_check`]); the frames
//! (`custody_put`, `custody_put_result`) are the relay frames'.
//!
//! A slot is a host's copy for one custodian: `(host_id,
//! custodian.device_id)` of the object ([`Slot`], [`slot_of`]), within the
//! link's account. The link's route proof is the put's credential: the
//! Station passes the host the link proved (`link_host`) and its own list of
//! the link's account at its head.
//!
//! **A put's checks**, in this order; the first that fails decides:
//! 1. `malformed`, as a read's step 1 ([`CustodyObject::parse`]);
//! 2. `not_this_host`: `host_id` isn't the host the link proved;
//! 3. a read's steps 2 to 7 at the Station's head: `binding`, then
//!    `head_unknown` (a read's `list_behind`: signed at a head beyond the
//!    Station's), `host_not_current`, `host_trust_gen_not_current`,
//!    `bad_signature`, `head_mismatch`;
//! 4. `not_a_custodian`: `custodian.device_id` isn't a custodian at the
//!    Station's head; `not_for_this_key`: `custodian.enc_kid` isn't that
//!    member's `enc_key`'s;
//! 5. `bad_sealed`, as a read's step 11;
//! 6. the order against the slot's copy ("Order"): `custody_superseded` for
//!    a lower order; `unchanged` for the same order and identical bytes (the
//!    same `jcs(body)`, `sig`, `enc` and `ct`: a retry); `custody_conflict`
//!    for the same order and other bytes;
//! 7. `stored`: the slot was empty or held a lower copy, which this one
//!    replaces. No bound applies to the epoch: a bound tied to what the
//!    Station stored would pull a host back after the Station's own restore.
//!
//! The Station can't open a copy, so it stores one whose seal or `key_check`
//! is wrong; its custodian refuses it.
//!
//! **The answer** ([`PutAnswer`]) carries `stored`, the object the slot
//! holds after the put, verbatim (the bytes as put), absent when the slot
//! is empty. Every answer carries it, refusals included, but two: a put
//! that doesn't read (`malformed`) names no slot, and one for another host
//! (`not_this_host`) names none of the link's host, so neither answers with
//! a slot's copy (**Atem's reading, for Astation's agreement**: another
//! host's slot is read only per custodian device, by the `GET` the
//! custodian authenticates).
//!
//! **A slot that doesn't read** as a copy of the put's own slot (bytes that
//! aren't a custody object, or another slot's copy) counts as empty, so a
//! put replaces it (**Atem's reading, for Astation's agreement**: the
//! Station's store, not the wire; a Station that stored through this rule
//! never holds one). The answer says so ([`PutAnswer::slot_unreadable`]),
//! for the Station to log: if a later core read its stored copies more
//! strictly, a put of any order would replace them (custodians' floors make
//! that `stale`, never a lost key), and the log is how the Station would
//! know.
//!
//! **One atomic step per slot** (**Atem's reading, for Astation's
//! agreement**). [`put_check`] is a pure judgment of the bytes its caller
//! read from the slot. The Station must make the read, the judgment and the
//! write one atomic step per slot: a compare-and-swap (write only if the
//! slot still holds exactly the bytes judged, else read and judge again),
//! or the slot's row locked from the read to the write, at the head it was
//! judged at. So must its deletions ([`keeps`]) be against the slot they
//! judged. Otherwise two
//! puts for one slot (two Station replicas, or a retry racing its original)
//! both judge the same slot, both answer `stored`, and the later write can
//! leave the lower copy while the host read `done` for the higher one: it
//! completes a rotation that custodian doesn't hold. The reference store
//! ([`super::reference::ReferenceStore`]) is the model: its `put` is one
//! step, and its `judge` and `commit` are the two halves a store whose read
//! and write are apart runs, `commit` the compare-and-swap.
//!
//! **Deletion** ([`keeps`]): a stored copy is deleted when its custodian
//! stops being a custodian (removed or demoted), when the host is removed,
//! and when a newer `add_host` of the host commits: it is kept only while
//! its host's newest generation at the Station's head is the copy's and its
//! custodian is a custodian there. Bytes that don't read as the slot's copy
//! are judged by the slot, which the Station holds without reading them:
//! deleted with the slot's custodian or host, kept and logged only on a live
//! slot, where only the generation can't be judged (Atem's reading, for
//! Astation's agreement).
use super::custodians::{Standing, standing};
use super::object::CustodyObject;
use super::reader::{check_signed, require_custodian, require_its_key, require_sealed};
use super::{Code, CustodyResult, Refusal};
use crate::membership::Membership;

/// A put's `outcome` on the wire: the order's four, or one of the put's
/// refusals ([`Outcome::REFUSALS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// The slot was empty or held a lower copy: this one replaced it.
    Stored,
    /// The same order and identical bytes: a retry.
    Unchanged,
    /// The same order, other bytes (409).
    CustodyConflict,
    /// A lower order than the slot's copy (409).
    CustodySuperseded,
    /// One of the put's checks 1 to 5 refused it: a code of
    /// [`Outcome::REFUSALS`].
    Refused(Code),
}

impl Outcome {
    /// The put's refusals, in the order of its checks.
    pub const REFUSALS: [Code; 11] = [
        Code::Malformed,
        Code::NotThisHost,
        Code::Binding,
        Code::HeadUnknown,
        Code::HostNotCurrent,
        Code::HostTrustGenNotCurrent,
        Code::BadSignature,
        Code::HeadMismatch,
        Code::NotACustodian,
        Code::NotForThisKey,
        Code::BadSealed,
    ];

    /// Every outcome: the order's four, then the refusals.
    pub const ALL: [Outcome; 15] = [
        Outcome::Stored,
        Outcome::Unchanged,
        Outcome::CustodyConflict,
        Outcome::CustodySuperseded,
        Outcome::Refused(Code::Malformed),
        Outcome::Refused(Code::NotThisHost),
        Outcome::Refused(Code::Binding),
        Outcome::Refused(Code::HeadUnknown),
        Outcome::Refused(Code::HostNotCurrent),
        Outcome::Refused(Code::HostTrustGenNotCurrent),
        Outcome::Refused(Code::BadSignature),
        Outcome::Refused(Code::HeadMismatch),
        Outcome::Refused(Code::NotACustodian),
        Outcome::Refused(Code::NotForThisKey),
        Outcome::Refused(Code::BadSealed),
    ];

    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Outcome::Stored => "stored",
            Outcome::Unchanged => "unchanged",
            Outcome::CustodyConflict => "custody_conflict",
            Outcome::CustodySuperseded => "custody_superseded",
            Outcome::Refused(code) => code.as_str(),
        }
    }

    /// From the wire name, exactly: one of [`Outcome::ALL`].
    pub fn of_str(text: &str) -> Option<Outcome> {
        Outcome::ALL.into_iter().find(|o| o.as_str() == text)
    }

    /// Whether this is an outcome at all: the order's four, or a refusal
    /// of [`Outcome::REFUSALS`] (a `Refused` of any other code isn't).
    pub fn is_valid(self) -> bool {
        Outcome::ALL.contains(&self)
    }

    /// The order's four: the slot holds a copy after the put, so the
    /// answer carries `stored`.
    pub fn carries_stored(self) -> bool {
        !matches!(self, Outcome::Refused(_))
    }

    /// `malformed` and `not_this_host`: the put names no slot of the link's
    /// host, so the answer carries no `stored` (Atem's reading).
    pub fn names_no_slot(self) -> bool {
        matches!(self, Outcome::Refused(Code::Malformed | Code::NotThisHost))
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Station's slot: a host's copy for one custodian, within the link's
/// account.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub host_id: String,
    pub device_id: String,
}

impl Slot {
    fn of(object: &CustodyObject) -> Slot {
        let body = object.body();
        Slot {
            host_id: body.rotation.host_id.clone(),
            device_id: body.custodian.device_id.clone(),
        }
    }
}

/// The slot a put's object names (its `host_id` and `custodian.device_id`),
/// for the Station to look up before [`put_check`]; `None` when the object
/// doesn't read (`malformed`).
pub fn slot_of(object: &[u8]) -> Option<Slot> {
    CustodyObject::parse(object).ok().map(|o| Slot::of(&o))
}

/// What [`put_check`] decided: the answer's `outcome` and `stored`, and
/// where a `stored` put goes.
#[derive(Clone, PartialEq, Eq)]
pub struct PutAnswer {
    pub outcome: Outcome,
    /// Why, in words: a refusal's reason, or what the order found.
    pub reason: String,
    /// The slot the put names, when it names one of the link's host: where
    /// the Station writes the object when the outcome is `stored`. `None`
    /// for `malformed` and `not_this_host`.
    pub slot: Option<Slot>,
    /// The object the slot holds after the put, verbatim: the put's own
    /// bytes when `stored`, else the slot's, `None` when the slot is empty
    /// (or the put names none).
    pub stored: Option<Vec<u8>>,
    /// The slot's bytes were there but didn't read as a copy of the put's
    /// slot, so they counted as empty (and a `stored` put replaces them):
    /// for the Station to log (R7, Atem's reading).
    pub slot_unreadable: bool,
}

impl std::fmt::Debug for PutAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PutAnswer")
            .field("outcome", &self.outcome)
            .field("reason", &self.reason)
            .field("slot", &self.slot)
            .field("stored", &self.stored.as_ref().map(|b| b.len()))
            .field("slot_unreadable", &self.slot_unreadable)
            .finish()
    }
}

/// The Station's check of a host's `custody_put` (the module docs give the
/// order): `object`, the put's object as received (the frame's exact
/// text); `link_host`, the
/// host the link's route proof bound it to; `list`, the Station's own list
/// of the link's account at its head; `slot`, the bytes the Station holds in
/// the slot [`slot_of`] names, if any. The Station writes `stored` into
/// `slot` when the outcome is [`Outcome::Stored`], and answers
/// `custody_put_result` with the outcome and `stored`. The read, this
/// judgment and the write are one atomic step per slot (the module docs:
/// a compare-and-swap, or the slot's row locked).
pub fn put_check(
    object: &[u8],
    link_host: &str,
    list: &Membership,
    slot: Option<&[u8]>,
) -> PutAnswer {
    let refused =
        |refusal: Refusal, named: Option<Slot>, stored: Option<&[u8]>, unread| PutAnswer {
            outcome: Outcome::Refused(refusal.code),
            reason: refusal.reason,
            slot: named,
            stored: stored.map(<[u8]>::to_vec),
            slot_unreadable: unread,
        };
    // 1.
    let put = match CustodyObject::parse(object) {
        Ok(put) => put,
        Err(refusal) => return refused(refusal, None, None, false),
    };
    let named = Slot::of(&put);
    // 2.
    if named.host_id != link_host {
        return refused(
            Refusal::new(
                Code::NotThisHost,
                format!("a copy of {}, on a link {link_host} proved", named.host_id),
            ),
            None,
            None,
            false,
        );
    }
    // What the slot holds, if it reads as a copy of this slot.
    let held = slot.and_then(|bytes| {
        CustodyObject::parse(bytes)
            .ok()
            .filter(|copy| Slot::of(copy) == named)
            .map(|copy| (copy, bytes))
    });
    let held_bytes = held.as_ref().map(|(_, bytes)| *bytes);
    let unread = slot.is_some() && held.is_none();
    // 3 to 5.
    if let Err(refusal) = checks(&put, list) {
        return refused(refusal, Some(named), held_bytes, unread);
    }
    // 6.
    let answer = |outcome, reason: &str, stored: &[u8]| PutAnswer {
        outcome,
        reason: reason.to_owned(),
        slot: Some(named.clone()),
        stored: Some(stored.to_vec()),
        slot_unreadable: unread,
    };
    if let Some((copy, bytes)) = &held {
        if put.order() < copy.order() {
            return answer(Outcome::CustodySuperseded, "below the slot's copy", bytes);
        }
        if put.order() == copy.order() {
            return if same_bytes(&put, copy) {
                answer(Outcome::Unchanged, "the slot's copy, again", bytes)
            } else {
                answer(
                    Outcome::CustodyConflict,
                    "the slot's copy is another at the same order",
                    bytes,
                )
            };
        }
    }
    // 7.
    answer(Outcome::Stored, "stored", object)
}

/// Checks 3 to 5 at the Station's head.
fn checks(put: &CustodyObject, list: &Membership) -> CustodyResult<()> {
    check_signed(put, list).map_err(|refusal| match refusal.code {
        Code::ListBehind => Refusal::new(
            Code::HeadUnknown,
            format!(
                "signed at seq {}, beyond the Station's head {}",
                put.body().rotation.signed_at_head.seq,
                list.head().seq
            ),
        ),
        _ => refusal,
    })?;
    let device_id = &put.body().custodian.device_id;
    require_custodian(list, device_id)?;
    require_its_key(put, list, device_id)?;
    require_sealed(put)
}

/// Identical bytes, as the design compares them: the same `jcs(body)`,
/// `sig`, `enc` and `ct` (the same copy, whatever its text's white space or
/// key order).
fn same_bytes(a: &CustodyObject, b: &CustodyObject) -> bool {
    a.jcs() == b.jcs() && a.sig() == b.sig() && a.enc() == b.enc() && a.ct() == b.ct()
}

/// Whether the Station keeps the bytes `copy` it holds in `slot` at its
/// head `list`: the slot's host has an `add_host` in effect there, the
/// slot's custodian is a custodian there, and a copy that reads as the
/// slot's is of its host's newest generation. Otherwise the Station deletes
/// it: its custodian was removed or demoted, its host removed, or a newer
/// `add_host` of its host committed.
///
/// Bytes that don't read as the slot's copy (not a custody object, or
/// another slot's copy) are judged by the slot, which the Station holds
/// without reading them: deleted with the slot's custodian or host as a
/// copy is, and kept only on a live slot, where only the generation can't
/// be judged (**Atem's reading, for Astation's agreement**). The Station
/// logs them; the host's next put for that slot replaces them (R7,
/// [`PutAnswer::slot_unreadable`]). Deleting them on a live slot would
/// delete, at the next head, every copy an older core stored if a later
/// core read them more strictly.
pub fn keeps(slot: &Slot, copy: &[u8], list: &Membership) -> bool {
    let Some(host) = list.host(&slot.host_id) else {
        return false;
    };
    if standing(list, &slot.device_id) != Standing::Custodian {
        return false;
    }
    match CustodyObject::parse(copy) {
        Ok(copy) if Slot::of(&copy) == *slot => {
            copy.body().rotation.host_trust_gen == host.host_trust_gen
        }
        _ => true,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::custody::custodians::Custodian;
    use crate::custody::object::{Rotation, seal_copy};
    use crate::encoding::{Hash32, b64u, b64u_decode};
    use crate::keys::enc_kid;
    use crate::membership::{Action, Head, Member, MemberKind, Role, draft_on, sign_entry};
    use crate::provider::{KeyId, KeyProvider};
    use crate::software::SoftwareKeys;
    use serde_json::Value;

    /// A copy for dev-mac of host-a's epoch 2, signed by a host key of 32 ×
    /// 07 and sealed to an `enc_key` of 32 × 09 (the relay frames' tests
    /// carry it too): one per process (its seal's ephemeral is fresh).
    pub(crate) fn copy() -> CustodyObject {
        static COPY: std::sync::OnceLock<CustodyObject> = std::sync::OnceLock::new();
        COPY.get_or_init(sealed).clone()
    }

    fn sealed() -> CustodyObject {
        let mut keys = SoftwareKeys::new();
        keys.insert_ed25519(KeyId::new("host"), &[7; 32]);
        keys.insert_x25519(KeyId::new("enc"), &[9; 32]);
        let enc_key = keys.public_key(&KeyId::new("enc")).unwrap();
        let custodian = Custodian {
            device_id: "dev-mac".into(),
            auth_key: keys.public_key(&KeyId::new("host")).unwrap(),
            enc_kid: enc_kid(&enc_key).unwrap(),
            enc_key,
        };
        let rotation = Rotation {
            account_id: "acct-test-1".into(),
            genesis_hash: Hash32([0x11; 32]),
            host_id: "host-a".into(),
            host_trust_gen: 1,
            unlock_auth_pub: [0x33; 32],
            epoch: 2,
            storage_kid: "5c6d7e8f".into(),
            prev_storage_kid: None,
            created_at: 1_793_264_100_000,
            signed_at_head: Head {
                seq: 7,
                hash: Hash32([0x22; 32]),
            },
        };
        seal_copy(
            &keys,
            &KeyId::new("host"),
            &rotation,
            &custodian,
            &[0xee; 32],
        )
        .unwrap()
    }

    /// A list of one P-256 manager, dev-mac, whose `enc_key` is `copy`'s
    /// custodian's (no host on it: the relay frames' tests judge a put for
    /// another host on it).
    pub(crate) fn list() -> Membership {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(KeyId::new("mac"), &[5; 32]).unwrap();
        keys.insert_x25519(KeyId::new("enc"), &[9; 32]);
        keys.insert_ed25519(KeyId::new("recovery"), &[6; 32]);
        let member = Member {
            device_id: "dev-mac".into(),
            auth_key: keys.public_key(&KeyId::new("mac")).unwrap(),
            kind: MemberKind::Native {
                enc_key: keys.public_key(&KeyId::new("enc")).unwrap(),
                roles: [Role::Control, Role::Manage, Role::View]
                    .into_iter()
                    .collect(),
            },
        };
        let body = draft_on(
            "acct-test-1",
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            "dev-mac",
            1_793_264_000_000,
            &Action::Genesis {
                member,
                recovery_key: keys.public_key(&KeyId::new("recovery")).unwrap(),
            },
        );
        let genesis = sign_entry(&keys, &KeyId::new("mac"), body).unwrap();
        Membership::from_genesis("acct-test-1", &genesis.hash(), genesis).unwrap()
    }

    /// `copy` with its `field` (base64url) changed in its last byte.
    fn with_changed(object: &CustodyObject, field: &str) -> CustodyObject {
        let mut wire = object.to_json();
        let mut bytes = b64u_decode(wire[field].as_str().unwrap()).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        wire[field] = Value::String(b64u(&bytes));
        CustodyObject::parse(wire.to_string().as_bytes()).unwrap()
    }

    /// "Identical bytes": the same `jcs(body)`, `sig`, `enc` and `ct`, each
    /// compared (a host holding its key could sign one body twice with
    /// another nonce), never the text.
    #[test]
    fn identical_bytes_compare_every_part_but_never_the_text() {
        let object = copy();
        let pretty = serde_json::to_vec_pretty(&object.to_json()).unwrap();
        assert!(same_bytes(&object, &CustodyObject::parse(&pretty).unwrap()));
        for field in ["sig", "enc", "ct"] {
            assert!(
                !same_bytes(&object, &with_changed(&object, field)),
                "{field}"
            );
        }
        let mut wire = object.to_json();
        wire["body"]["created_at"] = Value::from(1_793_264_100_001u64);
        let other_body = CustodyObject::parse(wire.to_string().as_bytes()).unwrap();
        assert!(!same_bytes(&object, &other_body));
    }

    #[test]
    fn a_slot_is_the_objects_host_and_custodian() {
        let object = copy();
        assert_eq!(
            slot_of(&object.to_bytes()),
            Some(Slot {
                host_id: "host-a".into(),
                device_id: "dev-mac".into()
            })
        );
        assert_eq!(slot_of(b"{}"), None);
        assert_eq!(slot_of(b"\xff"), None);
    }

    /// An answer's `Debug` gives the size of the object it carries, never
    /// the object.
    #[test]
    fn an_answer_shows_no_object() {
        let answer = PutAnswer {
            outcome: Outcome::Stored,
            reason: "stored".into(),
            slot: None,
            stored: Some(b"{\"secret-looking\":1}".to_vec()),
            slot_unreadable: false,
        };
        let shown = format!("{answer:?}");
        assert!(shown.contains("Some(20)"), "{shown}");
        assert!(!shown.contains("secret-looking"), "{shown}");
    }
}
