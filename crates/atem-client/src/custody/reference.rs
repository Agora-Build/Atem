//! The Station's custody store as a pure state machine (e2e-encryption.md
//! "Unlock custody (#234)", "The Station"), as [`crate::host_mail::reference`]
//! is for the mailbox: one slot per `(host_id, custodian.device_id)` of one
//! account, the put rule ([`put_check`]) applied to it, and the deletions
//! ([`keeps`]). It is the one model the Station and Atem's fake Station
//! follow, and the tests' and vectors' Station.
//!
//! **One atomic step per slot** (Atem's reading, for Astation's
//! agreement; [`super::station`]'s module docs). [`ReferenceStore::put`] is
//! one step: the deletions at the Station's head, the slot read, judged and
//! written under `&mut self`. A store whose read and write are apart (two
//! replicas over one database) runs the same in two halves:
//! [`ReferenceStore::judge`] reads and judges, and
//! [`ReferenceStore::commit`] applies the judgment only if the slot still
//! holds exactly the bytes judged and the Station's head is the one judged
//! at (a compare-and-swap), else gives it back to be judged again. An answer is given only for a judgment that committed:
//! so the slot never ends below a copy it answered `stored`, and no answer
//! names a slot's object it no longer holds.
//!
//! **A slot that doesn't read** as a copy of its own slot counts as empty
//! (R7); a put that replaces one is recorded
//! ([`ReferenceStore::unreadable_overwrites`]), what a Station logs. The
//! deletions judge it by its slot ([`keeps`]): deleted with the slot's
//! custodian or host, kept on a live slot.
use std::collections::BTreeMap;

use super::station::{Outcome, PutAnswer, Slot, keeps, put_check, slot_of};
use crate::membership::{Head, Membership};

/// The Station's custody slots of one account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceStore {
    slots: BTreeMap<Slot, Vec<u8>>,
    unreadable_overwrites: Vec<Slot>,
}

/// A put judged against what its slot held when read: committed only while
/// the slot still holds exactly that ([`ReferenceStore::commit`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    answer: PutAnswer,
    object: Vec<u8>,
    read: Option<Vec<u8>>,
    head: Head,
}

impl Judged {
    /// The answer, if it commits. Never send it before [`ReferenceStore::commit`]
    /// gives it back.
    pub fn answer(&self) -> &PutAnswer {
        &self.answer
    }
}

impl ReferenceStore {
    /// The deletions at the Station's head `list` ([`keeps`]): every stored
    /// copy whose custodian stopped being one, whose host was removed or
    /// whose host has a newer `add_host`; bytes that don't read as their
    /// slot's copy are judged by the slot. Gives the slots deleted.
    pub fn sync(&mut self, list: &Membership) -> Vec<Slot> {
        let gone: Vec<Slot> = self
            .slots
            .iter()
            .filter(|(slot, copy)| !keeps(slot, copy, list))
            .map(|(slot, _)| slot.clone())
            .collect();
        for slot in &gone {
            self.slots.remove(slot);
        }
        gone
    }

    /// The first half of a put on a store whose read and write are apart:
    /// read the slot `object` names and judge the put ([`put_check`]) at the
    /// Station's head `list`, for the link that proved `link_host`.
    pub fn judge(&self, object: &[u8], link_host: &str, list: &Membership) -> Judged {
        let read = slot_of(object).and_then(|slot| self.slots.get(&slot).cloned());
        Judged {
            answer: put_check(object, link_host, list, read.as_deref()),
            object: object.to_vec(),
            read,
            head: list.head(),
        }
    }

    /// The second half: the compare-and-swap, at the Station's head `list`
    /// now. If that is the head the put was judged at, and the slot the put
    /// names still holds exactly the bytes judged (or is still empty), writes
    /// a `stored` put and gives the answer; otherwise gives the judgment
    /// back, to be judged again ([`ReferenceStore::judge`]) at the head now,
    /// after its deletions ([`ReferenceStore::sync`]). A put that names no
    /// slot of the link's host commits as it is.
    pub fn commit(&mut self, judged: Judged, list: &Membership) -> Result<PutAnswer, Box<Judged>> {
        if list.head() != judged.head {
            return Err(Box::new(judged));
        }
        let Some(slot) = judged.answer.slot.clone() else {
            return Ok(judged.answer);
        };
        if self.slots.get(&slot) != judged.read.as_ref() {
            return Err(Box::new(judged));
        }
        if judged.answer.outcome == Outcome::Stored {
            if judged.answer.slot_unreadable {
                self.unreadable_overwrites.push(slot.clone());
            }
            self.slots.insert(slot, judged.object);
        }
        Ok(judged.answer)
    }

    /// A whole put as one atomic step: the deletions at the Station's head
    /// `list`, then the put judged and committed.
    pub fn put(&mut self, object: &[u8], link_host: &str, list: &Membership) -> PutAnswer {
        self.sync(list);
        let judged = self.judge(object, link_host, list);
        self.commit(judged, list)
            .expect("nothing moves between a judgment and its commit under &mut self")
    }

    /// The bytes a slot holds.
    pub fn get(&self, slot: &Slot) -> Option<&[u8]> {
        self.slots.get(slot).map(Vec::as_slice)
    }

    /// Every slot with its bytes.
    pub fn slots(&self) -> impl Iterator<Item = (&Slot, &[u8])> {
        self.slots
            .iter()
            .map(|(slot, bytes)| (slot, bytes.as_slice()))
    }

    /// Puts `bytes` in `slot` as they are, as a Station restored from a
    /// backup (or an older core's store) holds them: no check.
    pub fn restore(&mut self, slot: Slot, bytes: Vec<u8>) {
        self.slots.insert(slot, bytes);
    }

    /// The slots whose bytes didn't read as a copy of them and that a put
    /// replaced, in order (R7): what a Station logs.
    pub fn unreadable_overwrites(&self) -> &[Slot] {
        &self.unreadable_overwrites
    }
}
