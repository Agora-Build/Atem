//! Unlock custody's puts on the host's Station link (e2e-encryption.md
//! "Unlock custody (#234)", "The Station"; the custody plan's row 7(c)):
//! `custody_put` for each copy the rotation driver (row 9) hands in, and
//! which `custody_put_result` answers which put. Pure: the copies are
//! handed in ([`CustodyPuts::put`]) and the answers handed out
//! ([`CustodyPuts::on_result`]); judging an answer is the shared core's
//! `custody::read_answer`, with the write log the cred agent keeps (rows 8
//! and 9).
//!
//! - **One put in flight per slot** (`(host_id, custodian.device_id)`),
//!   and at most [`MAX_LIVE_CUSTODY_PUTS`] (8, rule 8's cap on mailbox
//!   puts) live per link generation. A newer copy for a slot whose put is
//!   live waits for that put's answer (or its retirement), then goes;
//!   another slot's goes at once, within the cap.
//! - **Puts wait for the Station's `heads` on the link generation**: the
//!   Station associated the link with this host (its route proof, §R9.7b,
//!   the put's credential), as host senders' puts wait for theirs. A put on
//!   a link that proved no route gets no answer, and goes again after the
//!   proof (plan ruling O20), whose `heads` follow. **Atem's reading**: the
//!   design names the proof as the credential, not when the host may put.
//! - **Answers by `request_id`** (a fresh lowercase UUID v4 for every put,
//!   a retry's included): an answer to a live put gives the put as sent and
//!   the answer, and settles that copy (a newer one for its slot stays
//!   wanted); one of a retired put is drained, one the host never sent is
//!   unsolicited. Neither moves anything.
//! - **Retirement**: a put unanswered for 35 s (the Station calls' window,
//!   `sync::SYNC_TIMEOUT_MS`), after which its slot's next copy waits for
//!   the link's next `heads` (at most one put per slot per `heads` on a
//!   link that answers nothing); every put at a new link generation (the
//!   client starts afresh: copies go once that generation's `heads` came),
//!   at an identity change on the live link (nothing more on that socket,
//!   host-work-v1 §11.4 "An identity change") and at the Station's
//!   suspension of this host's service (the delegated host-work design
//!   III.5: on a relay or routed link nothing more on that socket; on
//!   Astation's local link, which stays, again at its next `heads`). The
//!   driver's own: a slot dropped (its custodian left) or a rotation
//!   abandoned retires their puts too, so a late answer can't raise a false
//!   alarm (row 2's review, I1).
//! - **A copy goes once** (the custody plan's fix to row 9, from row 8's
//!   review R32): the client never puts a copy again by itself. A put
//!   retired unanswered, and a copy handed in and not sent when its link
//!   generation, socket or association ends, **lapses**: its slot is handed
//!   back to the driver ([`CustodyPuts::take_lapsed`]), which takes the
//!   copy's bytes from the cred agent again (`custody_seal_for`) before it
//!   hands it in, so the agent's own reading of the list gates every put
//!   and retry (a custodian that left gets none). Only a put the link
//!   didn't take ([`CustodyPuts::unsent`]) goes again as it is: it was never
//!   sent. On a list that isn't reconciled the driver takes back the copies
//!   not sent ([`CustodyPuts::unsend`]: ruling O3).
//! - **The Station's repeated `heads`.** A slot whose put went unanswered
//!   waits for the link's next `heads`, and a retry after a
//!   `not_a_custodian` for a fresh one: both rely on the Station sending
//!   `heads` after the route proof and every 30 s, on the relay and through
//!   Astation's proxy (Astation's item 5, #234 7777373284). A Station that
//!   stops repeating them stalls these retries; check a change there
//!   against this.
use crate::runtime::delegated::station::StationLink;
use crate::runtime::delegated::sync::{RETIRED_KEPT, SYNC_TIMEOUT_MS};
use atem_client::control::{CustodyPut, CustodyPutResult, RelayError};
use atem_client::custody::{CustodyObject, Slot};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};

/// The most custody puts live per link generation: rule 8's cap on host
/// senders' mailbox puts (host-work-v1 §11.5), which the custody design
/// doesn't set for its own (**Atem's reading**; whether the Station
/// counts custody puts against rule 8's budget is a question for
/// Astation). The rest wait for an answer or a retirement.
pub const MAX_LIVE_CUSTODY_PUTS: usize = 8;

/// What an answer is to the live puts ([`CustodyPuts::on_result`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The answer to the live put of `slot`: the put as sent (its object
    /// is the copy, for `custody::PutRef`) and the Station's answer, for
    /// `custody::read_answer`.
    Put {
        slot: Slot,
        put: CustodyPut,
        result: CustodyPutResult,
    },
    /// A retired put's (answered already, unanswered for 35 s, of an
    /// earlier link generation or identity, dropped or abandoned): nothing
    /// applies.
    Drained,
    /// One the host never sent (or no longer keeps): nothing applies.
    Unsolicited,
}

/// A copy handed in and not sent yet, and whether it waits for the link's
/// next `heads` (its slot's put went unanswered for 35 s).
#[derive(Debug, Clone)]
struct Wanted {
    object: CustodyObject,
    waits: bool,
}

/// A live put (its copy, as handed in) and when it went.
#[derive(Debug, Clone)]
struct Live {
    put: CustodyPut,
    object: CustodyObject,
    sent_at: u64,
}

/// The host's custody puts on its Station link (the module docs).
#[derive(Debug, Default)]
pub struct CustodyPuts {
    /// The link generation and socket.
    link: Option<(u64, u64)>,
    /// A `heads` came on this link generation since its puts were last
    /// all retired: the Station associated the link with this host.
    associated: bool,
    /// This host's identity moved on the link's socket: nothing more put
    /// on it.
    moved: bool,
    /// The Station suspended this host's service on the link's socket, a
    /// relay or routed one: as `moved`.
    suspended: bool,
    now: u64,
    /// Copies handed in, not sent yet.
    wanted: BTreeMap<Slot, Wanted>,
    live: BTreeMap<Slot, Live>,
    /// Slots whose put went unanswered for 35 s: their next copy waits for
    /// the link's next `heads`.
    after_heads: std::collections::BTreeSet<Slot>,
    /// Slots whose copy lapsed (retired unanswered, or dropped unsent), for
    /// the driver to seal again ([`CustodyPuts::take_lapsed`]).
    lapsed: std::collections::BTreeSet<Slot>,
    retired: VecDeque<String>,
    sent: u64,
    answered: u64,
    timeouts: u64,
    drained: u64,
    unsolicited: u64,
}

/// The slot `object` names.
fn slot_of(object: &CustodyObject) -> Slot {
    let body = object.body();
    Slot {
        host_id: body.rotation.host_id.clone(),
        device_id: body.custodian.device_id.clone(),
    }
}

impl CustodyPuts {
    /// The link as the Station link has it (`None`: down): a new
    /// generation retires every live put and waits for its own `heads`; a
    /// new socket ends an identity change's or a suspension's hold.
    pub fn on_link(&mut self, link: Option<&StationLink>) {
        let now = link.map(|l| (l.link_gen, l.socket));
        if now == self.link {
            return;
        }
        self.retire_all();
        if now.map(|(_, socket)| socket) != self.link.map(|(_, socket)| socket) {
            self.moved = false;
            self.suspended = false;
        }
        self.link = now;
    }

    /// The Station's `heads` on the link: it associated the link with this
    /// host, so puts may go (copies waiting for a `heads` go again). Nothing
    /// counts with no link, or on a socket whose identity moved or the
    /// Station suspended this host's service on.
    pub fn on_heads(&mut self) {
        if self.link.is_none() || self.moved || self.suspended {
            return;
        }
        self.associated = true;
        self.after_heads.clear();
        for wanted in self.wanted.values_mut() {
            wanted.waits = false;
        }
    }

    /// Whether copies may go now: a link whose `heads` came on its
    /// generation, on a socket where this host's identity didn't move and
    /// the Station didn't suspend its service. The driver seals only then.
    pub fn ready(&self) -> bool {
        self.link.is_some() && !self.moved && !self.suspended && self.associated
    }

    /// Whether a copy for `slot` handed in now would go at once: the link
    /// [`ready`](CustodyPuts::ready), nothing held for the slot (handed in
    /// or live), and no unanswered put of the slot since the last `heads`.
    pub fn may_put(&self, slot: &Slot) -> bool {
        self.ready() && !self.holds(slot) && !self.after_heads.contains(slot)
    }

    /// Whether a copy for `slot` is held: handed in, or live.
    pub fn holds(&self, slot: &Slot) -> bool {
        self.wanted.contains_key(slot) || self.live.contains_key(slot)
    }

    /// The slots whose copy lapsed since the last call (the module docs),
    /// each once, for the driver to seal again.
    pub fn take_lapsed(&mut self) -> Vec<Slot> {
        std::mem::take(&mut self.lapsed).into_iter().collect()
    }

    /// The host's identity changed on the live link: every live put
    /// retired, nothing more put on that socket.
    pub fn on_identity_moved(&mut self) {
        self.retire_all();
        self.moved = true;
    }

    /// The Station suspended this host's service on the link: every live
    /// put retired, none until the next `heads`; `socket_ends` (a relay or
    /// routed link): nothing more put on that socket.
    pub fn on_suspended(&mut self, socket_ends: bool) {
        self.retire_all();
        if socket_ends {
            self.suspended = true;
        }
    }

    /// The pass's monotonic time (ms): a put unanswered for 35 s is
    /// retired, its copy put again at the link's next `heads`.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        let late: Vec<Slot> = self
            .live
            .iter()
            .filter(|(_, l)| now >= l.sent_at.saturating_add(SYNC_TIMEOUT_MS))
            .map(|(slot, _)| slot.clone())
            .collect();
        for slot in late {
            self.timeouts += 1;
            self.retire_slot(&slot);
            self.lapse(&slot);
            self.after_heads.insert(slot.clone());
            if let Some(wanted) = self.wanted.get_mut(&slot) {
                wanted.waits = true;
            }
        }
    }

    /// `object` is to be put in its slot (replacing a copy handed in for
    /// it and not put yet; one live there keeps its put, and this one goes
    /// after its answer; a slot whose put went unanswered since the last
    /// `heads` waits for the next one, so it gets at most one put per
    /// `heads`): its slot, no longer lapsed. A copy whose put the shared
    /// builder refuses is refused here, never queued.
    pub fn put(&mut self, object: &CustodyObject) -> Result<Slot, RelayError> {
        CustodyPut::new(
            crate::runtime::delegated::mailbox::fresh_request_id(),
            object,
        )
        .to_text()?;
        let slot = slot_of(object);
        let waits = self.after_heads.contains(&slot);
        self.lapsed.remove(&slot);
        self.wanted.insert(
            slot.clone(),
            Wanted {
                object: object.clone(),
                waits,
            },
        );
        Ok(slot)
    }

    /// The puts to send now, live from now: each copy handed in whose slot
    /// has no put live and that waits for no `heads`, once the Station
    /// associated the link (none with no link, before its `heads`, on a
    /// socket whose identity moved or that the Station suspended this
    /// host's service on), at most [`MAX_LIVE_CUSTODY_PUTS`] live, in slot
    /// order. A copy sent is no longer wanted: it goes once.
    pub fn outgoing(&mut self) -> Vec<CustodyPut> {
        if !self.ready() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (slot, wanted) in &self.wanted {
            if self.live.len() + out.len() >= MAX_LIVE_CUSTODY_PUTS {
                break;
            }
            if wanted.waits || self.live.contains_key(slot) {
                continue;
            }
            let put = CustodyPut::new(
                crate::runtime::delegated::mailbox::fresh_request_id(),
                &wanted.object,
            );
            out.push((slot.clone(), put));
        }
        for (slot, put) in &out {
            let wanted = self.wanted.remove(slot).expect("wanted above");
            self.live.insert(
                slot.clone(),
                Live {
                    put: put.clone(),
                    object: wanted.object,
                    sent_at: self.now,
                },
            );
            self.sent += 1;
        }
        out.into_iter().map(|(_, put)| put).collect()
    }

    /// The put `request_id` wasn't handed to the link: no longer live, its
    /// copy wanted again as it was (it was never sent: it goes at the next
    /// [`CustodyPuts::outgoing`], unless a newer copy was handed in
    /// meanwhile), its id never one an answer may carry.
    pub fn unsent(&mut self, request_id: &str) {
        let Some(slot) = self
            .live
            .iter()
            .find(|(_, l)| l.put.request_id == request_id)
            .map(|(slot, _)| slot.clone())
        else {
            return;
        };
        let live = self.live.remove(&slot).expect("live above");
        self.wanted.entry(slot).or_insert(Wanted {
            object: live.object,
            waits: false,
        });
    }

    /// `custody_put_result` (the module docs).
    pub fn on_result(&mut self, result: &CustodyPutResult) -> Answered {
        let slot = self
            .live
            .iter()
            .find(|(_, l)| result.answers(&l.put))
            .map(|(slot, _)| slot.clone());
        let Some(slot) = slot else {
            if self.retired.iter().any(|id| *id == result.request_id) {
                self.drained += 1;
                return Answered::Drained;
            }
            self.unsolicited += 1;
            return Answered::Unsolicited;
        };
        // The copy it put is settled; a newer one handed in for the slot
        // meanwhile goes next.
        let live = self.retire_slot(&slot).expect("live");
        self.answered += 1;
        Answered::Put {
            slot,
            put: live.put,
            result: result.clone(),
        }
    }

    /// The driver's: nothing more for `slot` (its custodian left); its
    /// live put retired, nothing of it lapses.
    pub fn drop_slot(&mut self, slot: &Slot) {
        self.wanted.remove(slot);
        self.retire_slot(slot);
        self.lapsed.remove(slot);
    }

    /// The driver's: the committed list isn't reconciled (ruling O3; row
    /// 9's review, M6): copies handed in and not sent are taken back, their
    /// slots lapsed (sealed again once it is); live puts stay.
    pub fn unsend(&mut self) {
        let unsent: Vec<Slot> = std::mem::take(&mut self.wanted).into_keys().collect();
        for slot in unsent {
            self.lapse(&slot);
        }
    }

    /// The driver's: a rotation abandoned (or ended): every copy dropped,
    /// every live put retired (a late answer drains, row 2's review I1),
    /// nothing lapses.
    pub fn abandon(&mut self) {
        self.wanted.clear();
        let slots: Vec<Slot> = self.live.keys().cloned().collect();
        for slot in slots {
            self.retire_slot(&slot);
        }
        self.lapsed.clear();
    }

    /// `slot`'s copy lapsed: the driver seals it again.
    fn lapse(&mut self, slot: &Slot) {
        self.lapsed.insert(slot.clone());
    }

    fn retire_slot(&mut self, slot: &Slot) -> Option<Live> {
        let live = self.live.remove(slot)?;
        if self.retired.len() >= RETIRED_KEPT {
            self.retired.pop_front();
        }
        self.retired.push_back(live.put.request_id.clone());
        Some(live)
    }

    /// Every live put retired and every copy not sent dropped, each slot
    /// lapsed (the driver seals it again), and the Station's association
    /// with the link ended: copies go after the next `heads`.
    fn retire_all(&mut self) {
        let slots: Vec<Slot> = self.live.keys().cloned().collect();
        for slot in slots {
            self.retire_slot(&slot);
            self.lapse(&slot);
        }
        let unsent: Vec<Slot> = std::mem::take(&mut self.wanted).into_keys().collect();
        for slot in unsent {
            self.lapse(&slot);
        }
        self.associated = false;
    }

    /// For the state dump (debug builds).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn dump(&self) -> Value {
        let name = |slot: &Slot| format!("{}/{}", slot.host_id, slot.device_id);
        json!({
            "live": self.live.keys().map(name).collect::<Vec<_>>(),
            "wanted": self.wanted.len(),
            "lapsed": self.lapsed.len(),
            "associated": self.associated,
            "sent": self.sent,
            "answered": self.answered,
            "timeouts": self.timeouts,
            "drained": self.drained,
            "unsolicited": self.unsolicited,
            "identity_moved": self.moved,
            "suspended": self.suspended,
        })
    }
}

#[cfg(test)]
#[path = "puts_tests.rs"]
mod tests;
