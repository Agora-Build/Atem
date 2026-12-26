//! The hints that ask the custodians for something until one answers or it
//! ends, on the host (§R9.9; the core's [`Episode`]). One form for every
//! kind; [`HostKind`] is what each has of its own.
//!
//! - [`HostPush::episode_opened`]: one hint for each custodian at the head (a
//!   native member in effect holding `manage` with a P-256 `auth_key`,
//!   `custody::custodians`), what the episode asks sealed to its `enc_key`,
//!   signed through the core's [`HostEpisode`]. Where the hints end with the
//!   episode, the first ones carry its own start, so they are signed within
//!   120 s of it: the runtime hands an episode over only while the link can
//!   carry its hints.
//! - [`HostPush::episode_custodians`]: a custodian promoted while an episode
//!   is open gets its own hint at the next pass, signed then, with the
//!   episode's `expires_at`. Each custodian is hinted once. One that no longer
//!   is a custodian is never sent its hint again
//!   ([`HostPush::sync_recipients`]).
//! - [`HostPush::episodes_closed`]: the resolved hint replaces the opens still
//!   waiting and goes until the relay acknowledges it.
//! - [`HostPush::episodes_delivered`]: those tracked, and whose open hints the
//!   relay acknowledged.
//!
//! Each kind is kept apart from the others and from the approvals, by its own
//! id: at most [`HostKind::MAX`], a published one never forgotten for room.
//! The suppression and the message bounds are the approvals' (an episode that
//! starts while push is suppressed gets no hint, and suppression drops every
//! tracked one); there is no guard on Atem's side (its window is the relay's
//! to judge).
//!
//! The kinds:
//!
//! - **`unlock_requested`** (e2e-encryption.md "Unlock requests: the
//!   carrier"; while the host lists `host.unlock`): each unlock the runtime
//!   asks, its request's hash sealed. It ends at its own expiry or at the end
//!   of its run (both of a retry's `unlock_id`s).
//! - **`key_needed`** (e2e-encryption.md "The `key_needed` push hint"; while
//!   the host lists `host.keys`): each episode of a need, the current kid and
//!   what the host needs sealed. An episode's window ends unresolved: the
//!   runtime starts the next back to back while the need lasts.
//! - **`cred_requested`** (credentials.md "Requests"; while the host lists
//!   `host.creds`): each access request open on the host, the request sealed.
//!   It is open 24 hours and each of its hints 15 minutes, so it can outlive
//!   what is tracked here: opened again after a restart or a suppression, it
//!   goes to those who never had its hint, and is resolved for all. The log
//!   has its id, never what it asks for or why.
use super::*;
use atem_client::credentials::CredRequest;
use atem_client::push::{EpisodeHint, HostEpisode, KeyPlain, UnlockPlain};
use std::collections::BTreeSet;

/// What a kind of episode has of its own on the host.
pub trait HostKind: Episode {
    /// What the log calls one.
    const WHAT: &'static str;
    /// How many are tracked at most: those open and the ended ones whose
    /// resolved hints wait for their acks.
    const MAX: usize;

    /// What the log says one asks for.
    fn said(&self) -> String {
        String::new()
    }

    /// Where `push` keeps this kind, and the outbox its hints go through.
    fn of(push: &mut HostPush) -> (&mut Episodes<Self>, &mut Outbox);
}

impl HostKind for UnlockPlain {
    const WHAT: &'static str = "unlock";
    /// A run holds two.
    const MAX: usize = 16;

    fn of(push: &mut HostPush) -> (&mut Episodes<Self>, &mut Outbox) {
        (&mut push.unlocks, &mut push.outbox)
    }
}

impl HostKind for KeyPlain {
    const WHAT: &'static str = "key need";
    const MAX: usize = 4;

    fn said(&self) -> String {
        format!(" ({} for {})", self.need.as_str(), self.kid)
    }

    fn of(push: &mut HostPush) -> (&mut Episodes<Self>, &mut Outbox) {
        (&mut push.key_needs, &mut push.outbox)
    }
}

impl HostKind for CredRequest {
    const WHAT: &'static str = "cred request";
    /// The runtime opens no more than there is room for.
    const MAX: usize = 64;

    fn of(push: &mut HostPush) -> (&mut Episodes<Self>, &mut Outbox) {
        (&mut push.cred_requests, &mut push.outbox)
    }
}

/// One episode's hints.
struct TrackedEpisode<P: Episode> {
    episode: HostEpisode<P>,
    /// Each unacknowledged hint and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its hints were handed to the link (or acknowledged): the relay may
    /// hold them, so its lifecycle is kept to the end.
    published: bool,
    /// The custodians whose open hint was acknowledged.
    delivered: BTreeSet<String>,
}

/// The tracked episodes of one kind, by their ids.
pub struct Episodes<P: Episode> {
    tracked: BTreeMap<String, TrackedEpisode<P>>,
    order: VecDeque<String>,
}

impl<P: Episode> Default for Episodes<P> {
    fn default() -> Self {
        Self {
            tracked: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<P: HostKind> Episodes<P> {
    /// Room for one more: the oldest with nothing left to send is forgotten
    /// for it, else one whose hints never went out. False when there is none.
    fn make_room(&mut self, outbox: &mut Outbox) -> bool {
        if self.tracked.len() < P::MAX {
            return true;
        }
        let pick = |want: &dyn Fn(&TrackedEpisode<P>) -> bool| {
            self.order
                .iter()
                .find(|id| self.tracked.get(*id).is_some_and(want))
                .cloned()
        };
        let Some(victim) = pick(&|t| t.unacked.is_empty()).or_else(|| pick(&|t| !t.published))
        else {
            return false;
        };
        log(&format!(
            "{} {victim}: forgotten to make room (nothing published left to finish)",
            P::WHAT
        ));
        self.forget(&victim, outbox);
        true
    }

    /// Drops one's hints and everything of them still waiting.
    fn forget(&mut self, id: &str, outbox: &mut Outbox) {
        if let Some(t) = self.tracked.remove(id) {
            // An acknowledged resolved ends every pending entry of its key.
            outbox.on_ack(&[Identity::EpisodeResolved {
                kind: P::KIND,
                key: t.episode.key,
            }]);
        }
        self.order.retain(|tracked| tracked != id);
    }
}

/// What the host's passes do to the episodes of any kind.
pub(super) trait AnyEpisodes {
    fn what(&self) -> &'static str;
    fn len(&self) -> usize;
    /// When the longest waiting hint was first queued.
    fn oldest(&self) -> Option<u64>;
    /// Everything pending goes now: published from here on.
    fn went_out(&mut self);
    /// The relay acknowledged `acks`; how many of them were tracked.
    fn ack(&mut self, acks: &[Identity], outbox: &mut Outbox) -> usize;
    /// The open hints of who isn't among `custodians` any more, which wait no
    /// longer.
    fn sync(&mut self, custodians: &BTreeSet<String>) -> Vec<Identity>;
    /// Hints 300 s past their own window wait no longer; an episode 300 s
    /// past its end, or that ended with nothing left waiting, is forgotten.
    fn prune(&mut self, outbox: &mut Outbox, now: u64);
}

impl<P: HostKind> AnyEpisodes for Episodes<P> {
    fn what(&self) -> &'static str {
        P::WHAT
    }

    fn len(&self) -> usize {
        self.tracked.len()
    }

    fn oldest(&self) -> Option<u64> {
        let waiting = self.tracked.values().flat_map(|t| t.unacked.values());
        waiting.min().copied()
    }

    fn went_out(&mut self) {
        for t in self.tracked.values_mut() {
            t.published |= !t.unacked.is_empty();
        }
    }

    fn ack(&mut self, acks: &[Identity], outbox: &mut Outbox) -> usize {
        let mut matched = 0;
        let mut resolved = Vec::new();
        for ack in acks {
            match ack {
                Identity::EpisodeOpen {
                    kind,
                    key,
                    device_id,
                } if *kind == P::KIND => {
                    if let Some(t) = self.tracked.get_mut(&key.id)
                        && t.episode.key == *key
                        && t.unacked.remove(ack).is_some()
                    {
                        matched += 1;
                        t.published = true;
                        t.delivered.insert(device_id.clone());
                    }
                }
                Identity::EpisodeResolved { kind, key } if *kind == P::KIND => {
                    if let Some(t) = self.tracked.get(&key.id)
                        && t.episode.key == *key
                    {
                        matched += usize::from(t.unacked.contains_key(ack));
                        resolved.push(key.id.clone());
                    }
                }
                _ => {}
            }
        }
        for id in resolved {
            self.forget(&id, outbox);
        }
        matched
    }

    fn sync(&mut self, custodians: &BTreeSet<String>) -> Vec<Identity> {
        let mut gone = Vec::new();
        for (id, t) in self.tracked.iter_mut() {
            for open in opens_of(&t.unacked) {
                if let Identity::EpisodeOpen { device_id, .. } = &open
                    && !custodians.contains(device_id)
                {
                    log(&format!(
                        "{} {id}: {device_id} is no longer a custodian; its hint is not sent again",
                        P::WHAT
                    ));
                    t.unacked.remove(&open);
                    gone.push(open);
                }
            }
        }
        gone
    }

    fn prune(&mut self, outbox: &mut Outbox, now: u64) {
        let waits = P::OPEN_MS.min(push::MAX_HINT_LIFETIME_MS) + RESEND_AFTER_EXPIRY_MS;
        for t in self.tracked.values_mut() {
            t.unacked
                .retain(|_, queued| now < queued.saturating_add(waits));
        }
        let over = |t: &TrackedEpisode<P>| {
            now >= t.episode.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS)
                || (t.episode.is_closed() && t.unacked.is_empty())
        };
        let ended: Vec<String> = self
            .tracked
            .iter()
            .filter(|(_, t)| over(t))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ended {
            self.forget(&id, outbox);
        }
    }
}

impl HostPush {
    /// Every kind's episodes, and the outbox their hints go through.
    pub(super) fn kinds_mut(&mut self) -> ([&mut dyn AnyEpisodes; 3], &mut Outbox) {
        (
            [
                &mut self.unlocks,
                &mut self.key_needs,
                &mut self.cred_requests,
            ],
            &mut self.outbox,
        )
    }

    pub(super) fn kinds(&self) -> [&dyn AnyEpisodes; 3] {
        [&self.unlocks, &self.key_needs, &self.cred_requests]
    }

    /// The episode `key` that asks `plain`, open since `created_at` (the
    /// runtime's, on the host clock; `now` the host clock): its open hints,
    /// queued and sent while the link is up. The custodians in `had` had
    /// theirs before it was tracked here and get no second one. Gives the
    /// custodians hinted (none when the head has no other custodian; nothing
    /// new for an episode already tracked), or why no hint goes: suppressed,
    /// its first hints more than 120 s from the `created_at` they carry (the
    /// relay would refuse them, `skew`), no room, or a hint that couldn't be
    /// signed.
    pub fn episode_opened<P: HostKind>(
        &mut self,
        key: EpisodeKey,
        created_at: u64,
        plain: P,
        had: &[String],
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Result<Vec<String>, String> {
        let id = key.id.clone();
        let no_hint = |why: String| {
            log(&format!("{} {id}: no hint ({why})", P::WHAT));
            why
        };
        if P::of(self).0.tracked.contains_key(&id) {
            return Ok(Vec::new());
        }
        let Some(signer) = self.usable(signer) else {
            return Err(no_hint(self.suppressed.unwrap_or(NO_LIST).to_string()));
        };
        let end_together = P::OPEN_MS <= push::MAX_HINT_LIFETIME_MS;
        if end_together && now.abs_diff(created_at) > push::RELAY_SKEW_MS {
            return Err(no_hint(format!(
                "its first hints would be signed more than {} s from its start",
                push::RELAY_SKEW_MS / 1000
            )));
        }
        let mut episode =
            HostEpisode::new(key, plain, created_at).map_err(|e| no_hint(e.to_string()))?;
        let link = self.link;
        let (episodes, outbox) = P::of(self);
        if !episodes.make_room(outbox) {
            return Err(no_hint(format!(
                "{} published {}s resolving",
                P::MAX,
                P::WHAT
            )));
        }
        let objects = episode
            .open_hints(&signer.key.keys, &signer.key.id, signer.log, now)
            .map_err(|e| no_hint(e.to_string()))?;
        let mut hints: Vec<EpisodeHint<P>> = verified_hints(&id, &objects, signer.log, now);
        hints.retain(|h| !recipient_of(h).is_some_and(|device| had.contains(&device)));
        let custodians = recipients_of(&hints);
        let message = if hints.is_empty() {
            let none = if had.is_empty() {
                "no custodian at the head"
            } else {
                "every custodian has had its hint"
            };
            log(&format!("{} {id}: {none}", P::WHAT));
            None
        } else {
            log(&format!(
                "{} {id}: {} sealed hint(s){}",
                P::WHAT,
                hints.len(),
                episode.plain.said()
            ));
            Some(outbox.send_episode_hints(&hints, now))
        };
        let tracked = TrackedEpisode {
            episode,
            unacked: hints.iter().map(|h| (h.identity(), now)).collect(),
            published: (link && !hints.is_empty()) || !had.is_empty(),
            delivered: had.iter().cloned().collect(),
        };
        episodes.order.push_back(id.clone());
        episodes.tracked.insert(id, tracked);
        if let Some(message) = message {
            self.queue(message);
        }
        Ok(custodians)
    }

    /// The pass: each episode still open gets a hint for every custodian at
    /// the head that has none yet (one promoted while it is open: "the host
    /// resends the hints when its custodian set changes"). Gives, per
    /// episode, the custodians hinted now.
    pub fn episode_custodians<P: HostKind>(
        &mut self,
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Vec<(String, Vec<String>)> {
        let Some(signer) = self.usable(signer) else {
            return Vec::new();
        };
        let link = self.link;
        let (episodes, outbox) = P::of(self);
        let mut hinted = Vec::new();
        let mut messages = Vec::new();
        for (id, t) in episodes.tracked.iter_mut() {
            if t.episode.is_closed() || now >= t.episode.expires_at {
                continue;
            }
            let objects =
                match t
                    .episode
                    .open_hints(&signer.key.keys, &signer.key.id, signer.log, now)
                {
                    Ok(objects) => objects,
                    Err(e) => {
                        log(&format!("{} {id}: no hint ({e})", P::WHAT));
                        continue;
                    }
                };
            let hints: Vec<EpisodeHint<P>> = verified_hints(id, &objects, signer.log, now);
            if hints.is_empty() {
                continue;
            }
            t.unacked.extend(hints.iter().map(|h| (h.identity(), now)));
            t.published |= link;
            let custodians = recipients_of(&hints);
            log(&format!(
                "{} {id}: sealed hint(s) for {}, a custodian since it opened",
                P::WHAT,
                custodians.join(", ")
            ));
            messages.push(outbox.send_episode_hints(&hints, now));
            hinted.push((id.clone(), custodians));
        }
        for message in messages {
            self.queue(message);
        }
        hinted
    }

    /// These episodes ended (`reason`): each one's resolved hint, once,
    /// replaces its opens still waiting and is sent until acknowledged. One
    /// not tracked (never hinted) has nothing to resolve.
    pub fn episodes_closed<P: HostKind>(
        &mut self,
        ids: &[String],
        reason: P::Reason,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let signer = self.usable(signer);
        let (episodes, outbox) = P::of(self);
        let mut messages = Vec::new();
        for id in ids {
            let Some(t) = episodes.tracked.get_mut(id) else {
                continue;
            };
            let Some(signer) = &signer else {
                episodes.forget(id, outbox);
                continue;
            };
            let object = match t
                .episode
                .close(&signer.key.keys, &signer.key.id, reason, now)
            {
                Ok(Some(object)) => object,
                Ok(None) => continue,
                Err(e) => {
                    log(&format!("{} {id}: no resolved hint ({e})", P::WHAT));
                    episodes.forget(id, outbox);
                    continue;
                }
            };
            let hint = match EpisodeHint::<P>::verify(&object, signer.log, now, Verifier::Client) {
                Ok(hint) => hint,
                Err(r) => {
                    // Stale (past `expires_at + 300 s`): nothing to close.
                    log(&format!(
                        "{} {id}: no resolved hint ({})",
                        P::WHAT,
                        r.code()
                    ));
                    episodes.forget(id, outbox);
                    continue;
                }
            };
            if !t.published {
                // No open of it ever went out: no prompt to close.
                episodes.forget(id, outbox);
                continue;
            }
            let opens = opens_of(&t.unacked);
            for open in &opens {
                t.unacked.remove(open);
            }
            outbox.on_ack(&opens);
            t.unacked.insert(hint.identity(), now);
            log(&format!("{} {id}: resolved ({})", P::WHAT, reason.as_str()));
            messages.push(outbox.send_episode_hints(&[hint], now));
        }
        for message in messages {
            self.queue(message);
        }
    }

    /// The episodes tracked, each with the custodians whose open hint the
    /// relay acknowledged.
    pub fn episodes_delivered<P: HostKind>(&mut self) -> Vec<(String, Vec<String>)> {
        P::of(self)
            .0
            .tracked
            .iter()
            .map(|(id, t)| (id.clone(), t.delivered.iter().cloned().collect()))
            .collect()
    }
}

/// The hints of `P`'s episode `id` as signed, each verified as a custodian's
/// app does (one that fails its own check is logged and dropped).
fn verified_hints<P: HostKind>(
    id: &str,
    objects: &[atem_client::SignedObject],
    log_of: &Membership,
    now: u64,
) -> Vec<EpisodeHint<P>> {
    objects
        .iter()
        .filter_map(
            |o| match EpisodeHint::verify(o, log_of, now, Verifier::Client) {
                Ok(h) => Some(h),
                Err(r) => {
                    log(&format!(
                        "{} {id}: a hint failed its own check ({})",
                        P::WHAT,
                        r.code()
                    ));
                    None
                }
            },
        )
        .collect()
}

/// The custodian an open hint goes to, by device id.
fn recipient_of<P: Episode>(hint: &EpisodeHint<P>) -> Option<String> {
    match hint.identity() {
        Identity::EpisodeOpen { device_id, .. } => Some(device_id),
        _ => None,
    }
}

fn recipients_of<P: Episode>(hints: &[EpisodeHint<P>]) -> Vec<String> {
    hints.iter().filter_map(recipient_of).collect()
}

/// An episode's open hints not yet acknowledged.
fn opens_of(unacked: &BTreeMap<Identity, u64>) -> Vec<Identity> {
    unacked
        .keys()
        .filter(|id| matches!(id, Identity::EpisodeOpen { .. }))
        .cloned()
        .collect()
}
