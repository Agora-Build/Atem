//! Session v1 feature `session.last_message` in the bridge: each session's
//! newest message as each viewer's chat history shows it
//! (`chat::preview`), filled into the descriptors that viewer gets
//! (`sessions`, `session_changed`), and a descriptor update to the viewers
//! whose own `last_message` changed, in their sequences.
//!
//! A viewer is one of three kinds: shown approval cards (`control`, and a
//! scoped principal's `approval` op), with `control` but no cards, or
//! without `control` (cards left out, prompt tags masked). Each session's
//! three are computed again only when its retained history changed (its
//! `history_version`), its chat opened or closed, its process changed or
//! the prompt tags did (`PromptTags::generation`), so a pass where nothing
//! did reads no message. Only messages that are final reach the history (a
//! prompt accepted into the transcript, a whole part of an assistant
//! message, a card's state), so updates follow those and never come per
//! token.
//!
//! Each descriptor an attachment is sent carries its kind's value as it
//! stands then (`fill_last_messages`, which brings the views up to date
//! first), and what each attachment was sent is kept: the pass sends the
//! descriptor again only to a subscribed attachment that may see the
//! session (its r9 scope) and was sent something else. So a final message
//! read with the activity change it came with goes out in that one update.
use super::*;
use crate::chat::preview::{self, Viewer};
use crate::chat::session::ChatMessage;
use crate::session_protocol::wire::{LastMessage, Op};

/// What a viewer is shown of a session's chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    /// `control`, shown approval cards.
    Cards,
    /// `control`, without cards (a scoped principal lacking `approval`).
    Live,
    /// No `control`: no cards, prompt tags masked.
    Masked,
}

/// One session's `last_message` for each kind of viewer, and what it was
/// computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Views {
    process_gen: String,
    version: u64,
    open: bool,
    tags: u64,
    cards: Option<LastMessage>,
    live: Option<LastMessage>,
    masked: Option<LastMessage>,
}

impl Views {
    fn of(&self, view: View) -> &Option<LastMessage> {
        match view {
            View::Cards => &self.cards,
            View::Live => &self.live,
            View::Masked => &self.masked,
        }
    }

    /// The same values for every kind of viewer.
    fn same_values(&self, other: &Views) -> bool {
        (&self.cards, &self.live, &self.masked) == (&other.cards, &other.live, &other.masked)
    }
}

/// The bridge's `session.last_message` state.
#[derive(Default)]
pub(super) struct LastMessages {
    /// Each session's views.
    views: HashMap<String, Views>,
    /// What each attachment was last sent of each session: (attachment,
    /// session) → its `last_message`.
    sent: HashMap<(String, String), Option<LastMessage>>,
    /// Sessions whose values changed since the pass last compared them
    /// with what was sent.
    dirty: HashSet<String>,
}

impl LastMessages {
    /// A session that is gone.
    pub(super) fn forget_session(&mut self, sid: &str) {
        self.views.remove(sid);
        self.dirty.remove(sid);
        self.sent.retain(|(_, s), _| s != sid);
    }

    /// An attachment that is gone.
    pub(super) fn forget_attachment(&mut self, attachment: &str) {
        self.sent.retain(|(a, _), _| a != attachment);
    }
}

impl HostBridge {
    /// What `attachment` is shown of a session's chat (chat-v1's own rules:
    /// `shows_cards`, and the tags for `control` only).
    pub(super) fn view_of(&self, attachment: &str) -> View {
        if !self.host.attachment_can(attachment, Permission::Control) {
            View::Masked
        } else if self.shows_cards(attachment) {
            View::Cards
        } else {
            View::Live
        }
    }

    /// Whether `attachment` may see session `sid`: an r9 attachment by its
    /// scope (as `R9Host::deliver` filters what it is sent), an internal one
    /// always.
    fn sees_session(&self, attachment: &str, sid: &str) -> bool {
        !self.r9.owns(attachment)
            || self.r9.sees_session(
                attachment,
                sid,
                &self.projects,
                &self.host.context().atem_device_id,
            )
    }

    /// The pass: each subscribed attachment that may see a session and was
    /// sent another `last_message` than its kind's now gets the session's
    /// descriptor again (`last_message_effects`).
    pub(super) fn last_message_pass(&mut self, cx: &mut Cx) {
        let effects = self.last_message_effects(cx);
        self.exec(effects, cx);
    }

    /// The pass's effects: the views brought up to date, then for each
    /// session whose values changed, its descriptor again to the subscribed
    /// attachments that may see it and were sent something else. None when
    /// nothing changed.
    pub(super) fn last_message_effects(&mut self, cx: &mut Cx) -> Vec<Effect> {
        let sids: Vec<String> = self
            .per
            .iter()
            .filter(|(_, p)| p.registered)
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in &sids {
            self.refresh_views(sid, cx);
        }
        if self.last_messages.dirty.is_empty() {
            return Vec::new();
        }
        let mut dirty: Vec<String> = self.last_messages.dirty.drain().collect();
        dirty.sort();
        let subscribers = self.host.registry_subscribers();
        let mut effects = Vec::new();
        for sid in dirty {
            let Some(views) = self.last_messages.views.get(&sid) else {
                continue;
            };
            let to: HashSet<&String> = subscribers
                .iter()
                .filter(|a| self.sees_session(a, &sid))
                .filter(|a| {
                    let sent = self
                        .last_messages
                        .sent
                        .get(&((*a).clone(), sid.clone()))
                        .unwrap_or(&None);
                    sent != views.of(self.view_of(a))
                })
                .collect();
            if to.is_empty() {
                continue;
            }
            self.host
                .registry_resend_where(&sid, |a| to.iter().any(|t| t.as_str() == a));
            effects.extend(self.host.take_effects());
        }
        effects
    }

    /// `sid`'s views brought up to date: computed again when its history,
    /// chat, process or the prompt tags moved since; a change of any value
    /// marks it for the pass. Every session's tags are read first (an agent
    /// can echo another session's tag). Nothing for a running session whose
    /// chat isn't open (chat-v1 serves it no history); an exited agent's
    /// stays readable.
    fn refresh_views(&mut self, sid: &str, cx: &mut Cx) {
        if let Some(state) = self.dir.parent() {
            for id in cx.sessions.keys() {
                self.prompt_tags.load(state, id.as_str());
            }
        }
        let Some(session) = session_of(cx, sid).map(|s| &*s) else {
            return;
        };
        let open = session.chat_v1 || session.state != BrokerState::Running;
        let version = session.chat.history_version();
        let tags = &self.prompt_tags;
        let kept = self.last_messages.views.get(sid);
        if kept.is_some_and(|k| {
            k.process_gen == session.process_gen
                && k.version == version
                && k.open == open
                && k.tags == tags.generation()
        }) {
            return;
        }
        let history: Vec<&ChatMessage> = session.chat.retained().collect();
        let atem_line = |line: &str| tags.own_line(sid, line);
        let live = |text: &str| text.to_string();
        let masked = |text: &str| {
            tags.redact_text(sid, text)
                .unwrap_or_else(|| text.to_string())
        };
        let shown = |cards: bool, mask: &dyn Fn(&str) -> String| {
            let viewer = Viewer {
                cards,
                mask,
                atem_line: &atem_line,
            };
            open.then(|| preview::last_message(history.iter().copied(), &viewer))
                .flatten()
        };
        let views = Views {
            process_gen: session.process_gen.clone(),
            version,
            open,
            tags: tags.generation(),
            cards: shown(true, &live),
            live: shown(false, &live),
            masked: shown(false, &masked),
        };
        if kept.is_none_or(|k| !k.same_values(&views)) {
            self.last_messages.dirty.insert(sid.to_string());
        }
        self.last_messages.views.insert(sid.to_string(), views);
    }

    /// The descriptors in `message` as `attachment` sees them: each one's
    /// `last_message` its kind of viewer's as it stands now, for the process
    /// it names; what it was sent is kept for the pass.
    pub(super) fn fill_last_messages(
        &mut self,
        attachment: &str,
        message: &mut Envelope,
        cx: &mut Cx,
    ) {
        let Envelope::Session(m) = message else {
            return;
        };
        let descriptors = match &mut m.op {
            Op::Sessions { sessions, .. } => sessions.as_mut_slice(),
            Op::SessionChanged { descriptor, .. } => std::slice::from_mut(descriptor),
            _ => return,
        };
        let view = self.view_of(attachment);
        for d in descriptors {
            if self.per.get(&d.session_id).is_some_and(|p| p.registered) {
                self.refresh_views(&d.session_id, cx);
            }
            d.last_message = self
                .last_messages
                .views
                .get(&d.session_id)
                .filter(|v| v.process_gen == d.process_gen)
                .and_then(|v| v.of(view).clone());
            self.last_messages.sent.insert(
                (attachment.to_string(), d.session_id.clone()),
                d.last_message.clone(),
            );
        }
    }
}
