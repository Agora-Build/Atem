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
//! `history_version`), its chat opened or closed, or its process changed,
//! so a pass where nothing did reads no message. Only messages that are
//! final reach the history (a prompt accepted into the transcript, a whole
//! part of an assistant message, a card's state), so updates follow those
//! and never come per token.
use super::*;
use crate::chat::preview;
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

    /// Each registered session's `last_message` per kind of viewer, computed
    /// again where its inputs changed; each subscribed viewer whose own
    /// changed gets the session's descriptor again.
    pub(super) fn last_message_pass(&mut self, cx: &mut Cx) {
        for (sid, attachments) in self.last_message_changes(cx) {
            self.host
                .registry_resend_where(&sid, |a| attachments.contains(a));
            let effects = self.host.take_effects();
            self.exec(effects, cx);
        }
    }

    /// The sessions whose `last_message` changed for some subscribed viewer,
    /// each with those viewers; the views kept updated.
    pub(super) fn last_message_changes(&mut self, cx: &mut Cx) -> Vec<(String, HashSet<String>)> {
        let sids: Vec<String> = self
            .per
            .iter()
            .filter(|(_, p)| p.registered)
            .map(|(sid, _)| sid.clone())
            .collect();
        let mut changes = Vec::new();
        for sid in sids {
            let Some(views) = self.views_now(&sid, cx) else {
                continue;
            };
            let old = self.last_messages.insert(sid.clone(), views.clone());
            let changed: Vec<View> = [View::Cards, View::Live, View::Masked]
                .into_iter()
                .filter(|&v| old.as_ref().map_or(&None, |o| o.of(v)) != views.of(v))
                .collect();
            if changed.is_empty() {
                continue;
            }
            let attachments: HashSet<String> = self
                .host
                .registry_subscribers()
                .into_iter()
                .filter(|a| changed.contains(&self.view_of(a)))
                .collect();
            if !attachments.is_empty() {
                changes.push((sid, attachments));
            }
        }
        changes
    }

    /// `sid`'s views as its history stands, or `None` when those kept are
    /// still current. Nothing for a running session whose chat isn't open
    /// (chat-v1 serves it no history); an exited agent's stays readable.
    fn views_now(&mut self, sid: &str, cx: &mut Cx) -> Option<Views> {
        let state = self.dir.parent().map(Path::to_path_buf);
        if let Some(state) = &state {
            self.prompt_tags.load(state, sid);
        }
        let session: &BrokerSession = session_of(cx, sid)?;
        let open = session.chat_v1 || session.state != BrokerState::Running;
        let version = session.chat.history_version();
        let kept = self.last_messages.get(sid);
        if kept.is_some_and(|k| {
            k.process_gen == session.process_gen && k.version == version && k.open == open
        }) {
            return None;
        }
        let tags = &self.prompt_tags;
        let history: Vec<&crate::chat::session::ChatMessage> = session.chat.retained().collect();
        let shown = |cards: bool, masked: bool| {
            if !open {
                return None;
            }
            let mask = |text: &str| {
                if masked {
                    tags.redact_text(sid, text)
                        .unwrap_or_else(|| text.to_string())
                } else {
                    text.to_string()
                }
            };
            preview::last_message(history.iter().copied(), cards, &mask)
        };
        Some(Views {
            process_gen: session.process_gen.clone(),
            version,
            open,
            cards: shown(true, false),
            live: shown(false, false),
            masked: shown(false, true),
        })
    }

    /// The descriptors in `message` as `attachment` sees them: each one's
    /// `last_message` its kind of viewer's, for the process it names.
    pub(super) fn fill_last_messages(&self, attachment: &str, message: &mut Envelope) {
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
            d.last_message = self
                .last_messages
                .get(&d.session_id)
                .filter(|v| v.process_gen == d.process_gen)
                .and_then(|v| v.of(view).clone());
        }
    }
}
