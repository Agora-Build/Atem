//! Session v1 feature `session.last_message` in the bridge: each session's
//! newest message with text as each viewer's chat history shows it
//! (`chat::preview`), filled into the descriptors that viewer gets
//! (`sessions`, `session_changed`), and a descriptor update to the viewers
//! whose own `last_message` changed, in their sequences.
//!
//! A viewer is one of two kinds: with `control` (prompt tags as they are)
//! or without (prompt tags masked). Approval cards never count, so whether
//! a viewer is shown them doesn't matter here. Each session's two are
//! computed again only when its retained history changed (its
//! `history_version`), its chat opened or closed, its process changed, its
//! own prompt tags did (`PromptTags::session_generation`: its own lines of
//! Atem's, its tags file's state), or, once the tags changed anywhere
//! (`PromptTags::generation`), the tags among the tag-shaped strings its
//! masking read did (`PromptTags::known`: an agent can echo any session's
//! tag, and only a tag its text holds can change what masking shows; a
//! text holding more than [`MAX_SHAPED`] of them is computed again at any
//! change). So a pass where nothing did reads no message, and a tag drawn
//! in one session computes again only the sessions whose text holds it.
//! Only messages that are final reach the history (a prompt accepted into
//! the transcript, a whole part of an assistant message, a card's state),
//! so updates follow those and never come per token; one with no text (tool
//! use only, a card) changes no value, so it sends nothing, also once it
//! pushes the newest message with text out of the history: a value whose
//! message was evicted stays until a newer message with text replaces it.
//!
//! Each descriptor an attachment is sent carries its kind's value as it
//! stands then (`fill_last_messages`, which brings the views up to date
//! first), and what each attachment was sent is kept: the pass sends the
//! descriptor again only to a subscribed attachment that may see the
//! session (its r9 scope) and was sent something else. So a final message
//! read with the activity change it came with goes out in that one update.
use super::*;
use crate::chat::preview::{History, Viewer};
use crate::runtime::prompt_tags::tag_shaped;
use crate::session_protocol::wire::{LastMessage, Op};
use std::cell::RefCell;
use std::collections::BTreeSet;

/// The most tag-shaped strings kept for a session's masked view: a text
/// holding more is computed again at any change of the tags.
const MAX_SHAPED: usize = 64;

/// What a viewer is shown of a session's chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    /// `control`: prompt tags as they are.
    Live,
    /// No `control`: prompt tags masked.
    Masked,
}

/// One session's `last_message` for each kind of viewer, and what it was
/// computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Views {
    process_gen: String,
    version: u64,
    open: bool,
    /// Its session's own prompt tags, as they stood
    /// (`PromptTags::session_generation`).
    own_tags: u64,
    /// The tags of every session (`PromptTags::generation`) these were
    /// last found current against.
    tags: u64,
    /// The tag-shaped strings the masked view's masking read (each message
    /// it tried, before and after Markdown went): only these can be tags
    /// it masks. None: more than [`MAX_SHAPED`].
    shaped: Option<BTreeSet<String>>,
    /// Those of them that were tags then (`PromptTags::known`).
    masked_tags: BTreeSet<String>,
    live: Option<LastMessage>,
    masked: Option<LastMessage>,
}

impl Views {
    fn of(&self, view: View) -> &Option<LastMessage> {
        match view {
            View::Live => &self.live,
            View::Masked => &self.masked,
        }
    }

    /// The same values for every kind of viewer.
    fn same_values(&self, other: &Views) -> bool {
        (&self.live, &self.masked) == (&other.live, &other.masked)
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
    /// How many times a session's views were computed (tests).
    #[cfg(test)]
    pub(super) computed: usize,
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

    /// How many attachments' sent values of session `sid` are kept (tests).
    #[cfg(test)]
    pub(super) fn sent_of(&self, sid: &str) -> usize {
        self.sent.keys().filter(|(_, s)| s == sid).count()
    }
}

impl HostBridge {
    /// What `attachment` is shown of a session's chat (chat-v1's own rule:
    /// the tags for `control` only).
    pub(super) fn view_of(&self, attachment: &str) -> View {
        if self.host.attachment_can(attachment, Permission::Control) {
            View::Live
        } else {
            View::Masked
        }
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
                .filter(|a| self.host.sees_session(a, &sid))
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
    /// chat, process or own prompt tags moved since, or a tag-shaped string
    /// its masking read became a tag or stopped being one (asked only once
    /// the tags moved anywhere); a change of any value marks it for the
    /// pass. Every session's tags are read first (an agent can echo another
    /// session's tag). Nothing for a running session whose chat isn't open
    /// (chat-v1 serves it no history); an exited agent's stays readable.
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
        let own_tags = tags.session_generation(sid);
        let all_tags = tags.generation();
        // Another session's tags moved: still current unless a tag-shaped
        // string its masking read became a tag or stopped being one.
        let current = kept.is_some_and(|k| {
            k.process_gen == session.process_gen
                && k.version == version
                && k.open == open
                && k.own_tags == own_tags
                && (k.tags == all_tags
                    || k.shaped
                        .as_ref()
                        .is_some_and(|shaped| tags.known(shaped) == k.masked_tags))
        });
        if current {
            if let Some(k) = self.last_messages.views.get_mut(sid) {
                k.tags = all_tags;
            }
            return;
        }
        // Atem's lines and the redactor once per message for both views
        // (neither depends on the viewer), then each view's masking.
        let atem_line = |line: &str| tags.own_line(sid, line);
        let history = History::new(session.chat.retained(), &atem_line);
        let shown = |mask: &dyn Fn(&str) -> String| {
            open.then(|| history.last_message(&Viewer { mask }))
                .flatten()
        };
        let live = |text: &str| text.to_string();
        // Every tag-shaped string the masking reads (none past
        // `MAX_SHAPED`).
        let shaped = RefCell::new(Some(BTreeSet::new()));
        let masked = |text: &str| {
            let mut seen = shaped.borrow_mut();
            if let Some(set) = seen.as_mut()
                && !tag_shaped(text, set, MAX_SHAPED)
            {
                *seen = None;
            }
            tags.redact_text(sid, text)
                .unwrap_or_else(|| text.to_string())
        };
        let (live_now, masked_now) = (shown(&live), shown(&masked));
        // A value whose message history no longer holds (evicted: history
        // keeps 500 messages, 8 MiB, so a long run of tool steps can push
        // the newest message with text out) stays until a newer message
        // with text replaces it: what a chat list shows didn't change. The
        // masked one is masked again with the tags as they stand now (its
        // message is gone, so only its preview can be).
        let evicted = |view: View| {
            kept.filter(|k| open && k.open && k.process_gen == session.process_gen)
                .and_then(|k| k.of(view).clone())
                .filter(|m| {
                    !session
                        .chat
                        .retained()
                        .any(|r| r.message_id == m.message_id())
                })
        };
        let live = live_now.or_else(|| evicted(View::Live));
        let masked = masked_now.or_else(|| {
            evicted(View::Masked).map(|m| {
                let preview = masked(m.preview());
                LastMessage::new(m.message_id(), m.role(), m.at(), preview).unwrap_or(m)
            })
        });
        let shaped = shaped.into_inner();
        let views = Views {
            process_gen: session.process_gen.clone(),
            version,
            open,
            own_tags,
            tags: all_tags,
            masked_tags: shaped.as_ref().map(|s| tags.known(s)).unwrap_or_default(),
            shaped,
            live,
            masked,
        };
        #[cfg(test)]
        {
            self.last_messages.computed += 1;
        }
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
