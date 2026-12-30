//! Session v1 feature `session.model` in the bridge (designs/agent-auth.md
//! §4, §5): a `model` submission's dispatch and answer, and the model and
//! sign-in state the session's descriptor shows.
use super::*;

impl HostBridge {
    /// A switch of `sid`'s agent to `model`: a name the session offers,
    /// while no turn runs (its chat ready, no prompt out, nothing typed and
    /// unsent at the terminal, no switch's keys still going) and no
    /// approval is open; else refused with nothing written. The worker types `/model <model>` and Enter, and its
    /// answer completes the receipt (`model_written`). `command`: a `/model`
    /// from the chat asked for it.
    pub(super) fn dispatch_model(
        &mut self,
        request_id: &str,
        sid: &str,
        model: &str,
        session: &mut BrokerSession,
        not_after: Option<u64>,
        command: bool,
    ) -> Option<DispatchReport> {
        let approval_open = !self.host.pending_approvals(sid).is_empty()
            || self.approvals.values().any(|a| a.sid == sid);
        let prompt_out = self.prompts.values().any(|s| s == sid);
        let idle = session.chat_v1
            && session.chat.status().state == ChatState::Ready
            && !session.chat.has_unsent_input(session.draft_count());
        let offered = session_model::switchable(&session.provider, &session.models);
        let busy = approval_open || prompt_out || !idle;
        if let Some(detail) = session_model::refusal(&offered, model, busy) {
            return Some(DispatchReport::Refused {
                detail: detail.into(),
            });
        }
        match session.switch_model(model, not_after, command.then_some(request_id)) {
            Ok(seq) => {
                let detail = command.then_some(DETAIL_SENT_AS_COMMAND);
                self.pending.insert(
                    (sid.to_string(), seq),
                    Pending::Model(request_id.into(), detail),
                );
                None
            }
            Err(_) => Some(DispatchReport::FailedNoEffect),
        }
    }

    /// The worker's answer to a switch: written, the descriptor shows the
    /// new model before the receipt completes; else what kept it from the
    /// agent.
    pub(super) fn model_written(
        &mut self,
        sid: &str,
        request_id: &str,
        detail: Option<&str>,
        result: WriteOutcome,
        cx: &mut Cx,
    ) {
        let refused = |detail: String| Some(DispatchReport::Refused { detail });
        let failure = match result.error.clone() {
            // Its Enter would have answered the agent's approval dialog.
            Some(detail) if result.consumed => refused(detail),
            Some(detail) if result.no_effect && detail == session_model::NOT_OFFERED => {
                refused(detail)
            }
            _ => classify(&result),
        };
        let report = match failure {
            Some(report) => report,
            None => {
                self.sync_model(sid, cx);
                DispatchReport::Completed {
                    detail: detail.map(str::to_string),
                    turn_id: None,
                    user_message_id: None,
                }
            }
        };
        let effects = self.host.dispatch_report(request_id, report);
        self.exec(effects, cx);
    }

    /// `sid`'s model and sign-in state, as its worker's record keeps them,
    /// in the session host's registry (a change is a `session_changed`).
    pub(super) fn sync_model(&mut self, sid: &str, cx: &mut Cx) {
        if !self.per.get(sid).is_some_and(|p| p.registered) {
            return;
        }
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let (model, sign_in) = (session.model.clone(), session.sign_in);
        let effects = self.host.set_model_state(sid, model, sign_in);
        self.exec(effects, cx);
    }
}
