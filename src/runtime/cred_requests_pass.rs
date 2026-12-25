//! The requests for access to a credential in the bridge
//! (designs/credentials.md "Requests"; session-v1 R9.9 `cred_requested`,
//! R9.17). `atem cred request` records one in the runtime's store
//! (`cred_requests`), where it stays until a custodian answered it, its 24
//! hours passed or its session ended. Requests and denials go with the
//! pairing: once its list says the host was removed, and once none is pinned.
//! Each pass, on a host with a pinned list, once the sessions are adopted:
//!
//! - what ended goes, its hint resolved (`ended`) when this runtime sent it,
//!   and so does a denial whose session ended;
//! - a request whose hints aren't tracked yet is handed to the r9 host, the
//!   oldest first, while the link can carry them; who had its hint is kept
//!   with it, so nobody gets a second one after a restart;
//! - the custodians' `cred_requests` and `cred_answer` are answered. The
//!   first answer ends the request: the store drops it and takes, in one
//!   transaction, Atem's line for the asking session, queued as a task's
//!   answer is, and a denial. After an approval the credential is read again.
//!
//! What a request names and why is in the store, in its sealed hint and in a
//! custodian's channel, and nowhere else: the log has a request's id.
use super::*;
use crate::runtime::cred_requests::{self as kept, Open};
use crate::runtime::session_project::Caller;
use crate::session_protocol::r9::push::HostKind;
use anyhow::{anyhow, bail};
use atem_client::credentials::CredRequest;
use atem_client::credentials::request::REQUEST_LIFETIME_MS;
use atem_client::push::CredRequestReason;
use atem_client::session::creds::{
    CredAnswer, CredAnswerOutcome, CredAnswerResult, CredRequestsResult, CredsRequest, MAX_REQUESTS,
};
use atem_client::session::r9::{SessionError, code};

/// Atem's line for the asking session.
pub(super) fn line(reference: &str, answer: CredAnswer) -> String {
    let given = match answer {
        CredAnswer::Session => "this session",
        CredAnswer::Repo => "this repo",
        CredAnswer::Project => "this project",
        CredAnswer::Host => "this host",
        CredAnswer::Global => "every host",
        CredAnswer::Denied => return format!("{reference}: denied"),
    };
    format!("{reference}: approved for {given}")
}

impl HostBridge {
    /// `atem cred request`, from session `from` or a terminal: the id of the
    /// open request for `reference`, this one or the one the same asker has
    /// open; none when the owner denied that session one.
    pub fn cred_request(
        &mut self,
        from: Option<&SessionId>,
        reference: String,
        why: String,
    ) -> anyhow::Result<Option<String>> {
        self.work_config();
        let ready = self.custody_list() && self.work_store_ready(&self.work_host());
        let Some(store) = self.cred_requests_store().filter(|_| ready) else {
            bail!("this host can't keep an access request now (see `atem status`)");
        };
        let place = match from {
            Some(sid) => self
                .credential_place(sid.as_str())
                .map_err(|e| anyhow!(e))?,
            None => Place::default(),
        };
        let same = |other: &str| other.eq_ignore_ascii_case(&reference);
        if let Some(sid) = from
            && kept::denied(&store.db, sid.as_str())?
                .iter()
                .any(|d| same(d))
        {
            return Ok(None);
        }
        let asked = kept::open(&store.db)?
            .into_iter()
            .find(|open| open.request.session_id == place.session && same(&open.request.reference));
        if let Some(asked) = asked {
            return Ok(Some(asked.request.request_id));
        }
        let created_at = host_now().wall_ms;
        let request = CredRequest::new(CredRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            reference,
            why,
            session_id: place.session,
            project_id: place.project,
            repo: place.repo,
            created_at,
            expires_at: created_at + REQUEST_LIFETIME_MS,
        })
        .map_err(|refusal| anyhow!(refusal.reason))?;
        kept::add(&store.db, &request)?;
        let whose = request.session_id.as_deref().unwrap_or("a terminal");
        eprintln!(
            "atem runtime: cred request {}: open, from {whose}",
            request.request_id
        );
        Ok(Some(request.request_id))
    }

    /// What a command in session `sid` is told of it: where its credentials
    /// are looked up from, and what the owner denied it. While that can't be
    /// read, or the store isn't open, where isn't told either: nothing is
    /// looked up then.
    pub fn caller_in(&mut self, sid: &str) -> Caller {
        // Asked before the first pass, the store opens now.
        self.work_config();
        let store = self.work.store.as_ref();
        match store.map(|store| kept::denied(&store.db, sid)) {
            Some(Ok(denied)) => Caller {
                denied,
                ..Caller::in_session(sid, self.credential_place(sid))
            },
            _ => {
                let why = "what the owner denied it can't be read".to_string();
                Caller::in_session(sid, Err(why))
            }
        }
    }

    /// The pass (the module docs): `calls` are the custodians' requests, by
    /// attachment, and what each is answered comes back.
    pub(super) fn cred_requests_pass(
        &mut self,
        calls: Vec<(String, CredsRequest)>,
        cx: &mut Cx,
    ) -> Vec<(String, Vec<u8>)> {
        let mut replies = Vec::new();
        let mut done = self.cred_requests_kept(cx);
        for (attachment, call) in calls {
            let busy = SessionError {
                re: Some(call.id().to_owned()),
                detail: Some("this host can't use its access requests now".into()),
                ..SessionError::new(code::BUSY)
            };
            let answer = done.and_then(|()| self.cred_request_call(call, cx));
            let bytes = match &answer {
                Ok(Some(answer)) => answer.to_string().into_bytes(),
                _ => busy.to_bytes(),
            };
            replies.push((attachment, bytes));
            done = answer.map(|_| ());
        }
        if let Err(error) = done {
            eprintln!("atem runtime: cred requests: {error:#}");
            self.work_fail();
        }
        replies
    }

    /// The store, while it is of the pairing whose list is open: an earlier
    /// pairing's requests aren't for this one's custodians. `work_pass`, just
    /// before, made it the one of the identity the host runs under.
    fn cred_requests_store(&self) -> Option<&Store> {
        let of_this_pairing = !self.work.error && self.runs_under_pin();
        self.work.store.as_ref().filter(|_| of_this_pairing)
    }

    /// The host is in no pairing: its requests and denials go.
    pub(super) fn cred_requests_forgotten(&mut self) {
        let store = self.work.store.as_ref().filter(|_| !self.work.error);
        if let Some(Err(error)) = store.map(|store| kept::forget_all(&store.db)) {
            eprintln!("atem runtime: cred requests: {error:#}");
            self.work_fail();
        }
    }

    /// The open requests' ends and hints.
    fn cred_requests_kept(&mut self, cx: &Cx) -> anyhow::Result<()> {
        let tracked: BTreeMap<String, Vec<String>> = self
            .r9
            .episodes_delivered::<CredRequest>()
            .into_iter()
            .collect();
        let Some(store) = self.cred_requests_store() else {
            return Ok(());
        };
        let runs = |sid: &str| lock_pass::runs(cx.sessions, sid);
        kept::forget_denied(&store.db, runs)?;
        let now = host_now().wall_ms;
        let mut room = CredRequest::MAX.saturating_sub(tracked.len());
        let (mut opens, mut ended) = (Vec::new(), Vec::new());
        for Open { request, hinted } in kept::open(&store.db)? {
            let id = &request.request_id;
            let over = now >= request.expires_at
                || request.session_id.as_deref().is_some_and(|sid| !runs(sid));
            if over {
                kept::remove(&store.db, id)?;
                ended.push(id.clone());
            }
            match tracked.get(id) {
                Some(delivered) if !over && *delivered != hinted => {
                    kept::set_hinted(&store.db, id, delivered)?;
                }
                Some(_) => {}
                None if room > 0 && !over => {
                    room -= 1;
                    opens.push((request, hinted));
                }
                None => {}
            }
        }
        let carried = self.r9_link.is_some() && self.r9.relay_up();
        if !opens.is_empty()
            && carried
            && self
                .r9_call(|r9, parts| r9.hints_suppressed(parts))
                .is_none()
        {
            for (request, hinted) in opens {
                let (id, created_at) = (request.request_id.clone(), request.created_at);
                // Why it got none is logged there.
                let _ = self.r9_call(|r9, parts| {
                    r9.episode_opened(&id, created_at, request, &hinted, parts)
                });
            }
        }
        for id in &ended {
            eprintln!("atem runtime: cred request {id}: ended with no answer");
        }
        self.cred_requests_closed(&ended, CredRequestReason::Ended);
        Ok(())
    }

    fn cred_requests_closed(&mut self, ids: &[String], reason: CredRequestReason) {
        if !ids.is_empty() {
            self.r9_call(|r9, parts| r9.episodes_closed::<CredRequest, _>(ids, reason, parts));
        }
    }

    /// One custodian's request; none when the store can't be used now.
    fn cred_request_call(
        &mut self,
        call: CredsRequest,
        cx: &Cx,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        let Some(store) = self.cred_requests_store() else {
            return Ok(None);
        };
        match call {
            CredsRequest::Requests { id } => {
                let open = kept::open(&store.db)?.into_iter().take(MAX_REQUESTS);
                let requests = open.map(|open| open.request).collect();
                CredRequestsResult::new(&id, requests).map(|result| Some(result.to_json()))
            }
            CredsRequest::Answer {
                id,
                request_id,
                answer,
            } => {
                let outcome = match self.cred_answered(&request_id, answer, cx)? {
                    Some(outcome) => outcome,
                    None => return Ok(None),
                };
                CredAnswerResult::new(&id, &request_id, outcome)
                    .map(|result| Some(result.to_json()))
            }
            _ => return Ok(None),
        }
        .map_err(|refusal| anyhow!("{refusal}"))
    }

    /// A custodian's answer to `request_id`: recorded, or `ended` when it is
    /// open no more; none when the asking session's line can't be queued now
    /// (nothing is recorded then, and the custodian sends it again).
    fn cred_answered(
        &mut self,
        request_id: &str,
        answer: CredAnswer,
        cx: &Cx,
    ) -> anyhow::Result<Option<CredAnswerOutcome>> {
        let store = self.work.store.as_ref().expect("the caller's");
        let Some(request) = kept::open(&store.db)?
            .into_iter()
            .map(|open| open.request)
            .find(|request| request.request_id == request_id)
        else {
            return Ok(Some(CredAnswerOutcome::Ended));
        };
        let denied = answer == CredAnswer::Denied;
        let session = request
            .session_id
            .as_deref()
            .and_then(SessionId::parse)
            .and_then(|sid| cx.sessions.get(&sid));
        let tx = store.db.unchecked_transaction()?;
        kept::remove(&tx, request_id)?;
        if let Some(session) = session {
            if denied {
                kept::deny(&tx, session.id.as_str(), &request.reference)?;
            }
            let line = line(&request.reference, answer);
            if !self.collab_line(session, request_id, &line)? {
                return Ok(None);
            }
        }
        tx.commit()?;
        eprintln!(
            "atem runtime: cred request {request_id}: answered ({})",
            answer.as_str()
        );
        let reason = if denied {
            CredRequestReason::Denied
        } else {
            CredRequestReason::Approved
        };
        self.cred_requests_closed(&[request_id.to_owned()], reason);
        if !denied {
            let station = self.locks.station.clone();
            std::thread::spawn(move || {
                if let Err(code) = station.read_again(&request) {
                    let id = &request.request_id;
                    eprintln!("atem runtime: cred request {id}: the credential's read: {code}");
                }
            });
        }
        Ok(Some(CredAnswerOutcome::Recorded))
    }
}
