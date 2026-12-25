//! A request for access to a credential (designs/credentials.md
//! "Requests"): what `atem cred request NAME --why "…"` asks the managers.
//!
//! ```json
//! {"request_id":"<uuid v4>","ref":"FISH_AUDIO_DEMO_KEY","why":"Run the audio test",
//!  "session_id":"ses-…","project_id":"<project id>","repo":"github.com/agora-build/atem",
//!  "created_at":1793264007000,"expires_at":1793350407000}
//! ```
//!
//! Strict JSON with exactly these members, the optional ones absent when
//! they don't apply. It travels sealed, as its `jcs`, in the
//! `cred_requested` push hint ([`crate::push::CredRequestHint`]), and in the
//! clear of a custodian's r9 channel in `cred_requests_result`
//! ([`crate::session::creds`]). The host it is from is the hint's `host_id`,
//! or the channel's host. Vectors:
//! `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
use serde_json::{Map, Value, json};

use super::names::{RefKind, Reference, service_ok};
use super::{CredResult, Refusal};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::host_route::service_text_ok;
use crate::membership::projects::project_id_ok;
use crate::repo::is_repo_key;
use crate::session::wire::{is_session_id, is_uuid_v4};

/// A request ends 24 hours after its `created_at` (or with its session, or
/// at its answer).
pub const REQUEST_LIFETIME_MS: u64 = 86_400_000;

const REQUIRED: [&str; 5] = ["request_id", "ref", "why", "created_at", "expires_at"];
const OPTIONAL: [&str; 3] = ["session_id", "project_id", "repo"];

/// The rule of a `why`, a request's and an unlock's `ask`'s
/// ([`crate::custody::unlock::Ask`]): 1 to 256 bytes, not blank, with no
/// control or format character ([`service_text_ok`]).
pub fn why_ok(why: &str) -> bool {
    service_text_ok(why)
}

/// What a request may name: a reference (a named value's or a
/// connection's), a service, or an App ID, whose 32 lowercase hex are a
/// name by the name rule. `atem.names` is the list itself, never a
/// credential.
fn ref_ok(text: &str) -> bool {
    match Reference::parse(text) {
        Ok(reference) => reference.kind() != RefKind::Names,
        Err(_) => service_ok(text),
    }
}

/// One access request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredRequest {
    /// A UUID v4 the host makes.
    pub request_id: String,
    /// `ref`: a reference, a service or an App ID.
    pub reference: String,
    /// Why, by [`why_ok`].
    pub why: String,
    /// The asking session; none from a terminal.
    pub session_id: Option<String>,
    /// The session's project, when it has one.
    pub project_id: Option<String>,
    /// The session's repo key, when it has one.
    pub repo: Option<String>,
    pub created_at: u64,
    /// Exactly `created_at` + 24 hours ([`REQUEST_LIFETIME_MS`]).
    pub expires_at: u64,
}

impl CredRequest {
    /// This request, checked by the reader's own rules.
    pub fn new(request: CredRequest) -> CredResult<CredRequest> {
        request.check()?;
        Ok(request)
    }

    /// The rules, in the table's order; the first broken one refuses
    /// (`malformed`).
    pub(crate) fn check(&self) -> CredResult<()> {
        let rules = [
            (
                is_uuid_v4(&self.request_id),
                "a request_id is a lowercase UUID v4",
            ),
            (
                ref_ok(&self.reference),
                "a request's ref is a reference, a service or an App ID",
            ),
            (
                why_ok(&self.why),
                "why is 1 to 256 bytes, not blank, with no control or format character",
            ),
            (
                self.session_id.as_deref().is_none_or(is_session_id),
                "a request's session_id isn't a session id",
            ),
            (
                self.project_id.as_deref().is_none_or(project_id_ok),
                "a request's project_id is a lowercase UUID v4",
            ),
            (
                self.repo.as_deref().is_none_or(is_repo_key),
                "a request's repo isn't a repo key",
            ),
            (
                self.expires_at <= MAX_SAFE_INTEGER
                    && self.created_at.checked_add(REQUEST_LIFETIME_MS) == Some(self.expires_at),
                "a request's expires_at is its created_at + 24 hours",
            ),
        ];
        match rules.into_iter().find(|(ok, _)| !ok) {
            Some((_, reason)) => Err(Refusal::malformed(reason)),
            None => Ok(()),
        }
    }

    /// The strict reader: exactly the members of the table, each by its
    /// rule. Refused `malformed`.
    pub fn from_json(value: &Value) -> CredResult<CredRequest> {
        let shape =
            || Refusal::malformed("a request has exactly the members of the table, each its type");
        let o = value.as_object().ok_or_else(shape)?;
        if o.keys()
            .any(|k| !REQUIRED.contains(&k.as_str()) && !OPTIONAL.contains(&k.as_str()))
        {
            return Err(shape());
        }
        let text = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(shape)
        };
        let optional = |k: &str| o.contains_key(k).then(|| text(k)).transpose();
        let time = |k: &str| o.get(k).and_then(Value::as_u64).ok_or_else(shape);
        CredRequest::new(CredRequest {
            request_id: text("request_id")?,
            reference: text("ref")?,
            why: text("why")?,
            session_id: optional("session_id")?,
            project_id: optional("project_id")?,
            repo: optional("repo")?,
            created_at: time("created_at")?,
            expires_at: time("expires_at")?,
        })
    }

    /// The JSON object: the members the request has.
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("request_id".into(), json!(self.request_id));
        o.insert("ref".into(), json!(self.reference));
        o.insert("why".into(), json!(self.why));
        for (k, v) in [
            ("session_id", &self.session_id),
            ("project_id", &self.project_id),
            ("repo", &self.repo),
        ] {
            if let Some(v) = v {
                o.insert(k.into(), json!(v));
            }
        }
        o.insert("created_at".into(), json!(self.created_at));
        o.insert("expires_at".into(), json!(self.expires_at));
        Value::Object(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";

    fn from_a_session() -> CredRequest {
        CredRequest {
            request_id: ID.into(),
            reference: "FISH_AUDIO_DEMO_KEY".into(),
            why: "Run the audio test".into(),
            session_id: Some("ses-abcdefgh2345".into()),
            project_id: Some("9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e".into()),
            repo: Some("github.com/agora-build/atem".into()),
            created_at: 1_793_264_007_000,
            expires_at: 1_793_350_407_000,
        }
    }

    #[test]
    fn a_request_reads_back_with_the_members_it_has() {
        let full = from_a_session();
        let json = full.to_json();
        assert_eq!(json.as_object().unwrap().len(), 8);
        assert_eq!(json["ref"], "FISH_AUDIO_DEMO_KEY");
        assert_eq!(CredRequest::from_json(&json), Ok(full.clone()));
        let from_a_terminal = CredRequest {
            session_id: None,
            project_id: None,
            repo: None,
            ..full
        };
        let json = from_a_terminal.to_json();
        assert_eq!(json.as_object().unwrap().len(), 5);
        assert_eq!(CredRequest::from_json(&json), Ok(from_a_terminal));
    }

    /// A reference of either kind, a service (which may hold a space), or
    /// an App ID; never the list of names.
    #[test]
    fn what_a_request_may_name() {
        let app_id = "0123456789abcdef0123456789abcdef";
        for ok in [
            "FISH_AUDIO_DEMO_KEY",
            "Agora:Playground",
            "Fish Audio",
            app_id,
        ] {
            assert!(ref_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "atem.names",
            "Atem.Names",
            "Agora:",
            ":x",
            " Fish",
            "a/b",
            "é",
        ] {
            assert!(!ref_ok(bad), "{bad:?}");
        }
    }

    /// Each rule refuses alone, and of two broken ones the earlier in the
    /// table decides.
    #[test]
    fn the_first_broken_rule_refuses() {
        type Break = fn(&mut CredRequest);
        let breaks: [(Break, &str); 7] = [
            (|r| r.request_id = ID.to_uppercase(), "a request_id is"),
            (|r| r.reference = "atem.names".into(), "a request's ref is"),
            (|r| r.why = " \u{a0} ".into(), "why is"),
            (
                |r| r.session_id = Some("ses-x".into()),
                "a request's session_id",
            ),
            (
                |r| r.project_id = Some("p1".into()),
                "a request's project_id",
            ),
            (|r| r.repo = Some("local:atem".into()), "a request's repo"),
            (|r| r.expires_at += 1, "a request's expires_at"),
        ];
        for (i, (break_one, reason)) in breaks.iter().enumerate() {
            let mut request = from_a_session();
            break_one(&mut request);
            let refusal = CredRequest::new(request.clone()).unwrap_err();
            assert_eq!(refusal.code(), "malformed");
            assert!(refusal.reason.starts_with(reason), "{refusal}");
            assert_eq!(CredRequest::from_json(&request.to_json()), Err(refusal));
            if let Some((next, _)) = breaks.get(i + 1) {
                next(&mut request);
                let refusal = CredRequest::new(request).unwrap_err();
                assert!(refusal.reason.starts_with(reason), "{refusal}");
            }
        }
        // The last moment a request can be made at.
        let mut late = from_a_session();
        late.created_at = MAX_SAFE_INTEGER - REQUEST_LIFETIME_MS;
        late.expires_at = MAX_SAFE_INTEGER;
        assert!(CredRequest::new(late.clone()).is_ok());
        late.created_at += 1;
        late.expires_at += 1;
        assert!(CredRequest::new(late).is_err());
    }

    #[test]
    fn exactly_the_tables_members() {
        for name in REQUIRED {
            let mut json = from_a_session().to_json();
            json.as_object_mut().unwrap().remove(name);
            assert!(CredRequest::from_json(&json).is_err(), "no {name}");
        }
        for (name, value) in [
            ("host_id", json!("host-a")),
            ("session_id", Value::Null),
            ("why", json!(1)),
            ("created_at", json!("1793264007000")),
            ("created_at", json!(-1)),
        ] {
            let mut json = from_a_session().to_json();
            json[name] = value;
            assert!(CredRequest::from_json(&json).is_err(), "{name}");
        }
        assert!(CredRequest::from_json(&json!([])).is_err());
    }

    #[test]
    fn a_why_is_short_visible_text() {
        assert!(why_ok(&"w".repeat(256)));
        for bad in ["", "  ", "a\nb", "a\u{200b}b", &"w".repeat(257)] {
            assert!(!why_ok(bad), "{bad:?}");
        }
    }
}
