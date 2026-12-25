//! What `atem token`, `atem serv` and `convo.toml` use credentials for
//! (designs/credentials.md "Connections on the host"): the Agora project a
//! token is signed for ([`Project`]), and what a settings file's
//! `credential:` references stand for ([`Values`]).
//!
//! A connection's certificate stays in the cred agent, which signs each
//! token ([`Project::token`]): a server asks for every token it hands out,
//! so a locked host hands out none, and a new certificate is used at once.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use zeroize::Zeroizing;

use super::cmd::{AskUnlock, Lookups};
use super::place::Told;
use super::read::{Failure, Found, Take};
use crate::memory::cred_keys::OpenedContent;
use crate::token::TokenSpec;

/// What a settings file writes before a credential's name, reference or
/// service.
const REFERENCE: &str = "credential:";

/// The project of a command nothing else names one for: the default Agora
/// connection.
pub const DEFAULT: &str = "credential:Agora";

/// The credential `text` names, when it is a `credential:` reference.
pub fn reference(text: &str) -> Option<&str> {
    text.strip_prefix(REFERENCE)
}

/// How a settings file names the credential `reference`.
pub fn reference_to(reference: &str) -> String {
    format!("{REFERENCE}{reference}")
}

/// An Agora project to sign tokens for.
#[derive(Clone)]
pub struct Project {
    app_id: String,
    signer: Signer,
}

#[derive(Clone)]
enum Signer {
    /// The certificate given with the App ID.
    Certificate(Zeroizing<String>),
    /// An Agora connection, by its reference.
    Connection(String, Arc<Lookups>),
}

/// A token, and the App ID it is for.
pub struct Signed {
    pub token: String,
    pub app_id: String,
}

impl Project {
    /// The project of a command: `AGORA_APP_ID` with
    /// `AGORA_APP_CERTIFICATE`, used as they are; `AGORA_APP_ID` alone, the
    /// connection with that App ID; else what `named` names
    /// ([`Project::of_setting`]). Said in one line on stderr.
    pub async fn resolve(lookups: &Arc<Lookups>, named: &str) -> Result<Self, Failure> {
        Self::chosen(lookups, named, |_| true).await
    }

    /// The project with App ID `app_id`, a running agent's: the environment
    /// counts only when it names that one.
    pub async fn of_agent(lookups: &Arc<Lookups>, app_id: &str) -> Result<Self, Failure> {
        Self::chosen(lookups, app_id, |given| given == app_id).await
    }

    /// `named`'s project, unless the environment names one that `counts`.
    async fn chosen(
        lookups: &Arc<Lookups>,
        named: &str,
        counts: impl Fn(&str) -> bool,
    ) -> Result<Self, Failure> {
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        let app_id = var("AGORA_APP_ID").filter(|app_id| counts(app_id));
        let (project, source) = match (app_id, var("AGORA_APP_CERTIFICATE")) {
            (Some(app_id), Some(certificate)) => {
                let source = "AGORA_APP_ID and AGORA_APP_CERTIFICATE".to_string();
                (Self::given(&app_id, &certificate), source)
            }
            (app_id, _) => {
                let named = app_id.as_deref().unwrap_or(named);
                let mut project = Self::connected(lookups, named, AskUnlock::Terminal).await;
                if let Err(failure) = &mut project
                    && matches!(failure.exit, 2 | 3 | 5)
                {
                    failure.detail += "; or set AGORA_APP_ID and AGORA_APP_CERTIFICATE";
                }
                let project = project?;
                let source = project.connection().unwrap_or_default().to_string();
                (project, source)
            }
        };
        eprintln!("Agora project: {source} (App ID {})", project.app_id);
        Ok(project)
    }

    /// The project a settings file names by `app_id`, an App ID or a
    /// reference, and `certificate`, the App ID's own or a reference to it.
    /// With no certificate it is a connection's.
    pub async fn of_setting(
        lookups: &Arc<Lookups>,
        app_id: &str,
        certificate: Option<&str>,
    ) -> Result<Self, Failure> {
        let Some(certificate) = certificate else {
            return Self::connected(lookups, app_id, AskUnlock::Never).await;
        };
        let values = Values::read(lookups, [app_id, certificate]).await?;
        Ok(Self::given(values.of(app_id), values.of(certificate)))
    }

    /// The project of an App ID and its certificate.
    pub fn given(app_id: &str, certificate: &str) -> Self {
        Self {
            app_id: app_id.to_string(),
            signer: Signer::Certificate(certificate.to_string().into()),
        }
    }

    /// The connection `named` names: the reference's, or the one with that
    /// App ID among those the caller can use.
    async fn connected(
        lookups: &Arc<Lookups>,
        named: &str,
        ask: AskUnlock,
    ) -> Result<Self, Failure> {
        let asked = named.to_string();
        let found = lookups
            .read(
                &Told::default(),
                ask,
                move |reader, order, defaults| match reference(&asked) {
                    Some(word) => reader.find(order, word, defaults, &Take::Content),
                    None => reader.of_app_id(order, &asked),
                },
            )
            .await?;
        let reference = found.reference.as_str();
        let app_id = found.app_id().ok_or_else(|| {
            Failure::new(1, "usage", format!("{reference} isn't an Agora connection"))
        })?;
        Ok(Self {
            app_id: app_id.to_string(),
            signer: Signer::Connection(reference.to_string(), lookups.clone()),
        })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Its connection's reference, when it is one's.
    pub fn connection(&self) -> Option<&str> {
        match &self.signer {
            Signer::Certificate(_) => None,
            Signer::Connection(reference, _) => Some(reference),
        }
    }

    /// The token `spec`: signed here with the certificate given, or in the
    /// cred agent with the connection's.
    pub async fn token(&self, spec: TokenSpec) -> Result<Signed, Failure> {
        let (word, lookups) = match &self.signer {
            Signer::Certificate(certificate) => {
                let token = spec
                    .build(&self.app_id, certificate)
                    .map_err(|e| Failure::new(1, "token", format!("{e:#}")))?;
                let app_id = self.app_id.clone();
                return Ok(Signed { token, app_id });
            }
            Signer::Connection(reference, lookups) => (reference.clone(), lookups),
        };
        let found = lookups
            .read(
                &Told::default(),
                AskUnlock::Never,
                move |reader, order, defaults| {
                    reader.find(order, &word, defaults, &Take::Token(spec))
                },
            )
            .await?;
        match found.content {
            OpenedContent::Token { token, app_id } => Ok(Signed { token, app_id }),
            _ => Err(another_answer()),
        }
    }
}

fn another_answer() -> Failure {
    Failure::unavailable("the cred agent answered with something else than was asked")
}

/// What a settings file's references stand for, read for one start request:
/// a named value's value, an Agora connection's App ID, another
/// connection's `api_key`. Kept while the agent runs, to hide them in the
/// answers about it.
#[derive(Default)]
pub struct Values(BTreeMap<String, Zeroizing<String>>);

impl Values {
    /// Reads those of `texts` that are references; the first that can't be
    /// used is the failure, which names it.
    pub async fn read<'a>(
        lookups: &Lookups,
        texts: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, Failure> {
        let words: BTreeSet<String> = texts
            .into_iter()
            .filter_map(|text| reference(text).map(str::to_owned))
            .collect();
        if words.is_empty() {
            return Ok(Self::default());
        }
        lookups
            .read(
                &Told::default(),
                AskUnlock::Never,
                move |reader, order, defaults| {
                    words
                        .into_iter()
                        .map(
                            |word| match reader.find(order, &word, defaults, &Take::Key) {
                                Ok(Found {
                                    content: OpenedContent::Value(value),
                                    ..
                                }) => Ok((reference_to(&word), value)),
                                Ok(_) => Err(another_answer()),
                                Err(mut failure) => {
                                    if !failure.detail.contains(&word) {
                                        failure.detail = format!("{word}: {}", failure.detail);
                                    }
                                    Err(failure)
                                }
                            },
                        )
                        .collect::<Result<_, _>>()
                        .map(Self)
                },
            )
            .await
    }

    /// `text`, or its value when it is one of the references read.
    pub fn of<'a>(&'a self, text: &'a str) -> &'a str {
        self.0.get(text).map_or(text, |value| value.as_str())
    }

    /// Puts the values in place of their references in `json`.
    pub fn fill(&self, json: &mut serde_json::Value) {
        change_strings(json, &|text| self.of(text).to_string());
    }

    /// An answer or an error as it is shown and logged: each value repeated
    /// in it is replaced by its reference. In a JSON answer only the strings
    /// are changed, never a member's name or a number, so it stays the JSON
    /// it was.
    pub fn hide(&self, answer: &str) -> String {
        match serde_json::from_str(answer) {
            Ok(mut json) => {
                change_strings(&mut json, &|text| self.hide_in_text(text));
                json.to_string()
            }
            Err(_) => self.hide_in_text(answer),
        }
    }

    /// `text` with every value in it, as it is or in a JSON string, replaced
    /// by its reference: the longest where one is part of another, and none
    /// looked for in a reference put there.
    fn hide_in_text(&self, text: &str) -> String {
        let mut values = Vec::new();
        for (reference, value) in self.0.iter().filter(|(_, v)| !v.is_empty()) {
            let json = Zeroizing::new(serde_json::json!(value.as_str()).to_string());
            values.push((value.clone(), reference));
            values.push((json[1..json.len() - 1].to_string().into(), reference));
        }
        values.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));
        let (mut out, mut rest) = (String::new(), text);
        while let Some(next) = rest.chars().next() {
            let here = values.iter().find(|(v, _)| rest.starts_with(v.as_str()));
            rest = match here {
                Some((value, reference)) => {
                    out.push_str(reference);
                    &rest[value.len()..]
                }
                None => {
                    out.push(next);
                    &rest[next.len_utf8()..]
                }
            };
        }
        out
    }
}

/// Every string in `json` that isn't a member's name, changed by `change`.
fn change_strings(json: &mut serde_json::Value, change: &impl Fn(&str) -> String) {
    match json {
        serde_json::Value::String(text) => *text = change(text),
        serde_json::Value::Array(all) => all.iter_mut().for_each(|v| change_strings(v, change)),
        serde_json::Value::Object(all) => all.values_mut().for_each(|v| change_strings(v, change)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// References get their values in a start request, and a text shown gets
    /// the references back, in a JSON string too.
    #[test]
    fn values_go_in_and_are_hidden() {
        let values = Values(
            [("credential:A", "sk-1"), ("credential:B", "sk-1\"x\n")]
                .map(|(r, v)| (r.to_string(), Zeroizing::new(v.to_string())))
                .into(),
        );
        let mut body = serde_json::json!({
            "key": "credential:A",
            "list": ["credential:B", "credential:C", 3],
            "text": "not credential:A",
        });
        let shown = body.clone();
        values.fill(&mut body);
        assert_eq!(
            body,
            serde_json::json!({
                "key": "sk-1",
                "list": ["sk-1\"x\n", "credential:C", 3],
                "text": "not credential:A",
            })
        );
        assert_eq!(values.hide(&body.to_string()), shown.to_string());
        assert_eq!(values.hide("bad key sk-1\"x\n"), "bad key credential:B");
    }

    /// A JSON answer that repeats a value stays the JSON it was, whatever
    /// the value is: member names and numbers are no place for one.
    #[test]
    fn a_short_value_damages_no_answer() {
        let values = Values(
            [("credential:SPEED", "1"), ("credential:LANG", "en")]
                .map(|(r, v)| (r.to_string(), Zeroizing::new(v.to_string())))
                .into(),
        );
        let answer = r#"{"agent_id":"x","code":11,"sent":["en",{"speed":"1"}]}"#;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&values.hide(answer)).unwrap(),
            serde_json::json!({
                "agent_id": "x",
                "code": 11,
                "sent": ["credential:LANG", {"speed": "credential:SPEED"}],
            })
        );
        assert_eq!(values.hide("1 end"), "credential:SPEED credential:LANGd");
    }

    /// A project given with its certificate signs here, with no lookup.
    #[tokio::test]
    async fn a_given_certificate_signs_here() {
        let app_id = "0123456789abcdef0123456789abcdef";
        let certificate = "fedcba9876543210fedcba9876543210";
        let spec = TokenSpec::Rtm {
            user: "alice".into(),
            expire_secs: 600,
            issued_at: 0,
        };
        let project = Project::given(app_id, certificate);
        let signed = project.token(spec.clone()).await.unwrap();
        assert_eq!(
            (signed.app_id.as_str(), project.connection()),
            (app_id, None)
        );
        assert!(atem_core::token::verify_token_signature(&signed.token, certificate).unwrap());
        let refused = Project::given(app_id, "short").token(spec).await;
        assert_eq!(refused.err().unwrap().exit, 1);
    }
}
