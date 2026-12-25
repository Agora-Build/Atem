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

use super::cmd::Lookups;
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
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        let (project, source) = match (var("AGORA_APP_ID"), var("AGORA_APP_CERTIFICATE")) {
            (Some(app_id), Some(certificate)) => {
                let source = "AGORA_APP_ID and AGORA_APP_CERTIFICATE".to_string();
                (Self::given(&app_id, &certificate), source)
            }
            (app_id, _) => {
                let named = app_id.as_deref().unwrap_or(named);
                let mut project = Self::connected(lookups, named, true).await;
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
            return Self::connected(lookups, app_id, false).await;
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
    async fn connected(lookups: &Arc<Lookups>, named: &str, ask: bool) -> Result<Self, Failure> {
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
            .read(&Told::default(), false, move |reader, order, defaults| {
                reader.find(order, &word, defaults, &Take::Token(spec))
            })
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
/// connection's `api_key`. Kept no longer than the request needs them.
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
            .read(&Told::default(), false, move |reader, order, defaults| {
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
            })
            .await
    }

    /// `text`, or its value when it is one of the references read.
    pub fn of<'a>(&'a self, text: &'a str) -> &'a str {
        self.0.get(text).map_or(text, |value| value.as_str())
    }

    /// Puts the values in place of their references in `json`.
    pub fn fill(&self, json: &mut serde_json::Value) {
        match json {
            serde_json::Value::String(text) => *text = self.of(text).to_string(),
            serde_json::Value::Array(all) => all.iter_mut().for_each(|v| self.fill(v)),
            serde_json::Value::Object(all) => all.values_mut().for_each(|v| self.fill(v)),
            _ => {}
        }
    }

    /// `text` with every value in it, as it is or in a JSON string, replaced
    /// by its reference: the longest first, one may be part of another.
    pub fn hide(&self, text: &str) -> String {
        let mut values: Vec<_> = self.0.iter().filter(|(_, v)| !v.is_empty()).collect();
        values.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
        let mut out = text.to_string();
        for (reference, value) in values {
            let json = Zeroizing::new(serde_json::json!(value.as_str()).to_string());
            out = out
                .replace(value.as_str(), reference)
                .replace(json.trim_matches('"'), reference);
        }
        out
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
