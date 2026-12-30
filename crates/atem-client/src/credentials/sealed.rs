//! The sealed value: the JSON a row's value `c1.` text holds
//! (credentials.md "The two kinds", "The list of names").
//!
//! ```json
//! {"v":1,"kind":"value","value":"…"}
//! {"v":1,"kind":"connection","public":{…},"secret":{…}}
//! {"v":1,"kind":"names","entries":[…],"defaults":[…]}
//! {"v":1,"kind":"tools","tools":[…],"rules":[…]}
//! ```
//!
//! Strict JSON with exactly the members shown, at most 65,536 bytes in
//! all. `value` is at least 1 byte with no NUL. `public` and `secret` each
//! hold 0 to 16 members, a name 1 to 32 of `[a-z0-9_]`, a value a string of
//! 1 to 4,096 bytes; a `public.base_url` follows the base-URL rule and
//! comes with a `secret.api_key`, and an `api_key` follows the key rule
//! ([`super::base_url`]). A value's or a connection's row in a `host` scope
//! may carry one more member, `sessions`: 1 to 32 session ids, each once.
//!
//! What a row holds depends on what it is named and where it is
//! ([`Content::check`]): its `kind` is its reference's (a `:` means a
//! connection, `atem.names` the list, `atem.tools` the agent tools), only a
//! `host` scope's row carries `sessions`, the list and the agent tools are
//! rows of the `global` scope, an `Agora` connection has `public.app_id`,
//! 32 lowercase hex, and, when the Agora group has one,
//! `secret.certificate`, 32 lowercase hex, and an `MCP` connection has an
//! MCP server's members ([`super::mcp`]).
//!
//! A builder refuses what breaks a rule as `malformed`; a reader refuses a
//! row that opens to it as `mismatch` (exit 6), with the same reason. A
//! secret is in a [`Secret`]: wiped when dropped, never printed.
use zeroize::Zeroizing;

use super::base_url::{base_url_ok, key_ok};
use super::index::Scope;
use super::json::{self, Json, Sink};
use super::list::NamesList;
use super::mcp;
use super::names::{MAX_VALUE_BYTES, RefKind, Reference};
use super::tools::AgentTools;
use super::value::{self, CredText, TextBinding};
use super::{CredResult, Refusal};
use crate::session::wire::is_session_id;

/// `public` and `secret` each hold 0 to 16 members.
pub const MAX_MEMBERS: usize = 16;
/// A member's name is 1 to 32 of `[a-z0-9_]`.
pub const MAX_MEMBER_NAME_LEN: usize = 32;
/// A member's value is a string of 1 to 4,096 bytes.
pub const MAX_MEMBER_VALUE_BYTES: usize = 4096;
/// `sessions` holds 1 to 32 session ids.
pub const MAX_SESSIONS: usize = 32;

/// A secret string: wiped when dropped, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(secret: Zeroizing<String>) -> Secret {
        Secret(secret)
    }

    /// A copy of `secret`; the caller's own copy stays the caller's to wipe.
    pub fn copy_of(secret: &str) -> Secret {
        Secret(Zeroizing::new(secret.to_owned()))
    }

    /// The secret itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A named value's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedValue {
    value: Secret,
    sessions: Vec<String>,
}

impl NamedValue {
    /// The value: what an agent gets.
    pub fn value(&self) -> &Secret {
        &self.value
    }
}

/// A connection's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    public: Vec<(String, String)>,
    secret: Vec<(String, Secret)>,
    sessions: Vec<String>,
}

impl Connection {
    /// The public fields, by name.
    pub fn public(&self) -> &[(String, String)] {
        &self.public
    }

    pub fn public_field(&self, name: &str) -> Option<&str> {
        self.public
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The secret fields, by name: what only the host uses, never an agent.
    pub fn secret(&self) -> &[(String, Secret)] {
        &self.secret
    }

    pub fn secret_field(&self, name: &str) -> Option<&Secret> {
        self.secret.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
}

/// What a row's sealed value holds, by its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Value(NamedValue),
    Connection(Connection),
    Names(NamesList),
    Tools(AgentTools),
}

fn member_name_ok(name: &str) -> bool {
    (1..=MAX_MEMBER_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn member_value_ok(value: &str) -> bool {
    (1..=MAX_MEMBER_VALUE_BYTES).contains(&value.len())
}

fn hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The members of `public` or `secret` by their rules, sorted by name.
fn members_ok<V>(
    mut members: Vec<(String, V)>,
    value: impl Fn(&V) -> &str,
) -> CredResult<Vec<(String, V)>> {
    if members.len() > MAX_MEMBERS {
        return Err(Refusal::malformed(
            "public and secret each hold 0 to 16 members",
        ));
    }
    members.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if members.iter().any(|(name, _)| !member_name_ok(name))
        || members.windows(2).any(|pair| pair[0].0 == pair[1].0)
    {
        return Err(Refusal::malformed(
            "a member's name is 1 to 32 of [a-z0-9_], there once",
        ));
    }
    if members.iter().any(|(_, v)| !member_value_ok(value(v))) {
        return Err(Refusal::malformed(
            "a member's value is a string of 1 to 4,096 bytes",
        ));
    }
    Ok(members)
}

pub(super) fn sessions_ok(sessions: &[String]) -> bool {
    let mut sorted: Vec<&String> = sessions.iter().collect();
    sorted.sort_unstable();
    (1..=MAX_SESSIONS).contains(&sessions.len())
        && sessions.iter().all(|id| is_session_id(id))
        && !sorted.windows(2).any(|pair| pair[0] == pair[1])
}

impl Content {
    /// A named value's content. Refused (`malformed`): a value that is
    /// empty or holds a NUL.
    pub fn value(value: Secret) -> CredResult<Content> {
        if value.expose().is_empty() || value.expose().as_bytes().contains(&0) {
            return Err(Refusal::malformed(
                "a value is a string of at least 1 byte with no NUL",
            ));
        }
        Ok(Content::Value(NamedValue {
            value,
            sessions: Vec::new(),
        }))
    }

    /// A connection's content: its public and its secret fields, each a
    /// name and a value. Refused (`malformed`): more than 16 of either, a
    /// name or a value outside its rule, a name there twice, a `base_url`
    /// outside the base-URL rule or with no `api_key`, an `api_key` outside
    /// the key rule.
    pub fn connection(
        public: Vec<(String, String)>,
        secret: Vec<(String, Secret)>,
    ) -> CredResult<Content> {
        let connection = Connection {
            public: members_ok(public, |v| v.as_str())?,
            secret: members_ok(secret, |v| v.expose())?,
            sessions: Vec::new(),
        };
        if let Some(base_url) = connection.public_field("base_url") {
            if !base_url_ok(base_url) {
                return Err(Refusal::malformed(
                    "a connection's base_url is outside the base-URL rule",
                ));
            }
            if connection.secret_field("api_key").is_none() {
                return Err(Refusal::malformed(
                    "a connection with a base_url has an api_key",
                ));
            }
        }
        if connection
            .secret_field("api_key")
            .is_some_and(|key| !key_ok(key.expose()))
        {
            return Err(Refusal::malformed(
                "a connection's api_key is outside the key rule",
            ));
        }
        Ok(Content::Connection(connection))
    }

    /// The list of names.
    pub fn names(list: NamesList) -> Content {
        Content::Names(list)
    }

    /// The agent tools.
    pub fn tools(tools: AgentTools) -> Content {
        Content::Tools(tools)
    }

    /// This content for these sessions only (a row in a `host` scope).
    /// Refused (`malformed`): not 1 to 32 session ids, each once; the list
    /// and the agent tools.
    pub fn with_sessions(mut self, sessions: Vec<String>) -> CredResult<Content> {
        if !sessions_ok(&sessions) {
            return Err(Refusal::malformed(
                "sessions is 1 to 32 session ids, each once",
            ));
        }
        match &mut self {
            Content::Value(value) => value.sessions = sessions,
            Content::Connection(connection) => connection.sessions = sessions,
            Content::Names(_) => {
                return Err(Refusal::malformed("the names list carries no sessions"));
            }
            Content::Tools(_) => {
                return Err(Refusal::malformed("the agent tools carry no sessions"));
            }
        }
        Ok(self)
    }

    /// The `kind` member, as the kind of reference it belongs to.
    pub fn kind(&self) -> RefKind {
        match self {
            Content::Value(_) => RefKind::Value,
            Content::Connection(_) => RefKind::Connection,
            Content::Names(_) => RefKind::Names,
            Content::Tools(_) => RefKind::Tools,
        }
    }

    /// The sessions the row is for; none when it is for every session.
    pub fn sessions(&self) -> &[String] {
        match self {
            Content::Value(value) => &value.sessions,
            Content::Connection(connection) => &connection.sessions,
            Content::Names(_) | Content::Tools(_) => &[],
        }
    }

    /// This content without the sessions in `ended`; `None` when no session
    /// is left (the row is deleted).
    pub fn without_sessions(&self, ended: &[String]) -> Option<Content> {
        let left: Vec<String> = self
            .sessions()
            .iter()
            .filter(|id| !ended.contains(id))
            .cloned()
            .collect();
        if left.is_empty() {
            return None;
        }
        let mut content = self.clone();
        match &mut content {
            Content::Value(value) => value.sessions = left,
            Content::Connection(connection) => connection.sessions = left,
            Content::Names(_) | Content::Tools(_) => return None,
        }
        Some(content)
    }

    /// What the row named `reference` in `scope` may hold: this content's
    /// kind is the reference's, `sessions` only in a `host` scope, the list
    /// and the agent tools only in the `global` scope, an `Agora` or an
    /// `MCP` connection's fields. Refused `malformed` (a reader turns it
    /// into `mismatch`).
    pub fn check(&self, reference: &Reference, scope: &Scope) -> CredResult<()> {
        if self.kind() != reference.kind() {
            return Err(Refusal::malformed(
                "the sealed value's kind isn't its reference's",
            ));
        }
        if !self.sessions().is_empty() && !matches!(scope, Scope::Host(_)) {
            return Err(Refusal::malformed(
                "only a row in a host scope carries sessions",
            ));
        }
        match self {
            Content::Names(_) if *scope != Scope::Global => Err(Refusal::malformed(
                "the names list is a row of the global scope",
            )),
            Content::Tools(_) if *scope != Scope::Global => Err(Refusal::malformed(
                "the agent tools are a row of the global scope",
            )),
            Content::Connection(connection) if mcp::server_name(reference).is_some() => {
                mcp::check_members(&connection.public, &connection.secret)
                    .map_err(|refused| refused.code.refusal())
            }
            Content::Connection(connection)
                if reference
                    .service()
                    .is_some_and(|s| s.eq_ignore_ascii_case("Agora")) =>
            {
                if !connection.public_field("app_id").is_some_and(hex32) {
                    return Err(Refusal::malformed(
                        "an Agora connection's app_id is 32 lowercase hex",
                    ));
                }
                if connection
                    .secret_field("certificate")
                    .is_some_and(|c| !hex32(c.expose()))
                {
                    return Err(Refusal::malformed(
                        "an Agora connection's certificate is 32 lowercase hex",
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The one strict reader of a sealed value's JSON, by the rules that
    /// need neither its reference nor its scope. Refused `malformed`.
    pub fn parse(text: &str) -> CredResult<Content> {
        if text.len() > MAX_VALUE_BYTES {
            return Err(Refusal::malformed("a sealed value is at most 65,536 bytes"));
        }
        let json = json::parse(text)
            .ok_or_else(|| Refusal::malformed("a sealed value isn't strict JSON"))?;
        let Json::Object(members) = &json else {
            return Err(Refusal::malformed("a sealed value is a JSON object"));
        };
        let member = |name: &str| members.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        if !matches!(member("v"), Some(Json::Number(true))) {
            return Err(Refusal::malformed("a sealed value's v is 1"));
        }
        let exactly = || Refusal::malformed("a sealed value has exactly its kind's members");
        let (content, sessions) = match member("kind").and_then(Json::as_str) {
            Some("value") => {
                let ([_, _, value], [sessions]) = json
                    .members(["v", "kind", "value"], ["sessions"])
                    .ok_or_else(exactly)?;
                let value = value.as_str().ok_or_else(|| {
                    Refusal::malformed("a value is a string of at least 1 byte with no NUL")
                })?;
                (Content::value(Secret::copy_of(value))?, sessions)
            }
            Some("connection") => {
                let ([_, _, public, secret], [sessions]) = json
                    .members(["v", "kind", "public", "secret"], ["sessions"])
                    .ok_or_else(exactly)?;
                let (Json::Object(public), Json::Object(secret)) = (public, secret) else {
                    return Err(Refusal::malformed("public and secret are JSON objects"));
                };
                if public.len() > MAX_MEMBERS || secret.len() > MAX_MEMBERS {
                    return Err(Refusal::malformed(
                        "public and secret each hold 0 to 16 members",
                    ));
                }
                let value = |json: &Json| {
                    json.as_str().map(str::to_owned).ok_or_else(|| {
                        Refusal::malformed("a member's value is a string of 1 to 4,096 bytes")
                    })
                };
                let mut public_fields = Vec::with_capacity(public.len());
                for (name, json) in public {
                    public_fields.push((name.clone(), value(json)?));
                }
                let mut secret_fields = Vec::with_capacity(secret.len());
                for (name, json) in secret {
                    let secret = json.as_str().ok_or_else(|| {
                        Refusal::malformed("a member's value is a string of 1 to 4,096 bytes")
                    })?;
                    secret_fields.push((name.clone(), Secret::copy_of(secret)));
                }
                (Content::connection(public_fields, secret_fields)?, sessions)
            }
            Some("names") => {
                let ([_, _, entries, defaults], []) = json
                    .members(["v", "kind", "entries", "defaults"], [])
                    .ok_or_else(exactly)?;
                return Ok(Content::Names(NamesList::read(entries, defaults)?));
            }
            Some("tools") => {
                let ([_, _, tools, rules], []) = json
                    .members(["v", "kind", "tools", "rules"], [])
                    .ok_or_else(exactly)?;
                return Ok(Content::Tools(AgentTools::read(tools, rules)?));
            }
            _ => {
                return Err(Refusal::malformed(
                    "a sealed value's kind is value, connection, names or tools",
                ));
            }
        };
        let Some(sessions) = sessions else {
            return Ok(content);
        };
        let refused = || Refusal::malformed("sessions is 1 to 32 session ids, each once");
        let Json::Array(ids) = sessions else {
            return Err(refused());
        };
        if ids.len() > MAX_SESSIONS {
            return Err(refused());
        }
        let ids = ids
            .iter()
            .map(|id| id.as_str().map(str::to_owned).ok_or_else(refused))
            .collect::<CredResult<Vec<String>>>()?;
        content.with_sessions(ids)
    }

    fn write(&self, out: &mut dyn Sink) {
        out.raw("{\"v\":1,\"kind\":");
        out.string(self.kind().as_str());
        out.raw(",");
        match self {
            Content::Value(value) => {
                out.raw("\"value\":");
                out.string(value.value.expose());
            }
            Content::Connection(connection) => {
                out.raw("\"public\":{");
                for (i, (name, value)) in connection.public.iter().enumerate() {
                    if i > 0 {
                        out.raw(",");
                    }
                    out.string(name);
                    out.raw(":");
                    out.string(value);
                }
                out.raw("},\"secret\":{");
                for (i, (name, value)) in connection.secret.iter().enumerate() {
                    if i > 0 {
                        out.raw(",");
                    }
                    out.string(name);
                    out.raw(":");
                    out.string(value.expose());
                }
                out.raw("}");
            }
            Content::Names(list) => list.write(out),
            Content::Tools(tools) => tools.write(out),
        }
        if !self.sessions().is_empty() {
            out.raw(",\"sessions\":[");
            for (i, id) in self.sessions().iter().enumerate() {
                if i > 0 {
                    out.raw(",");
                }
                out.string(id);
            }
            out.raw("]");
        }
        out.raw("}");
    }

    /// The one builder of a sealed value's JSON: no white space, the
    /// members in the order shown, those of `public` and `secret` by name.
    /// Refused (`malformed`): more than 65,536 bytes in all.
    pub fn to_json(&self) -> CredResult<Zeroizing<String>> {
        let mut size = json::Count(0);
        self.write(&mut size);
        if size.0 > MAX_VALUE_BYTES {
            return Err(Refusal::malformed("a sealed value is at most 65,536 bytes"));
        }
        Ok(json::written(|out| self.write(out)))
    }
}

/// Seals what the row named `reference` in `scope` holds, under the scope
/// key `binding.kid` names, with a fresh random nonce. Refused
/// (`malformed`): a binding outside its rules, a content the row may not
/// hold ([`Content::check`]), more than 65,536 bytes.
pub fn seal_value(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
    scope: &Scope,
    content: &Content,
) -> CredResult<String> {
    seal_value_nonce(
        scope_key,
        binding,
        reference,
        scope,
        content,
        &value::fresh_nonce(),
    )
}

/// [`seal_value`] with a given nonce, for the known-answer vectors only
/// (feature `test-vectors`; never exported in an app's package). A nonce
/// must never be used twice under one key.
#[cfg(feature = "test-vectors")]
pub fn seal_value_with_nonce(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
    scope: &Scope,
    content: &Content,
    nonce: &[u8; 24],
) -> CredResult<String> {
    seal_value_nonce(scope_key, binding, reference, scope, content, nonce)
}

pub(super) fn seal_value_nonce(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
    scope: &Scope,
    content: &Content,
    nonce: &[u8; 24],
) -> CredResult<String> {
    content.check(reference, scope)?;
    let json = content.to_json()?;
    value::seal_text(CredText::Value, scope_key, binding, &json, nonce)
}

/// Opens the value of the row named `reference` in `scope`: the `c1.` text
/// read strictly (`malformed`), then the AEAD under the binding's
/// associated data, the JSON by [`Content::parse`] and what this row may
/// hold by [`Content::check`] (each `mismatch`: an integrity failure, exit
/// 6).
pub fn open_value(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
    scope: &Scope,
    text: &str,
) -> CredResult<Content> {
    let json = value::open_text(CredText::Value, scope_key, binding, text)?;
    let mismatch = |refused: Refusal| Refusal::mismatch(refused.reason);
    let content = Content::parse(&json).map_err(mismatch)?;
    content.check(reference, scope).map_err(mismatch)?;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Hash32;

    const SESSION: &str = "ses-abcdefghij23";
    const OTHER_SESSION: &str = "ses-zyxwvutsrq76";
    const HEX32: &str = "0123456789abcdef0123456789abcdef";

    fn r(text: &str) -> Reference {
        Reference::parse(text).unwrap()
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn secrets(pairs: &[(&str, &str)]) -> Vec<(String, Secret)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), Secret::copy_of(v)))
            .collect()
    }

    fn refused(text: &str) -> String {
        let refusal = Content::parse(text).unwrap_err();
        assert_eq!(refusal.code(), "malformed", "{text}");
        refusal.reason
    }

    #[test]
    fn a_value_is_written_and_read() {
        let content = Content::value(Secret::copy_of("sk-\"ant\"\n")).unwrap();
        let json = content.to_json().unwrap();
        assert_eq!(
            json.as_str(),
            r#"{"v":1,"kind":"value","value":"sk-\"ant\"\n"}"#
        );
        assert_eq!(Content::parse(&json).unwrap(), content);
        let Content::Value(value) = &content else {
            panic!()
        };
        assert_eq!(value.value().expose(), "sk-\"ant\"\n");
        assert_eq!(content.kind(), RefKind::Value);
        // Any member order and JSON white space read; the builder writes one.
        let spaced = " { \"value\" : \"sk-\\\"ant\\\"\\n\" , \"kind\" : \"value\" , \"v\" : 1 } ";
        assert_eq!(Content::parse(spaced).unwrap(), content);
    }

    #[test]
    fn a_connection_is_written_with_its_members_by_name() {
        let content = Content::connection(
            fields(&[
                ("base_url", "https://openrouter.ai/api/v1"),
                ("account", "a"),
            ]),
            secrets(&[("api_key", "sk-or-1")]),
        )
        .unwrap();
        let json = content.to_json().unwrap();
        assert_eq!(
            json.as_str(),
            r#"{"v":1,"kind":"connection","public":{"account":"a","base_url":"https://openrouter.ai/api/v1"},"secret":{"api_key":"sk-or-1"}}"#
        );
        assert_eq!(Content::parse(&json).unwrap(), content);
        let Content::Connection(connection) = &content else {
            panic!()
        };
        assert_eq!(connection.public_field("account"), Some("a"));
        assert_eq!(connection.public_field("none"), None);
        assert_eq!(
            connection.secret_field("api_key").unwrap().expose(),
            "sk-or-1"
        );
        assert_eq!(connection.public().len(), 2);
        assert_eq!(connection.secret().len(), 1);
        let empty = Content::connection(vec![], vec![]).unwrap();
        assert_eq!(
            empty.to_json().unwrap().as_str(),
            r#"{"v":1,"kind":"connection","public":{},"secret":{}}"#
        );
    }

    #[test]
    fn a_secret_never_prints() {
        let content = Content::connection(
            fields(&[("app_id", HEX32)]),
            secrets(&[("certificate", "fedcba9876543210fedcba9876543210")]),
        )
        .unwrap();
        let shown = format!("{content:?}");
        assert!(shown.contains(HEX32));
        assert!(!shown.contains("fedcba"), "{shown}");
        let value = Content::value(Secret::copy_of("hunter2")).unwrap();
        assert!(!format!("{value:?}").contains("hunter2"));
    }

    #[test]
    fn sessions_are_one_more_member() {
        let content = Content::value(Secret::copy_of("v"))
            .unwrap()
            .with_sessions(vec![SESSION.into(), OTHER_SESSION.into()])
            .unwrap();
        let json = content.to_json().unwrap();
        assert_eq!(
            json.as_str(),
            format!(
                r#"{{"v":1,"kind":"value","value":"v","sessions":["{SESSION}","{OTHER_SESSION}"]}}"#
            )
        );
        assert_eq!(Content::parse(&json).unwrap(), content);
        assert_eq!(content.sessions(), [SESSION, OTHER_SESSION]);
        let one = content.without_sessions(&[SESSION.into()]).unwrap();
        assert_eq!(one.sessions(), [OTHER_SESSION]);
        assert_eq!(one.without_sessions(&[OTHER_SESSION.into()]), None);
        assert_eq!(
            content.without_sessions(&["ses-aaaaaaaaaaaa".into()]),
            Some(content.clone())
        );
        let plain = Content::value(Secret::copy_of("v")).unwrap();
        assert_ne!(plain, content);
        for bad in [
            vec![],
            vec!["ses-short".to_owned()],
            vec![SESSION.to_owned(), SESSION.to_owned()],
            (0..33)
                .map(|i| {
                    format!(
                        "ses-aaaaaaaaaa{}{}",
                        (b'a' + i / 26) as char,
                        (b'a' + i % 26) as char
                    )
                })
                .collect(),
        ] {
            assert_eq!(
                plain.clone().with_sessions(bad).unwrap_err().reason,
                "sessions is 1 to 32 session ids, each once"
            );
        }
        assert_eq!(
            Content::names(NamesList::empty())
                .with_sessions(vec![SESSION.into()])
                .unwrap_err()
                .reason,
            "the names list carries no sessions"
        );
    }

    #[test]
    fn the_reader_refuses_what_isnt_exactly_a_sealed_value() {
        for (text, reason) in [
            (
                r#"{"v":1,"kind":"value","value":"x""#,
                "a sealed value isn't strict JSON",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","value":"y"}"#,
                "a sealed value isn't strict JSON",
            ),
            (r#"["v"]"#, "a sealed value is a JSON object"),
            (r#"{"kind":"value","value":"x"}"#, "a sealed value's v is 1"),
            (
                r#"{"v":2,"kind":"value","value":"x"}"#,
                "a sealed value's v is 1",
            ),
            (
                r#"{"v":1.0,"kind":"value","value":"x"}"#,
                "a sealed value's v is 1",
            ),
            (
                r#"{"v":"1","kind":"value","value":"x"}"#,
                "a sealed value's v is 1",
            ),
            (
                r#"{"v":1,"value":"x"}"#,
                "a sealed value's kind is value, connection, names or tools",
            ),
            (
                r#"{"v":1,"kind":"Value","value":"x"}"#,
                "a sealed value's kind is value, connection, names or tools",
            ),
            (
                r#"{"v":1,"kind":1,"value":"x"}"#,
                "a sealed value's kind is value, connection, names or tools",
            ),
            (
                r#"{"v":1,"kind":"value"}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","note":"y"}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"value","public":{},"secret":{}}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{}}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"names","entries":[]}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"names","entries":[],"defaults":[],"sessions":["ses-abcdefghij23"]}"#,
                "a sealed value has exactly its kind's members",
            ),
            (
                r#"{"v":1,"kind":"value","value":""}"#,
                "a value is a string of at least 1 byte with no NUL",
            ),
            (
                r#"{"v":1,"kind":"value","value":"a\u0000b"}"#,
                "a value is a string of at least 1 byte with no NUL",
            ),
            (
                r#"{"v":1,"kind":"value","value":7}"#,
                "a value is a string of at least 1 byte with no NUL",
            ),
            (
                r#"{"v":1,"kind":"connection","public":[],"secret":{}}"#,
                "public and secret are JSON objects",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"App_Id":"x"},"secret":{}}"#,
                "a member's name is 1 to 32 of [a-z0-9_], there once",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"":"x"},"secret":{}}"#,
                "a member's name is 1 to 32 of [a-z0-9_], there once",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"a":""},"secret":{}}"#,
                "a member's value is a string of 1 to 4,096 bytes",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"a":1},"secret":{}}"#,
                "a member's value is a string of 1 to 4,096 bytes",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{},"secret":{"a":null}}"#,
                "a member's value is a string of 1 to 4,096 bytes",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"base_url":"http://x.example"},"secret":{"api_key":"k"}}"#,
                "a connection's base_url is outside the base-URL rule",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{"base_url":"https://x.example"},"secret":{}}"#,
                "a connection with a base_url has an api_key",
            ),
            (
                r#"{"v":1,"kind":"connection","public":{},"secret":{"api_key":"a b"}}"#,
                "a connection's api_key is outside the key rule",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","sessions":[]}"#,
                "sessions is 1 to 32 session ids, each once",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","sessions":"ses-abcdefghij23"}"#,
                "sessions is 1 to 32 session ids, each once",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","sessions":["ses-abcdefghij23","ses-abcdefghij23"]}"#,
                "sessions is 1 to 32 session ids, each once",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","sessions":["ses-ABCDEFGHIJ23"]}"#,
                "sessions is 1 to 32 session ids, each once",
            ),
            (
                r#"{"v":1,"kind":"value","value":"x","sessions":[1]}"#,
                "sessions is 1 to 32 session ids, each once",
            ),
        ] {
            assert_eq!(refused(text), reason, "{text}");
        }
        let long = "m".repeat(MAX_MEMBER_VALUE_BYTES + 1);
        assert_eq!(
            refused(&format!(
                r#"{{"v":1,"kind":"connection","public":{{"a":"{long}"}},"secret":{{}}}}"#
            )),
            "a member's value is a string of 1 to 4,096 bytes"
        );
        let many: Vec<String> = (0..17).map(|i| format!("\"m{i}\":\"x\"")).collect();
        assert_eq!(
            refused(&format!(
                r#"{{"v":1,"kind":"connection","public":{{}},"secret":{{{}}}}}"#,
                many.join(",")
            )),
            "public and secret each hold 0 to 16 members"
        );
    }

    #[test]
    fn a_sealed_value_is_at_most_65536_bytes() {
        // {"v":1,"kind":"value","value":"…"} is 33 bytes around the value.
        let fits = Content::value(Secret::copy_of(&"x".repeat(MAX_VALUE_BYTES - 33))).unwrap();
        let json = fits.to_json().unwrap();
        assert_eq!(json.len(), MAX_VALUE_BYTES);
        assert_eq!(Content::parse(&json).unwrap(), fits);
        let over = Content::value(Secret::copy_of(&"x".repeat(MAX_VALUE_BYTES - 32))).unwrap();
        assert_eq!(
            over.to_json().unwrap_err().reason,
            "a sealed value is at most 65,536 bytes"
        );
        assert_eq!(
            refused(&format!("{} ", json.as_str())),
            "a sealed value is at most 65,536 bytes"
        );
        // An escape counts as written.
        let escaped = Content::value(Secret::copy_of(&"\n".repeat(MAX_VALUE_BYTES / 2))).unwrap();
        assert!(escaped.to_json().is_err());
    }

    #[test]
    fn what_a_row_holds_depends_on_its_reference_and_scope() {
        let host = Scope::host("dev-1").unwrap();
        let value = Content::value(Secret::copy_of("v")).unwrap();
        let connection = Content::connection(vec![], vec![]).unwrap();
        let names = Content::names(NamesList::empty());
        assert!(value.check(&r("NAME"), &Scope::Global).is_ok());
        assert!(connection.check(&r("OpenRouter:main"), &host).is_ok());
        assert!(names.check(&r("Atem.Names"), &Scope::Global).is_ok());
        let reason = |content: &Content, reference: &str, scope: &Scope| {
            let refusal = content.check(&r(reference), scope).unwrap_err();
            assert_eq!(refusal.code(), "malformed");
            refusal.reason
        };
        let kind = "the sealed value's kind isn't its reference's";
        assert_eq!(reason(&value, "OpenRouter:main", &Scope::Global), kind);
        assert_eq!(reason(&value, "atem.names", &Scope::Global), kind);
        assert_eq!(reason(&connection, "NAME", &Scope::Global), kind);
        assert_eq!(reason(&names, "NAME", &Scope::Global), kind);
        assert_eq!(
            reason(&names, "atem.names", &host),
            "the names list is a row of the global scope"
        );
        let for_session = value.clone().with_sessions(vec![SESSION.into()]).unwrap();
        assert!(for_session.check(&r("NAME"), &host).is_ok());
        assert_eq!(
            reason(&for_session, "NAME", &Scope::Global),
            "only a row in a host scope carries sessions"
        );
        // Agora, in any ASCII case of the service.
        let agora = |public: &[(&str, &str)], secret: &[(&str, &str)]| {
            Content::connection(fields(public), secrets(secret)).unwrap()
        };
        let with_certificate = agora(&[("app_id", HEX32)], &[("certificate", HEX32)]);
        assert!(
            with_certificate
                .check(&r("Agora:dev"), &Scope::Global)
                .is_ok()
        );
        assert!(
            agora(&[("app_id", HEX32)], &[])
                .check(&r("AGORA:dev"), &Scope::Global)
                .is_ok()
        );
        let app_id = "an Agora connection's app_id is 32 lowercase hex";
        assert_eq!(reason(&connection, "Agora:dev", &Scope::Global), app_id);
        assert_eq!(
            reason(
                &agora(&[("app_id", "0123456789ABCDEF0123456789ABCDEF")], &[]),
                "agora:dev",
                &Scope::Global
            ),
            app_id
        );
        assert_eq!(
            reason(
                &agora(&[("app_id", HEX32)], &[("certificate", "short")]),
                "Agora:dev",
                &Scope::Global
            ),
            "an Agora connection's certificate is 32 lowercase hex"
        );
        // Another service's connection needs no app_id.
        assert!(
            connection
                .check(&r("Agora Cloud:dev"), &Scope::Global)
                .is_ok()
        );
    }

    #[test]
    fn a_row_seals_and_opens_as_its_kind() {
        let key = [0x14; 32];
        let binding = TextBinding {
            account: "acct-1".into(),
            scope_hmac: Hash32([1; 32]),
            kid: "3c4d5e6f".into(),
            name_hmac: Hash32([2; 32]),
            version: 3,
        };
        let name = r("NAME");
        let content = Content::value(Secret::copy_of("sk-ant")).unwrap();
        let text = seal_value(&key, &binding, &name, &Scope::Global, &content).unwrap();
        assert_eq!(
            open_value(&key, &binding, &name, &Scope::Global, &text).unwrap(),
            content
        );
        // The builder refuses what the row may not hold; the reader refuses
        // a row that opens to it, as an integrity failure.
        let connection = r("OpenRouter:main");
        let refusal =
            seal_value(&key, &binding, &connection, &Scope::Global, &content).unwrap_err();
        assert_eq!(
            (refusal.code(), refusal.reason.as_str()),
            ("malformed", "the sealed value's kind isn't its reference's")
        );
        let refusal = open_value(&key, &binding, &connection, &Scope::Global, &text).unwrap_err();
        assert_eq!(
            (refusal.code(), refusal.reason.as_str()),
            ("mismatch", "the sealed value's kind isn't its reference's")
        );
        // A plaintext that isn't a sealed value's JSON.
        let bare = value::seal_text(CredText::Value, &key, &binding, "sk-ant", &[7; 24]).unwrap();
        let refusal = open_value(&key, &binding, &name, &Scope::Global, &bare).unwrap_err();
        assert_eq!(
            (refusal.code(), refusal.reason.as_str()),
            ("mismatch", "a sealed value isn't strict JSON")
        );
    }
}
