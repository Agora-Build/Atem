//! An MCP server (credentials.md "MCP servers"): the connection
//! `MCP:<name>`, whose tools agents use. Its members' rules, the name
//! agents see it by, and the reader of a server's settings as its own
//! instructions print them ([`read_pasted`]).
//!
//! - `public.url`, the address of a server over HTTP by the base-URL rule
//!   (with no `headers` and no `query` also `http` to `localhost` or
//!   `127.0.0.1`), or `public.command`, the program the host starts, by
//!   name or absolute path: exactly one of them.
//! - `public.off`: `"1"`, the server isn't ticked.
//! - With `url`, `secret.headers` (a JSON object, as text, of 1 to 16
//!   header names and their values) and `secret.query` (what stands after
//!   the address's `?`, without it).
//! - With `command`, `public.args` (a JSON array of strings, as text;
//!   absent when there are none) and `secret.env` (a JSON object, as text,
//!   of 1 to 16 variable names and their values).
//!
//! A refusal names a rule and at most a member, or a header or variable in
//! it, never a value.
use super::Refusal;
use super::base_url::{base_url_ok, local_url_ok};
use super::json::{self, Json};
use super::names::{MAX_VALUE_BYTES, Reference};
use super::sealed::{MAX_MEMBER_VALUE_BYTES, Secret};
use std::collections::BTreeSet;

/// The service of an MCP server's connection (in any ASCII case).
pub const SERVICE: &str = "MCP";

/// A server's name is 1 to 32 characters.
pub const MAX_SERVER_NAME_LEN: usize = 32;

/// `headers` and `env` each hold 1 to 16 names.
pub const MAX_NAMES: usize = 16;

/// Pasted settings are at most as large as a sealed value.
pub const MAX_PASTED_BYTES: usize = MAX_VALUE_BYTES;

/// A server's name, what stands after `MCP:`: 1 to 32 of
/// `[A-Za-z0-9 _-]`, the first and the last a letter or a digit.
pub fn server_name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=MAX_SERVER_NAME_LEN).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'_' | b'-'))
}

/// The name of the MCP server `reference` is: what stands after `MCP:`.
/// None for another reference.
pub fn server_name(reference: &Reference) -> Option<&str> {
    reference
        .service()
        .filter(|service| service.eq_ignore_ascii_case(SERVICE))
        .and(reference.connection_name())
}

/// The name agents see the MCP server `name` by: `atem_` and the name in
/// lowercase, with `_` for a space.
pub fn agent_name(name: &str) -> String {
    format!("atem_{}", name.to_ascii_lowercase().replace(' ', "_"))
}

/// Which rule an MCP server, or the settings pasted for one, breaks. From
/// `Sse` on, only the reader of pasted settings gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpCode {
    /// The name after `MCP:`.
    Name,
    /// A member it can't have, or one twice ([`McpRefusal::member`]).
    Member,
    /// A member's value isn't 1 to 4,096 bytes ([`McpRefusal::member`]).
    Length,
    /// Not exactly one of `url` and `command`.
    Address,
    Url,
    Command,
    Args,
    Off,
    Headers,
    Query,
    Env,
    /// The type `sse`, which Atem doesn't take.
    Sse,
    /// A value holds a placeholder such as `${API_KEY}`
    /// ([`McpRefusal::member`], [`McpRefusal::name`]).
    Placeholder,
    /// A server that isn't an object.
    NotObject,
    /// Agents would see the name as an earlier server's.
    NameTwice,
    /// Pasted text over 65,536 bytes.
    Size,
    /// Pasted text that isn't strict JSON.
    Json,
    /// Pasted JSON that holds no servers.
    Servers,
}

impl McpCode {
    /// The stable code.
    pub const fn code(self) -> &'static str {
        match self {
            McpCode::Name => "name",
            McpCode::Member => "member",
            McpCode::Length => "length",
            McpCode::Address => "address",
            McpCode::Url => "url",
            McpCode::Command => "command",
            McpCode::Args => "args",
            McpCode::Off => "off",
            McpCode::Headers => "headers",
            McpCode::Query => "query",
            McpCode::Env => "env",
            McpCode::Sse => "sse",
            McpCode::Placeholder => "placeholder",
            McpCode::NotObject => "not_object",
            McpCode::NameTwice => "name_twice",
            McpCode::Size => "size",
            McpCode::Json => "json",
            McpCode::Servers => "servers",
        }
    }

    /// The reason in words.
    pub(super) fn refusal(self) -> Refusal {
        Refusal::malformed(match self {
            McpCode::Name => {
                "an MCP server's name is 1 to 32 of [A-Za-z0-9 _-], the first and last a letter or digit"
            }
            McpCode::Member => "an MCP server has a member it can't have",
            McpCode::Length => "a member's value is a string of 1 to 4,096 bytes",
            McpCode::Address => "an MCP server has either a url or a command",
            McpCode::Url => "an MCP server's url is outside its rule",
            McpCode::Command => "an MCP server's command is a program's name or absolute path",
            McpCode::Args => "an MCP server's args are a JSON array of strings, absent when empty",
            McpCode::Off => "an MCP server's off is 1",
            McpCode::Headers => {
                "an MCP server's headers are a JSON object of 1 to 16 header names and values"
            }
            McpCode::Query => "an MCP server's query is outside its rule",
            McpCode::Env => {
                "an MCP server's env is a JSON object of 1 to 16 variable names and values"
            }
            McpCode::Sse => "an MCP server of the type sse isn't taken",
            McpCode::Placeholder => "a value of pasted MCP settings holds a placeholder",
            McpCode::NotObject => "a server of pasted MCP settings isn't an object",
            McpCode::NameTwice => "two pasted MCP servers have names agents would see as the same",
            McpCode::Size => "pasted MCP settings are at most 65,536 bytes",
            McpCode::Json => "pasted MCP settings aren't strict JSON",
            McpCode::Servers => "pasted MCP settings hold no servers",
        })
    }
}

/// Why an MCP server can't be saved, or pasted settings can't be taken
/// over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRefusal {
    pub code: McpCode,
    /// The member's name, for [`McpCode::Member`], [`McpCode::Length`] and
    /// [`McpCode::Placeholder`].
    pub member: Option<String>,
    /// For a [`McpCode::Placeholder`] in `headers` or `env`: which header or
    /// variable.
    pub name: Option<String>,
}

impl McpRefusal {
    fn member(code: McpCode, name: &str) -> McpRefusal {
        McpRefusal {
            code,
            member: Some(name.to_owned()),
            name: None,
        }
    }
}

impl From<McpCode> for McpRefusal {
    fn from(code: McpCode) -> McpRefusal {
        McpRefusal {
            code,
            member: None,
            name: None,
        }
    }
}

type Refused<T> = Result<T, McpRefusal>;

/// An MCP server before it is saved: its name, then its members.
pub fn check(name: &str, public: &[(String, String)], secret: &[(String, Secret)]) -> Refused<()> {
    if !server_name_ok(name) {
        return Err(McpCode::Name.into());
    }
    check_members(public, secret)
}

/// The members of an MCP server, `public` and `secret`, by their rules.
pub fn check_members(public: &[(String, String)], secret: &[(String, Secret)]) -> Refused<()> {
    let [url, command, args, off] = fields(
        public.iter().map(|(name, value)| (name, value.as_str())),
        ["url", "command", "args", "off"],
    )?;
    let [headers, query, env] = fields(
        secret.iter().map(|(name, value)| (name, value.expose())),
        ["headers", "query", "env"],
    )?;
    let others = match (url, command) {
        (Some(_), None) => [("args", args), ("env", env)],
        (None, Some(_)) => [("headers", headers), ("query", query)],
        _ => return Err(McpCode::Address.into()),
    };
    if let Some((name, _)) = others.iter().find(|(_, value)| value.is_some()) {
        return Err(McpRefusal::member(McpCode::Member, name));
    }
    let open = headers.is_none() && query.is_none();
    let rules = [
        (McpCode::Off, off.is_none_or(|off| off == "1")),
        (
            McpCode::Url,
            url.is_none_or(|url| base_url_ok(url) || (open && local_url_ok(url))),
        ),
        (McpCode::Command, command.is_none_or(command_ok)),
        (McpCode::Args, args.is_none_or(args_ok)),
        (McpCode::Headers, headers.is_none_or(headers_ok)),
        (McpCode::Query, query.is_none_or(query_ok)),
        (
            McpCode::Env,
            env.is_none_or(|env| named_ok(env, variable_ok)),
        ),
    ];
    match rules.into_iter().find(|(_, ok)| !ok) {
        Some((code, _)) => Err(code.into()),
        None => Ok(()),
    }
}

/// The values of `names` among `members`: nothing else there, each once and
/// 1 to 4,096 bytes.
fn fields<'a, const N: usize>(
    members: impl Iterator<Item = (&'a String, &'a str)>,
    names: [&str; N],
) -> Refused<[Option<&'a str>; N]> {
    let mut found = [None; N];
    for (name, value) in members {
        match names.iter().position(|n| n == name) {
            Some(i) if found[i].is_none() => found[i] = Some(value),
            _ => return Err(McpRefusal::member(McpCode::Member, name)),
        }
        if !(1..=MAX_MEMBER_VALUE_BYTES).contains(&value.len()) {
            return Err(McpRefusal::member(McpCode::Length, name));
        }
    }
    Ok(found)
}

/// A program by name (no `/`) or by absolute path, with no control
/// character.
fn command_ok(command: &str) -> bool {
    (command.starts_with('/') || !command.contains('/')) && !command.chars().any(char::is_control)
}

/// A JSON array of at least one string, none with a NUL.
fn args_ok(args: &str) -> bool {
    match json::parse(args) {
        Some(Json::Array(args)) => {
            !args.is_empty()
                && args
                    .iter()
                    .all(|arg| arg.as_str().is_some_and(|arg| !arg.contains('\0')))
        }
        _ => false,
    }
}

/// By [`header_ok`], no two names the same but for ASCII case.
fn headers_ok(text: &str) -> bool {
    named_ok(text, header_ok)
        && matches!(json::parse(text), Some(Json::Object(members)) if {
            let names: BTreeSet<String> = members
                .iter()
                .map(|(name, _)| name.to_ascii_lowercase())
                .collect();
            names.len() == members.len()
        })
}

/// A JSON object of 1 to 16 names and string values, each by `rule`.
fn named_ok(text: &str, rule: fn(&str, &str) -> bool) -> bool {
    let Some(Json::Object(members)) = json::parse(text) else {
        return false;
    };
    (1..=MAX_NAMES).contains(&members.len())
        && members
            .iter()
            .all(|(name, value)| value.as_str().is_some_and(|value| rule(name, value)))
}

/// A header: its name a token (RFC 9110), its value printable ASCII.
fn header_ok(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// A variable: its name `[A-Za-z_][A-Za-z0-9_]*`, its value with no NUL.
fn variable_ok(name: &str, value: &str) -> bool {
    !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !value.contains('\0')
}

/// Visible ASCII with no `#`, not beginning with the `?`.
fn query_ok(query: &str) -> bool {
    !query.starts_with('?')
        && query
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
}

/// An MCP server's members, as its connection holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Members {
    pub public: Vec<(String, String)>,
    pub secret: Vec<(String, Secret)>,
}

/// An address, split for its connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// `public.url`.
    pub url: String,
    /// `secret.query`, none when the address has none.
    pub query: Option<Secret>,
}

/// Splits `address` at its first `?` into a server's `url` and `query`,
/// both by their rules ([`check_members`]). An empty query is left out.
pub fn split_address(address: &str) -> Refused<Address> {
    let (url, query) = address.split_once('?').unwrap_or((address, ""));
    let query = (!query.is_empty()).then(|| Secret::copy_of(query));
    let secret: Vec<_> = query
        .iter()
        .map(|q| ("query".to_owned(), q.clone()))
        .collect();
    check_members(&[("url".to_owned(), url.to_owned())], &secret)?;
    Ok(Address {
        url: url.to_owned(),
        query,
    })
}

/// One server of pasted settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastedServer {
    /// The name as pasted.
    pub name: String,
    /// Why a server whose settings are given needs another name:
    /// [`McpCode::Name`], or [`McpCode::NameTwice`] after an earlier such
    /// server.
    pub name_refusal: Option<McpCode>,
    /// Its members, by their rules ([`check_members`]); or why it can't be
    /// taken over: the rest of the server isn't given then.
    pub members: Refused<Members>,
}

/// The servers of an MCP server's own instructions, in their order. `text`
/// is one JSON object, at most 65,536 bytes: `{"mcpServers":{…}}`,
/// `{"servers":{…}}` (what stands beside either is left out) or the servers
/// themselves (what isn't an object there, such as `"$schema"`, is left
/// out), each a name and an object; or one server's object alone, which has
/// a `command` or a `url` that is a string: its name is empty. A server is:
/// - `url`, split at its first `?` into `url` and `query`, and `headers`;
/// - or `command`, `args` and `env`;
/// - `type`: `stdio` with a `command`; `http`, `streamable-http` or
///   `streamableHttp` with a `url`; `sse` has a code of its own.
///
/// Another member is refused by its name, and so is a value with a
/// placeholder (`${NAME}`), which only the program it was written for fills
/// in. An empty `args`, `headers`, `env` or query is left out.
pub fn read_pasted(text: &str) -> Refused<Vec<PastedServer>> {
    if text.len() > MAX_PASTED_BYTES {
        return Err(McpCode::Size.into());
    }
    let json = json::parse(text).ok_or(McpCode::Json)?;
    let Json::Object(top) = &json else {
        return Err(McpCode::Servers.into());
    };
    let wrapped = member(top, "mcpServers").or_else(|| member(top, "servers"));
    let servers = match wrapped {
        Some(Json::Object(servers)) => servers,
        Some(_) => return Err(McpCode::Servers.into()),
        None => top,
    };
    let text = |name: &str| matches!(member(top, name), Some(Json::String(_)));
    let servers: Vec<(&str, &Json)> = match wrapped {
        None if text("command") || text("url") => vec![("", &json)],
        _ => servers.iter().map(|(name, s)| (name.as_str(), s)).collect(),
    };
    if !servers.iter().any(|(_, s)| matches!(s, Json::Object(_))) {
        return Err(McpCode::Servers.into());
    }
    let mut read = Vec::new();
    let mut names = BTreeSet::new();
    for (name, server) in servers {
        let members = match server {
            Json::Object(members) => read_server(members),
            _ if wrapped.is_none() => continue,
            _ => Err(McpCode::NotObject.into()),
        };
        let name_refusal = if members.is_err() {
            None
        } else if !server_name_ok(name) {
            Some(McpCode::Name)
        } else {
            (!names.insert(agent_name(name))).then_some(McpCode::NameTwice)
        };
        read.push(PastedServer {
            name: name.to_owned(),
            name_refusal,
            members,
        });
    }
    Ok(read)
}

fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

fn read_server(members: &[(String, Json)]) -> Refused<Members> {
    let kind = member(members, "type").map(|kind| kind.as_str().unwrap_or_default());
    if kind == Some("sse") {
        return Err(McpCode::Sse.into());
    }
    let known = ["type", "url", "headers", "command", "args", "env"];
    if let Some((name, _)) = members.iter().find(|(n, _)| !known.contains(&n.as_str())) {
        return Err(McpRefusal::member(McpCode::Member, name));
    }
    let mut read = Members::default();
    if let Some(address) = member(members, "url") {
        let address = address.as_str().ok_or(McpCode::Url)?;
        if placeholder(address) {
            let url = address.split('?').next().unwrap_or_default();
            let member = if url.contains("${") { "url" } else { "query" };
            return Err(McpRefusal::member(McpCode::Placeholder, member));
        }
        let Address { url, query } = split_address(address)?;
        read.public.push(("url".to_owned(), url));
        read.secret.extend(query.map(|q| ("query".to_owned(), q)));
    }
    if let Some(command) = member(members, "command") {
        let command = command.as_str().ok_or(McpCode::Command)?;
        if placeholder(command) {
            return Err(McpRefusal::member(McpCode::Placeholder, "command"));
        }
        read.public.push(("command".to_owned(), command.to_owned()));
    }
    if let Some(args) = member(members, "args") {
        let args = strings(args).ok_or(McpCode::Args)?;
        if args.iter().any(|arg| placeholder(arg)) {
            return Err(McpRefusal::member(McpCode::Placeholder, "args"));
        }
        if !args.is_empty() {
            let text = json::written(|out| json::write_array(out, args.iter().copied()));
            read.public.push(("args".to_owned(), text.to_string()));
        }
    }
    for (name, code) in [("headers", McpCode::Headers), ("env", McpCode::Env)] {
        let Some(values) = member(members, name) else {
            continue;
        };
        let values = named_strings(values).ok_or(code)?;
        if let Some((held, _)) = values.iter().find(|(_, value)| placeholder(value)) {
            return Err(McpRefusal {
                name: Some((*held).to_owned()),
                ..McpRefusal::member(McpCode::Placeholder, name)
            });
        }
        if !values.is_empty() {
            let text = json::written(|out| json::write_object(out, values.iter().copied()));
            read.secret.push((name.to_owned(), Secret::new(text)));
        }
    }
    let other = match kind {
        None => None,
        Some("stdio") => Some("url"),
        Some("http" | "streamable-http" | "streamableHttp") => Some("command"),
        Some(_) => Some("type"),
    };
    if other.is_some_and(|other| member(members, other).is_some()) {
        return Err(McpRefusal::member(McpCode::Member, "type"));
    }
    check_members(&read.public, &read.secret)?;
    Ok(read)
}

/// Whether a pasted value holds `${` … `}`: `${NAME}`, `${NAME:-default}`,
/// `${input:token}`.
fn placeholder(value: &str) -> bool {
    value
        .split_once("${")
        .is_some_and(|(_, after)| after.contains('}'))
}

/// The items of a JSON array of strings; none for anything else.
fn strings(json: &Json) -> Option<Vec<&str>> {
    match json {
        Json::Array(items) => items.iter().map(Json::as_str).collect(),
        _ => None,
    }
}

/// The members of a JSON object of strings; none for anything else.
fn named_strings(json: &Json) -> Option<Vec<(&str, &str)>> {
    match json {
        Json::Object(members) => members
            .iter()
            .map(|(name, value)| Some((name.as_str(), value.as_str()?)))
            .collect(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "sk-only-the-host-has-this";

    #[test]
    fn a_servers_name_and_what_agents_see() {
        for ok in ["a", "GitHub Copilot", "a_b-c 1", &"n".repeat(32)] {
            assert!(server_name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            " a",
            "a ",
            "-a",
            "a_",
            "a.b",
            "a/b",
            "Café",
            &"n".repeat(33),
        ] {
            assert!(!server_name_ok(bad), "{bad:?}");
        }
        let name = |text: &str| server_name(&Reference::parse(text).unwrap()).map(agent_name);
        assert_eq!(
            name("MCP:GitHub Copilot").as_deref(),
            Some("atem_github_copilot")
        );
        assert_eq!(name("mcp:A-b").as_deref(), Some("atem_a-b"));
        assert_eq!(name("Agora:GitHub"), None);
        assert_eq!(name("MCP"), None);
    }

    /// Whatever is pasted, the reader answers: no panic, and nothing of it
    /// in a refusal but a member's name.
    #[test]
    fn a_pasted_text_never_panics() {
        let whole = format!(
            r#"{{"mcpServers":{{"a b":{{"type":"http","url":"https://example.com/mcp?key={KEY}","headers":{{"Authorization":"Bearer {KEY}"}}}},"é":{{"command":"npx","args":["-y","\ud83d\ude00"],"env":{{"K":"{KEY}"}}}}}}}}"#
        );
        assert_eq!(read_pasted(&whole).unwrap().len(), 2);
        for end in (0..whole.len()).filter(|end| whole.is_char_boundary(*end)) {
            assert_eq!(read_pasted(&whole[..end]), Err(McpCode::Json.into()));
            for with in ["\"", "\\", "{", "}", "[", ",", ":", "1", "\u{0}", "é"] {
                let _ = read_pasted(&format!("{}{with}{}", &whole[..end], &whole[end..]));
            }
        }
        for text in ["", "null", "[]", "{}", "\"a\"", "{\"a\":1}", "\u{feff}{}"] {
            assert!(read_pasted(text).is_err(), "{text:?}");
        }
        for deep in ["[", "{\"a\":"] {
            let deep = deep.repeat(MAX_PASTED_BYTES / deep.len());
            assert_eq!(read_pasted(&deep), Err(McpCode::Json.into()));
        }
        let long = format!("{{}}{}", " ".repeat(MAX_PASTED_BYTES - 1));
        assert_eq!(read_pasted(&long), Err(McpCode::Size.into()));
    }

    #[test]
    fn a_secret_is_in_no_debug_and_no_refusal() {
        let read = read_pasted(&format!(
            r#"{{"ok":{{"url":"https://example.com/mcp?key={KEY}","headers":{{"X-Key":"{KEY}"}}}},
                "bad address":{{"url":"http://example.com/?key={KEY}"}},
                "bad header":{{"url":"https://example.com","headers":{{"X Key":"{KEY}"}}}},
                "bad variable":{{"command":"npx","env":{{"X-KEY":"{KEY}"}}}},
                "two":{{"command":"npx","headers":{{"X-Key":"{KEY}"}}}},
                "more":{{"command":"npx","cwd":"/{KEY}"}},
                "to fill in":{{"command":"npx","env":{{"X_KEY":"${{K:-{KEY}}}"}}}}}}"#
        ))
        .unwrap();
        let codes: Vec<_> = read
            .iter()
            .map(|server| server.members.as_ref().err().map(|refused| refused.code))
            .collect();
        assert_eq!(
            codes,
            [
                None,
                Some(McpCode::Url),
                Some(McpCode::Headers),
                Some(McpCode::Env),
                Some(McpCode::Member),
                Some(McpCode::Member),
                Some(McpCode::Placeholder)
            ]
        );
        let shown = format!("{read:?}");
        assert!(!shown.contains(KEY), "{shown}");
        let secret = &read[0].members.as_ref().unwrap().secret;
        assert_eq!(secret[0].1.expose(), format!("key={KEY}"));
        let split = split_address(&format!("https://example.com/mcp?key={KEY}"));
        assert!(!format!("{split:?}").contains(KEY));
        let refused = split_address(&format!("http://example.com/mcp?key={KEY}"));
        assert_eq!(refused, Err(McpCode::Url.into()));
    }
}
