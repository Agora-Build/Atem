//! What a row is named (credentials.md "The two kinds"; e2e-encryption.md
//! "Credentials formats (build step 5)", "Identifiers").
//!
//! A row's name is its **reference**, of one of four kinds:
//!
//! - a named value's `NAME`, `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, ASCII only;
//! - a connection's `Service:name`: the first `:` ends the service, 1 to 32
//!   characters of `[A-Za-z0-9 ._-]` whose first and last are a letter or a
//!   digit; `name` is a display name in its canonical form
//!   ([`crate::identity::DisplayName`]: NFC, 1 to 64 characters), and with
//!   the service `MCP` it also follows the rule of an MCP server's name
//!   ([`super::mcp::server_name_ok`]);
//! - `atem.names`, in any ASCII case: the list of names, never a
//!   credential;
//! - `atem.tools`, in any ASCII case: the agent tools, never a credential.
//!
//! A reference keeps its spelling for display and is matched without regard
//! to ASCII case: `name_hmac` is computed over [`ascii_lowercase`] of the
//! whole reference, which maps `A`–`Z` to `a`–`z` and nothing else, so two
//! references that differ only in ASCII case can't both exist in a scope. A
//! sealed value is at most 65,536 bytes.
use super::{CredResult, Refusal, mcp};
use crate::identity::DisplayName;

/// A sealed value's largest size in bytes.
pub const MAX_VALUE_BYTES: usize = 65_536;

/// A name's longest length.
pub const MAX_NAME_LEN: usize = 64;

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
pub fn name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_NAME_LEN
        && first.is_ascii_alphanumeric()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `A`–`Z` to `a`–`z`, nothing else.
pub fn ascii_lowercase(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// The reference reserved for the list of names (in any ASCII case).
pub const NAMES_LIST: &str = "atem.names";

/// The reference reserved for the agent tools (in any ASCII case).
pub const TOOLS_LIST: &str = "atem.tools";

/// A service's longest length.
pub const MAX_SERVICE_LEN: usize = 32;

/// A service: 1 to 32 characters of `[A-Za-z0-9 ._-]`, the first and the
/// last a letter or a digit.
pub fn service_ok(service: &str) -> bool {
    let bytes = service.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    bytes.len() <= MAX_SERVICE_LEN
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
}

/// Which kind of row a reference names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefKind {
    /// `NAME`: a named value.
    Value,
    /// `Service:name`: a connection.
    Connection,
    /// `atem.names`: the list of names.
    Names,
    /// `atem.tools`: the agent tools.
    Tools,
}

impl RefKind {
    /// The sealed value's `kind` for a row of this reference.
    pub const fn as_str(self) -> &'static str {
        match self {
            RefKind::Value => "value",
            RefKind::Connection => "connection",
            RefKind::Names => "names",
            RefKind::Tools => "tools",
        }
    }

    /// Whether the row is a credential, not one of the two lists.
    pub const fn is_credential(self) -> bool {
        matches!(self, RefKind::Value | RefKind::Connection)
    }
}

/// A reference, read by its rule: what a row is named, in its own spelling.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    text: String,
    kind: RefKind,
    /// Where a connection's service ends.
    colon: usize,
}

impl Reference {
    /// The one reader of a reference. A `:` makes it a connection (the
    /// first one ends the service); else `atem.names` and `atem.tools` in
    /// any ASCII case are the two lists; else it is a named value. Refused
    /// (`malformed`): a service or a name outside its rule.
    pub fn parse(text: &str) -> CredResult<Reference> {
        if let Some((service, name)) = text.split_once(':') {
            if !service_ok(service) {
                return Err(Refusal::malformed(
                    "a connection's service is outside the service rule",
                ));
            }
            if DisplayName::read(name).is_none() {
                return Err(Refusal::malformed(
                    "a connection's name is outside the display-name rule",
                ));
            }
            if service.eq_ignore_ascii_case(mcp::SERVICE) && !mcp::server_name_ok(name) {
                return Err(mcp::McpCode::Name.refusal());
            }
            return Ok(Reference {
                text: text.to_owned(),
                kind: RefKind::Connection,
                colon: service.len(),
            });
        }
        for (list, kind) in [(NAMES_LIST, RefKind::Names), (TOOLS_LIST, RefKind::Tools)] {
            if text.eq_ignore_ascii_case(list) {
                return Ok(Reference {
                    text: text.to_owned(),
                    kind,
                    colon: 0,
                });
            }
        }
        if !name_ok(text) {
            return Err(Refusal::malformed("a name is outside the name rule"));
        }
        Ok(Reference {
            text: text.to_owned(),
            kind: RefKind::Value,
            colon: 0,
        })
    }

    /// The reference in its own spelling: what the display name seals.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn kind(&self) -> RefKind {
        self.kind
    }

    /// A connection's service.
    pub fn service(&self) -> Option<&str> {
        (self.kind == RefKind::Connection).then(|| &self.text[..self.colon])
    }

    /// A connection's name: what stands after its service's `:`.
    pub fn connection_name(&self) -> Option<&str> {
        (self.kind == RefKind::Connection).then(|| &self.text[self.colon + 1..])
    }

    /// `ascii_lowercase` of the whole reference: what `name_hmac` hashes,
    /// and what two spellings of one reference share.
    pub fn key(&self) -> String {
        ascii_lowercase(&self.text)
    }

    /// Whether `other` is this reference in another ASCII case.
    pub fn same(&self, other: &Reference) -> bool {
        self.text.eq_ignore_ascii_case(&other.text)
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_rule() {
        for ok in ["A", "OPENAI_API_KEY", "a.b-c_d", "9lives", &"x".repeat(64)] {
            assert!(name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "_lead",
            ".env",
            "-x",
            &"x".repeat(65),
            "has space",
            "café",
            "a/b",
            "a\nb",
            "ä",
        ] {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn lowercase_maps_ascii_letters_only() {
        assert_eq!(ascii_lowercase("OpenAI_API_Key"), "openai_api_key");
        assert_eq!(ascii_lowercase("A.B-C_9"), "a.b-c_9");
        // Not a name, but nothing else moves.
        assert_eq!(ascii_lowercase("ÄÖ"), "ÄÖ");
    }

    #[test]
    fn the_service_rule() {
        for ok in [
            "A",
            "Agora",
            "Fish Audio",
            "open-router.ai",
            "a_b",
            &"s".repeat(32),
        ] {
            assert!(service_ok(ok), "{ok}");
        }
        for bad in [
            "",
            " Agora",
            "Agora ",
            ".x",
            "x-",
            "a:b",
            "Café",
            "a/b",
            &"s".repeat(33),
        ] {
            assert!(!service_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_reference_is_one_of_four_kinds() {
        let value = Reference::parse("OPENAI_API_KEY").unwrap();
        assert_eq!(value.kind(), RefKind::Value);
        assert_eq!(value.service(), None);
        assert_eq!(value.key(), "openai_api_key");

        // The first `:` ends the service; the name keeps the rest.
        let conn = Reference::parse("Agora:Astation dev").unwrap();
        assert_eq!(conn.kind(), RefKind::Connection);
        assert_eq!(conn.service(), Some("Agora"));
        assert_eq!(conn.key(), "agora:astation dev");
        assert_eq!(conn.as_str(), "Agora:Astation dev");
        assert!(conn.same(&Reference::parse("AGORA:astation DEV").unwrap()));
        let nested = Reference::parse("Open Router:a:b").unwrap();
        assert_eq!(nested.service(), Some("Open Router"));
        assert_eq!(nested.connection_name(), Some("a:b"));
        assert_eq!(value.connection_name(), None);
        // Only ASCII letters fold.
        assert_eq!(Reference::parse("Agora:Café").unwrap().key(), "agora:café");
        assert!(
            !Reference::parse("Agora:Café")
                .unwrap()
                .same(&Reference::parse("Agora:CAFÉ").unwrap())
        );

        // The lists' names, in any case; with a `:` it is a connection.
        for (list, kind) in [
            ("atem.names", RefKind::Names),
            ("Atem.Names", RefKind::Names),
            ("ATEM.NAMES", RefKind::Names),
            ("atem.tools", RefKind::Tools),
            ("Atem.TOOLS", RefKind::Tools),
        ] {
            let list = Reference::parse(list).unwrap();
            assert_eq!(list.kind(), kind);
            assert!(!list.kind().is_credential());
        }
        assert_eq!(
            Reference::parse("atem.names:x").unwrap().kind(),
            RefKind::Connection
        );

        for (bad, reason) in [
            ("", "a name is outside the name rule"),
            ("has space", "a name is outside the name rule"),
            (
                ":name",
                "a connection's service is outside the service rule",
            ),
            (
                " Agora:x",
                "a connection's service is outside the service rule",
            ),
            (
                "Agora:",
                "a connection's name is outside the display-name rule",
            ),
            (
                "Agora: x",
                "a connection's name is outside the display-name rule",
            ),
            (
                "Agora:x ",
                "a connection's name is outside the display-name rule",
            ),
            (
                "Agora:a\nb",
                "a connection's name is outside the display-name rule",
            ),
            // Decomposed: not the canonical (NFC) form.
            (
                "Agora:Cafe\u{301}",
                "a connection's name is outside the display-name rule",
            ),
        ] {
            let r = Reference::parse(bad).unwrap_err();
            assert_eq!(
                (r.code(), r.reason.as_str()),
                ("malformed", reason),
                "{bad:?}"
            );
        }
        let long = format!("Agora:{}", "n".repeat(65));
        assert!(Reference::parse(&long).is_err());
        assert!(Reference::parse(&long[..long.len() - 1]).is_ok());
    }
}
