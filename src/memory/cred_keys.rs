//! The cred agent's part of account Credentials' read path
//! (e2e-encryption.md "Reading", steps 3 and 7, and "The cred agent's ops",
//! agreed with Astation, #236 7671136081).
//!
//! Credential keys stay in their grants, sealed to this device's key: no
//! change to `device_keys.sealed`. Each op names the grant it uses (the
//! caller passes a grant its read verified), and the agent judges it again
//! itself, only through the shared core: `verify_grant` against the host's
//! committed device list for this device (its `device_id`, and the public
//! half of the device key it holds), then `open_grant_with_secret` under the
//! statement's `info`. An opened key is kept in memory only, by the SHA-256
//! of its grant's statement, until the agent locks or exits: a grant it
//! hasn't seen is opened afresh, never matched by kid or scope alone.
//!
//! No reply carries a key: an index grant gives `scope_hmac`s and
//! `name_hmac`s, a scope grant what a row of its kind may give the one
//! command that asked, on the same-user socket: a named value's value, a
//! connection's public fields, the list of names ([`Opened`]). A
//! connection's secret is used here: an Agora certificate signs a token
//! ([`CredKeyring::token`]) and never leaves the agent; an `api_key` goes
//! only to Atem's own code, for the service it is for
//! ([`CredKeyring::key`]), and so do an MCP server's members, for the
//! server alone ([`CredKeyring::server`]). A refusal carries a code
//! (`Coded`, the socket's `code`): `cred_locked`, `list_unavailable`,
//! `no_secret`, or the shared core's refusal class, so the caller's exit
//! code is decided by the same class the core gives.
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use atem_client::credentials::grant::{SealedGrant, open_grant_with_secret};
use atem_client::credentials::mcp;
use atem_client::credentials::names::Reference;
use atem_client::credentials::sealed::{Content, Secret, open_value};
use atem_client::credentials::statements::GrantType;
use atem_client::credentials::value::TextBinding;
use atem_client::credentials::verify::{Device, VerifiedGrant, verify_grant, verify_row};
use atem_client::credentials::{IndexKeys, Refusal, RefusalClass, Scope};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;

use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;
use crate::token::TokenSpec;

/// `Response.code` of a credential op refused because the keys are locked
/// (or were never unlocked): `atem cred get` exit 4, the launch mode's
/// `cred_locked`.
pub const CRED_LOCKED: &str = "cred_locked";
/// `Response.code` of a credential op refused because the committed device
/// list can't judge a signer (none pinned, damaged, frozen or held): exit 5.
pub const LIST_UNAVAILABLE: &str = "list_unavailable";
/// `Response.code` of a connection that lacks the secret asked for: exit 1.
pub const NO_SECRET: &str = "no_secret";

/// The most scopes one `cred_hmacs` computes (a directory holds at most
/// 1,024).
pub const MAX_SCOPES: usize = 1024;
/// The most names one `cred_hmacs` computes in each scope.
pub const MAX_NAMES: usize = 16;
/// The most opened keys the agent keeps; past it the oldest go (they are
/// opened again from their grant when asked).
const MAX_OPENED: usize = 256;

/// A refusal the agent names by a code, so the caller tells a locked agent
/// and a credential refusal's class from any other failure. Shown as its
/// text, as every refusal was before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coded {
    pub code: String,
    pub text: String,
}

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Coded {}

impl Coded {
    /// The refusal `code` with its words, as an error.
    pub fn error(code: impl Into<String>, text: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Coded {
            code: code.into(),
            text: text.into(),
        })
    }

    /// The shared core's refusal, under its class's code.
    pub fn refusal(refusal: Refusal) -> anyhow::Error {
        Self::error(refusal.code(), refusal.reason)
    }

    pub fn locked() -> anyhow::Error {
        Self::error(CRED_LOCKED, crate::memory::cred_agent::LOCKED)
    }
}

/// A scope as an op names it: its kind (`global`, `host`, `group` or
/// `repo`) and, for all but global, its id. One the shared core's
/// `Scope::of` refuses is refused `malformed` (a repo key that is a
/// `local:` key, empty or not its own lowercase among them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredScope {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl CredScope {
    fn scope(&self) -> Result<Scope> {
        Scope::of(&self.kind, self.id.as_deref()).map_err(Coded::refusal)
    }
}

impl From<&Scope> for CredScope {
    fn from(scope: &Scope) -> Self {
        CredScope {
            kind: scope.kind().into(),
            id: scope.id().map(str::to_owned),
        }
    }
}

/// One scope's hmacs: its `scope_hmac` and, in the order asked, each name's
/// `name_hmac` in it (64 lowercase hex characters each).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredHmacs {
    pub scope_hmac: String,
    #[serde(default)]
    pub name_hmacs: Vec<String>,
}

/// A row an op reads: the row of the reference `name` in `scope`, its
/// value's `c1.` text and the scope grant it opens under, and the session
/// the command that asks runs in (none outside a session).
#[derive(Clone, Serialize, Deserialize)]
pub struct CredRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub grant: GrantWire,
    pub row: SignedWire,
    pub value: String,
    pub name: String,
    pub scope: CredScope,
}

/// What the agent hands over of a row.
#[derive(Clone, PartialEq, Eq)]
pub enum OpenedContent {
    /// A named value's value (`cred_open`), or what stands for a reference
    /// in a start request (`cred_key`).
    Value(Zeroizing<String>),
    /// A connection's public fields, by name.
    Connection(BTreeMap<String, String>),
    /// The list of names, as its sealed JSON.
    Names(String),
    /// A token an Agora connection signed, and its App ID (`cred_token`).
    Token { token: String, app_id: String },
    /// An MCP server, whole (`cred_server`).
    Server(ServerMembers),
}

/// The members of an MCP server's connection (designs/credentials.md "MCP
/// servers"), by the shared core's rules (`credentials::mcp`): for what
/// starts the server or calls it, never for the agent that uses it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerMembers {
    pub public: BTreeMap<String, String>,
    pub secret: BTreeMap<String, Zeroizing<String>>,
}

impl ServerMembers {
    pub fn url(&self) -> Option<&str> {
        self.public.get("url").map(String::as_str)
    }

    pub fn command(&self) -> Option<&str> {
        self.public.get("command").map(String::as_str)
    }

    /// Not ticked: no agent gets it.
    pub fn off(&self) -> bool {
        self.public.contains_key("off")
    }

    pub fn args(&self) -> Vec<String> {
        let args = self.public.get("args");
        args.and_then(|args| serde_json::from_str(args).ok())
            .unwrap_or_default()
    }

    pub fn query(&self) -> Option<&Zeroizing<String>> {
        self.secret.get("query")
    }

    pub fn headers(&self) -> BTreeMap<String, Zeroizing<String>> {
        self.named("headers")
    }

    pub fn env(&self) -> BTreeMap<String, Zeroizing<String>> {
        self.named("env")
    }

    fn named(&self, member: &str) -> BTreeMap<String, Zeroizing<String>> {
        let text = self.secret.get(member);
        text.and_then(|text| serde_json::from_str(text).ok())
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for ServerMembers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret: Vec<&String> = self.secret.keys().collect();
        write!(f, "ServerMembers({:?}, {secret:?}, ..)", self.public)
    }
}

/// An opened row: its content, and the sessions a row in a host's scope is
/// kept to (designs/credentials.md "For one session"; empty: any caller).
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub content: OpenedContent,
    pub sessions: Vec<String>,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.content {
            OpenedContent::Value(_) => "value",
            OpenedContent::Connection(_) => "connection",
            OpenedContent::Names(_) => "names",
            OpenedContent::Token { .. } => "token",
            OpenedContent::Server(_) => "server",
        };
        write!(f, "Opened({kind}, {:?}, ..)", self.sessions)
    }
}

/// Whether `reference` is an Agora connection's.
pub fn is_agora(reference: &Reference) -> bool {
    reference
        .service()
        .is_some_and(|service| service.eq_ignore_ascii_case("Agora"))
}

/// The credential `reference` has no `what`.
fn no_secret(reference: &Reference, what: &str) -> anyhow::Error {
    Coded::error(NO_SECRET, format!("{} has no {what}", reference.as_str()))
}

/// What an op runs with: this device (its id and the public half of the
/// device key the agent holds), that key's secret, and the host's
/// committed device list, read for the op.
pub(crate) struct Holder {
    pub device: Device,
    pub secret: Zeroizing<[u8; 32]>,
    pub list: Membership,
}

/// A statement as received over the socket: its bytes and signature.
fn signed_of(wire: &SignedWire) -> Result<(Vec<u8>, Vec<u8>)> {
    let malformed = |what: &str| {
        Coded::error(
            RefusalClass::Malformed.code(),
            format!("{what} isn't standard base64"),
        )
    };
    let statement = STANDARD
        .decode(&wire.statement)
        .map_err(|_| malformed("a statement"))?;
    let signature = STANDARD
        .decode(&wire.signature)
        .map_err(|_| malformed("a signature"))?;
    Ok((statement, signature))
}

/// A grant's sealed key as received.
fn sealed_of(grant: &GrantWire) -> Result<SealedGrant> {
    let malformed = || {
        Coded::error(
            RefusalClass::Malformed.code(),
            "a grant's sealed key isn't standard base64 (a 32-byte encapsulated key)",
        )
    };
    let encapped_key: [u8; 32] = STANDARD
        .decode(&grant.encapped_key)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(malformed)?;
    let ciphertext = STANDARD
        .decode(&grant.ciphertext)
        .map_err(|_| malformed())?;
    Ok(SealedGrant {
        encapped_key,
        ciphertext,
    })
}

/// The opened credential keys, until the agent locks or exits. Each key is
/// boxed (one allocation of its own, wiped when it is dropped), and the
/// maps are allocated for the bound up front, so they never grow: no copy
/// of a key is left in memory a map freed or moved.
pub(crate) struct CredKeyring {
    /// An index grant's subkeys, by its statement's SHA-256.
    index: HashMap<[u8; 32], Box<IndexKeys>>,
    /// A scope grant's key, by its statement's SHA-256.
    scopes: HashMap<[u8; 32], Box<Zeroizing<[u8; 32]>>>,
    /// Statement hashes in the order they were opened, for the bound.
    order: Vec<[u8; 32]>,
}

impl Default for CredKeyring {
    fn default() -> Self {
        // One over the bound: a key is kept, then the oldest dropped.
        Self {
            index: HashMap::with_capacity(MAX_OPENED + 1),
            scopes: HashMap::with_capacity(MAX_OPENED + 1),
            order: Vec::with_capacity(MAX_OPENED + 1),
        }
    }
}

impl CredKeyring {
    /// The maps' capacities (tests: they never grow).
    #[cfg(test)]
    pub(crate) fn capacities(&self) -> (usize, usize) {
        (self.index.capacity(), self.scopes.capacity())
    }

    /// How many keys are kept (tests).
    #[cfg(test)]
    pub(crate) fn opened(&self) -> usize {
        self.index.len() + self.scopes.len()
    }

    /// `grant` verified for this device against the committed list, of
    /// `kind`, with its sealed key matching its statement; and its
    /// statement's SHA-256.
    fn verify(
        holder: &Holder,
        grant: &GrantWire,
        kind: GrantType,
    ) -> Result<(VerifiedGrant, SealedGrant, [u8; 32])> {
        let (statement, signature) = signed_of(&grant.signed)?;
        let verified = verify_grant(&holder.list, &holder.device, &statement, &signature)
            .map_err(Coded::refusal)?;
        if verified.grant_type != kind {
            return Err(Coded::error(
                RefusalClass::Mismatch.code(),
                format!("not a credentials {} grant", kind.as_str()),
            ));
        }
        let sealed = sealed_of(grant)?;
        if sealed.sealed_hash() != verified.sealed_hash {
            return Err(Coded::error(
                RefusalClass::Mismatch.code(),
                "the sealed key isn't the grant's sealed_hash",
            ));
        }
        Ok((verified, sealed, Hash32::of(&statement).0))
    }

    fn remember(&mut self, id: [u8; 32]) {
        self.order.push(id);
        while self.order.len() > MAX_OPENED {
            let old = self.order.remove(0);
            self.index.remove(&old);
            self.scopes.remove(&old);
        }
    }

    fn index_keys(&mut self, holder: &Holder, grant: &GrantWire) -> Result<&IndexKeys> {
        let (verified, sealed, id) = Self::verify(holder, grant, GrantType::Index)?;
        if let Entry::Vacant(slot) = self.index.entry(id) {
            let key = open_grant_with_secret(&verified, &sealed, &holder.secret)
                .map_err(Coded::refusal)?;
            slot.insert(Box::new(IndexKeys::derive(&key)));
            self.remember(id);
        }
        Ok(&*self.index[&id])
    }

    fn scope_key(
        &mut self,
        holder: &Holder,
        grant: &GrantWire,
    ) -> Result<(VerifiedGrant, Zeroizing<[u8; 32]>)> {
        let (verified, sealed, id) = Self::verify(holder, grant, GrantType::Scope)?;
        if let Entry::Vacant(slot) = self.scopes.entry(id) {
            let key = open_grant_with_secret(&verified, &sealed, &holder.secret)
                .map_err(Coded::refusal)?;
            slot.insert(Box::new(key));
            self.remember(id);
        }
        Ok((verified, Zeroizing::new(**self.scopes[&id])))
    }

    /// `cred_hmacs`: each scope's `scope_hmac` and each name's `name_hmac`
    /// in it, under the index grant `grant`.
    pub(crate) fn hmacs(
        &mut self,
        holder: &Holder,
        grant: &GrantWire,
        scopes: &[CredScope],
        names: &[String],
    ) -> Result<Vec<CredHmacs>> {
        if scopes.len() > MAX_SCOPES || names.len() > MAX_NAMES {
            return Err(Coded::error(
                RefusalClass::Malformed.code(),
                format!("at most {MAX_SCOPES} scopes and {MAX_NAMES} names a request"),
            ));
        }
        let scopes = scopes
            .iter()
            .map(CredScope::scope)
            .collect::<Result<Vec<_>>>()?;
        let keys = self.index_keys(holder, grant)?;
        scopes
            .iter()
            .map(|scope| {
                let scope_hmac = keys.scope_hmac(scope);
                let name_hmacs = names
                    .iter()
                    .map(|name| {
                        keys.name_hmac(&scope_hmac, name)
                            .map(|h| h.to_hex())
                            .map_err(Coded::refusal)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(CredHmacs {
                    scope_hmac: scope_hmac.to_hex(),
                    name_hmacs,
                })
            })
            .collect()
    }

    /// `asked`'s reference and content, under its scope grant. The row's
    /// sealed JSON is read by the shared core's `open_value`, which refuses
    /// one of another kind than its reference's (`mismatch`).
    fn content(&mut self, holder: &Holder, asked: &CredRow) -> Result<(Reference, Content)> {
        let (verified, key) = self.scope_key(holder, &asked.grant)?;
        let (statement, signature) = signed_of(&asked.row)?;
        let row = verify_row(&holder.list, &statement, &signature, Some(&asked.value))
            .map_err(Coded::refusal)?;
        if verified.scope_hmac != Some(row.scope_hmac) || verified.kid != row.kid {
            return Err(Coded::error(
                RefusalClass::Mismatch.code(),
                "the row isn't in the grant's scope at its kid",
            ));
        }
        let binding = TextBinding {
            account: row.account.clone(),
            scope_hmac: row.scope_hmac,
            kid: row.kid.clone(),
            name_hmac: row.name_hmac,
            version: row.version,
        };
        let reference = Reference::parse(&asked.name).map_err(Coded::refusal)?;
        let scope = asked.scope.scope()?;
        let content =
            open_value(&key, &binding, &reference, &scope, &asked.value).map_err(Coded::refusal)?;
        Ok((reference, content))
    }

    /// `cred_open`: what the row gives its reader ([`Opened`]).
    pub(crate) fn open(&mut self, holder: &Holder, asked: &CredRow) -> Result<Opened> {
        let (reference, content) = self.content(holder, asked)?;
        let sessions = content.sessions().to_vec();
        let content = match &content {
            Content::Value(named) => {
                OpenedContent::Value(Zeroizing::new(named.value().expose().to_owned()))
            }
            // Its secret goes with `content`, wiped.
            Content::Connection(connection) => {
                OpenedContent::Connection(connection.public().iter().cloned().collect())
            }
            Content::Names(_) => {
                OpenedContent::Names(content.to_json().map_err(Coded::refusal)?.to_string())
            }
            Content::Tools(_) => return Err(no_secret(&reference, "value")),
        };
        Ok(Opened { content, sessions })
    }

    /// `cred_token`: the token `spec` for the Agora connection of the row,
    /// signed with its certificate, and its App ID.
    pub(crate) fn token(
        &mut self,
        holder: &Holder,
        asked: &CredRow,
        spec: &TokenSpec,
    ) -> Result<Opened> {
        let (reference, content) = self.content(holder, asked)?;
        let fields = match &content {
            Content::Connection(connection) if is_agora(&reference) => connection
                .public_field("app_id")
                .zip(connection.secret_field("certificate")),
            _ => None,
        };
        let (app_id, certificate) = fields.ok_or_else(|| no_secret(&reference, "certificate"))?;
        Ok(Opened {
            content: OpenedContent::Token {
                token: spec.build(app_id, certificate.expose())?,
                app_id: app_id.to_string(),
            },
            sessions: content.sessions().to_vec(),
        })
    }

    /// `cred_key`: what a start request carries in place of the row's
    /// reference: a named value's value, an Agora connection's App ID,
    /// another connection's `api_key`. For Atem's own code; no command
    /// prints it.
    pub(crate) fn key(&mut self, holder: &Holder, asked: &CredRow) -> Result<Opened> {
        let (reference, content) = self.content(holder, asked)?;
        let key = match &content {
            Content::Value(named) => named.value().expose(),
            Content::Connection(connection) => connection
                .public_field("app_id")
                .filter(|_| is_agora(&reference))
                .or_else(|| connection.secret_field("api_key").map(|key| key.expose()))
                .ok_or_else(|| no_secret(&reference, "api_key"))?,
            Content::Names(_) | Content::Tools(_) => return Err(no_secret(&reference, "value")),
        };
        Ok(Opened {
            content: OpenedContent::Value(Zeroizing::new(key.to_owned())),
            sessions: content.sessions().to_vec(),
        })
    }

    /// `cred_server`: the MCP server of the row, its secret members too. For
    /// Atem's own code, which starts the server or calls it; no command
    /// prints them.
    pub(crate) fn server(&mut self, holder: &Holder, asked: &CredRow) -> Result<Opened> {
        let (reference, content) = self.content(holder, asked)?;
        let connection = match &content {
            Content::Connection(connection) if mcp::server_name(&reference).is_some() => connection,
            _ => return Err(no_secret(&reference, "MCP server")),
        };
        let secret = |(name, value): &(String, Secret)| {
            (name.clone(), Zeroizing::new(value.expose().to_owned()))
        };
        Ok(Opened {
            content: OpenedContent::Server(ServerMembers {
                public: connection.public().iter().cloned().collect(),
                secret: connection.secret().iter().map(secret).collect(),
            }),
            sessions: content.sessions().to_vec(),
        })
    }
}

impl std::fmt::Debug for CredKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CredKeyring({} index, {} scope keys)",
            self.index.len(),
            self.scopes.len()
        )
    }
}
