//! The cred agent's part of account Credentials' read path
//! (e2e-encryption.md "Reading", steps 3 and 7, and "Credentials: open
//! questions (#236)", question 6, agreed with Astation, #236 7671136081).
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
//! `name_hmac`s, a scope grant a value (to the one command that asked, on
//! the same-user socket) or display names. A refusal carries a code
//! (`Coded`, the socket's `code`): `cred_locked`, `list_unavailable`, or
//! the shared core's refusal class, so the caller's exit code is decided
//! by the same class the core gives.
use std::collections::HashMap;
use std::collections::hash_map::Entry;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use atem_client::credentials::grant::{SealedGrant, open_grant_with_secret};
use atem_client::credentials::names::Reference;
use atem_client::credentials::sealed::{Content, open_value};
use atem_client::credentials::statements::GrantType;
use atem_client::credentials::value::{C1, TextBinding, ct_hash, open_name};
use atem_client::credentials::verify::{Device, VerifiedGrant, verify_grant, verify_row};
use atem_client::credentials::{IndexKeys, Refusal, RefusalClass, Scope};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;

use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;

/// What the agent's `status` says it serves (`"creds": 1`): the ops of this
/// module (#236 question 6: added to protocol v2, no bump).
pub const CREDS_VERSION: u32 = 1;

/// `Response.code` of a credential op refused because the keys are locked
/// (or were never unlocked): `atem cred get` exit 4, the launch mode's
/// `cred_locked`.
pub const CRED_LOCKED: &str = "cred_locked";
/// `Response.code` of a credential op refused because the committed device
/// list can't judge a signer (none pinned, damaged, frozen or held): exit 5.
pub const LIST_UNAVAILABLE: &str = "list_unavailable";

/// The most scopes one `cred_hmacs` computes (a directory holds at most
/// 1,024).
pub const MAX_SCOPES: usize = 1024;
/// The most names one `cred_hmacs` computes in each scope.
pub const MAX_NAMES: usize = 16;
/// The most rows one `cred_names` opens (a manifest lists at most 1,024).
pub const MAX_ROWS: usize = 1024;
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

/// A scope as an op names it: its kind (`global`, `host`, `project` or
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

/// A row whose display name `cred_names` opens: the signed row and its
/// display name's `c1.` text (no value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredNameRow {
    pub row: SignedWire,
    pub name: String,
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

    /// The scope key of `grant` and the binding of `row` (verified with
    /// `value_c1` when given), the row in the grant's scope and kid.
    fn row_under(
        &mut self,
        holder: &Holder,
        grant: &GrantWire,
        row: &SignedWire,
        value_c1: Option<&str>,
    ) -> Result<(Zeroizing<[u8; 32]>, TextBinding, Hash32)> {
        let (verified, key) = self.scope_key(holder, grant)?;
        let (statement, signature) = signed_of(row)?;
        let row =
            verify_row(&holder.list, &statement, &signature, value_c1).map_err(Coded::refusal)?;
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
        Ok((key, binding, row.name_ct_hash))
    }

    /// `cred_open`: the value of `row`, the named value `name` in `scope`
    /// whose value's `c1.` text is `value_c1`, under the scope grant
    /// `grant`. The row's sealed JSON is read by the shared core's
    /// `open_value`; a row of another kind holds no value to hand over
    /// (`mismatch` when the name is a named value's, else `malformed`).
    pub(crate) fn open_value(
        &mut self,
        holder: &Holder,
        grant: &GrantWire,
        row: &SignedWire,
        value_c1: &str,
        name: &str,
        scope: &CredScope,
    ) -> Result<Zeroizing<String>> {
        let (key, binding, _) = self.row_under(holder, grant, row, Some(value_c1))?;
        let reference = Reference::parse(name).map_err(Coded::refusal)?;
        let scope = scope.scope()?;
        match open_value(&key, &binding, &reference, &scope, value_c1).map_err(Coded::refusal)? {
            Content::Value(named) => Ok(Zeroizing::new(named.value().expose().to_owned())),
            Content::Connection(_) | Content::Names(_) => Err(Coded::error(
                RefusalClass::Malformed.code(),
                "only a named value's row holds a value to read",
            )),
        }
    }

    /// `cred_names`: the display name of each row, under the scope grant
    /// `grant` (no value is read).
    pub(crate) fn open_names(
        &mut self,
        holder: &Holder,
        grant: &GrantWire,
        rows: &[CredNameRow],
    ) -> Result<Vec<String>> {
        if rows.len() > MAX_ROWS {
            return Err(Coded::error(
                RefusalClass::Malformed.code(),
                format!("at most {MAX_ROWS} rows a request"),
            ));
        }
        rows.iter()
            .map(|r| {
                let (key, binding, name_ct_hash) = self.row_under(holder, grant, &r.row, None)?;
                let c1 = C1::parse(&r.name).map_err(Coded::refusal)?;
                if c1.kid() != binding.kid || ct_hash(&r.name) != name_ct_hash {
                    return Err(Coded::error(
                        RefusalClass::Mismatch.code(),
                        "name_ct_hash isn't the SHA-256 of the display name's c1. text",
                    ));
                }
                open_name(&key, &binding, &r.name)
                    .map(|name| name.as_str().to_owned())
                    .map_err(Coded::refusal)
            })
            .collect()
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
