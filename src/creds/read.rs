//! The host's read of account Credentials (e2e-encryption.md "Reading",
//! steps 2 to 8; "Floors"; "Commands"; "The `credentials` launch mode"),
//! with the Station fetches between the shared core's checks
//! (`atem_client::credentials`, the one definition of every format and
//! check: nothing here parses or verifies a statement itself).
//!
//! One read, in order:
//! 1. `GET device`. The grant set of the read is exactly the verified
//!    grants that response carried (a grant that fails is ignored); each
//!    accepted grant's `dir_counter` raises the floor, then the directory
//!    is checked against it, and the floor is written (`cred/state.json`,
//!    under its lock) before anything from the directory is used.
//! 2. This read's index grant at the directory's `index_kid` (none: exit
//!    3), and the cred agent's `scope_hmac`s and `name_hmac`s under it.
//! 3. For a command, the list of names (`atem.names` in `global`, read as
//!    any row is), which says what a word means and whether a credential
//!    exists at all ([`Reader::find`], [`Reader::names`]).
//! 4. The scopes in order (`Place::order`: the repo's, the project's, this
//!    host's, then global), each decided from signed data only: a scope not
//!    in the directory is passed over; one in it that this read's grants
//!    don't hold at the pinned kid stops the read (exit 3, never a
//!    fallback); a granted one's manifest must come (exit 1) and be exactly
//!    its pin (exit 6), a manifest above the pin fetching the directory
//!    once more.
//! 5. A name the manifest lists: its one row (exit 1 when it doesn't come),
//!    exactly its manifest entry, then the cred agent opens it under this
//!    read's scope grant and answers by its kind (a kind that isn't its
//!    reference's is refused, exit 6). A row kept to other sessions than
//!    the caller's is passed over as if it weren't there.
//!
//! The manifests the order may need are asked in one `POST read` (manifest
//! only: no fetch logged), up to the first scope not granted; a row is
//! fetched only for the list of names and the name and scope the read
//! returns.
use std::collections::BTreeMap;

use atem_client::credentials::base_url::{
    DEFAULT_OPENAI_BASE_URL, DEFAULT_UPSTREAM, base_url_ok, key_ok,
};
use atem_client::credentials::names::NAMES_LIST;
use atem_client::credentials::read::{
    ManifestPin, PinnedManifest, ReadGrants, Signed, VerifiedDirectory, check_directory,
    check_manifest, check_row,
};
use atem_client::credentials::statements::Row;
use atem_client::credentials::verify::{Device, VerifiedGrant, verify_grant};
use atem_client::credentials::{Floor, NamesList, Reference, Refusal, RefusalClass, Scope};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use super::names::{self, HostDefault};
use super::place::{Place, Words};
use super::station::{CredStation, RowView, StationError};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::{
    CRED_LOCKED, Coded, CredScope, LIST_UNAVAILABLE, Opened, OpenedContent,
};
use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;
use crate::paths::CredPaths;

/// `cred_unavailable`: anything that can clear without a change to the
/// account's Credentials (exit 1).
pub const UNAVAILABLE: &str = "cred_unavailable";

/// Why a read gave no value: `atem cred get`'s exit code, a code (the
/// shared core's refusal class, `cred_unavailable`, `cred_locked` or
/// `list_unavailable`), the reason, and the scope the read stopped at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub exit: u8,
    pub code: String,
    pub detail: String,
    pub scope: Option<Scope>,
}

impl Failure {
    pub fn new(exit: u8, code: &str, detail: impl Into<String>) -> Self {
        Self {
            exit,
            code: code.into(),
            detail: detail.into(),
            scope: None,
        }
    }

    /// The shared core's refusal: its class's exit and code, its reason.
    pub fn refusal(refusal: Refusal) -> Self {
        Self::new(refusal.exit(), refusal.code(), refusal.reason)
    }

    /// Exit 1: the Station unreachable or refusing, something that didn't
    /// come, a running agent that didn't answer.
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(1, UNAVAILABLE, detail)
    }

    /// Exit 1: the Station's own failure, in its plain words.
    pub fn station(error: StationError) -> Self {
        Self::unavailable(format!("the Station: {error}"))
    }

    /// A cred agent op's refusal: `cred_locked` exit 4, `list_unavailable`
    /// exit 5, a credential refusal's class as the core decides it; any
    /// other failure (no answer, another build that doesn't know the op)
    /// exit 1.
    pub fn agent(error: anyhow::Error) -> Self {
        let Some(coded) = error.downcast_ref::<Coded>() else {
            return Self::unavailable(format!("the cred agent: {error:#}"));
        };
        let text = coded.text.clone();
        match coded.code.as_str() {
            CRED_LOCKED => Self::new(4, CRED_LOCKED, text),
            LIST_UNAVAILABLE => Self::new(5, LIST_UNAVAILABLE, text),
            code => match RefusalClass::of_code(code) {
                Some(class) => Self::new(class.exit(), class.code(), text),
                None => Self::unavailable(format!("the cred agent: {text}")),
            },
        }
    }

    /// Exit 2: `name` isn't in the list of names.
    pub fn not_listed(name: &str) -> Self {
        Self::new(2, RefusalClass::NotListed.code(), name)
    }

    /// Exit 3: no scope of the caller's gives it.
    pub fn no_access(detail: impl Into<String>) -> Self {
        Self::new(3, RefusalClass::NoGrant.code(), detail)
    }

    /// The scope the read stopped at.
    pub fn at(mut self, scope: &Scope) -> Self {
        self.scope.get_or_insert_with(|| scope.clone());
        self
    }

    /// The `credentials` launch mode's refusal for this exit
    /// ("Commands"'s table): 1 and 5 `cred_unavailable`, 2 `no_key`, 3
    /// `cred_no_grant`, 4 `cred_locked`, 6 `cred_integrity`.
    pub fn launch_code(&self) -> &'static str {
        match self.exit {
            2 => "no_key",
            3 => "cred_no_grant",
            4 => "cred_locked",
            6 => "cred_integrity",
            _ => UNAVAILABLE,
        }
    }
}

/// A statement as received, its base64 decoded (`malformed`, exit 6,
/// when it isn't standard base64).
fn signed_of(wire: &SignedWire) -> Result<Signed, Failure> {
    let malformed = |what: &str| {
        Failure::new(
            6,
            RefusalClass::Malformed.code(),
            format!("{what} isn't standard base64"),
        )
    };
    Ok(Signed {
        statement: STANDARD
            .decode(&wire.statement)
            .map_err(|_| malformed("a statement"))?,
        signature: STANDARD
            .decode(&wire.signature)
            .map_err(|_| malformed("a signature"))?,
    })
}

/// A credential found: its reference, the scope and version of its row, and
/// what the row gives (a value is wiped when dropped).
pub struct Found {
    pub reference: Reference,
    pub scope: Scope,
    pub version: u64,
    pub content: OpenedContent,
}

impl std::fmt::Debug for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Found({}, {:?}, v{}, ..)",
            self.reference.as_str(),
            self.scope,
            self.version
        )
    }
}

/// The list of names as read, and the scopes of the caller's order a lookup
/// can use: each in the directory and granted, up to the first in it that
/// isn't granted, which ends a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub list: NamesList,
    pub usable: Vec<Scope>,
}

/// Which credential the `credentials` launch mode's scope holds
/// (`resolve_anthropic`, `resolve_openai`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// `ANTHROPIC_API_KEY`, sent upstream as `x-api-key`.
    ApiKey,
    /// `ANTHROPIC_AUTH_TOKEN`, sent as `Authorization: Bearer <token>`.
    AuthToken,
    /// `OPENAI_API_KEY` (Codex), sent as `Authorization: Bearer <key>`.
    OpenAiApiKey,
}

impl KeyKind {
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::ApiKey => API_KEY,
            KeyKind::AuthToken => AUTH_TOKEN,
            KeyKind::OpenAiApiKey => OPENAI_API_KEY,
        }
    }

    /// How the key proxy sends it upstream (the vectors' `header`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn header(self) -> &'static str {
        match self {
            KeyKind::ApiKey => "x-api-key",
            KeyKind::AuthToken | KeyKind::OpenAiApiKey => "authorization: Bearer",
        }
    }
}

pub const API_KEY: &str = "ANTHROPIC_API_KEY";
pub const AUTH_TOKEN: &str = "ANTHROPIC_AUTH_TOKEN";
pub const BASE_URL: &str = "ANTHROPIC_BASE_URL";
pub const OPENAI_API_KEY: &str = "OPENAI_API_KEY";
pub const OPENAI_BASE_URL: &str = "OPENAI_BASE_URL";

/// Whose key a `credentials` launch resolves: Claude Code's Anthropic
/// credential, or Codex's OpenAI key. The same rule for both ("The
/// `credentials` launch mode", "The scope is one unit"): the first granted
/// scope in the order that holds one of the family's keys or its base URL
/// is where the key, its kind and the base URL all come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    Anthropic,
    OpenAi,
}

/// An `OPENAI_BASE_URL` that is exactly OpenAI's own host with no path (or
/// only `/`): the value takes `/v1` as OpenAI's SDKs do, so the agent's
/// `/responses` would 404 on every turn. Other hosts are left alone (a
/// gateway may have no `/v1`).
fn openai_base_lacks_v1(base: &str) -> bool {
    let rest = base.strip_prefix("https://").unwrap_or(base);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    rest.eq_ignore_ascii_case("api.openai.com")
}

#[cfg(test)]
mod openai_base_tests {
    use super::openai_base_lacks_v1 as lacks;

    #[test]
    fn only_openais_bare_host() {
        assert!(lacks("https://api.openai.com"));
        assert!(lacks("https://api.openai.com/"));
        assert!(lacks("https://API.openai.com"));
        assert!(!lacks("https://api.openai.com/v1"));
        assert!(!lacks("https://api.openai.com/v1/"));
        assert!(!lacks("https://api.openai.com:8443"));
        assert!(!lacks("https://gateway.example.com"));
        assert!(!lacks("https://openrouter.ai/api/v1"));
    }
}

impl KeyFamily {
    /// The key kinds a scope may hold (two at once is `both_kinds`).
    fn kinds(self) -> &'static [KeyKind] {
        match self {
            KeyFamily::Anthropic => &[KeyKind::ApiKey, KeyKind::AuthToken],
            KeyFamily::OpenAi => &[KeyKind::OpenAiApiKey],
        }
    }

    /// The scope's base URL's name.
    pub fn base_url(self) -> &'static str {
        match self {
            KeyFamily::Anthropic => BASE_URL,
            KeyFamily::OpenAi => OPENAI_BASE_URL,
        }
    }

    /// The upstream when the scope holds no base URL.
    pub fn default_upstream(self) -> &'static str {
        match self {
            KeyFamily::Anthropic => DEFAULT_UPSTREAM,
            KeyFamily::OpenAi => DEFAULT_OPENAI_BASE_URL,
        }
    }

    /// The names a resolution reads: the kinds' names, then the base URL.
    fn names(self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = self.kinds().iter().map(|k| k.name()).collect();
        names.push(self.base_url());
        names
    }
}

/// The launch mode's credential, all from one scope.
pub struct Resolved {
    pub scope: Scope,
    pub kind: KeyKind,
    pub credential: Zeroizing<String>,
    /// That scope's base URL (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`), else
    /// the family's default (`https://api.anthropic.com`,
    /// `https://api.openai.com/v1`: OpenAI's base URL has its `/v1`, as its
    /// SDKs take it).
    pub upstream: String,
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Resolved({:?}, {:?}, .., {})",
            self.scope, self.kind, self.upstream
        )
    }
}

/// What a launch sheet's preview learns from the directory, the grants and
/// the manifests only (no value read, so no fetch logged): the scope the
/// resolution would use, its key's kind and whether it names a base URL.
/// It promises nothing about the launch (a write may land between).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Previewed {
    pub scope: Scope,
    pub kind: KeyKind,
    pub base_url: bool,
}

/// The launch mode's refusal: its code, the detail (`base_url_only`,
/// `both_kinds`, `key_invalid`, `base_url_invalid`, `no_index_grant`,
/// `none`), the scope, and words naming the scope and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRefusal {
    pub code: &'static str,
    pub detail: Option<&'static str>,
    pub scope: Option<Scope>,
    pub text: String,
}

impl LaunchRefusal {
    fn no_key(scope: &Scope, detail: &'static str, text: String) -> Self {
        Self {
            code: "no_key",
            detail: Some(detail),
            scope: Some(scope.clone()),
            text,
        }
    }
}

impl From<Failure> for LaunchRefusal {
    fn from(failure: Failure) -> Self {
        let detail = (failure.code == RefusalClass::NoGrant.code() && failure.scope.is_none())
            .then_some("no_index_grant");
        Self {
            code: failure.launch_code(),
            detail,
            text: match &failure.scope {
                Some(scope) => format!("{}: {}", scope_words(scope), failure.detail),
                None => failure.detail.clone(),
            },
            scope: failure.scope,
        }
    }
}

/// How a scope is named in a message.
pub fn scope_words(scope: &Scope) -> String {
    match scope.id() {
        None => "the global scope".into(),
        Some(id) => format!("the {} scope ({id})", scope.kind()),
    }
}

/// The rows a `credentials` session's credential was last read from, kept
/// between its refreshes ("The `credentials` launch mode", "While the
/// session runs"): a refresh reads a row again only when its manifest
/// entry changed (no fetch logged a minute), else it checks the row it kept
/// again, its signer at the committed head included, and the cred agent
/// opens it again. Ciphertexts and signed statements only; the values are
/// never kept here.
#[derive(Default, Clone)]
pub struct KeptRows {
    rows: BTreeMap<([u8; 32], [u8; 32]), KeptRow>,
}

impl std::fmt::Debug for KeptRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeptRows({})", self.rows.len())
    }
}

#[derive(Clone)]
struct KeptRow {
    view: RowView,
    version: u64,
    ct_hash: Hash32,
}

impl KeptRows {
    /// How many rows are kept.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// The kept row of `name_hmac` in `manifest`'s scope, when it is still
    /// that manifest's entry (its version and `ct_hash`).
    fn current(&self, manifest: &PinnedManifest, name_hmac: &Hash32) -> Option<&RowView> {
        let kept = self.rows.get(&(manifest.scope_hmac.0, name_hmac.0))?;
        let entry = manifest.entry(name_hmac)?;
        (entry.version == kept.version && entry.ct_hash == kept.ct_hash).then_some(&kept.view)
    }

    fn keep(&mut self, scope_hmac: &Hash32, name_hmac: &Hash32, view: RowView, row: &Row) {
        self.rows.insert(
            (scope_hmac.0, name_hmac.0),
            KeptRow {
                view,
                version: row.version,
                ct_hash: row.ct_hash,
            },
        );
    }

    /// Only the rows of `used` stay (the resolution's own).
    fn retain(&mut self, used: &[([u8; 32], [u8; 32])]) {
        self.rows.retain(|key, _| used.contains(key));
    }
}

/// The manifests asked so far in this read, by scope.
#[derive(Default)]
struct Manifests {
    asked: Vec<[u8; 32]>,
    served: BTreeMap<[u8; 32], SignedWire>,
}

/// One read's state once `GET device` was taken.
struct Fetched {
    grants: ReadGrants,
    /// The wire of each grant `grants` holds, in its order: what the cred
    /// agent is handed for the grant this read verified.
    wires: Vec<GrantWire>,
    directory: VerifiedDirectory,
    /// The directory was fetched once more (a manifest above its pin).
    refetched: bool,
}

impl Fetched {
    /// The wire of `grant`, one of `grants`' own (found by its place).
    fn wire_of(&self, grant: &VerifiedGrant) -> Result<GrantWire, Failure> {
        self.grants
            .grants()
            .iter()
            .position(|g| std::ptr::eq(g, grant))
            .and_then(|i| self.wires.get(i))
            .cloned()
            .ok_or_else(|| Failure::unavailable("a grant this read verified isn't one it holds"))
    }
}

/// Where a scope stands in a read.
#[allow(
    clippy::large_enum_variant,
    reason = "one a scope of a read, moved once; boxing adds an allocation for nothing"
)]
enum Reached {
    /// Not in the directory: the order passes it over.
    NotInDirectory,
    /// Its manifest, exactly its pin, and this read's grant for it.
    Pinned(PinnedManifest, GrantWire),
}

/// Why a step of a read stops.
enum Stop {
    /// For good.
    Fail(Failure),
    /// What a write landing between two of the read's requests looks like
    /// (the Station keeps only the current manifest and row, each request
    /// read from its own snapshot): a manifest above its pin, a granted
    /// scope's manifest or a listed name's row that doesn't come, a row
    /// (or a name's row) that isn't its manifest entry. The read takes
    /// `GET device` once more and decides every scope again; the failure
    /// stands only when that was done already.
    Stale(Failure),
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Stop::Fail(failure)
    }
}

impl Stop {
    fn at(self, scope: &Scope) -> Self {
        match self {
            Stop::Fail(f) => Stop::Fail(f.at(scope)),
            Stop::Stale(f) => Stop::Stale(f.at(scope)),
        }
    }
}

/// A shared-core refusal of a row against its manifest entry: a validly
/// signed row that isn't the entry (`mismatch`) may be a write between the
/// requests; any other (malformed, a bad signature, a signer refused) is
/// for good.
fn row_refusal(refusal: Refusal) -> Stop {
    if refusal.class == RefusalClass::Mismatch {
        Stop::Stale(Failure::refusal(refusal))
    } else {
        Stop::Fail(Failure::refusal(refusal))
    }
}

/// One attempt at a read's walk: the read's state, the manifests asked in
/// it, and the scopes' hmacs under the read's index grant.
struct Walk<'o> {
    opened: &'o mut Fetched,
    manifests: &'o mut Manifests,
    hmacs: &'o [(Hash32, Vec<Hash32>)],
}

/// A read's inputs: the host's committed device list (it judges every
/// signer), this device (`device_id` and pinned `device_pub`), the cred
/// directory (the floor, `cred/cred_floors.json`, and the kept list of
/// names, under `state.lock`), the Station and the cred agent; and where it
/// is from (its session decides which rows kept to sessions it may use).
pub struct Reader<'a> {
    pub list: &'a Membership,
    pub device: &'a Device,
    pub cred: &'a CredPaths,
    pub station: &'a dyn CredStation,
    pub agent: &'a dyn CredAgentApi,
    pub place: &'a Place,
}

impl Reader<'_> {
    /// One step on the account's floor, under `state.lock` (written before
    /// it returns when it rose).
    fn floor<T>(&self, step: impl FnOnce(Floor) -> (Floor, T)) -> Result<T, Failure> {
        match super::floors::advance(self.cred, self.list.account_id(), step) {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(refusal)) => Err(Failure::refusal(refusal)),
            Err(error) => Err(Failure::unavailable(format!(
                "the credentials floor in cred/cred_floors.json: {error:#}"
            ))),
        }
    }

    /// One `GET device` taken: its grants that verify (each with its wire,
    /// in the order received; one that doesn't decode or verify is
    /// ignored), the floor raised by them, then its directory checked
    /// against the floor and recorded, all in one step on the floor. The
    /// directory is `None` when the Station sent none; the raised floor's
    /// counter says whether one existed.
    #[allow(clippy::type_complexity)]
    fn take(
        &self,
        view: super::station::DeviceView,
    ) -> Result<(ReadGrants, Vec<GrantWire>, Option<VerifiedDirectory>, u64), Failure> {
        let mut signed = Vec::new();
        let mut wires = Vec::new();
        for grant in view.grants {
            if let Ok(s) = signed_of(&grant.signed)
                && verify_grant(self.list, self.device, &s.statement, &s.signature).is_ok()
            {
                signed.push(s);
                wires.push(grant);
            }
        }
        let grants = ReadGrants::verify(self.list, self.device, &signed);
        if grants.grants().len() != wires.len() {
            return Err(Failure::unavailable(
                "the grants verified twice gave two answers",
            ));
        }
        let directory = view.directory.as_ref().map(signed_of).transpose()?;
        let (checked, raised) = self.floor(|kept| {
            let raised = match grants.raise(kept) {
                Ok(raised) => raised,
                Err(refusal) => return (kept, (Err(refusal), kept.counter())),
            };
            match &directory {
                None => (raised, (Ok(None), raised.counter())),
                Some(d) => {
                    let (next, checked) = check_directory(self.list, raised, d);
                    (next, (checked.map(Some), raised.counter()))
                }
            }
        })?;
        let directory = checked.map_err(Failure::refusal)?;
        Ok((grants, wires, directory, raised))
    }

    /// `GET device`, its grants verified, the floor raised, the directory
    /// checked against it and recorded; none when the account has no
    /// credentials directory yet.
    fn open(&self) -> Result<Option<Fetched>, Failure> {
        let view = self.station.device().map_err(Failure::station)?;
        let (grants, wires, directory, raised) = self.take(view)?;
        let directory = match directory {
            Some(directory) => directory,
            // A verified grant (its `dir_counter` is at least 1) or this
            // host's floor shows a directory existed: withheld.
            None if raised > 0 => {
                return Err(Failure::unavailable(
                    "the Station sent no credentials directory, but this read's grants or this host's floor show one exists: it withholds it",
                ));
            }
            None => return Ok(None),
        };
        Ok(Some(Fetched {
            grants,
            wires,
            directory,
            refetched: false,
        }))
    }

    /// `GET device` once more, when a step of the read looked like a write
    /// landing between its requests (`Stop::Stale`; at most once a read):
    /// its answer is one snapshot, so its directory and its grants replace
    /// the read's (the floor raised by those grants, the directory checked
    /// against it and recorded), and the manifests asked before are
    /// dropped. When the directory names another `index_kid` (an index-key
    /// rotation), the read's grants must hold the index grant at the new
    /// kid, else exit 1 (a read again clears it); the caller computes every
    /// hmac again under it. Whether it did.
    fn refetch(&self, opened: &mut Fetched, manifests: &mut Manifests) -> Result<bool, Failure> {
        let view = self.station.device().map_err(Failure::station)?;
        let (grants, wires, directory, _) = self.take(view)?;
        let directory = directory
            .ok_or_else(|| Failure::unavailable("the directory fetched again didn't come"))?;
        let rotated = directory.index_kid != opened.directory.index_kid;
        *opened = Fetched {
            grants,
            wires,
            directory,
            refetched: true,
        };
        *manifests = Manifests::default();
        if rotated {
            opened
                .grants
                .index_grant(&opened.directory)
                .map_err(|_| {
                    Failure::unavailable(format!(
                        "the directory fetched again names a new index key ({}) this read holds no grant for; read again",
                        opened.directory.index_kid
                    ))
                })?;
        }
        Ok(rotated)
    }

    /// The read's walk: `attempt` over the scopes' hmacs (of `scopes` and
    /// `names` under the read's index grant), once more after a `GET
    /// device` again when it stops `Stale` and none was taken yet (the
    /// hmacs computed again when the index key rotated), every scope
    /// decided again under the new directory. None when the account has no
    /// credentials directory yet.
    fn walk<T>(
        &self,
        scopes: &[Scope],
        names: &[&str],
        mut attempt: impl FnMut(&Self, Walk<'_>) -> Result<T, Stop>,
    ) -> Result<Option<T>, Failure> {
        let Some(mut opened) = self.open()? else {
            return Ok(None);
        };
        let mut manifests = Manifests::default();
        let mut hmacs = self.hmacs(&self.index(&opened)?, scopes, names)?;
        loop {
            let walk = Walk {
                opened: &mut opened,
                manifests: &mut manifests,
                hmacs: &hmacs,
            };
            match attempt(self, walk) {
                Ok(out) => return Ok(Some(out)),
                Err(Stop::Fail(failure)) => return Err(failure),
                Err(Stop::Stale(failure)) if opened.refetched => return Err(failure),
                Err(Stop::Stale(failure)) => {
                    let scope = failure.scope.clone();
                    let again = |f: Failure| match &scope {
                        Some(s) => f.at(s),
                        None => f,
                    };
                    if self.refetch(&mut opened, &mut manifests).map_err(again)? {
                        hmacs = self
                            .hmacs(&self.index(&opened).map_err(again)?, scopes, names)
                            .map_err(again)?;
                    }
                }
            }
        }
    }

    /// This read's index grant at the directory's `index_kid` (exit 3).
    fn index(&self, opened: &Fetched) -> Result<GrantWire, Failure> {
        let grant = opened.grants.index_grant(&opened.directory).map_err(|r| {
            Failure::new(
                3,
                r.code(),
                format!("this device has no credentials grant yet ({})", r.reason),
            )
        })?;
        opened.wire_of(grant)
    }

    /// Each scope's `scope_hmac` and the `name_hmac` of each name in it.
    fn hmacs(
        &self,
        index: &GrantWire,
        scopes: &[Scope],
        names: &[&str],
    ) -> Result<Vec<(Hash32, Vec<Hash32>)>, Failure> {
        let asked: Vec<CredScope> = scopes.iter().map(CredScope::from).collect();
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let answered = self
            .agent
            .cred_hmacs(index, asked, names.clone())
            .map_err(Failure::agent)?;
        let bad = || Failure::unavailable("the cred agent answered cred_hmacs with another shape");
        if answered.len() != scopes.len() {
            return Err(bad());
        }
        answered
            .into_iter()
            .map(|h| {
                let scope = Hash32::from_hex(&h.scope_hmac).map_err(|_| bad())?;
                if h.name_hmacs.len() != names.len() {
                    return Err(bad());
                }
                let names = h
                    .name_hmacs
                    .iter()
                    .map(|n| Hash32::from_hex(n).map_err(|_| bad()))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((scope, names))
            })
            .collect()
    }

    /// The scope grant this read holds at the kid the directory pins for
    /// `scope_hmac`: `None` when the scope isn't in the directory; exit 3
    /// when it is and no grant of this read is at that kid.
    fn reach(&self, opened: &Fetched, scope_hmac: &Hash32) -> Result<Option<GrantWire>, Failure> {
        let Some(pin) = opened.directory.pin(scope_hmac) else {
            return Ok(None);
        };
        let grant = opened.grants.scope_grant(pin).map_err(Failure::refusal)?;
        opened.wire_of(grant).map(Some)
    }

    /// One `POST read` for the manifests `order` may need, when none was
    /// asked in this attempt: each scope in the directory up to the first
    /// this read isn't granted.
    fn prefetch(&self, walk: &mut Walk<'_>) -> Result<(), Failure> {
        if !walk.manifests.asked.is_empty() {
            return Ok(());
        }
        let mut ask = Vec::new();
        for (scope, _) in walk.hmacs {
            match self.reach(walk.opened, scope) {
                Ok(None) => continue,
                Ok(Some(_)) => ask.push(*scope),
                Err(_) => break,
            }
        }
        self.fetch_manifests(walk.manifests, &ask)
    }

    fn fetch_manifests(&self, manifests: &mut Manifests, scopes: &[Hash32]) -> Result<(), Failure> {
        if scopes.is_empty() {
            return Ok(());
        }
        let served = self.station.manifests(scopes).map_err(Failure::station)?;
        for scope in scopes {
            manifests.asked.push(scope.0);
            if let Some(m) = served.get(&scope.0) {
                manifests.served.insert(scope.0, m.clone());
            }
        }
        Ok(())
    }

    /// The pinned manifest of `scope_hmac` and the scope grant this read
    /// holds for it (`Reached`). A granted scope's manifest that doesn't
    /// come (exit 1), or one above its pin (exit 6), is `Stale`: never a
    /// fallback.
    fn scope_manifest(&self, walk: &mut Walk<'_>, scope_hmac: &Hash32) -> Result<Reached, Stop> {
        let Some(grant) = self.reach(walk.opened, scope_hmac)? else {
            return Ok(Reached::NotInDirectory);
        };
        if !walk.manifests.asked.contains(&scope_hmac.0) {
            self.fetch_manifests(walk.manifests, &[*scope_hmac])?;
        }
        let Some(wire) = walk.manifests.served.get(&scope_hmac.0) else {
            return Err(Stop::Stale(Failure::unavailable(
                "the manifest of a granted scope didn't come",
            )));
        };
        let manifest = signed_of(wire)?;
        match check_manifest(self.list, &walk.opened.directory, scope_hmac, &manifest)
            .map_err(Failure::refusal)?
        {
            ManifestPin::Pinned(m) => Ok(Reached::Pinned(m, grant)),
            ManifestPin::AbovePin(_) => Err(Stop::Stale(above_pin())),
        }
    }

    /// The row of `name` in `scope`, whose pinned manifest lists it as
    /// `name_hmac`: exactly its manifest entry, then opened by the cred
    /// agent under `grant`. None when it is kept to other sessions than the
    /// caller's (designs/credentials.md "For one session"). A row that
    /// doesn't come (exit 1) or that isn't its entry (exit 6: a write, a
    /// delete or a kid rotation in between) is `Stale`. Taken from `kept`
    /// when it holds the row at its manifest entry (no Station fetch:
    /// checked again all the same), which keeps the row read here.
    fn row(
        &self,
        manifest: &PinnedManifest,
        grant: &GrantWire,
        name_hmac: &Hash32,
        (scope, name): (&Scope, &str),
        mut kept: Option<&mut KeptRows>,
    ) -> Result<Option<(Row, OpenedContent)>, Stop> {
        let served = match kept.as_ref().and_then(|k| k.current(manifest, name_hmac)) {
            Some(view) => view.clone(),
            None => self
                .station
                .row(&manifest.scope_hmac, name_hmac)
                .map_err(Failure::station)?
                .ok_or_else(|| {
                    Stop::Stale(Failure::unavailable("the row of a listed name didn't come"))
                })?,
        };
        let row = signed_of(&served.row)?;
        let checked = check_row(
            self.list,
            manifest,
            name_hmac,
            &row,
            &served.value,
            &served.name,
        )
        .map_err(row_refusal)?;
        let Opened { content, sessions } = self
            .agent
            .cred_open(grant, &served.row, &served.value, name, scope.into())
            .map_err(Failure::agent)?;
        if let Some(kept) = kept.as_mut() {
            kept.keep(&manifest.scope_hmac, name_hmac, served, &checked);
        }
        let mine = |session: &String| sessions.contains(session);
        if !sessions.is_empty() && !self.place.session.as_ref().is_some_and(mine) {
            return Ok(None);
        }
        Ok(Some((checked, content)))
    }

    /// The list of names in `global`, the last of `walk`'s scopes and
    /// `names[0]` its name's hmac there; empty when there is no such row.
    /// This host's copy of it is kept (`names::keep`).
    fn names_list(&self, walk: &mut Walk<'_>) -> Result<NamesList, Stop> {
        let at = |stop: Stop| stop.at(&Scope::Global);
        let Some((scope_hmac, names)) = walk.hmacs.last() else {
            return Ok(NamesList::empty());
        };
        let list = match self.scope_manifest(walk, scope_hmac).map_err(at)? {
            Reached::Pinned(manifest, grant) if manifest.entry(&names[0]).is_some() => {
                let row = self
                    .row(
                        &manifest,
                        &grant,
                        &names[0],
                        (&Scope::Global, NAMES_LIST),
                        None,
                    )
                    .map_err(at)?;
                match row {
                    Some((_, OpenedContent::Names(json))) => names::list_of(&json)
                        .map_err(|refusal| at(Stop::Fail(Failure::refusal(refusal))))?,
                    _ => return Err(at(Stop::Fail(another_kind()))),
                }
            }
            _ => NamesList::empty(),
        };
        let counter = walk.opened.directory.counter;
        names::keep(self.cred, self.list.account_id(), counter, &list)
            .map_err(|e| Failure::unavailable(format!("the list of names can't be kept: {e:#}")))?;
        Ok(list)
    }

    /// `atem cred list` and `atem cred default`: the list of names, read as
    /// any row is, and the scopes of `order` a lookup can use. No other row
    /// is read.
    pub fn names(&self, order: &[Scope]) -> Result<Listing, Failure> {
        let read = self.walk(order, &[NAMES_LIST], |reader, mut walk| {
            let list = reader.names_list(&mut walk)?;
            let mut usable = Vec::new();
            for (scope, (scope_hmac, _)) in order.iter().zip(walk.hmacs) {
                match reader.reach(walk.opened, scope_hmac) {
                    Ok(Some(_)) => usable.push(scope.clone()),
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            Ok(Listing { list, usable })
        })?;
        Ok(read.unwrap_or_else(|| Listing {
            list: NamesList::empty(),
            usable: Vec::new(),
        }))
    }

    /// `atem cred get`: the credential `word` means (a reference, or a
    /// service alone by its default, `defaults` being this host's), in the
    /// first scope of `order` that has it (designs/credentials.md
    /// "Lookup").
    pub fn find(
        &self,
        order: &[Scope],
        word: &str,
        defaults: &[HostDefault],
    ) -> Result<Found, Failure> {
        let words = Words {
            list: self.list,
            host_id: &self.device.device_id,
            place: self.place,
        };
        self.walk(order, &[NAMES_LIST], |reader, mut walk| {
            reader.prefetch(&mut walk)?;
            let list = reader.names_list(&mut walk)?;
            let reference = meant(&list, defaults, word, self.place)?;
            let mut listed = Vec::new();
            for entry in list.entries() {
                if entry.reference().same(&reference) {
                    listed.push(words.scopes(entry.scopes()));
                }
            }
            if listed.is_empty() {
                return Err(Failure::not_listed(reference.as_str()).into());
            }
            let is_for = format!("{} is for {}", reference.as_str(), listed.join(", "));
            let index = reader.index(walk.opened)?;
            let hmacs = reader.hmacs(&index, order, &[reference.as_str()])?;
            match reader.lookup(&mut walk, order, &hmacs, &reference) {
                Ok(Some(found)) => Ok(found),
                Ok(None) => Err(Failure::no_access(is_for).into()),
                Err(Stop::Fail(Failure {
                    exit: 3,
                    scope: Some(scope),
                    ..
                })) => Err(Failure::no_access(format!(
                    "{is_for}; the lookup stops at {}, whose key this host hasn't been given",
                    words.scope(&scope)
                ))
                .into()),
                Err(stop) => Err(stop),
            }
        })?
        .ok_or_else(|| Failure::not_listed(word))
    }

    /// `reference` in the first scope of `order` that has it, `hmacs` being
    /// the scopes' hmacs with its own.
    fn lookup(
        &self,
        walk: &mut Walk<'_>,
        order: &[Scope],
        hmacs: &[(Hash32, Vec<Hash32>)],
        reference: &Reference,
    ) -> Result<Option<Found>, Stop> {
        for (scope, (scope_hmac, names)) in order.iter().zip(hmacs) {
            let at = |stop: Stop| stop.at(scope);
            let Reached::Pinned(manifest, grant) =
                self.scope_manifest(walk, scope_hmac).map_err(at)?
            else {
                continue;
            };
            if manifest.entry(&names[0]).is_none() {
                continue;
            }
            let row = self
                .row(
                    &manifest,
                    &grant,
                    &names[0],
                    (scope, reference.as_str()),
                    None,
                )
                .map_err(at)?;
            if let Some((row, content)) = row {
                return Ok(Some(Found {
                    reference: reference.clone(),
                    scope: scope.clone(),
                    version: row.version,
                    content,
                }));
            }
        }
        Ok(None)
    }

    /// `name` in `order` as [`Reader::find`] looks it up, without the list
    /// of names (the shared vectors' reads have none): the value found.
    #[cfg(test)]
    pub fn get(&self, order: &[Scope], name: &str) -> Result<Found, Failure> {
        let reference = Reference::parse(name).map_err(Failure::refusal)?;
        self.walk(order, &[name], |reader, mut walk| {
            reader.prefetch(&mut walk)?;
            let hmacs = walk.hmacs;
            reader
                .lookup(&mut walk, order, hmacs, &reference)?
                .ok_or_else(|| Failure::not_listed(name).into())
        })?
        .ok_or_else(no_directory)
    }

    /// The `credentials` launch mode's resolution ("The `credentials` launch
    /// mode"): the scopes in `order`, stopping at the first that holds
    /// `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_BASE_URL`;
    /// the credential, its kind and the base URL all from that one scope.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn resolve_anthropic(&self, order: &[Scope]) -> Result<Resolved, LaunchRefusal> {
        self.resolve_key(KeyFamily::Anthropic, order)
    }

    /// Codex's `credentials` launch: [`Reader::resolve_anthropic`]'s rule
    /// with `OPENAI_API_KEY` (one kind, sent as a bearer token) and
    /// `OPENAI_BASE_URL`; an Anthropic key in a scope counts for nothing.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn resolve_openai(&self, order: &[Scope]) -> Result<Resolved, LaunchRefusal> {
        self.resolve_key(KeyFamily::OpenAi, order)
    }

    /// `family`'s resolution (`resolve_anthropic`, `resolve_openai`).
    pub fn resolve_key(
        &self,
        family: KeyFamily,
        order: &[Scope],
    ) -> Result<Resolved, LaunchRefusal> {
        match self.resolve(family, order, true, None)? {
            Resolution::Resolved(r) => Ok(r),
            Resolution::Previewed(_) => unreachable!("values were read"),
        }
    }

    /// The launch sheet's preview of [`Reader::resolve_anthropic`]: the
    /// same walk on the directory, the grants and the manifests only (no
    /// value read, no fetch logged), so it can't check a value's form.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn preview_anthropic(&self, order: &[Scope]) -> Result<Previewed, LaunchRefusal> {
        self.preview_key(KeyFamily::Anthropic, order)
    }

    /// `family`'s preview ([`Reader::preview_anthropic`]).
    pub fn preview_key(
        &self,
        family: KeyFamily,
        order: &[Scope],
    ) -> Result<Previewed, LaunchRefusal> {
        match self.resolve(family, order, false, None)? {
            Resolution::Previewed(p) => Ok(p),
            Resolution::Resolved(_) => unreachable!("no value was read"),
        }
    }

    /// A `credentials` session's refresh ("While the session runs"): the
    /// whole of [`Reader::resolve_anthropic`] (the directory against the
    /// floor, this read's grants, the manifest, an unlocked cred agent),
    /// but a row is fetched again only when its manifest entry changed
    /// since `kept` kept it; otherwise the kept row is checked again (its
    /// signer at the committed head included) and opened again. `kept`
    /// then holds only this resolution's rows.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn refresh_anthropic(
        &self,
        order: &[Scope],
        kept: &mut KeptRows,
    ) -> Result<Resolved, LaunchRefusal> {
        self.refresh_key(KeyFamily::Anthropic, order, kept)
    }

    /// `family`'s refresh ([`Reader::refresh_anthropic`]).
    pub fn refresh_key(
        &self,
        family: KeyFamily,
        order: &[Scope],
        kept: &mut KeptRows,
    ) -> Result<Resolved, LaunchRefusal> {
        match self.resolve(family, order, true, Some(kept))? {
            Resolution::Resolved(r) => Ok(r),
            Resolution::Previewed(_) => unreachable!("values were read"),
        }
    }

    fn resolve(
        &self,
        family: KeyFamily,
        order: &[Scope],
        values: bool,
        mut kept: Option<&mut KeptRows>,
    ) -> Result<Resolution, LaunchRefusal> {
        let names = family.names();
        let kinds = family.kinds();
        let base_url = family.base_url();
        // The walk's outcome is a decision (a resolution or one of its
        // refusals) or a failure; only failures go through `Stop`.
        self.walk(order, &names, |reader, mut walk| {
            reader.prefetch(&mut walk)?;
            // The rows this resolution read, which `kept` keeps.
            let mut used = Vec::new();
            for (scope, (scope_hmac, hmacs)) in order.iter().zip(walk.hmacs) {
                let at = |stop: Stop| stop.at(scope);
                let Reached::Pinned(manifest, grant) =
                    reader.scope_manifest(&mut walk, scope_hmac).map_err(at)?
                else {
                    continue;
                };
                let mut read = |i: usize| {
                    used.push((scope_hmac.0, hmacs[i].0));
                    reader
                        .value(
                            &manifest,
                            &grant,
                            &hmacs[i],
                            (scope, names[i]),
                            kept.as_deref_mut(),
                        )
                        .map_err(at)
                };
                // What the scope holds, by its place in `names` (the kinds,
                // then the base URL), with the value once read. A row in a
                // host's scope may be kept to other sessions, as if it
                // weren't there: only reading it says so.
                let mut held = BTreeMap::new();
                for i in (0..names.len()).filter(|i| manifest.entry(&hmacs[*i]).is_some()) {
                    if values && matches!(scope, Scope::Host(_)) {
                        if let Some(value) = read(i)? {
                            held.insert(i, Some(value));
                        }
                    } else {
                        held.insert(i, None);
                    }
                }
                if held.is_empty() {
                    continue;
                }
                let url = held.contains_key(&kinds.len());
                let keys: Vec<usize> = held.keys().copied().filter(|i| *i < kinds.len()).collect();
                let mut value = |i: usize| match held.remove(&i).flatten() {
                    Some(value) => Ok(value),
                    None => read(i)?.ok_or_else(|| at(Stop::Fail(another_kind()))),
                };
                let words = scope_words(scope);
                let at_kind = match keys.as_slice() {
                    [one] => *one,
                    [] => {
                        return Ok(Err(LaunchRefusal::no_key(
                            scope,
                            "base_url_only",
                            format!(
                                "{words} holds {base_url} and no key; its base URL never goes with another scope's key"
                            ),
                        )));
                    }
                    [a, b, ..] => {
                        return Ok(Err(LaunchRefusal::no_key(
                            scope,
                            "both_kinds",
                            format!(
                                "{words} holds both {} and {}: keep one",
                                kinds[*a].name(),
                                kinds[*b].name()
                            ),
                        )));
                    }
                };
                let kind = kinds[at_kind];
                if !values {
                    return Ok(Ok(Resolution::Previewed(Previewed {
                        scope: scope.clone(),
                        kind,
                        base_url: url,
                    })));
                }
                let credential = value(at_kind)?;
                if !key_ok(&credential) {
                    return Ok(Err(LaunchRefusal::no_key(
                        scope,
                        "key_invalid",
                        format!(
                            "{words}: {} isn't 1 to 4,096 bytes of visible ASCII",
                            kind.name()
                        ),
                    )));
                }
                let upstream = if url {
                    let base = value(kinds.len())?;
                    if !base_url_ok(&base) {
                        return Ok(Err(LaunchRefusal::no_key(
                            scope,
                            "base_url_invalid",
                            format!(
                                "{words}: {base_url} isn't an https URL with a DNS name (no user info, query or fragment)"
                            ),
                        )));
                    }
                    if family == KeyFamily::OpenAi && openai_base_lacks_v1(&base) {
                        return Ok(Err(LaunchRefusal::no_key(
                            scope,
                            "base_url_invalid",
                            format!(
                                "{words}: {base_url} is OpenAI's host with no path; it takes `/v1` (https://api.openai.com/v1)"
                            ),
                        )));
                    }
                    base.to_string()
                } else {
                    family.default_upstream().to_string()
                };
                if let Some(kept) = kept.as_deref_mut() {
                    kept.retain(&used);
                }
                return Ok(Ok(Resolution::Resolved(Resolved {
                    scope: scope.clone(),
                    kind,
                    credential,
                    upstream,
                })));
            }
            let listed = match names.as_slice() {
                [only] => only.to_string(),
                [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
                [] => String::new(),
            };
            Ok(Err(LaunchRefusal {
                code: "no_key",
                detail: Some("none"),
                scope: None,
                text: format!("no scope holds {listed}"),
            }))
        })?
        .ok_or_else(no_directory)?
    }

    /// The named value of [`Reader::row`], for a key's resolution.
    fn value(
        &self,
        manifest: &PinnedManifest,
        grant: &GrantWire,
        name_hmac: &Hash32,
        at: (&Scope, &str),
        kept: Option<&mut KeptRows>,
    ) -> Result<Option<Zeroizing<String>>, Stop> {
        match self.row(manifest, grant, name_hmac, at, kept)? {
            Some((_, OpenedContent::Value(value))) => Ok(Some(value)),
            Some(_) => Err(Stop::Fail(another_kind())),
            None => Ok(None),
        }
    }
}

/// What `word` means (designs/credentials.md "Lookup"): the credential of
/// that name or reference in `list`, else what the service `word` alone
/// means at `place`. Exit 2 when the list has neither; exit 1 with the
/// choices when the service has several credentials and no default.
fn meant(
    list: &NamesList,
    defaults: &[HostDefault],
    word: &str,
    place: &Place,
) -> Result<Reference, Failure> {
    if word.contains(':') || list.has_name(word) {
        return Reference::parse(word).map_err(|_| Failure::not_listed(word));
    }
    if let Some((reference, _)) = names::service_alone(list, defaults, word, place) {
        return Ok(reference);
    }
    let choices = list.service_alone(word, None).credentials;
    if choices.is_empty() {
        return Err(Failure::not_listed(word));
    }
    let choices: Vec<&str> = choices.iter().map(|r| r.as_str()).collect();
    Err(Failure::new(
        1,
        "no_default",
        format!(
            "{word} has no default here; name one of {}, or set one with `atem cred default`",
            choices.join(", ")
        ),
    ))
}

/// Exit 3: the account has no credentials directory yet.
fn no_directory() -> Failure {
    Failure::no_access(
        "this device has no credentials grant yet (the Station holds no credentials directory for this account)",
    )
}

/// The cred agent opened a row as another kind than its reference's: it
/// never does (the shared core refuses the row).
fn another_kind() -> Failure {
    Failure::unavailable("the cred agent opened a row as another kind than its name's")
}

enum Resolution {
    Resolved(Resolved),
    Previewed(Previewed),
}

fn above_pin() -> Failure {
    Failure::new(
        6,
        RefusalClass::Mismatch.code(),
        "the manifest counter isn't the directory's pin",
    )
}
