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
//! 3. The scopes in order (`Scope::read_order`: the project's, then
//!    global), each decided from signed data only: a scope not in the
//!    directory is passed over; one in it that this read's grants don't
//!    hold at the pinned kid stops the read (exit 3, never a fallback);
//!    a granted one's manifest must come (exit 1) and be exactly its pin
//!    (exit 6), a manifest above the pin fetching the directory once more.
//! 4. A name the manifest lists: its one row (exit 1 when it doesn't come),
//!    exactly its manifest entry, then the cred agent opens the value under
//!    this read's scope grant.
//!
//! The manifests the order may need are asked in one `POST read` (manifest
//! only: no fetch logged), up to the first scope not granted; a value is
//! fetched only for the name and scope the read returns.
use std::collections::BTreeMap;

use atem_client::credentials::base_url::{DEFAULT_UPSTREAM, base_url_ok, key_ok};
use atem_client::credentials::read::{
    ManifestPin, PinnedManifest, ReadGrants, Signed, VerifiedDirectory, check_directory,
    check_manifest, check_row,
};
use atem_client::credentials::statements::Row;
use atem_client::credentials::value::{C1, ct_hash};
use atem_client::credentials::verify::{Device, VerifiedGrant, verify_grant, verify_row};
use atem_client::credentials::{CredResult, Floor, Refusal, RefusalClass, Scope};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use super::station::{CredStation, StationError};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::{CRED_LOCKED, Coded, CredNameRow, CredScope, LIST_UNAVAILABLE};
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

    fn station(error: StationError) -> Self {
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

    /// Exit 2: not found in any scope of the order.
    pub fn not_found() -> Self {
        Self::new(
            2,
            RefusalClass::NotListed.code(),
            "not found in this project or global",
        )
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

/// A value found: its scope, version and the value itself (wiped when
/// dropped).
pub struct Found {
    pub scope: Scope,
    pub version: u64,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Found({:?}, v{}, ..)", self.scope, self.version)
    }
}

/// One credential in a listing: its display name and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub version: u64,
}

/// One scope of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedScope {
    /// The scope, when this host can name it (`None`: a project whose key
    /// isn't known here).
    pub scope: Option<Scope>,
    pub scope_hmac: Hash32,
    /// `None`: in the directory, but not granted to this device at its
    /// current kid.
    pub names: Option<Vec<Listed>>,
}

/// Which credential the `credentials` launch mode's scope holds
/// (`resolve_anthropic`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// `ANTHROPIC_API_KEY`, sent upstream as `x-api-key`.
    ApiKey,
    /// `ANTHROPIC_AUTH_TOKEN`, sent as `Authorization: Bearer <token>`.
    AuthToken,
}

impl KeyKind {
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::ApiKey => API_KEY,
            KeyKind::AuthToken => AUTH_TOKEN,
        }
    }

    /// How the key proxy sends it upstream (the vectors' `header`).
    #[allow(
        dead_code,
        reason = "the credentials launch mode's key proxy reads it (not built yet)"
    )]
    pub fn header(self) -> &'static str {
        match self {
            KeyKind::ApiKey => "x-api-key",
            KeyKind::AuthToken => "authorization: Bearer",
        }
    }
}

pub const API_KEY: &str = "ANTHROPIC_API_KEY";
pub const AUTH_TOKEN: &str = "ANTHROPIC_AUTH_TOKEN";
pub const BASE_URL: &str = "ANTHROPIC_BASE_URL";

/// The launch mode's credential, all from one scope.
#[allow(
    dead_code,
    reason = "the credentials launch mode reads it (not built yet)"
)]
pub struct Resolved {
    pub scope: Scope,
    pub kind: KeyKind,
    pub credential: Zeroizing<String>,
    /// `ANTHROPIC_BASE_URL` of that scope, else `https://api.anthropic.com`.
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
    match scope {
        Scope::Global => "the global scope".into(),
        Scope::Project(key) => format!("the project scope ({key})"),
    }
}

/// The manifests asked so far in this read, by scope.
#[derive(Default)]
struct Manifests {
    asked: Vec<[u8; 32]>,
    served: BTreeMap<[u8; 32], SignedWire>,
}

/// One read's state once `GET device` was taken.
struct Opened {
    grants: ReadGrants,
    /// The wire of each grant `grants` holds, in its order: what the cred
    /// agent is handed for the grant this read verified.
    wires: Vec<GrantWire>,
    directory: VerifiedDirectory,
    /// The directory was fetched once more (a manifest above its pin).
    refetched: bool,
}

impl Opened {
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
    /// The directory fetched again names another index key: every hmac of
    /// the read is computed again under its index grant, and the scope
    /// tried again.
    Rotated,
}

/// A read's inputs: the host's committed device list (it judges every
/// signer), this device (`device_id` and pinned `device_pub`), the cred
/// directory (the floor, `cred/cred_floors.json` under `state.lock`), the
/// Station and the cred agent.
pub struct Reader<'a> {
    pub list: &'a Membership,
    pub device: &'a Device,
    pub cred: &'a CredPaths,
    pub station: &'a dyn CredStation,
    pub agent: &'a dyn CredAgentApi,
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

    /// `GET device`, its grants verified, the floor raised, the directory
    /// checked against it and recorded.
    fn open(&self) -> Result<Opened, Failure> {
        let view = self.station.device().map_err(Failure::station)?;
        // The grants that verify, in the order received, each with its
        // wire (a grant that doesn't decode or verify is ignored).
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
        let directory = match checked.map_err(Failure::refusal)? {
            Some(directory) => directory,
            // A verified grant (its `dir_counter` is at least 1) or this
            // host's floor shows a directory existed: withheld.
            None if raised > 0 => {
                return Err(Failure::unavailable(
                    "the Station sent no credentials directory, but this read's grants or this host's floor show one exists: it withholds it",
                ));
            }
            None => {
                return Err(Failure::new(
                    3,
                    RefusalClass::NoGrant.code(),
                    "this device has no credentials grant yet (the Station holds no credentials directory for this account)",
                ));
            }
        };
        Ok(Opened {
            grants,
            wires,
            directory,
            refetched: false,
        })
    }

    /// This read's index grant at the directory's `index_kid` (exit 3).
    fn index(&self, opened: &Opened) -> Result<GrantWire, Failure> {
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
        // The agent's bounds, a local limit: never an integrity failure.
        if scopes.len() > crate::memory::cred_keys::MAX_SCOPES
            || names.len() > crate::memory::cred_keys::MAX_NAMES
        {
            return Err(Failure::unavailable(format!(
                "more than {} scopes to read at once: this host knows too many projects to list them all (`atem cred list` without --all lists the current one)",
                crate::memory::cred_keys::MAX_SCOPES
            )));
        }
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
    fn reach(&self, opened: &Opened, scope_hmac: &Hash32) -> Result<Option<GrantWire>, Failure> {
        let Some(pin) = opened.directory.pin(scope_hmac) else {
            return Ok(None);
        };
        let grant = opened.grants.scope_grant(pin).map_err(Failure::refusal)?;
        opened.wire_of(grant).map(Some)
    }

    /// One `POST read` for the manifests `order` may need: each scope in
    /// the directory up to the first this read isn't granted.
    fn prefetch(&self, opened: &Opened, order: &[Hash32]) -> Result<Manifests, Failure> {
        let mut ask = Vec::new();
        for scope in order {
            match self.reach(opened, scope) {
                Ok(None) => continue,
                Ok(Some(_)) => ask.push(*scope),
                Err(_) => break,
            }
        }
        let mut manifests = Manifests::default();
        self.fetch_manifests(&mut manifests, &ask)?;
        Ok(manifests)
    }

    fn fetch_manifests(&self, manifests: &mut Manifests, scopes: &[Hash32]) -> Result<(), Failure> {
        // At most `wire::MAX_SCOPES` a request (`list --all` may ask more).
        for chunk in scopes.chunks(super::station::wire::MAX_SCOPES) {
            let served = self.station.manifests(chunk).map_err(Failure::station)?;
            for scope in chunk {
                manifests.asked.push(scope.0);
                if let Some(m) = served.get(&scope.0) {
                    manifests.served.insert(scope.0, m.clone());
                }
            }
        }
        Ok(())
    }

    /// `GET device` once more, for a manifest above its pin: the directory
    /// checked against the floor (and recorded), the manifests asked before
    /// dropped (the next scope asks again, against the new pins). Whether
    /// it names another index key (a rotation): then this read must hold
    /// the index grant at the new `index_kid`, else exit 1 (the Station
    /// serves the new grants with the new directory: a read again clears
    /// it), and its hmacs are computed again under it.
    fn refetch(&self, opened: &mut Opened, manifests: &mut Manifests) -> Result<bool, Failure> {
        let view = self.station.device().map_err(Failure::station)?;
        let directory = view
            .directory
            .as_ref()
            .ok_or_else(|| Failure::unavailable("the directory fetched again didn't come"))
            .and_then(signed_of)?;
        let checked = self.floor(|kept| check_directory(self.list, kept, &directory))?;
        let before = opened.directory.index_kid.clone();
        opened.directory = checked.map_err(Failure::refusal)?;
        opened.refetched = true;
        *manifests = Manifests::default();
        if opened.directory.index_kid == before {
            return Ok(false);
        }
        opened
            .grants
            .index_grant(&opened.directory)
            .map_err(|_| {
                Failure::unavailable(format!(
                    "the directory fetched again names a new index key ({}) this read holds no grant for; read again",
                    opened.directory.index_kid
                ))
            })?;
        Ok(true)
    }

    /// The pinned manifest of `scope_hmac` and the scope grant this read
    /// holds for it (`Reached`). A granted
    /// scope's manifest that doesn't come is exit 1, never a fallback; a
    /// manifest above its pin fetches the directory once more and must be
    /// exactly the new pin.
    fn scope_manifest(
        &self,
        opened: &mut Opened,
        manifests: &mut Manifests,
        scope_hmac: &Hash32,
    ) -> Result<Reached, Failure> {
        let Some(mut grant) = self.reach(opened, scope_hmac)? else {
            return Ok(Reached::NotInDirectory);
        };
        if !manifests.asked.contains(&scope_hmac.0) {
            self.fetch_manifests(manifests, &[*scope_hmac])?;
        }
        let Some(wire) = manifests.served.get(&scope_hmac.0) else {
            return Err(Failure::unavailable(
                "the manifest of a granted scope didn't come",
            ));
        };
        let manifest = signed_of(wire)?;
        let pinned = match check_manifest(self.list, &opened.directory, scope_hmac, &manifest)
            .map_err(Failure::refusal)?
        {
            ManifestPin::Pinned(m) => m,
            ManifestPin::AbovePin(_) if !opened.refetched => {
                if self.refetch(opened, manifests)? {
                    return Ok(Reached::Rotated);
                }
                let Some(again) = self.reach(opened, scope_hmac)? else {
                    return Ok(Reached::NotInDirectory);
                };
                grant = again;
                match check_manifest(self.list, &opened.directory, scope_hmac, &manifest)
                    .map_err(Failure::refusal)?
                {
                    ManifestPin::Pinned(m) => m,
                    ManifestPin::AbovePin(_) => return Err(above_pin()),
                }
            }
            ManifestPin::AbovePin(_) => return Err(above_pin()),
        };
        Ok(Reached::Pinned(pinned, grant))
    }

    /// The value of `name_hmac` in a pinned manifest that lists it: its
    /// row (exit 1 when it doesn't come), exactly its manifest entry, then
    /// opened by the cred agent under `grant`.
    fn value(
        &self,
        manifest: &PinnedManifest,
        grant: &GrantWire,
        name_hmac: &Hash32,
    ) -> Result<(Row, Zeroizing<String>), Failure> {
        let served = self
            .station
            .row(&manifest.scope_hmac, name_hmac)
            .map_err(Failure::station)?
            .ok_or_else(|| Failure::unavailable("the row of a listed name didn't come"))?;
        let row = signed_of(&served.row)?;
        let checked = check_row(
            self.list,
            manifest,
            name_hmac,
            &row,
            &served.value,
            &served.name,
        )
        .map_err(Failure::refusal)?;
        let value = self
            .agent
            .cred_open(grant, &served.row, &served.value)
            .map_err(Failure::agent)?;
        Ok((checked, value))
    }

    /// `atem cred get`: `name`'s value in the first scope of `order` that
    /// lists it, by "Reading"'s rules.
    pub fn get(&self, order: &[Scope], name: &str) -> Result<Found, Failure> {
        let mut opened = self.open()?;
        let mut hmacs = self.hmacs(&self.index(&opened)?, order, &[name])?;
        let mut manifests = self.prefetch(&opened, &scopes_of(&hmacs))?;
        let mut i = 0;
        while let Some(scope) = order.get(i) {
            let (scope_hmac, names) = hmacs[i].clone();
            match self
                .scope_manifest(&mut opened, &mut manifests, &scope_hmac)
                .map_err(|f| f.at(scope))?
            {
                Reached::Rotated => {
                    // Every scope decided again, under the new directory.
                    hmacs = self.hmacs(&self.index(&opened)?, order, &[name])?;
                    i = 0;
                    continue;
                }
                Reached::NotInDirectory => {}
                Reached::Pinned(manifest, grant) => {
                    if manifest.entry(&names[0]).is_some() {
                        let (row, value) = self
                            .value(&manifest, &grant, &names[0])
                            .map_err(|f| f.at(scope))?;
                        return Ok(Found {
                            scope: scope.clone(),
                            version: row.version,
                            value,
                        });
                    }
                }
            }
            i += 1;
        }
        Err(Failure::not_found())
    }

    /// `atem cred list`: the display names and versions of `order`'s scopes
    /// (display-name-only reads: no value fetched), in order. A scope not
    /// in the directory is left out; the first one in it that this read
    /// isn't granted stops the listing, as it stops `get` (exit 3).
    pub fn list(&self, order: &[Scope]) -> Result<Vec<ListedScope>, Failure> {
        let mut opened = self.open()?;
        let mut hmacs = self.hmacs(&self.index(&opened)?, order, &[])?;
        let mut manifests = self.prefetch(&opened, &scopes_of(&hmacs))?;
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(scope) = order.get(i) {
            let scope_hmac = hmacs[i].0;
            match self
                .scope_manifest(&mut opened, &mut manifests, &scope_hmac)
                .map_err(|f| f.at(scope))?
            {
                Reached::Rotated => {
                    // Every scope listed so far was under the old index.
                    hmacs = self.hmacs(&self.index(&opened)?, order, &[])?;
                    out.clear();
                    i = 0;
                    continue;
                }
                Reached::NotInDirectory => {}
                Reached::Pinned(manifest, grant) => {
                    let names = self
                        .display_names(&manifest, &grant)
                        .map_err(|f| f.at(scope))?;
                    out.push(ListedScope {
                        scope: Some(scope.clone()),
                        scope_hmac,
                        names: Some(names),
                    });
                }
            }
            i += 1;
        }
        Ok(out)
    }

    /// `atem cred list --all`: every scope in the directory, named when it
    /// is one of `known` (global, and the projects this host can name); a
    /// scope not granted to this device is listed as such, and the listing
    /// goes on.
    pub fn list_all(&self, known: &[Scope]) -> Result<Vec<ListedScope>, Failure> {
        let mut opened = self.open()?;
        let mut manifests = Manifests::default();
        // Once more from the start when a directory fetched again names
        // another index key (at most once: one fetch again a read).
        'listing: loop {
            let hmacs = self.hmacs(&self.index(&opened)?, known, &[])?;
            let named: Vec<([u8; 32], &Scope)> =
                hmacs.iter().map(|(h, _)| h.0).zip(known).collect();
            let pins: Vec<Hash32> = opened
                .directory
                .entries
                .iter()
                .map(|pin| pin.scope_hmac)
                .collect();
            if manifests.asked.is_empty() {
                let granted: Vec<Hash32> = pins
                    .iter()
                    .filter(|h| matches!(self.reach(&opened, h), Ok(Some(_))))
                    .copied()
                    .collect();
                self.fetch_manifests(&mut manifests, &granted)?;
            }
            let mut out = Vec::new();
            for scope_hmac in pins {
                let scope = named
                    .iter()
                    .find(|(h, _)| *h == scope_hmac.0)
                    .map(|(_, s)| (*s).clone());
                let at = |f: Failure| match &scope {
                    Some(s) => f.at(s),
                    None => f,
                };
                let listed = match self.reach(&opened, &scope_hmac) {
                    Err(_) => None,
                    Ok(_) => match self
                        .scope_manifest(&mut opened, &mut manifests, &scope_hmac)
                        .map_err(at)?
                    {
                        Reached::Rotated => continue 'listing,
                        // Gone from a directory fetched again.
                        Reached::NotInDirectory => continue,
                        Reached::Pinned(manifest, grant) => {
                            Some(self.display_names(&manifest, &grant).map_err(at)?)
                        }
                    },
                };
                out.push(ListedScope {
                    scope,
                    scope_hmac,
                    names: listed,
                });
            }
            return Ok(out);
        }
    }

    /// The display names of a pinned manifest's entries, each from its row
    /// (display-name-only: no value), checked as the shared core checks a
    /// row against its manifest entry, then opened by the cred agent.
    fn display_names(
        &self,
        manifest: &PinnedManifest,
        grant: &GrantWire,
    ) -> Result<Vec<Listed>, Failure> {
        let entries: Vec<Hash32> = manifest.entries.iter().map(|e| e.name_hmac).collect();
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let served = self
            .station
            .names(&manifest.scope_hmac, &entries)
            .map_err(Failure::station)?;
        let mut rows = Vec::new();
        let mut versions = Vec::new();
        for name_hmac in &entries {
            let view = served
                .get(&name_hmac.0)
                .ok_or_else(|| Failure::unavailable("the row of a listed name didn't come"))?;
            let row = signed_of(&view.row)?;
            let checked = check_name_row(self.list, manifest, name_hmac, &row, &view.name)
                .map_err(Failure::refusal)?;
            versions.push(checked.version);
            rows.push(CredNameRow {
                row: view.row.clone(),
                name: view.name.clone(),
            });
        }
        let names = self.agent.cred_names(grant, rows).map_err(Failure::agent)?;
        if names.len() != versions.len() {
            return Err(Failure::unavailable(
                "the cred agent answered cred_names with another count",
            ));
        }
        Ok(names
            .into_iter()
            .zip(versions)
            .map(|(name, version)| Listed { name, version })
            .collect())
    }

    /// The `credentials` launch mode's resolution ("The `credentials` launch
    /// mode"): the scopes in `order`, stopping at the first that holds
    /// `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_BASE_URL`;
    /// the credential, its kind and the base URL all from that one scope.
    pub fn resolve_anthropic(&self, order: &[Scope]) -> Result<Resolved, LaunchRefusal> {
        match self.resolve(order, true)? {
            Resolution::Resolved(r) => Ok(r),
            Resolution::Previewed(_) => unreachable!("values were read"),
        }
    }

    /// The launch sheet's preview of [`Reader::resolve_anthropic`]: the
    /// same walk on the directory, the grants and the manifests only (no
    /// value read, no fetch logged), so it can't check a value's form.
    pub fn preview_anthropic(&self, order: &[Scope]) -> Result<Previewed, LaunchRefusal> {
        match self.resolve(order, false)? {
            Resolution::Previewed(p) => Ok(p),
            Resolution::Resolved(_) => unreachable!("no value was read"),
        }
    }

    fn resolve(&self, order: &[Scope], values: bool) -> Result<Resolution, LaunchRefusal> {
        const NAMES: [&str; 3] = [API_KEY, AUTH_TOKEN, BASE_URL];
        let mut opened = self.open()?;
        let mut hmacs = self.hmacs(&self.index(&opened)?, order, &NAMES)?;
        let mut manifests = self.prefetch(&opened, &scopes_of(&hmacs))?;
        let mut i = 0;
        while let Some(scope) = order.get(i) {
            i += 1;
            let (scope_hmac, names) = hmacs[i - 1].clone();
            let (manifest, grant) = match self
                .scope_manifest(&mut opened, &mut manifests, &scope_hmac)
                .map_err(|f| f.at(scope))?
            {
                Reached::Rotated => {
                    // Every scope decided again, under the new directory.
                    hmacs = self.hmacs(&self.index(&opened)?, order, &NAMES)?;
                    i = 0;
                    continue;
                }
                Reached::NotInDirectory => continue,
                Reached::Pinned(manifest, grant) => (manifest, grant),
            };
            let [api, token, url] = [0, 1, 2].map(|i| manifest.entry(&names[i]).is_some());
            if !api && !token && !url {
                continue;
            }
            let words = scope_words(scope);
            let kind = match (api, token) {
                (true, true) => {
                    return Err(LaunchRefusal::no_key(
                        scope,
                        "both_kinds",
                        format!("{words} holds both {API_KEY} and {AUTH_TOKEN}: keep one"),
                    ));
                }
                (false, false) => {
                    return Err(LaunchRefusal::no_key(
                        scope,
                        "base_url_only",
                        format!(
                            "{words} holds {BASE_URL} and no key; its base URL never goes with another scope's key"
                        ),
                    ));
                }
                (true, false) => KeyKind::ApiKey,
                (false, true) => KeyKind::AuthToken,
            };
            if !values {
                return Ok(Resolution::Previewed(Previewed {
                    scope: scope.clone(),
                    kind,
                    base_url: url,
                }));
            }
            let key_hmac = &names[if kind == KeyKind::ApiKey { 0 } else { 1 }];
            let (_, credential) = self
                .value(&manifest, &grant, key_hmac)
                .map_err(|f| f.at(scope))?;
            if !key_ok(&credential) {
                return Err(LaunchRefusal::no_key(
                    scope,
                    "key_invalid",
                    format!(
                        "{words}: {} isn't 1 to 4,096 bytes of visible ASCII",
                        kind.name()
                    ),
                ));
            }
            let upstream = if url {
                let (_, base) = self
                    .value(&manifest, &grant, &names[2])
                    .map_err(|f| f.at(scope))?;
                if !base_url_ok(&base) {
                    return Err(LaunchRefusal::no_key(
                        scope,
                        "base_url_invalid",
                        format!(
                            "{words}: {BASE_URL} isn't an https URL with a DNS name (no user info, query or fragment)"
                        ),
                    ));
                }
                base.to_string()
            } else {
                DEFAULT_UPSTREAM.to_string()
            };
            return Ok(Resolution::Resolved(Resolved {
                scope: scope.clone(),
                kind,
                credential,
                upstream,
            }));
        }
        Err(LaunchRefusal {
            code: "no_key",
            detail: Some("none"),
            scope: None,
            text: format!("no scope holds {API_KEY}, {AUTH_TOKEN} or {BASE_URL}"),
        })
    }
}

enum Resolution {
    Resolved(Resolved),
    Previewed(Previewed),
}

/// The scope hmacs of a read's hmacs, in order.
fn scopes_of(hmacs: &[(Hash32, Vec<Hash32>)]) -> Vec<Hash32> {
    hmacs.iter().map(|(s, _)| *s).collect()
}

fn above_pin() -> Failure {
    Failure::new(
        6,
        RefusalClass::Mismatch.code(),
        "the manifest counter isn't the directory's pin",
    )
}

/// A row read for its display name only (`atem cred list`: no value text)
/// against its pinned manifest's entry: the shared core's `check_row`
/// without the value's own checks (its `c1.` kid and `ct_hash`, which need
/// the value), the same refusals in the same order. The core has no form
/// for a display-name-only read yet (Atem's reading).
fn check_name_row(
    list: &Membership,
    manifest: &PinnedManifest,
    name_hmac: &Hash32,
    row: &Signed,
    name_c1: &str,
) -> CredResult<Row> {
    let Some(entry) = manifest.entry(name_hmac) else {
        return Err(Refusal::new(
            RefusalClass::NotListed,
            "the name isn't in its manifest",
        ));
    };
    let r = verify_row(list, &row.statement, &row.signature, None)?;
    let mismatch = |reason: &str| Refusal::new(RefusalClass::Mismatch, reason);
    if r.scope_hmac != manifest.scope_hmac {
        return Err(mismatch("the row's scope_hmac isn't its manifest's"));
    }
    if r.name_hmac != *name_hmac || r.version != entry.version || r.ct_hash != entry.ct_hash {
        return Err(mismatch("the row isn't its manifest entry"));
    }
    if r.kid != manifest.kid {
        return Err(mismatch("the row's kid isn't its manifest's"));
    }
    if C1::parse(name_c1)?.kid() != r.kid {
        return Err(mismatch("the display name's c1. kid isn't the row's kid"));
    }
    if ct_hash(name_c1) != r.name_ct_hash {
        return Err(mismatch(
            "name_ct_hash isn't the SHA-256 of the display name's c1. text",
        ));
    }
    Ok(r)
}
