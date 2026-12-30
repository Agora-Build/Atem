//! One commit of credential writes, built for a manager's app
//! (credentials.md "The two kinds", "The list of names", "Scopes and keys";
//! e2e-encryption.md "Writing", "Versions and counters").
//!
//! A commit is what the Station takes all or nothing: the rows it writes,
//! each touched scope's next manifest, once, and one directory.
//! [`build_commit`] takes the state the manager verified (the directory,
//! the pinned manifests of the scopes the commit touches, the stored rows
//! it needs), the keys, the signer and the [`Change`]s, and gives the
//! sealed rows and a [`CredStatementRequest`] for every statement, with the
//! versions and counters by the rules ([`check_counter`]): a row's version
//! one above its manifest entry's (1 for a name the manifest doesn't
//! list), a touched manifest's counter one above its own, an added scope's
//! at the new directory's counter, the directory's one above the current
//! one (1 for the account's first).
//!
//! It refuses a commit that breaks a rule of the documents:
//! - a row's content must be what its reference and scope may hold
//!   ([`Content::check`]);
//! - **the list of names describes the rows.** After the commit, the list
//!   (the one the commit puts, else the committed one) names every row the
//!   commit puts, spelled as it is put, and none it deletes; a list the
//!   commit changes adds and drops exactly the rows the commit writes and
//!   deletes. A named value in a second scope so needs its own entry
//!   (Copy To). A row with `sessions` is never named, and a connection
//!   whose entry has no scope has no other row. The agent tools are no
//!   credential: the list never names their row;
//! - **a connection's rows are the same.** A commit that puts a
//!   connection puts it in every scope its entries name, with one content;
//! - **the agent tools** are over the committed row, which the commit is
//!   given and which opens: nothing is written over a row this crate can't
//!   read. What is on keeps the limit of its texts
//!   ([`AgentTools::check_to_save`]);
//! - the bounds (a sealed value's 65,536 bytes, a manifest's 1,024
//!   entries, a counter's 2^62) and a scope key's kid used once;
//! - **the size**: what the commit puts into the Station's request
//!   ([`Commit::size`]) is at most 15 MiB ([`MAX_COMMIT_SIZE`]).
//!
//! **Which confirmation** ([`Confirmation`]) is the builder's to say, from
//! the changes alone. A commit is routine, signed with no confirmation,
//! only when every change in it is one of:
//! - a connection's new version, in every scope its entries name, with the
//!   list unchanged ("A new key from the service"): each row put is over a
//!   committed row the commit was given, with the same public fields and
//!   the same sessions (none in both included), so only the secret
//!   changes. A row the manifest doesn't list, a committed row the commit
//!   lacks, a changed public field (`base_url`, `app_id`) or other
//!   sessions ask the fresh confirmation, and so does an MCP server's new
//!   secret, which the owner types;
//! - [`Change::RemoveSessions`]: session ids taken from a `sessions` row,
//!   or that row deleted when none is left ("For one session"), built from
//!   the committed row, nothing else changed;
//!
//! or when all it does is one of:
//! - the list of names with entries added, each a connection's with no
//!   scope, and nothing else changed: no entry it held, their order, or a
//!   default ("A connection ticked as a whole");
//! - the agent tools with entries they held ticked, given other scopes,
//!   moved or removed, a built-in entry's `text` removed, or a built-in
//!   entry added with no `text` ("A tick of the agent tools or of an MCP
//!   server"). An entry of the owner's added, or any new or changed `name`,
//!   `command` or `text`, asks the fresh confirmation;
//! - one MCP server's new version, in every scope its entries name, each
//!   row over a committed row the commit was given, with only `off`
//!   changed: the same secret, sessions and other public fields.
//!
//! Every other commit asks the owner's fresh confirmation.
//!
//! **A new index key** ([`Change::NewIndexKey`], when a host left the
//! list) renames every scope and every name, so its commit is one for the
//! whole account: every value and display name sealed again at its row's
//! version, every row and manifest signed under the new hmacs, one
//! directory at the new `index_kid`, and every key to grant again. A new
//! `scope_hmac` never appeared before, so its manifest starts at the new
//! directory's counter. Beside it the commit only deletes scopes and gives
//! scopes new keys: it writes no credential.
//!
//! The grants a commit calls for ([`KeyToGrant`]: the index key with the
//! account's first directory, an added scope's key, a scope's new key,
//! every key with a new index key) are sealed one host at a time with
//! [`grant_request`]; which hosts is [`super::holders`]'s.
use super::grant::{GrantFor, SealedGrant, seal_grant};
use super::holders::may_be_granted;
use super::index::{IndexKeys, Scope};
use super::list::NamesList;
use super::mcp;
use super::names::{NAMES_LIST, RefKind, Reference, TOOLS_LIST};
use super::read::{PinnedManifest, Signed, VerifiedDirectory, check_row};
use super::sealed::{self, Connection, Content, open_value};
use super::sign::{CredStatementRequest, check_counter, cred_statement_request};
use super::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, StatementKind, kid_ok,
};
use super::tools::AgentTools;
use super::value::{self, CredText, TextBinding, ct_hash, open_name};
use super::verify::{Device, signer_key};
use super::{CredResult, Refusal, RefusalClass};
use crate::encoding::Hash32;
use crate::membership::Membership;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The most a commit puts into the Station's request, counted as
/// [`Commit::size`]: 15 MiB, which leaves 1 MiB of the request's 16 MiB for
/// the JSON around it.
pub const MAX_COMMIT_SIZE: usize = 15 * 1024 * 1024;

/// A P-256 signature, `r ‖ s`.
const SIGNATURE_BYTES: usize = 64;
/// A sealed grant's encapsulated key: an X25519 public key.
const ENCAPPED_KEY_BYTES: usize = 32;
/// A sealed grant's ciphertext: the 32-byte key and the AEAD's tag.
const SEALED_KEY_BYTES: usize = 32 + 16;

/// The index key or a scope's key, with its kid. Wiped when dropped, never
/// printed.
#[derive(Clone, PartialEq, Eq)]
pub struct CredKey {
    kid: String,
    key: Zeroizing<[u8; 32]>,
}

impl CredKey {
    /// Refused (`malformed`): a kid that isn't 8 lowercase hex characters.
    pub fn new(kid: &str, key: &[u8; 32]) -> CredResult<CredKey> {
        if !kid_ok(kid) {
            return Err(Refusal::malformed("kid isn't 8 lowercase hex characters"));
        }
        Ok(CredKey {
            kid: kid.to_owned(),
            key: Zeroizing::new(*key),
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }
}

impl std::fmt::Debug for CredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredKey({})", self.kid)
    }
}

/// A row as the Station stores it: its signed statement and its two `c1.`
/// texts. The builder verifies it against its scope's pinned manifest
/// ([`check_row`]) before it uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRow {
    pub row: Signed,
    pub value_c1: String,
    pub name_c1: String,
}

/// A scope as the manager holds it now: its key (at its manifest's kid),
/// its manifest as the verified directory pins it, and the stored rows the
/// commit needs: every row of a scope that gets a new key, and of every
/// scope with a new index key; the row of the list of names (in `global`)
/// for a commit that puts or deletes a row, deletes a scope or changes the
/// list; the row of the agent tools for a commit that changes them; a row
/// whose sessions it changes; a connection's row it puts a new version of
/// (without it the commit asks the fresh confirmation).
#[derive(Debug, Clone)]
pub struct ScopeState {
    pub scope: Scope,
    pub key: CredKey,
    pub manifest: PinnedManifest,
    pub rows: Vec<StoredRow>,
}

/// What a commit is built on.
#[derive(Debug, Clone, Copy)]
pub struct CommitInput<'a> {
    /// The signer's own committed device list.
    pub list: &'a Membership,
    /// This app's device-list `device_id`.
    pub signer: &'a str,
    /// The index key, at the directory's `index_kid` (the first
    /// directory's, with none yet). A new one comes as a change.
    pub index: &'a CredKey,
    /// The verified current directory; none for an account with none yet.
    pub directory: Option<&'a VerifiedDirectory>,
    /// The scopes the commit touches, each once: every scope the directory
    /// holds, with a new index key.
    pub scopes: &'a [ScopeState],
}

/// One change of a commit.
#[derive(Debug, Clone)]
pub enum Change {
    /// A row: a new one, or its next version.
    Put {
        scope: Scope,
        reference: Reference,
        content: Content,
    },
    /// A row deleted.
    Delete { scope: Scope, reference: Reference },
    /// A scope the directory doesn't hold, with its first key.
    AddScope { scope: Scope, key: CredKey },
    /// A scope deleted with its rows.
    DeleteScope { scope: Scope },
    /// A scope's new key, at a new kid: each row sealed again at its
    /// version.
    NewKey { scope: Scope, key: CredKey },
    /// The account's new index key, at a new `index_kid`: every scope and
    /// every name renamed under it, each row sealed again at its version.
    /// Beside it only [`Change::DeleteScope`] and [`Change::NewKey`]; the
    /// commit is given every scope the directory holds with every stored
    /// row, a deleted one's too.
    NewIndexKey { key: CredKey },
    /// The list of names, put or changed: the `atem.names` row of
    /// `global`.
    Names(NamesList),
    /// The agent tools, put or changed: the `atem.tools` row of `global`.
    Tools(AgentTools),
    /// Session ids taken from a `sessions` row; the row deleted when none
    /// is left.
    RemoveSessions {
        scope: Scope,
        reference: Reference,
        sessions: Vec<String>,
    },
}

/// What the signer's key provider is asked for a commit's statements, or
/// for a host lock statement ([`super::host_lock`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confirmation {
    /// No confirmation: the commit only gives a connection that isn't an
    /// MCP server a new secret (its public fields and its sessions as
    /// committed), takes sessions away, lists connections with no scope, or
    /// ticks agent tools or an MCP server; the host lock statement moves no
    /// flag toward access.
    Routine,
    /// The owner's fresh confirmation, never a cached approval.
    Fresh,
}

impl Confirmation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confirmation::Routine => "routine",
            Confirmation::Fresh => "fresh",
        }
    }
}

/// A row a commit writes: its place, its two `c1.` texts and its
/// statement to sign.
#[derive(Debug, Clone)]
pub struct CommitRow {
    pub scope: Scope,
    pub scope_hmac: Hash32,
    pub name_hmac: Hash32,
    pub value_c1: String,
    pub name_c1: String,
    pub request: CredStatementRequest,
}

/// A row a commit deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedRow {
    pub scope_hmac: Hash32,
    pub name_hmac: Hash32,
}

/// A key to grant: which it is and the directory counter its grants
/// carry. A commit lists the keys it made; [`KeyToGrant::index`] and
/// [`KeyToGrant::scope`] name a key the committed directory already pins,
/// for a host that lacks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyToGrant {
    pub grant_type: GrantType,
    /// The scope, for a scope grant.
    pub scope: Option<Scope>,
    pub scope_hmac: Option<Hash32>,
    pub kid: String,
    pub dir_counter: u64,
}

impl KeyToGrant {
    /// The index key of a committed directory.
    pub fn index(directory: &VerifiedDirectory) -> KeyToGrant {
        KeyToGrant {
            grant_type: GrantType::Index,
            scope: None,
            scope_hmac: None,
            kid: directory.index_kid.clone(),
            dir_counter: directory.counter,
        }
    }

    /// The key of `scope` at the kid a committed directory pins. Refused
    /// (`mismatch`): the directory doesn't hold the scope under `index`.
    pub fn scope(
        directory: &VerifiedDirectory,
        index: &CredKey,
        scope: &Scope,
    ) -> CredResult<KeyToGrant> {
        let scope_hmac = IndexKeys::derive(index.key()).scope_hmac(scope);
        let pin = directory
            .pin(&scope_hmac)
            .ok_or_else(|| Refusal::mismatch("the directory doesn't hold the scope"))?;
        Ok(KeyToGrant {
            grant_type: GrantType::Scope,
            scope: Some(scope.clone()),
            scope_hmac: Some(scope_hmac),
            kid: pin.kid.clone(),
            dir_counter: directory.counter,
        })
    }
}

/// A commit, ready for the signing path: every statement's request (each
/// written row, each touched manifest once, the directory), what it
/// deletes, the keys to grant and the confirmation to ask.
#[derive(Debug, Clone)]
pub struct Commit {
    pub confirmation: Confirmation,
    /// The rows written, by `scope_hmac` then `name_hmac`.
    pub rows: Vec<CommitRow>,
    pub deleted_rows: Vec<DeletedRow>,
    /// The touched scopes' next manifests, by `scope_hmac`.
    pub manifests: Vec<CredStatementRequest>,
    /// The `scope_hmac`s the new directory no longer holds, their rows gone
    /// with them: the scopes deleted, and with a new index key every one of
    /// the directory before (the scopes that stay are written under their
    /// new `scope_hmac`).
    pub deleted_scopes: Vec<Hash32>,
    pub directory: CredStatementRequest,
    /// The keys this commit made, each to grant to the hosts its scope
    /// covers ([`grant_request`]); with a new index key every key again, as
    /// a scope grant names its `scope_hmac`.
    pub grants: Vec<KeyToGrant>,
    size: usize,
}

impl Commit {
    /// What the commit puts into the Station's request, in bytes, each part
    /// as the text that goes into its JSON: every statement as its base64
    /// (standard, with padding) with its signature's 88 characters; every
    /// `c1.` text as it is; and, for each key to grant, the grant of every
    /// host it may go to: its statement and signature, and the base64 of
    /// its two sealed parts (44 and 64 characters). Those hosts are the
    /// device list's: a `host` scope's one, a group's own, every current
    /// host for the index key, `global` and a repo (the list doesn't say
    /// which groups hold a repo, so a repo's count is the most it can
    /// be). At most [`MAX_COMMIT_SIZE`].
    pub fn size(&self) -> usize {
        self.size
    }

    /// Every statement to sign, in the commit's order: the rows, the
    /// manifests, the directory.
    pub fn requests(&self) -> impl Iterator<Item = &CredStatementRequest> {
        self.rows
            .iter()
            .map(|row| &row.request)
            .chain(&self.manifests)
            .chain(std::iter::once(&self.directory))
    }
}

/// Builds the commit of `changes` on `input`, sealing with fresh random
/// nonces. Refused, in this order: a signer that may not sign
/// ([`signer_key`]'s classes); a state that isn't the directory's (a
/// manifest that isn't its pin, a key at another kid, a stored row that
/// isn't its manifest's entry: `mismatch`, or [`check_row`]'s refusal); a
/// new index key ([`Change::NewIndexKey`]) with another change beside it
/// than it takes (`malformed`), then with no directory, at a kid used
/// before, or without a scope or a stored row of the account (`mismatch`);
/// a change that breaks a rule (`malformed`; `not_listed` for a row to
/// delete that its manifest doesn't list); a counter out of its rule
/// (`counter_refused`); for a new index key, a stored row whose display
/// name isn't its name (`mismatch`); a commit over its size
/// ([`MAX_COMMIT_SIZE`]: `too_large`).
pub fn build_commit(input: &CommitInput<'_>, changes: &[Change]) -> CredResult<Commit> {
    let mut fresh = value::fresh_nonce;
    build(input, changes, &mut fresh)
}

/// [`build_commit`] with given nonces (two per sealed row, the value's
/// then the display name's, rows by `scope_hmac` then `name_hmac`), for
/// the known-answer vectors only (feature `test-vectors`; never exported
/// in an app's package). A nonce must never be used twice under one key.
#[cfg(feature = "test-vectors")]
pub fn build_commit_with_nonces(
    input: &CommitInput<'_>,
    changes: &[Change],
    nonces: &mut dyn FnMut() -> [u8; 24],
) -> CredResult<Commit> {
    build(input, changes, nonces)
}

/// What a commit does to one row.
enum RowChange {
    Put {
        reference: Reference,
        content: Content,
    },
    Delete,
}

/// What a change asks of one row.
enum Asked<'a> {
    Put(Content),
    Delete,
    Ended(&'a [String]),
}

/// A scope while its commit is built.
struct Work<'a> {
    scope: Scope,
    state: Option<&'a ScopeState>,
    /// The stored rows given, verified, by `name_hmac`.
    rows: BTreeMap<[u8; 32], &'a StoredRow>,
    /// An added scope's first key, or a new key.
    key: Option<&'a CredKey>,
    added: bool,
    deleted: bool,
    changes: BTreeMap<[u8; 32], RowChange>,
}

impl<'a> Work<'a> {
    fn new(scope: &Scope) -> Work<'a> {
        Work {
            scope: scope.clone(),
            state: None,
            rows: BTreeMap::new(),
            key: None,
            added: false,
            deleted: false,
            changes: BTreeMap::new(),
        }
    }

    fn entry(&self, name_hmac: &Hash32) -> Option<&'a ManifestEntry> {
        self.state.and_then(|state| state.manifest.entry(name_hmac))
    }

    fn change(&mut self, name_hmac: Hash32, change: RowChange) -> CredResult<()> {
        if self.changes.insert(name_hmac.0, change).is_some() {
            return Err(Refusal::malformed("a row is changed once in a commit"));
        }
        Ok(())
    }

    /// The committed row of `name_hmac` opened: its content and its display
    /// name. `None` when the commit wasn't given it.
    fn open(
        &self,
        account: &str,
        scope_hmac: &Hash32,
        entry: &ManifestEntry,
    ) -> CredResult<Option<(Reference, Content)>> {
        let (Some(state), Some(row)) = (self.state, self.rows.get(&entry.name_hmac.0)) else {
            return Ok(None);
        };
        let binding = TextBinding {
            account: account.to_owned(),
            scope_hmac: *scope_hmac,
            kid: state.key.kid().to_owned(),
            name_hmac: entry.name_hmac,
            version: entry.version,
        };
        let reference = open_name(state.key.key(), &binding, &row.name_c1)?;
        let content = open_value(
            state.key.key(),
            &binding,
            &reference,
            &self.scope,
            &row.value_c1,
        )?;
        Ok(Some((reference, content)))
    }
}

fn lacks_scope() -> Refusal {
    Refusal::malformed("the commit lacks the state of a scope it changes")
}

fn lacks_row() -> Refusal {
    Refusal::malformed("the commit lacks a stored row it needs")
}

fn not_listed() -> Refusal {
    Refusal::new(RefusalClass::NotListed, "the name isn't in its manifest")
}

/// The new index key of a commit that rotates it, once the commit is one
/// for the whole account: beside it only scopes deleted and given new
/// keys, a kid the directory doesn't show as used, and every scope the
/// directory holds given with every stored row.
fn new_index_key<'a>(
    input: &CommitInput<'_>,
    changes: &'a [Change],
    work: &BTreeMap<[u8; 32], Work<'_>>,
) -> CredResult<Option<&'a CredKey>> {
    let Some(key) = changes.iter().find_map(|change| match change {
        Change::NewIndexKey { key } => Some(key),
        _ => None,
    }) else {
        return Ok(None);
    };
    let others = changes
        .iter()
        .filter(|change| !matches!(change, Change::DeleteScope { .. } | Change::NewKey { .. }))
        .count();
    if others != 1 {
        return Err(Refusal::malformed(
            "beside a new index key a commit only deletes scopes and gives scopes new keys",
        ));
    }
    let directory = input.directory.ok_or_else(|| {
        Refusal::mismatch("a new index key replaces a directory's: the account has no directory")
    })?;
    if key.kid() == directory.index_kid || directory.entries.iter().any(|pin| pin.kid == key.kid())
    {
        return Err(Refusal::mismatch("the new index key's kid was used before"));
    }
    for pin in &directory.entries {
        if !work.contains_key(&pin.scope_hmac.0) {
            return Err(Refusal::mismatch(format!(
                "a new index key renames every scope: the commit lacks {}",
                pin.scope_hmac.to_hex()
            )));
        }
    }
    for (scope_hmac, scoped) in work {
        let entries = scoped
            .state
            .iter()
            .flat_map(|state| &state.manifest.entries);
        for entry in entries {
            if !scoped.rows.contains_key(&entry.name_hmac.0) {
                return Err(Refusal::mismatch(format!(
                    "a new index key renames every row: the commit lacks {} of the scope {}",
                    entry.name_hmac.to_hex(),
                    Hash32(*scope_hmac).to_hex()
                )));
            }
        }
    }
    Ok(Some(key))
}

fn same_sessions(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|id| b.contains(id))
}

/// Whether a connection's new content is its committed row's with nothing
/// but the secret changed: the same public fields and the same sessions
/// (none in both included).
fn only_secret_differs(committed: &Content, content: &Content) -> bool {
    match (committed, content) {
        (Content::Connection(old), Content::Connection(new)) => {
            old.public() == new.public() && same_sessions(committed.sessions(), content.sessions())
        }
        _ => false,
    }
}

/// Whether an MCP server's new content is its committed row's with nothing
/// but `off` changed.
fn only_off_differs(committed: &Content, content: &Content) -> bool {
    let (Content::Connection(old), Content::Connection(new)) = (committed, content) else {
        return false;
    };
    let others = |connection: &Connection| -> Vec<(String, String)> {
        let public = connection.public().iter();
        public.filter(|(name, _)| name != "off").cloned().collect()
    };
    others(old) == others(new)
        && old.secret() == new.secret()
        && same_sessions(committed.sessions(), content.sessions())
}

/// Whether every change puts a row of one MCP server.
fn one_mcp_server(changes: &[Change]) -> bool {
    let mut servers = changes.iter().map(|change| match change {
        Change::Put { reference, .. } => mcp::server_name(reference).and(Some(reference)),
        _ => None,
    });
    let first = servers.next().flatten();
    first.is_some_and(|first| servers.all(|other| other.is_some_and(|other| other.same(first))))
}

fn build(
    input: &CommitInput<'_>,
    changes: &[Change],
    nonce: &mut dyn FnMut() -> [u8; 24],
) -> CredResult<Commit> {
    let account = input.list.account_id();
    signer_key(input.list, input.signer)?;
    if let Some(directory) = input.directory {
        if directory.account != account {
            return Err(Refusal::mismatch("another account"));
        }
        if directory.index_kid != input.index.kid() {
            return Err(Refusal::mismatch(
                "the index key's kid isn't the directory's",
            ));
        }
    }
    if changes.is_empty() {
        return Err(Refusal::malformed("a commit changes something"));
    }
    let index = IndexKeys::derive(input.index.key());
    let hmac_of = |scope: &Scope| index.scope_hmac(scope);
    let name_of = |scope: &Scope, reference: &Reference| {
        index.name_hmac(&index.scope_hmac(scope), reference.as_str())
    };

    // The state given, against the directory.
    let mut work: BTreeMap<[u8; 32], Work<'_>> = BTreeMap::new();
    for state in input.scopes {
        let not_pinned = || Refusal::mismatch("a scope's manifest isn't the directory's pin");
        let scope_hmac = hmac_of(&state.scope);
        let manifest = &state.manifest;
        if manifest.scope_hmac != scope_hmac {
            return Err(Refusal::mismatch(
                "a scope's manifest isn't that scope's under the index key",
            ));
        }
        let pin = input
            .directory
            .and_then(|directory| directory.pin(&scope_hmac))
            .ok_or_else(not_pinned)?;
        if pin.manifest_counter != manifest.counter
            || pin.manifest_hash != manifest.hash()
            || pin.kid != manifest.kid
        {
            return Err(not_pinned());
        }
        if state.key.kid() != manifest.kid {
            return Err(Refusal::mismatch(
                "a scope's key isn't at its manifest's kid",
            ));
        }
        let mut scoped = Work::new(&state.scope);
        scoped.state = Some(state);
        for row in &state.rows {
            let name_hmac = Row::parse(&row.row.statement)?.name_hmac;
            check_row(
                input.list,
                manifest,
                &name_hmac,
                &row.row,
                &row.value_c1,
                &row.name_c1,
            )?;
            if scoped.rows.insert(name_hmac.0, row).is_some() {
                return Err(Refusal::malformed("a stored row is given once"));
            }
        }
        if work.insert(scope_hmac.0, scoped).is_some() {
            return Err(Refusal::malformed("a scope's state is given once"));
        }
    }

    let new_index = new_index_key(input, changes, &work)?;

    // The scopes added, deleted and given a new key.
    let once = || Refusal::malformed("a scope is added, deleted or given a new key once");
    let mut kids: BTreeSet<&str> = input
        .directory
        .iter()
        .flat_map(|directory| directory.entries.iter().map(|pin| pin.kid.as_str()))
        .collect();
    for change in changes {
        let (scope, key) = match change {
            Change::AddScope { scope, key } | Change::NewKey { scope, key } => (scope, Some(key)),
            Change::DeleteScope { scope } => (scope, None),
            _ => continue,
        };
        let scope_hmac = hmac_of(scope);
        let pinned = input
            .directory
            .is_some_and(|directory| directory.pin(&scope_hmac).is_some());
        if key.is_some_and(|key| !kids.insert(key.kid())) {
            return Err(Refusal::malformed(
                "a scope key's kid is used once in the account",
            ));
        }
        match change {
            Change::AddScope { .. } => {
                if pinned {
                    return Err(Refusal::mismatch(
                        "the directory already holds a scope the commit adds",
                    ));
                }
                let mut scoped = Work::new(scope);
                scoped.added = true;
                scoped.key = key;
                if work.insert(scope_hmac.0, scoped).is_some() {
                    return Err(once());
                }
            }
            Change::DeleteScope { .. } => {
                if !pinned {
                    return Err(Refusal::mismatch(
                        "the directory doesn't hold a scope the commit deletes",
                    ));
                }
                let scoped = work.entry(scope_hmac.0).or_insert_with(|| Work::new(scope));
                if scoped.deleted || scoped.key.is_some() {
                    return Err(once());
                }
                scoped.deleted = true;
            }
            _ => {
                let scoped = work.get_mut(&scope_hmac.0).ok_or_else(lacks_scope)?;
                if scoped.added || scoped.deleted || scoped.key.is_some() {
                    return Err(once());
                }
                scoped.key = key;
            }
        }
    }

    // The rows put and deleted.
    let names_reference = Reference::parse(NAMES_LIST)?;
    let tools_reference = Reference::parse(TOOLS_LIST)?;
    let is_a_credential = |reference: &Reference| match reference.kind() {
        RefKind::Value | RefKind::Connection => Ok(()),
        RefKind::Names => Err(Refusal::malformed(
            "the list of names is changed as the list",
        )),
        RefKind::Tools => Err(Refusal::malformed("the agent tools are changed as a whole")),
    };
    let mut new_list: Option<&NamesList> = None;
    for change in changes {
        let (scope, reference, asked) = match change {
            Change::Put {
                scope,
                reference,
                content,
            } => {
                is_a_credential(reference)?;
                content.check(reference, scope)?;
                (scope, reference, Asked::Put(content.clone()))
            }
            Change::Delete { scope, reference } => {
                is_a_credential(reference)?;
                (scope, reference, Asked::Delete)
            }
            Change::Names(list) => {
                new_list = Some(list);
                let content = Content::names(list.clone());
                (&Scope::Global, &names_reference, Asked::Put(content))
            }
            Change::Tools(tools) => {
                tools.check_to_save()?;
                let content = Content::tools(tools.clone());
                (&Scope::Global, &tools_reference, Asked::Put(content))
            }
            Change::RemoveSessions {
                scope,
                reference,
                sessions,
            } => {
                if !matches!(scope, Scope::Host(_)) {
                    return Err(Refusal::malformed(
                        "only a row in a host scope carries sessions",
                    ));
                }
                if !sealed::sessions_ok(sessions) {
                    return Err(Refusal::malformed(
                        "sessions is 1 to 32 session ids, each once",
                    ));
                }
                (scope, reference, Asked::Ended(sessions))
            }
            _ => continue,
        };
        let scope_hmac = hmac_of(scope);
        let name_hmac = name_of(scope, reference)?;
        let scoped = work.get_mut(&scope_hmac.0).ok_or_else(lacks_scope)?;
        if scoped.deleted {
            return Err(Refusal::malformed("a deleted scope takes no other change"));
        }
        let row = match asked {
            Asked::Put(content) => RowChange::Put {
                reference: reference.clone(),
                content,
            },
            Asked::Delete => {
                scoped.entry(&name_hmac).ok_or_else(not_listed)?;
                RowChange::Delete
            }
            // The committed row without the sessions that ended, nothing
            // else changed; deleted when none is left.
            Asked::Ended(ended) => {
                let entry = scoped.entry(&name_hmac).ok_or_else(not_listed)?;
                let (reference, content) = scoped
                    .open(account, &scope_hmac, entry)?
                    .ok_or_else(lacks_row)?;
                if content.sessions().is_empty() {
                    return Err(Refusal::mismatch("the row carries no sessions"));
                }
                if !ended.iter().any(|id| content.sessions().contains(id)) {
                    return Err(Refusal::mismatch("the row carries none of those sessions"));
                }
                match content.without_sessions(ended) {
                    Some(content) => RowChange::Put { reference, content },
                    None => RowChange::Delete,
                }
            }
        };
        scoped.change(name_hmac, row)?;
    }

    // The list of names describes the rows.
    let listed = changes.iter().any(|change| {
        matches!(
            change,
            Change::Put { .. }
                | Change::Delete { .. }
                | Change::DeleteScope { .. }
                | Change::Names(_)
        )
    });
    // "A connection ticked as a whole": the list's change, alone.
    let mut ticked = false;
    if listed {
        let old_list = match committed_global(input, &index, &work, &names_reference)? {
            Some(Content::Names(list)) => list,
            _ => NamesList::empty(),
        };
        let list = new_list.unwrap_or(&old_list);
        check_list(changes, &old_list, list, new_list.is_some(), &name_of)?;
        ticked = matches!(changes, [Change::Names(_)]) && only_ticks(&old_list, list);
    }
    // The agent tools, over the ones committed.
    for change in changes {
        if let Change::Tools(tools) = change {
            let old = match committed_global(input, &index, &work, &tools_reference)? {
                Some(Content::Tools(old)) => old,
                _ => AgentTools::empty(),
            };
            ticked = changes.len() == 1 && tools.only_ticks(&old);
        }
    }

    // Which confirmation. An MCP server's tick is the commit's one thing,
    // so nothing else routine is in it.
    let mut routine = true;
    let mut switched = one_mcp_server(changes);
    for change in changes {
        routine &= match change {
            Change::RemoveSessions { .. } => true,
            Change::Names(_) | Change::Tools(_) => ticked,
            Change::Put {
                scope,
                reference,
                content,
            } if reference.kind() == RefKind::Connection => {
                let scope_hmac = hmac_of(scope);
                let scoped = &work[&scope_hmac.0];
                let committed = match scoped.entry(&name_of(scope, reference)?) {
                    None => None,
                    Some(entry) => scoped.open(account, &scope_hmac, entry)?,
                };
                let over = |only: fn(&Content, &Content) -> bool| {
                    committed
                        .as_ref()
                        .is_some_and(|(_, old)| only(old, content))
                };
                switched &= over(only_off_differs);
                mcp::server_name(reference).is_none() && over(only_secret_differs)
            }
            _ => false,
        };
    }
    let confirmation = match routine || switched {
        true => Confirmation::Routine,
        false => Confirmation::Fresh,
    };

    // The statements.
    let request = |kind: StatementKind, statement: Vec<u8>| {
        cred_statement_request(input.list, kind, &statement, input.signer)
    };
    let current_counter = input.directory.map_or(0, |directory| directory.counter);
    let dir_counter = current_counter.saturating_add(1);
    check_counter(current_counter, dir_counter)?;
    // The scope_hmacs the new directory drops, and the pins that stay.
    let (gone, mut pins): (BTreeMap<_, _>, BTreeMap<_, _>) = input
        .directory
        .iter()
        .flat_map(|directory| directory.entries.iter())
        .map(|pin| (pin.scope_hmac.0, pin.clone()))
        .partition(|(scope_hmac, _)| {
            new_index.is_some() || work.get(scope_hmac).is_some_and(|scoped| scoped.deleted)
        });
    let mut commit_rows = Vec::new();
    let mut deleted_rows = Vec::new();
    let mut manifests = Vec::new();
    let mut grants = Vec::new();
    let index_kid = new_index.unwrap_or(input.index).kid();
    if input.directory.is_none() || new_index.is_some() {
        grants.push(KeyToGrant {
            grant_type: GrantType::Index,
            scope: None,
            scope_hmac: None,
            kid: index_kid.to_owned(),
            dir_counter,
        });
    }
    // Each scope written, by its scope_hmac in this commit, with the
    // committed one: another under a new index key.
    let renamed = new_index.map(|key| IndexKeys::derive(key.key()));
    let written: BTreeMap<[u8; 32], (Hash32, &Work<'_>)> = work
        .iter()
        .filter(|(_, scoped)| {
            !scoped.deleted
                && (renamed.is_some() || scoped.key.is_some() || !scoped.changes.is_empty())
        })
        .map(|(committed, scoped)| {
            let scope_hmac = match &renamed {
                Some(renamed) => renamed.scope_hmac(&scoped.scope).0,
                None => *committed,
            };
            (scope_hmac, (Hash32(*committed), scoped))
        })
        .collect();
    for (scope_hmac, (committed_scope, scoped)) in written {
        let scope_hmac = Hash32(scope_hmac);
        let key = scoped
            .key
            .or(scoped.state.map(|state| &state.key))
            .ok_or_else(lacks_scope)?;
        let counter = match scoped.state {
            Some(state) if renamed.is_none() => {
                let counter = state.manifest.counter.saturating_add(1);
                check_counter(state.manifest.counter, counter)?;
                counter
            }
            // A scope_hmac that never appeared before.
            _ => dir_counter,
        };
        let committed_entries: BTreeMap<[u8; 32], ManifestEntry> = scoped
            .state
            .iter()
            .flat_map(|state| state.manifest.entries.iter())
            .map(|entry| (entry.name_hmac.0, entry.clone()))
            .collect();
        // The rows the commit writes or deletes, by their name_hmac in it,
        // each with its committed one. A new index key renames every row, a
        // new key seals every row again; else only the rows changed.
        let mut names: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
        if let Some(renamed) = &renamed {
            for entry in committed_entries.values() {
                let (reference, _) = scoped
                    .open(account, &committed_scope, entry)?
                    .ok_or_else(lacks_row)?;
                if index.name_hmac(&committed_scope, reference.as_str())? != entry.name_hmac {
                    return Err(Refusal::mismatch("a row's display name isn't its name"));
                }
                let name_hmac = renamed.name_hmac(&scope_hmac, reference.as_str())?;
                names.insert(name_hmac.0, entry.name_hmac.0);
            }
        } else {
            names.extend(scoped.changes.keys().map(|name| (*name, *name)));
            if scoped.key.is_some() {
                names.extend(committed_entries.keys().map(|name| (*name, *name)));
            }
        }
        let mut entries = match renamed {
            Some(_) => BTreeMap::new(),
            None => committed_entries.clone(),
        };
        for (name_hmac, committed_name) in names {
            let committed = committed_entries.get(&committed_name);
            let (reference, content, version) = match scoped.changes.get(&committed_name) {
                Some(RowChange::Delete) => {
                    entries.remove(&name_hmac);
                    deleted_rows.push(DeletedRow {
                        scope_hmac,
                        name_hmac: Hash32(name_hmac),
                    });
                    continue;
                }
                Some(RowChange::Put { reference, content }) => {
                    let version = match committed {
                        Some(entry) => entry
                            .version
                            .checked_add(1)
                            .ok_or_else(|| Refusal::malformed("version is above its range"))?,
                        None => 1,
                    };
                    (reference.clone(), content.clone(), version)
                }
                None => {
                    let entry = committed.ok_or_else(lacks_row)?;
                    let (reference, content) = scoped
                        .open(account, &committed_scope, entry)?
                        .ok_or_else(|| {
                            Refusal::malformed(
                                "a new key seals every row of its scope again: the commit lacks one",
                            )
                        })?;
                    (reference, content, entry.version)
                }
            };
            let binding = TextBinding {
                account: account.to_owned(),
                scope_hmac,
                kid: key.kid().to_owned(),
                name_hmac: Hash32(name_hmac),
                version,
            };
            let value_c1 = sealed::seal_value_nonce(
                key.key(),
                &binding,
                &reference,
                &scoped.scope,
                &content,
                &nonce(),
            )?;
            let name_c1 = value::seal_text(
                CredText::DisplayName,
                key.key(),
                &binding,
                reference.as_str(),
                &nonce(),
            )?;
            let row = Row::new(Row {
                account: account.to_owned(),
                signer: input.signer.to_owned(),
                scope_hmac,
                kid: key.kid().to_owned(),
                name_hmac: Hash32(name_hmac),
                version,
                ct_hash: ct_hash(&value_c1),
                name_ct_hash: ct_hash(&name_c1),
            })?;
            entries.insert(
                name_hmac,
                ManifestEntry {
                    name_hmac: row.name_hmac,
                    version,
                    ct_hash: row.ct_hash,
                },
            );
            commit_rows.push(CommitRow {
                scope: scoped.scope.clone(),
                scope_hmac,
                name_hmac: row.name_hmac,
                value_c1,
                name_c1,
                request: request(StatementKind::Row, row.encode())?,
            });
        }
        let manifest = Manifest::new(Manifest {
            account: account.to_owned(),
            signer: input.signer.to_owned(),
            scope_hmac,
            kid: key.kid().to_owned(),
            counter,
            entries: entries.into_values().collect(),
        })?;
        pins.insert(
            scope_hmac.0,
            DirectoryPin {
                scope_hmac,
                manifest_counter: counter,
                manifest_hash: manifest.hash(),
                kid: key.kid().to_owned(),
            },
        );
        manifests.push(request(StatementKind::Manifest, manifest.encode())?);
        if scoped.key.is_some() || renamed.is_some() {
            grants.push(KeyToGrant {
                grant_type: GrantType::Scope,
                scope: Some(scoped.scope.clone()),
                scope_hmac: Some(scope_hmac),
                kid: key.kid().to_owned(),
                dir_counter,
            });
        }
    }
    let directory = Directory::new(Directory {
        account: account.to_owned(),
        signer: input.signer.to_owned(),
        counter: dir_counter,
        index_kid: index_kid.to_owned(),
        entries: pins.into_values().collect(),
    })?;
    let mut commit = Commit {
        confirmation,
        rows: commit_rows,
        deleted_rows,
        manifests,
        deleted_scopes: gone.into_keys().map(Hash32).collect(),
        directory: request(StatementKind::Directory, directory.encode())?,
        grants,
        size: 0,
    };
    commit.size = size_of(input, &commit);
    if commit.size > MAX_COMMIT_SIZE {
        return Err(Refusal::new(
            RefusalClass::TooLarge,
            format!(
                "a commit puts at most 15 MiB into its request, not {} bytes",
                commit.size
            ),
        ));
    }
    Ok(commit)
}

/// The length of `bytes` bytes as standard base64 with padding.
const fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// A statement of `bytes` bytes and its signature, as the request carries
/// them.
const fn signed_len(bytes: usize) -> usize {
    base64_len(bytes) + base64_len(SIGNATURE_BYTES)
}

/// A key's grant to `device_id`, as the request will carry it once it is
/// sealed: its length depends on no key.
fn grant_len(input: &CommitInput<'_>, grant: &KeyToGrant, device_id: &str) -> usize {
    let statement = Grant {
        account: input.list.account_id().to_owned(),
        signer: input.signer.to_owned(),
        grant_type: grant.grant_type,
        device_id: device_id.to_owned(),
        device_pub: [0; 32],
        kid: grant.kid.clone(),
        scope_hmac: grant.scope_hmac,
        dir_counter: grant.dir_counter,
        sealed_hash: Hash32([0; 32]),
    };
    signed_len(statement.encode().len())
        + base64_len(ENCAPPED_KEY_BYTES)
        + base64_len(SEALED_KEY_BYTES)
}

/// [`Commit::size`] of a commit built on `input`.
fn size_of(input: &CommitInput<'_>, commit: &Commit) -> usize {
    let statements = commit
        .requests()
        .map(|request| signed_len(request.bytes().len()));
    let texts = commit
        .rows
        .iter()
        .map(|row| row.value_c1.len() + row.name_c1.len());
    let grants = commit.grants.iter().flat_map(|grant| {
        may_be_granted(input.list, grant.scope.as_ref())
            .into_iter()
            .map(move |device_id| grant_len(input, grant, device_id))
    });
    statements.chain(texts).chain(grants).sum()
}

/// The committed row of `global` that `reference` names, the list of names
/// or the agent tools, opened from the state given; none with no directory,
/// no `global` scope or no such row.
fn committed_global(
    input: &CommitInput<'_>,
    index: &IndexKeys,
    work: &BTreeMap<[u8; 32], Work<'_>>,
    reference: &Reference,
) -> CredResult<Option<Content>> {
    let scope_hmac = index.scope_hmac(&Scope::Global);
    if input
        .directory
        .is_none_or(|directory| directory.pin(&scope_hmac).is_none())
    {
        return Ok(None);
    }
    let global = work
        .get(&scope_hmac.0)
        .filter(|scoped| scoped.state.is_some())
        .ok_or_else(|| {
            Refusal::malformed(
                "the commit lacks the state of the global scope, which holds the list of names",
            )
        })?;
    let name_hmac = index.name_hmac(&scope_hmac, reference.as_str())?;
    let Some(entry) = global.entry(&name_hmac) else {
        return Ok(None);
    };
    match global.open(input.list.account_id(), &scope_hmac, entry)? {
        Some((_, content)) if content.kind() == reference.kind() => Ok(Some(content)),
        Some(_) => Err(Refusal::mismatch(
            "the sealed value's kind isn't its reference's",
        )),
        None => Err(Refusal::malformed(match reference.kind() {
            RefKind::Tools => "the commit lacks the stored row of the agent tools",
            _ => "the commit lacks the stored row of the list of names",
        })),
    }
}

/// Whether `list` is `old` with entries added, each a connection's with no
/// scope, and nothing else changed: every entry `old` held as it was and in
/// its order, the defaults the same.
fn only_ticks(old: &NamesList, list: &NamesList) -> bool {
    let mut held = old.entries().iter().peekable();
    let mut added = false;
    for entry in list.entries() {
        if held.peek() == Some(&entry) {
            held.next();
        } else if entry.reference().kind() == RefKind::Connection && entry.scopes().is_empty() {
            added = true;
        } else {
            return false;
        }
    }
    added && held.next().is_none() && list.defaults() == old.defaults()
}

/// The list after the commit against the rows the commit writes and
/// deletes (the module's rules).
fn check_list(
    changes: &[Change],
    old_list: &NamesList,
    list: &NamesList,
    list_changes: bool,
    name_of: &dyn Fn(&Scope, &Reference) -> CredResult<Hash32>,
) -> CredResult<()> {
    let place = |scope: &Scope, reference: &Reference| -> CredResult<(Scope, [u8; 32])> {
        Ok((scope.clone(), name_of(scope, reference)?.0))
    };
    // What the commit does, by (scope, name): the rows put for every
    // session, and those gone (deleted, or put for some sessions only).
    let mut put: BTreeMap<(Scope, [u8; 32]), &Content> = BTreeMap::new();
    let mut gone: BTreeSet<(Scope, [u8; 32])> = BTreeSet::new();
    let mut gone_scopes: BTreeSet<&Scope> = BTreeSet::new();
    for change in changes {
        match change {
            Change::Put {
                scope,
                reference,
                content,
            } => {
                let entry = list.entry(reference, scope);
                if !content.sessions().is_empty() {
                    if entry.is_some() {
                        return Err(Refusal::malformed(
                            "the list of names names a row the commit puts with sessions",
                        ));
                    }
                    gone.insert(place(scope, reference)?);
                    continue;
                }
                let entry = entry.ok_or_else(|| {
                    Refusal::malformed("the list of names doesn't name a row the commit puts")
                })?;
                if entry.reference().as_str() != reference.as_str() {
                    return Err(Refusal::malformed(
                        "a row's reference is spelled as its entry in the list of names",
                    ));
                }
                put.insert(place(scope, reference)?, content);
            }
            Change::Delete { scope, reference } => {
                if list.entry(reference, scope).is_some() {
                    return Err(Refusal::malformed(
                        "the list of names still names a row the commit deletes",
                    ));
                }
                gone.insert(place(scope, reference)?);
            }
            Change::DeleteScope { scope } => {
                gone_scopes.insert(scope);
            }
            _ => {}
        }
    }
    for entry in list.entries() {
        if entry
            .scopes()
            .iter()
            .any(|scope| gone_scopes.contains(scope))
        {
            return Err(Refusal::malformed(
                "the list of names still names a scope the commit deletes",
            ));
        }
    }
    // A list the commit changes adds and drops exactly the rows the commit
    // writes and deletes.
    if list_changes {
        for entry in list.entries() {
            for scope in entry.scopes() {
                let unchanged = old_list
                    .entry(entry.reference(), scope)
                    .is_some_and(|old| old.reference().as_str() == entry.reference().as_str());
                if !unchanged && !put.contains_key(&place(scope, entry.reference())?) {
                    return Err(Refusal::malformed(
                        "the list of names names a row the commit doesn't write",
                    ));
                }
            }
        }
        for entry in old_list.entries() {
            for scope in entry.scopes() {
                if list.entry(entry.reference(), scope).is_none()
                    && !gone_scopes.contains(scope)
                    && !gone.contains(&place(scope, entry.reference())?)
                {
                    return Err(Refusal::malformed(
                        "the list of names drops a row the commit doesn't delete",
                    ));
                }
            }
        }
    }
    // A connection the commit puts is put in every scope its entries name,
    // with one content.
    for change in changes {
        let Change::Put {
            scope,
            reference,
            content,
        } = change
        else {
            continue;
        };
        if reference.kind() != RefKind::Connection || !content.sessions().is_empty() {
            continue;
        }
        for entry in list.entries() {
            if !entry.reference().same(reference) {
                continue;
            }
            for other in entry.scopes() {
                if other != scope && put.get(&place(other, reference)?) != Some(&content) {
                    return Err(Refusal::malformed(
                        "a connection's rows are written together, one in each scope of its entries, with the same content",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Seals `key` to one host and gives the grant's statement to sign:
/// `(sealed, request)`. `key` is the key `grant` names (`mismatch` at
/// another kid) and `device` a current host of `list` with its
/// authenticated device key (`mismatch` for a host the list doesn't hold
/// or removed: a removed host gets no grant). A `host` scope's key goes
/// only to that host (`mismatch` for any other device); which hosts get a
/// group's or a repo's key is [`super::holders`]'s to say, the app's to
/// follow. Before this, the manager authenticates the host's device key
/// (e2e-encryption.md "Before a manager seals a grant to a host"): that
/// check is the app's.
pub fn grant_request(
    list: &Membership,
    signer: &str,
    grant: &KeyToGrant,
    key: &CredKey,
    device: &Device,
) -> CredResult<(SealedGrant, CredStatementRequest)> {
    let grant_for = granted(list, grant, key, device)?;
    let sealed = seal_grant(&grant_for, key.key())?;
    let request = grant_statement(list, signer, grant, device, &sealed)?;
    Ok((sealed, request))
}

/// [`grant_request`] with the ephemeral `DeriveKeyPair(ikm_e)`, for the
/// known-answer vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
pub fn grant_request_with_ikm(
    list: &Membership,
    signer: &str,
    grant: &KeyToGrant,
    key: &CredKey,
    device: &Device,
    ikm_e: &[u8; 32],
) -> CredResult<(SealedGrant, CredStatementRequest)> {
    let grant_for = granted(list, grant, key, device)?;
    let sealed = super::grant::seal_grant_with_ikm(&grant_for, key.key(), ikm_e)?;
    let request = grant_statement(list, signer, grant, device, &sealed)?;
    Ok((sealed, request))
}

fn granted(
    list: &Membership,
    grant: &KeyToGrant,
    key: &CredKey,
    device: &Device,
) -> CredResult<GrantFor> {
    if key.kid() != grant.kid {
        return Err(Refusal::mismatch("the key isn't at the grant's kid"));
    }
    if list.host(&device.device_id).is_none() {
        return Err(Refusal::mismatch(
            "the device isn't a current host of the device list",
        ));
    }
    if let Some(Scope::Host(host_id)) = &grant.scope {
        if *host_id != device.device_id {
            return Err(Refusal::mismatch(
                "a host scope's key is granted only to that host",
            ));
        }
    }
    Ok(GrantFor {
        account: list.account_id().to_owned(),
        grant_type: grant.grant_type,
        device: device.clone(),
        kid: grant.kid.clone(),
        scope_hmac: grant.scope_hmac,
    })
}

fn grant_statement(
    list: &Membership,
    signer: &str,
    grant: &KeyToGrant,
    device: &Device,
    sealed: &SealedGrant,
) -> CredResult<CredStatementRequest> {
    let statement = Grant::new(Grant {
        account: list.account_id().to_owned(),
        signer: signer.to_owned(),
        grant_type: grant.grant_type,
        device_id: device.device_id.clone(),
        device_pub: device.device_pub,
        kid: grant.kid.clone(),
        scope_hmac: grant.scope_hmac,
        dir_counter: grant.dir_counter,
        sealed_hash: sealed.sealed_hash(),
    })?;
    cred_statement_request(list, StatementKind::Grant, &statement.encode(), signer)
}
