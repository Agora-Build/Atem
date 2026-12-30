//! Account Credentials' formats, the one definition (designs/credentials.md
//! for what a credential is: its scopes, references, sealed value, list of
//! names and writes; e2e-encryption.md "Credentials formats (build step 5)"
//! for the statements, the seal and the checks, agreed with Astation on Atem
//! #236, comment 7671136081). The host's read path, the managers' write
//! path (Mac and phones, through the bindings) and the Station's structural
//! checks all call it, so no two of them can drift. Sans-I/O: no Station,
//! no cred agent, no clock.
//!
//! - [`names`]: a reference, what a credential is asked for by: a named
//!   value (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`), a connection
//!   (`<Service>:<name>`), the list of names (`atem.names`) or the agent
//!   tools (`atem.tools`), matched through `ascii_lowercase`;
//! - [`index`]: the index subkeys `I_name` and `I_scope` (HKDF-SHA256 of
//!   the index key), the four scopes (`global`, a host, a group, a repo)
//!   with the order a read looks them up in, and the `scope_hmac` and
//!   `name_hmac`;
//! - [`sealed`]: a row's sealed value, JSON of the kind its reference says
//!   (a named value, a connection with its public and secret members, the
//!   list of names, the agent tools; `sessions` in a host scope), sealed and
//!   opened strictly;
//! - [`list`]: the list of names, global's `atem.names` row: every row of
//!   the account that isn't for sessions, with its scopes, and the default
//!   connection of a service per group;
//! - [`tools`]: the agent tools, global's `atem.tools` row: the tools and
//!   rules agents know from their start, the built-in ones, the check of a
//!   row before it is saved and the limit of its texts;
//! - [`mcp`]: an MCP server, a connection `MCP:<name>`: the rules of its
//!   members, the name agents see it by, and the reader of pasted settings;
//! - [`value`]: the `c1.` seal of a sealed value or a display name
//!   (XChaCha20-Poly1305 under the scope key, its associated data binding
//!   the account, scope, kid, name and version) and `ct_hash`;
//! - [`statements`]: `atem-cred-row-v1`, `atem-cred-manifest-v1`,
//!   `atem-scope-directory-v1` and `atem-cred-grant-v1`, built and read
//!   strictly (the parse refusals of "What a reader refuses", item 1);
//! - [`verify`]: a statement against the reader's committed device list, in
//!   the order the design fixes: the parse, the signer's class (any current
//!   manager by the device list whose `auth_key` is P-256), the signature,
//!   then the account or device;
//! - [`grant`]: an index or scope grant's HPKE `info`, its seal to a host's
//!   device key and its opening;
//! - [`floor`]: a host's (or a manager's) floor, `(counter, hash or none)`;
//! - [`read`]: the checks across statements of "Reading": the directory
//!   against the floor, this read's grants at the kid the directory pins,
//!   the manifest as exactly its pin, the row as exactly its manifest entry;
//! - [`base_url`]: the `credentials` launch mode's rules for a key
//!   (Anthropic's, or Codex's OpenAI key) and its scope's base URL
//!   (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`: an `https` DNS name, exactly
//!   WHATWG's host classification on the last label);
//! - [`sign`]: a manager's builder and signer of one statement, and the
//!   counter rules a writer keeps;
//! - [`commit`]: a manager's write, whole: from the verified directory and
//!   manifests and a list of changes, the sealed rows and every statement
//!   to sign, the keys to grant, and which confirmation the commit asks
//!   (routine, or the owner's fresh one), decided from the changes;
//! - [`holders`]: which host holds which scope's key by the device list,
//!   and what a change of the list calls for (new keys, deleted scopes);
//! - [`host_lock`]: the host lock statement `atem-host-lock-v1`
//!   (designs/credentials.md "Unlock", "Lock by hand, and the off
//!   switch"), signed as a credential statement is: its strict reader and
//!   writer, a manager's builder and signer with the confirmation the
//!   statement asks, and its three verifiers (a Station's, a custodian's
//!   and the host's own). Vectors:
//!   `designs/protocol/fixtures/credentials/host-lock-v1.json`;
//! - [`request`]: a request for access to a credential
//!   (designs/credentials.md "Requests"), its strict reader and builder,
//!   and the rule of a `why`. Vectors:
//!   `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
//!
//! Every refusal is a [`Refusal`]: its [`RefusalClass`] (what decides the
//! outcome: `atem cred get`'s exit code, or a grant ignored) and the reason
//! in words, the same words as the vectors' generator
//! (`scripts/gen-cred-vectors.py`), so the vectors check the reasons too.
//! Vectors: `designs/protocol/fixtures/credentials/credentials-v1.json`.

pub mod base_url;
pub mod commit;
pub mod floor;
pub mod grant;
pub mod holders;
pub mod host_lock;
pub mod index;
mod json;
pub mod list;
pub mod mcp;
pub mod names;
pub mod read;
pub mod request;
pub mod sealed;
pub mod sign;
pub mod statements;
pub mod tools;
pub mod value;
pub mod verify;

pub use commit::{
    Change, Commit, CommitInput, Confirmation, CredKey, KeyToGrant, ScopeState, StoredRow,
    build_commit, grant_request,
};
pub use floor::Floor;
pub use grant::{SealedGrant, grant_info};
pub use holders::{HostKeys, KeyChanges, ListView, LiveGroup, change_calls_for, keys_called_for};
pub use host_lock::{
    HostLock, HostLockRequest, host_lock_request, sign_host_lock, verify_host_lock,
    verify_host_lock_for_custodian, verify_host_lock_for_host,
};
pub use index::{IndexKeys, Scope};
pub use list::NamesList;
pub use names::{RefKind, Reference};
pub use read::{
    ManifestPin, PinnedManifest, ReadGrants, ReadInput, ReadOutcome, VerifiedDirectory, check_read,
};
pub use request::{CredRequest, REQUEST_LIFETIME_MS, why_ok};
pub use sealed::{Content, Secret, open_value, seal_value};
pub use sign::{CredStatementRequest, cred_statement_request, sign_cred_statement};
pub use statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, Statement,
    StatementKind,
};
pub use tools::AgentTools;
pub use value::{CredText, ct_hash, open_name, seal_name};
pub use verify::{Device, VerifiedGrant, verify_statement};

/// Every counter (a directory's, a manifest's, a pin's manifest counter, a
/// grant's `dir_counter`) is at most 2^62; above it the statement is
/// malformed (#236 re-review N-I1). Exactly 2^62 is a valid counter.
pub const COUNTER_MAX: u64 = 1 << 62;

/// A manifest lists 0 to 1,024 entries, a directory 0 to 1,024 scopes.
pub const MAX_ENTRIES: usize = 1024;

/// What a refusal decides: a host's `atem cred get` exit code (and the
/// launch mode's refusal: `cred_integrity` for exit 6, `cred_unavailable`
/// for exit 1, `cred_no_grant` for exit 3, `no_key` for exit 2), or, for a
/// grant, that the read ignores it ([`Refusal::grant_ignored`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalClass {
    /// The reader's device list is frozen (a fork, §R9.4): it verifies and
    /// signs nothing, as the core's verifiers that admit or authorize refuse
    /// on a frozen list (a custody copy's reader, `custody::reader`, and a
    /// host's own check of a host lock statement, [`host_lock`], judge at
    /// the committed head instead). Exit 5, `cred_unavailable`
    /// ("Commands": a pinned list that is held, frozen or faulted fails
    /// closed).
    ListFrozen,
    /// The parse (item 1 of "What a reader refuses"): exit 6.
    Malformed,
    /// The signer is absent from the reader's committed device list (the
    /// list may be behind): exit 1, `cred_unavailable`.
    SignerUnknown,
    /// The signer is removed, a service, a host (current or removed), the
    /// recovery key, or holds no `manage` at the committed head; and, Atem's
    /// reading, the subject of a `recovery_add` still pending or cancelled
    /// (the list isn't behind, so it isn't `SignerUnknown`): exit 6.
    SignerNotManager,
    /// A current manager whose `auth_key` isn't P-256 (an Ed25519
    /// manager): exit 6.
    SignerNotP256,
    /// Not 64 bytes, a high S, or not verifying with the signer's
    /// `auth_key`: exit 6.
    BadSignature,
    /// Another account or device, or any check across statements of
    /// "Reading" (the floor, a pin, a manifest entry, a `ct_hash`, a value
    /// that doesn't open): exit 6.
    Mismatch,
    /// A scope (or the index) the read reaches holds no grant of this read
    /// at the kid the directory pins: exit 3, `cred_no_grant`.
    NoGrant,
    /// The scope isn't in the directory, or the name isn't in its manifest:
    /// not found here (exit 2 when no scope follows in the order).
    NotListed,
    /// A manager's builder only: the statement names another signer than
    /// the one asked to sign it.
    SignerMismatch,
    /// A manager's builder only: the counter rules a writer keeps (a
    /// counter not above the highest verified, or more than 2^33 above it).
    /// For a host lock statement ([`host_lock`]), its verifiers' too: a
    /// counter that isn't one above the one a Station holds, below the
    /// highest a custodian has seen, or not above the last one the host
    /// applied; and its builder's, for a previous statement at 2^53-1.
    CounterRefused,
    /// A manager's builder only: a commit that puts more than 15 MiB into
    /// the Station's request ([`commit::MAX_COMMIT_SIZE`]).
    TooLarge,
    /// A manager's signer only: the provider declined (the owner
    /// cancelled) or failed.
    SigningFailed,
}

impl RefusalClass {
    /// The stable code (the vectors' `class`).
    pub const fn code(self) -> &'static str {
        match self {
            RefusalClass::ListFrozen => "list_frozen",
            RefusalClass::Malformed => "malformed",
            RefusalClass::SignerUnknown => "signer_unknown",
            RefusalClass::SignerNotManager => "signer_not_manager",
            RefusalClass::SignerNotP256 => "signer_not_p256",
            RefusalClass::BadSignature => "bad_signature",
            RefusalClass::Mismatch => "mismatch",
            RefusalClass::NoGrant => "no_grant",
            RefusalClass::NotListed => "not_listed",
            RefusalClass::SignerMismatch => "signer_mismatch",
            RefusalClass::CounterRefused => "counter_refused",
            RefusalClass::TooLarge => "too_large",
            RefusalClass::SigningFailed => "signing_failed",
        }
    }

    /// `atem cred get`'s exit code for a read this refusal ends: 1 for an
    /// absent signer (it can clear without a change to the Credentials), 2
    /// for a name not listed, 3 for no grant, 5 for a frozen list, 6 for
    /// every integrity failure. A builder's or signer's own refusal ends no
    /// read: 1.
    pub const fn exit(self) -> u8 {
        match self {
            RefusalClass::ListFrozen => 5,
            RefusalClass::SignerUnknown => 1,
            RefusalClass::NotListed => 2,
            RefusalClass::NoGrant => 3,
            RefusalClass::Malformed
            | RefusalClass::SignerNotManager
            | RefusalClass::SignerNotP256
            | RefusalClass::BadSignature
            | RefusalClass::Mismatch => 6,
            RefusalClass::SignerMismatch
            | RefusalClass::CounterRefused
            | RefusalClass::TooLarge
            | RefusalClass::SigningFailed => 1,
        }
    }

    /// Every class, in the order above.
    pub const ALL: [RefusalClass; 13] = [
        RefusalClass::ListFrozen,
        RefusalClass::Malformed,
        RefusalClass::SignerUnknown,
        RefusalClass::SignerNotManager,
        RefusalClass::SignerNotP256,
        RefusalClass::BadSignature,
        RefusalClass::Mismatch,
        RefusalClass::NoGrant,
        RefusalClass::NotListed,
        RefusalClass::SignerMismatch,
        RefusalClass::CounterRefused,
        RefusalClass::TooLarge,
        RefusalClass::SigningFailed,
    ];

    /// The class of a code, for the bindings.
    pub fn of_code(code: &str) -> Option<RefusalClass> {
        RefusalClass::ALL.into_iter().find(|c| c.code() == code)
    }
}

/// A refusal: its class and why, in words (the vectors' `reason`, byte for
/// byte, where the vectors name one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub class: RefusalClass,
    pub reason: String,
}

impl Refusal {
    pub fn new(class: RefusalClass, reason: impl Into<String>) -> Self {
        Refusal {
            class,
            reason: reason.into(),
        }
    }

    pub(crate) fn malformed(reason: impl Into<String>) -> Self {
        Refusal::new(RefusalClass::Malformed, reason)
    }

    pub(crate) fn mismatch(reason: impl Into<String>) -> Self {
        Refusal::new(RefusalClass::Mismatch, reason)
    }

    /// The stable code of its class.
    pub fn code(&self) -> &'static str {
        self.class.code()
    }

    /// `atem cred get`'s exit code ([`RefusalClass::exit`]).
    pub fn exit(&self) -> u8 {
        self.class.exit()
    }

    /// A grant refused at any step is ignored rather than failing the read
    /// ("What a reader refuses"): true for every class.
    pub fn grant_ignored(&self) -> bool {
        true
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.class.code(), self.reason)
    }
}

impl std::error::Error for Refusal {}

pub type CredResult<T> = std::result::Result<T, Refusal>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_a_distinct_code_and_its_exit() {
        let mut codes: Vec<&str> = RefusalClass::ALL.iter().map(|c| c.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), RefusalClass::ALL.len());
        for class in RefusalClass::ALL {
            assert_eq!(RefusalClass::of_code(class.code()), Some(class));
        }
        assert_eq!(RefusalClass::of_code("K"), None);
        // "What a reader refuses": an absent signer is exit 1, every other
        // reader refusal exit 6; a grant at the pinned kid missing, exit 3.
        assert_eq!(RefusalClass::SignerUnknown.exit(), 1);
        for class in [
            RefusalClass::Malformed,
            RefusalClass::SignerNotManager,
            RefusalClass::SignerNotP256,
            RefusalClass::BadSignature,
            RefusalClass::Mismatch,
        ] {
            assert_eq!(class.exit(), 6, "{class:?}");
        }
        assert_eq!(RefusalClass::NoGrant.exit(), 3);
        assert_eq!(RefusalClass::NotListed.exit(), 2);
        assert_eq!(RefusalClass::ListFrozen.exit(), 5);
        assert_eq!(COUNTER_MAX, 4_611_686_018_427_387_904);
    }
}
