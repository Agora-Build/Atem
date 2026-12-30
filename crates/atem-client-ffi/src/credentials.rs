//! Account Credentials (`atem_client::credentials`; designs/credentials.md
//! and e2e-encryption.md "Credentials formats (build step 5)"): the one
//! definition of the formats Astation's Mac and phones write with and a
//! host reads with.
//!
//! - **Scopes and references**: `CredScope` (`global`, a host, a group,
//!   a repo), `cred_read_order` (the order a lookup takes them in),
//!   `cred_scope_hmac` and `cred_name_hmac` under the index key;
//!   `cred_reference` (a named value, a connection `Service:name`, the
//!   list of names, or the agent tools), `cred_name_valid`,
//!   `cred_service_valid`.
//! - **Values**: a row's sealed value is a `CredContent` (a named value,
//!   a connection, the list of names, the agent tools; `sessions` in a
//!   host scope):
//!   `cred_seal_value` and `cred_open_value`, `cred_seal_name` and
//!   `cred_open_name` (`c1.`, XChaCha20-Poly1305 under the scope key),
//!   `cred_content_json` and `cred_content_parse` (the sealed JSON),
//!   `cred_ct_hash`.
//! - **The list of names** (`CredNamesList`, global's `atem.names` row):
//!   `cred_names_entry`, `cred_names_has_name`, `cred_names_service_alone`.
//! - **The agent tools** (`CredAgentTools`, global's `atem.tools` row):
//!   `cred_tools_built_in`, `cred_tools_effective` (what agents see, of a
//!   row or of none), `cred_tools_total` (the bytes of the texts that are
//!   on) and `cred_tools_check` before a row is saved.
//! - **MCP servers** (a connection `MCP:<name>`): `cred_mcp_check` before
//!   one is saved, `cred_mcp_agent_name`, `cred_mcp_split_address` for an
//!   address as the owner typed it, and `cred_mcp_read_pasted` for the
//!   settings a server's own instructions print.
//! - **Statements**: `cred_statement_encode` builds a row, manifest,
//!   directory or grant (sorted, checked by the reader's own parse) and
//!   `cred_statement_parse` reads one strictly; `verify_cred_statement`
//!   judges one against the log in the design's order (the parse, the
//!   signer's class, the signature, the account or device).
//! - **Grants**: `cred_grant_info` and `cred_seal_grant` (HPKE to the
//!   host's device key; authenticate that key first, as "Writing" says).
//! - **A manager's own floor and reads**: `cred_floor_after_grant`,
//!   `cred_floor_accept_directory`, `cred_check_directory`,
//!   `cred_check_manifest`, `cred_check_row`, and `cred_check_read` over a
//!   whole read's statements.
//! - **The launch mode's rules**: `cred_key_valid`, `cred_base_url_valid`.
//! - **A write, whole**: `CredCommit` (an immutable handle) builds one
//!   commit from the directory and manifests the app holds and a list of
//!   `CredChange`s: the sealed rows, every statement with its counters,
//!   the keys to grant, its `size()` in the Station's request (at most 15
//!   MiB), and **which confirmation it asks**, decided by the
//!   core from the changes: `sign_requests()` carry purpose
//!   `CredentialsRoutine` (no confirmation) only for a commit that gives a
//!   connection a new secret (no MCP server's, its public fields and its
//!   sessions as committed), takes ended sessions away, only adds
//!   connections' entries with no scope to the list of names, only ticks
//!   the agent tools, or only takes or gives one MCP server its tick, else
//!   `Credentials` (a fresh confirmation); `finish(signatures)`, and the
//!   synchronous `sign_cred_commit`. `cred_grant_request` seals a key to
//!   one host and gives its grant to sign; `cred_key_to_grant_index` and
//!   `cred_key_to_grant_scope` name a key a committed directory already
//!   pins.
//! - **Who holds which key**: `cred_keys_called_for` (the grants a device
//!   list calls for) and `cred_change_calls_for` (the new keys and deleted
//!   scopes a change of the list calls for), over a `CredListView`.
//! - **Signing one statement**: `CredStatementRequest` (an immutable
//!   handle: the statement held, `sign_request()` with purpose
//!   `Credentials`, a fresh confirmation every time; `finish(signature)`)
//!   and the synchronous `sign_cred_statement`; `cred_check_counter` and
//!   `cred_takeover_counter`, the counter rules a writer keeps.
//!
//! Every refusal is `AtemError::Credential{code, detail}`: `code` the
//! class (`malformed`, `signer_unknown`, `signer_not_manager`,
//! `signer_not_p256`, `bad_signature`, `mismatch`, `no_grant`,
//! `not_listed`, and the builder's `signer_mismatch`, `counter_refused`,
//! `too_large`, `signing_failed`), `detail` the reason in the vectors' words
//! (`cred_refusal_exit` maps a code to `atem cred get`'s exit code). Hashes
//! and hmacs are 64 lowercase hex characters; keys and statements are raw
//! bytes. In JS every counter, version and `dirCounter` is a `bigint` (a
//! counter goes to 2^62).
//!
//! A key argument is wiped once used, and so is a secret a record carries
//! in (`CredKey.key`, a `CredContent`'s value and secret fields): a
//! function holds every such argument in wiped memory from its first line,
//! before any check that can refuse, so a refusal leaves none behind (the
//! core works on its own copies, wiped too). Such a record never prints
//! its secret. What comes back out (an opened
//! `CredContent`) is the platform's own strings, which no one can wipe:
//! open a value only where it is shown or used.
use std::sync::Arc;

use atem_client::KeyId;
use atem_client::credentials::commit::{
    self, Change, Commit, CommitInput, Confirmation, CredKey as CoreKey, KeyToGrant, ScopeState,
    StoredRow,
};
use atem_client::credentials::floor::Floor;
use atem_client::credentials::grant::{self, GrantFor};
use atem_client::credentials::holders::{self, ListView, LiveGroup};
use atem_client::credentials::list::{DefaultFor, Entry, NamesList};
use atem_client::credentials::mcp::{self, McpCode, McpRefusal};
use atem_client::credentials::names::{RefKind, Reference};
use atem_client::credentials::read::{self, ManifestPin, ReadInput, Signed};
use atem_client::credentials::sealed::{self, Content, Secret};
use atem_client::credentials::sign::{self as core_sign, CredStatementRequest as CoreRequest};
use atem_client::credentials::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, Statement,
    StatementKind,
};
use atem_client::credentials::tools::{
    AgentTools, BUILT_IN, EntryKind, ToolsCode, ToolsEntry, ToolsRefusal,
};
use atem_client::credentials::value::{self, CredText, TextBinding};
use atem_client::credentials::verify::{self, Context, Device};
use atem_client::credentials::{
    IndexKeys, Refusal, RefusalClass, Scope, base_url, names, verify_statement,
};
use atem_client::encoding::Hash32;
use atem_client::provider::KeyProvider;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::types::{SignRequest, SigningPurpose};

/// A record that crosses both ways (JS objects in and out, camelCase).
macro_rules! cred_record {
    ($(#[$m:meta])* pub struct $name:ident { $($body:tt)* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize),
            serde(rename_all = "camelCase")
        )]
        pub struct $name { $($body)* }
    };
}

/// A unit enum that crosses both ways (its snake_case name in JS).
macro_rules! cred_unit_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($body:tt)* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize),
            serde(rename_all = "snake_case")
        )]
        pub enum $name { $($body)* }
    };
}

/// An enum with data that crosses both ways (`{type, …}` in JS).
macro_rules! cred_data_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($body:tt)* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize),
            serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")
        )]
        pub enum $name { $($body)* }
    };
}

/// A record that carries a secret: as `cred_record!`, without `Debug`
/// (its own never prints the secret).
macro_rules! cred_secret_record {
    ($(#[$m:meta])* pub struct $name:ident { $($body:tt)* }) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize),
            serde(rename_all = "camelCase")
        )]
        pub struct $name { $($body)* }
    };
}

/// An enum with data that carries a secret: as `cred_data_enum!`, without
/// `Debug`.
macro_rules! cred_secret_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($body:tt)* }) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize),
            serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")
        )]
        pub enum $name { $($body)* }
    };
}

cred_unit_enum! {
    /// Which statement.
    pub enum CredStatementKind {
        Row,
        Manifest,
        Directory,
        Grant,
    }
}

cred_unit_enum! {
    /// A credential grant's type: the index key, or a scope key.
    pub enum CredGrantType {
        Index,
        Scope,
    }
}

cred_unit_enum! {
    /// Which `c1.` text: a row's sealed value, or its display name (each
    /// its own associated data label).
    pub enum CredTextKind {
        Value,
        DisplayName,
    }
}

cred_unit_enum! {
    /// A scope's kind (credentials.md "Scopes and keys").
    pub enum CredScopeKind {
        Global,
        Host,
        Group,
        Repo,
    }
}

cred_record! {
    /// A scope: `global` (no `id`), a host's (`id` its `host_id`), a
    /// group's (`id` its `group_id`, a lowercase UUID v4) or a repo's
    /// (`id` its repo key by the core's `is_repo_key`, never a `local:`
    /// one).
    pub struct CredScope {
        pub kind: CredScopeKind,
        pub id: Option<String>,
    }
}

cred_unit_enum! {
    /// What a reference names: a named value, a connection
    /// (`Service:name`), the list of names (`atem.names`), or the agent
    /// tools (`atem.tools`).
    pub enum CredRefKind {
        Value,
        Connection,
        Names,
        Tools,
    }
}

cred_record! {
    /// A reference read by its rule: its kind, a connection's service, and
    /// `key`, its ASCII-lowercase form, which two spellings of one
    /// reference share (what `name_hmac` hashes).
    pub struct CredReference {
        pub kind: CredRefKind,
        pub service: Option<String>,
        pub key: String,
    }
}

cred_secret_record! {
    /// One field of a connection: its name and its value (a secret field's
    /// value is a secret).
    pub struct CredField {
        pub name: String,
        pub value: String,
    }
}

impl std::fmt::Debug for CredField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredField({})", self.name)
    }
}

cred_record! {
    /// One credential the list of names holds: its reference in its own
    /// spelling, a named value's `service` (a connection's is its
    /// reference's), its description and the scopes its rows are in.
    pub struct CredListEntry {
        pub reference: String,
        pub service: Option<String>,
        pub description: String,
        pub scopes: Vec<CredScope>,
    }
}

cred_record! {
    /// The default credential of a service: in one group, or (no
    /// `group_id`) everywhere.
    pub struct CredListDefault {
        pub service: String,
        pub reference: String,
        pub group_id: Option<String>,
    }
}

cred_record! {
    /// The list of names: global's `atem.names` row.
    pub struct CredNamesList {
        pub entries: Vec<CredListEntry>,
        pub defaults: Vec<CredListDefault>,
    }
}

cred_unit_enum! {
    /// Whether an entry of the agent tools is a command agents may use or a
    /// rule they follow.
    pub enum CredToolsKind {
        Tool,
        Rule,
    }
}

cred_record! {
    /// One entry of the agent tools as the row holds it. A built-in entry
    /// has no `name` and no `command`, and a `text` only where the owner
    /// changed the words (`memory` never); a rule has no `command`.
    pub struct CredToolsEntry {
        pub id: String,
        pub on: bool,
        pub scopes: Vec<CredScope>,
        pub name: Option<String>,
        pub command: Option<String>,
        pub text: Option<String>,
    }
}

cred_record! {
    /// The agent tools: global's `atem.tools` row, each list in the order
    /// agents see.
    pub struct CredAgentTools {
        pub tools: Vec<CredToolsEntry>,
        pub rules: Vec<CredToolsEntry>,
    }
}

cred_record! {
    /// A built-in entry: its words, and its tick while the row doesn't hold
    /// it. `memory` has no `text`: the host writes it for each agent.
    pub struct CredBuiltInTool {
        pub id: String,
        pub kind: CredToolsKind,
        pub name: String,
        pub command: Option<String>,
        pub text: Option<String>,
        pub on: bool,
    }
}

cred_record! {
    /// An entry as agents see it, a built-in one with its words filled in.
    /// `text_changed`: the owner changed a built-in entry's words; without
    /// `text` in the row the original ones are back.
    pub struct CredShownTool {
        pub id: String,
        pub kind: CredToolsKind,
        pub built_in: bool,
        pub text_changed: bool,
        pub on: bool,
        pub scopes: Vec<CredScope>,
        pub name: String,
        pub command: Option<String>,
        pub text: Option<String>,
    }
}

cred_unit_enum! {
    /// Which rule a row of the agent tools breaks: more than 32 tools or
    /// rules (`Count`); an entry's `id`, one that is neither built in nor
    /// begins with `my-` (`UnknownId`) or is there twice; a member the
    /// entry can't have (`Member`); its `name`, `command`, `text` or
    /// `scopes`; the texts that are on over 8,192 bytes together (`Total`);
    /// the row over 65,536 bytes (`Size`).
    pub enum CredToolsCode {
        Count,
        Id,
        UnknownId,
        IdTwice,
        Member,
        Name,
        Command,
        Text,
        Scopes,
        Total,
        Size,
    }
}

cred_record! {
    /// Why the agent tools can't be saved: which rule, the list it is about
    /// (none for `Total` and `Size`) and the entry's place in it, from 0
    /// (none for the list itself).
    pub struct CredToolsRefusal {
        pub code: CredToolsCode,
        pub kind: Option<CredToolsKind>,
        pub index: Option<u32>,
    }
}

cred_unit_enum! {
    /// Which rule an MCP server breaks: its `name`; a member it can't have
    /// (`Member`) or whose value isn't 1 to 4,096 bytes (`Length`), each
    /// named by the refusal's `member`; not exactly one of `url` and
    /// `command` (`Address`); one member's own rule. Of pasted settings
    /// only: a server of the type `sse` (`Sse`), one with a placeholder
    /// such as `${API_KEY}` in a value (`Placeholder`), one that is no
    /// object (`NotObject`) or one whose name agents would see as an
    /// earlier server's (`NameTwice`); the text over 65,536 bytes (`Size`),
    /// no strict JSON (`Json`) or with no servers (`Servers`).
    pub enum CredMcpCode {
        Name,
        Member,
        Length,
        Address,
        Url,
        Command,
        Args,
        Off,
        Headers,
        Query,
        Env,
        Sse,
        Placeholder,
        NotObject,
        NameTwice,
        Size,
        Json,
        Servers,
    }
}

cred_record! {
    /// Why an MCP server can't be saved, or pasted settings can't be taken
    /// over; `member` for `Member`, `Length` and `Placeholder`, `name` (which
    /// header or variable) for a `Placeholder` in `headers` or `env`. It
    /// never has a value.
    pub struct CredMcpRefusal {
        pub code: CredMcpCode,
        pub member: Option<String>,
        pub name: Option<String>,
    }
}

cred_secret_record! {
    /// An address split into a server's `url` and `query` (a secret; none
    /// when there is none), or why it isn't allowed: then neither is given.
    pub struct CredMcpAddress {
        pub url: Option<String>,
        pub query: Option<String>,
        pub refusal: Option<CredMcpRefusal>,
    }
}

impl std::fmt::Debug for CredMcpAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredMcpAddress({:?}, {:?})", self.url, self.refusal)
    }
}

cred_record! {
    /// One server of pasted settings: its name as pasted, and either its
    /// connection's fields or why it can't be taken over. `name_refusal`:
    /// the fields are given, and it needs another name (`Name` or
    /// `NameTwice`).
    pub struct CredPastedServer {
        pub name: String,
        pub name_refusal: Option<CredMcpCode>,
        pub public_fields: Vec<CredField>,
        pub secret_fields: Vec<CredField>,
        pub refusal: Option<CredMcpRefusal>,
    }
}

cred_record! {
    /// Pasted settings read: the servers in their order, or why the text
    /// has none.
    pub struct CredPasted {
        pub servers: Vec<CredPastedServer>,
        pub refusal: Option<CredMcpRefusal>,
    }
}

cred_secret_enum! {
    /// What a row's sealed value holds, by the kind of its reference.
    /// `sessions` (a row in a host scope only) are the session ids the row
    /// is for; empty, it is for every session.
    pub enum CredContent {
        /// A named value.
        Value { value: String, sessions: Vec<String> },
        /// A connection: its public and its secret fields.
        Connection {
            public_fields: Vec<CredField>,
            secret_fields: Vec<CredField>,
            sessions: Vec<String>,
        },
        /// The list of names.
        Names { list: CredNamesList },
        /// The agent tools.
        Tools { tools: CredAgentTools },
    }
}

impl std::fmt::Debug for CredContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CredContent::Value { .. } => "CredContent::Value",
            CredContent::Connection { .. } => "CredContent::Connection",
            CredContent::Names { .. } => "CredContent::Names",
            CredContent::Tools { .. } => "CredContent::Tools",
        })
    }
}

cred_record! {
    /// What a service alone means by the list of names: its default in the
    /// asked group, its default everywhere, the service's credentials in
    /// the list (each reference once, in the list's order), and `only`,
    /// its one credential when it has exactly one.
    pub struct CredServiceAlone {
        pub group_default: Option<String>,
        pub default_everywhere: Option<String>,
        pub credentials: Vec<String>,
        pub only: Option<String>,
    }
}

cred_secret_record! {
    /// The index key or a scope's key (32 bytes) with its kid.
    pub struct CredKey {
        pub kid: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub key: Vec<u8>,
    }
}

impl std::fmt::Debug for CredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredKey({})", self.kid)
    }
}

cred_record! {
    /// A row as the Station stores it: its signed statement and its two
    /// `c1.` texts.
    pub struct CredStoredRow {
        pub row: CredSigned,
        pub value_c1: String,
        pub name_c1: String,
    }
}

cred_record! {
    /// A scope as the manager holds it now: its key (at its manifest's
    /// kid), its manifest as the directory pins it, and the stored rows the
    /// commit needs: every row of a scope that gets a new key; the row of
    /// the list of names (in `global`) for a commit that puts or deletes a
    /// row, deletes a scope or changes the list; the row of the agent
    /// tools for a commit that changes them; a row whose sessions it
    /// changes; a connection's committed row, for its new version to be
    /// routine.
    pub struct CredScopeState {
        pub scope: CredScope,
        pub key: CredKey,
        pub manifest: CredSigned,
        pub rows: Vec<CredStoredRow>,
    }
}

cred_record! {
    /// What a commit is built on: the signer (this app's device-list
    /// `device_id`), the index key, the app's floor, the current directory
    /// as received (none for an account with none yet) and the scopes the
    /// commit touches, each once.
    pub struct CredCommitInput {
        pub signer: String,
        pub index: CredKey,
        pub floor: CredFloor,
        pub directory: Option<CredSigned>,
        pub scopes: Vec<CredScopeState>,
    }
}

cred_data_enum! {
    /// One change of a commit.
    pub enum CredChange {
        /// A row: a new one, or its next version.
        Put {
            scope: CredScope,
            reference: String,
            content: CredContent,
        },
        /// A row deleted.
        Delete { scope: CredScope, reference: String },
        /// A scope the directory doesn't hold, with its first key.
        AddScope { scope: CredScope, key: CredKey },
        /// A scope deleted with its rows.
        DeleteScope { scope: CredScope },
        /// A scope's new key, at a new kid: each row sealed again at its
        /// version.
        NewKey { scope: CredScope, key: CredKey },
        /// The account's new index key, at a new kid: every scope and row
        /// written again under its new name, each row at its version. The
        /// commit is given every scope the directory holds with every
        /// stored row, and changes nothing else but `DeleteScope` and
        /// `NewKey`.
        NewIndexKey { key: CredKey },
        /// The list of names, put or changed.
        Names { list: CredNamesList },
        /// The agent tools, put or changed.
        Tools { tools: CredAgentTools },
        /// Session ids taken from a `sessions` row; the row deleted when
        /// none is left.
        RemoveSessions {
            scope: CredScope,
            reference: String,
            sessions: Vec<String>,
        },
    }
}

cred_unit_enum! {
    /// What the signer's key is asked for a commit's statements: `Routine`
    /// (no confirmation: the commit only gives a connection a new secret,
    /// no MCP server's, its public fields and its sessions as committed,
    /// takes ended sessions away, adds connections' entries with no scope to
    /// the list of names, or ticks the agent tools or an MCP server) or
    /// `Fresh` (the owner's fresh confirmation).
    pub enum CredConfirmation {
        Routine,
        Fresh,
    }
}

cred_record! {
    /// A row a commit writes: its place, its two `c1.` texts and its
    /// statement.
    pub struct CredCommitRow {
        pub scope: CredScope,
        pub scope_hmac: String,
        pub name_hmac: String,
        pub value_c1: String,
        pub name_c1: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
    }
}

cred_record! {
    /// A row a commit deletes.
    pub struct CredDeletedRow {
        pub scope_hmac: String,
        pub name_hmac: String,
    }
}

cred_record! {
    /// A key to grant: the index key, or a scope's (`scope` and
    /// `scope_hmac` present), at `kid`, its grants carrying `dir_counter`.
    pub struct CredKeyToGrant {
        pub grant_type: CredGrantType,
        pub scope: Option<CredScope>,
        pub scope_hmac: Option<String>,
        pub kid: String,
        pub dir_counter: u64,
    }
}

cred_record! {
    /// A grant to one host, sealed, and its statement to sign
    /// (`CredStatementRequest` of kind `Grant`).
    pub struct CredGrantToSign {
        pub sealed: CredSealedGrant,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
    }
}

cred_record! {
    /// A live group of the device list: its hosts and the repo keys it
    /// holds (`GroupReposData.repos`, not its `labels`).
    pub struct CredLiveGroup {
        pub group_id: String,
        pub hosts: Vec<String>,
        pub repos: Vec<String>,
    }
}

cred_record! {
    /// The device list's part that decides who holds which key: its
    /// current hosts and its live groups.
    pub struct CredListView {
        pub hosts: Vec<String>,
        pub groups: Vec<CredLiveGroup>,
    }
}

cred_record! {
    /// The scopes whose key one host holds (and the index key).
    pub struct CredHostKeys {
        pub host_id: String,
        pub scopes: Vec<CredScope>,
    }
}

cred_record! {
    /// What a change of the device list calls for: whether the index key
    /// is rotated, the scopes that get a new key and the scopes deleted.
    pub struct CredKeyChanges {
        pub index_key: bool,
        pub new_keys: Vec<CredScope>,
        pub deleted: Vec<CredScope>,
    }
}

cred_record! {
    /// `atem-cred-row-v1`.
    pub struct CredRow {
        pub account: String,
        pub signer: String,
        pub scope_hmac: String,
        pub kid: String,
        pub name_hmac: String,
        pub version: u64,
        pub ct_hash: String,
        pub name_ct_hash: String,
    }
}

cred_record! {
    /// One entry of a manifest.
    pub struct CredManifestEntry {
        pub name_hmac: String,
        pub version: u64,
        pub ct_hash: String,
    }
}

cred_record! {
    /// `atem-cred-manifest-v1` (entries in ascending `name_hmac` order).
    pub struct CredManifest {
        pub account: String,
        pub signer: String,
        pub scope_hmac: String,
        pub kid: String,
        pub counter: u64,
        pub entries: Vec<CredManifestEntry>,
    }
}

cred_record! {
    /// One scope of a directory: its manifest's exact pin and its kid.
    pub struct CredDirectoryPin {
        pub scope_hmac: String,
        pub manifest_counter: u64,
        pub manifest_hash: String,
        pub kid: String,
    }
}

cred_record! {
    /// `atem-scope-directory-v1` (scopes in ascending `scope_hmac` order).
    pub struct CredDirectory {
        pub account: String,
        pub signer: String,
        pub counter: u64,
        pub index_kid: String,
        pub entries: Vec<CredDirectoryPin>,
    }
}

cred_record! {
    /// `atem-cred-grant-v1` (`scope_hmac` absent for an index grant).
    pub struct CredGrant {
        pub account: String,
        pub signer: String,
        pub grant_type: CredGrantType,
        pub device_id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub device_pub: Vec<u8>,
        pub kid: String,
        pub scope_hmac: Option<String>,
        pub dir_counter: u64,
        pub sealed_hash: String,
    }
}

cred_data_enum! {
    /// Any of the four statements.
    pub enum CredStatement {
        Row { row: CredRow },
        Manifest { manifest: CredManifest },
        Directory { directory: CredDirectory },
        Grant { grant: CredGrant },
    }
}

cred_record! {
    /// What a `c1.` text is bound to.
    pub struct CredTextBinding {
        pub account: String,
        pub scope_hmac: String,
        pub kid: String,
        pub name_hmac: String,
        pub version: u64,
    }
}

cred_record! {
    /// A host: its `atem_device_id` and pinned X25519 device key.
    pub struct CredDevice {
        pub device_id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub device_pub: Vec<u8>,
    }
}

cred_record! {
    /// A grant's sealed key and its `sealed_hash`.
    pub struct CredSealedGrant {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub encapped_key: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub ciphertext: Vec<u8>,
        pub sealed_hash: String,
    }
}

cred_record! {
    /// A floor, `(counter, hash or none)`; `(0, none)` at the start.
    pub struct CredFloor {
        pub counter: u64,
        pub hash: Option<String>,
    }
}

cred_record! {
    /// A statement as received: its exact bytes and its signature.
    pub struct CredSigned {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub signature: Vec<u8>,
    }
}

cred_record! {
    /// A directory accepted against a floor, and the floor after it.
    pub struct CredCheckedDirectory {
        pub directory: CredDirectory,
        pub floor: CredFloor,
    }
}

cred_data_enum! {
    /// A verified manifest against its directory's pin.
    pub enum CredManifestPin {
        /// Exactly the pin (counter, hash, kid).
        Pinned { manifest: CredManifest },
        /// Above the pin: fetch the directory once more and check again;
        /// still not its pin, `mismatch`.
        AbovePin { manifest: CredManifest },
    }
}

cred_record! {
    /// One read of one name in one scope, its statements at hand.
    pub struct CredReadInput {
        pub device: CredDevice,
        pub floor: CredFloor,
        pub grants: Vec<CredSigned>,
        pub directory: CredSigned,
        pub refetch: Option<CredSigned>,
        pub scope_hmac: String,
        pub name_hmac: String,
        pub manifest: CredSigned,
        pub row: CredSigned,
        pub value_c1: String,
        pub name_c1: String,
    }
}

cred_record! {
    /// A read's outcome: `exit` 0 with the row, or the refusal's exit,
    /// `code` and `reason`; and the floor after it.
    pub struct CredReadOutcome {
        pub exit: u8,
        pub code: Option<String>,
        pub reason: Option<String>,
        pub row: Option<CredRow>,
        pub floor: CredFloor,
    }
}

// --------------------------------------------------------- conversions

impl From<Refusal> for AtemError {
    fn from(r: Refusal) -> Self {
        AtemError::Credential {
            code: r.code().into(),
            detail: r.reason,
        }
    }
}

fn malformed(what: &str) -> AtemError {
    AtemError::Credential {
        code: "malformed".into(),
        detail: what.into(),
    }
}

fn hash(text: &str, what: &str) -> Result<Hash32> {
    Hash32::from_hex(text).map_err(|_| malformed(&format!("{what} isn't 64 lowercase hex")))
}

/// A secret key argument: the caller's `Vec` is wiped when this returns,
/// whatever it returns, and the key is held in a wiped array. For a
/// function's only secret argument, on its first line; one with several
/// holds each in `Zeroizing` first and reads them with [`held32`].
fn secret32(bytes: Vec<u8>, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    held32(&Zeroizing::new(bytes), what)
}

/// The 32-byte key of an argument already held wiped, in a wiped array.
fn held32(bytes: &Zeroizing<Vec<u8>>, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(key32(bytes, what)?))
}

// The records that carry a secret in. A function that takes one holds it
// in `Zeroizing` from its first line, so whatever it returns the record's
// secret bytes are wiped; the core is given its own copy.

impl Zeroize for CredField {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Zeroize for CredContent {
    fn zeroize(&mut self) {
        match self {
            CredContent::Value { value, .. } => value.zeroize(),
            CredContent::Connection { secret_fields, .. } => {
                secret_fields.iter_mut().for_each(Zeroize::zeroize);
            }
            CredContent::Names { .. } | CredContent::Tools { .. } => {}
        }
    }
}

impl Zeroize for CredKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Zeroize for CredCommitInput {
    fn zeroize(&mut self) {
        self.index.zeroize();
        self.scopes.iter_mut().for_each(|state| state.key.zeroize());
    }
}

impl Zeroize for CredChange {
    fn zeroize(&mut self) {
        match self {
            CredChange::Put { content, .. } => content.zeroize(),
            CredChange::AddScope { key, .. }
            | CredChange::NewKey { key, .. }
            | CredChange::NewIndexKey { key } => key.zeroize(),
            CredChange::Delete { .. }
            | CredChange::DeleteScope { .. }
            | CredChange::Names { .. }
            | CredChange::Tools { .. }
            | CredChange::RemoveSessions { .. } => {}
        }
    }
}

fn key32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| malformed(&format!("{what} is 32 bytes")))
}

impl From<CredStatementKind> for StatementKind {
    fn from(k: CredStatementKind) -> Self {
        match k {
            CredStatementKind::Row => StatementKind::Row,
            CredStatementKind::Manifest => StatementKind::Manifest,
            CredStatementKind::Directory => StatementKind::Directory,
            CredStatementKind::Grant => StatementKind::Grant,
        }
    }
}

impl From<CredGrantType> for GrantType {
    fn from(t: CredGrantType) -> Self {
        match t {
            CredGrantType::Index => GrantType::Index,
            CredGrantType::Scope => GrantType::Scope,
        }
    }
}

impl From<GrantType> for CredGrantType {
    fn from(t: GrantType) -> Self {
        match t {
            GrantType::Index => CredGrantType::Index,
            GrantType::Scope => CredGrantType::Scope,
        }
    }
}

impl From<CredTextKind> for CredText {
    fn from(k: CredTextKind) -> Self {
        match k {
            CredTextKind::Value => CredText::Value,
            CredTextKind::DisplayName => CredText::DisplayName,
        }
    }
}

fn row_info(r: &Row) -> CredRow {
    CredRow {
        account: r.account.clone(),
        signer: r.signer.clone(),
        scope_hmac: r.scope_hmac.to_hex(),
        kid: r.kid.clone(),
        name_hmac: r.name_hmac.to_hex(),
        version: r.version,
        ct_hash: r.ct_hash.to_hex(),
        name_ct_hash: r.name_ct_hash.to_hex(),
    }
}

fn manifest_info(m: &Manifest) -> CredManifest {
    CredManifest {
        account: m.account.clone(),
        signer: m.signer.clone(),
        scope_hmac: m.scope_hmac.to_hex(),
        kid: m.kid.clone(),
        counter: m.counter,
        entries: m
            .entries
            .iter()
            .map(|e| CredManifestEntry {
                name_hmac: e.name_hmac.to_hex(),
                version: e.version,
                ct_hash: e.ct_hash.to_hex(),
            })
            .collect(),
    }
}

fn directory_info(d: &Directory) -> CredDirectory {
    CredDirectory {
        account: d.account.clone(),
        signer: d.signer.clone(),
        counter: d.counter,
        index_kid: d.index_kid.clone(),
        entries: d
            .entries
            .iter()
            .map(|p| CredDirectoryPin {
                scope_hmac: p.scope_hmac.to_hex(),
                manifest_counter: p.manifest_counter,
                manifest_hash: p.manifest_hash.to_hex(),
                kid: p.kid.clone(),
            })
            .collect(),
    }
}

fn grant_info_record(g: &Grant) -> CredGrant {
    CredGrant {
        account: g.account.clone(),
        signer: g.signer.clone(),
        grant_type: g.grant_type.into(),
        device_id: g.device_id.clone(),
        device_pub: g.device_pub.to_vec(),
        kid: g.kid.clone(),
        scope_hmac: g.scope_hmac.map(|h| h.to_hex()),
        dir_counter: g.dir_counter,
        sealed_hash: g.sealed_hash.to_hex(),
    }
}

fn statement_info(s: &Statement) -> CredStatement {
    match s {
        Statement::Row(r) => CredStatement::Row { row: row_info(r) },
        Statement::Manifest(m) => CredStatement::Manifest {
            manifest: manifest_info(m),
        },
        Statement::Directory(d) => CredStatement::Directory {
            directory: directory_info(d),
        },
        Statement::Grant(g) => CredStatement::Grant {
            grant: grant_info_record(g),
        },
    }
}

/// The core statement of a record, as the builders make it (sorted,
/// checked by the reader's parse).
fn statement_of(s: &CredStatement) -> Result<Statement> {
    Ok(match s {
        CredStatement::Row { row: r } => Statement::Row(Row::new(Row {
            account: r.account.clone(),
            signer: r.signer.clone(),
            scope_hmac: hash(&r.scope_hmac, "scope_hmac")?,
            kid: r.kid.clone(),
            name_hmac: hash(&r.name_hmac, "name_hmac")?,
            version: r.version,
            ct_hash: hash(&r.ct_hash, "ct_hash")?,
            name_ct_hash: hash(&r.name_ct_hash, "name_ct_hash")?,
        })?),
        CredStatement::Manifest { manifest: m } => Statement::Manifest(Manifest::new(Manifest {
            account: m.account.clone(),
            signer: m.signer.clone(),
            scope_hmac: hash(&m.scope_hmac, "scope_hmac")?,
            kid: m.kid.clone(),
            counter: m.counter,
            entries: m
                .entries
                .iter()
                .map(|e| {
                    Ok(ManifestEntry {
                        name_hmac: hash(&e.name_hmac, "name_hmac")?,
                        version: e.version,
                        ct_hash: hash(&e.ct_hash, "ct_hash")?,
                    })
                })
                .collect::<Result<_>>()?,
        })?),
        CredStatement::Directory { directory: d } => {
            Statement::Directory(Directory::new(Directory {
                account: d.account.clone(),
                signer: d.signer.clone(),
                counter: d.counter,
                index_kid: d.index_kid.clone(),
                entries: d
                    .entries
                    .iter()
                    .map(|p| {
                        Ok(DirectoryPin {
                            scope_hmac: hash(&p.scope_hmac, "scope_hmac")?,
                            manifest_counter: p.manifest_counter,
                            manifest_hash: hash(&p.manifest_hash, "manifest_hash")?,
                            kid: p.kid.clone(),
                        })
                    })
                    .collect::<Result<_>>()?,
            })?)
        }
        CredStatement::Grant { grant: g } => Statement::Grant(Grant::new(Grant {
            account: g.account.clone(),
            signer: g.signer.clone(),
            grant_type: g.grant_type.into(),
            device_id: g.device_id.clone(),
            device_pub: key32(&g.device_pub, "device_pub")?,
            kid: g.kid.clone(),
            scope_hmac: g
                .scope_hmac
                .as_deref()
                .map(|h| hash(h, "scope_hmac"))
                .transpose()?,
            dir_counter: g.dir_counter,
            sealed_hash: hash(&g.sealed_hash, "sealed_hash")?,
        })?),
    })
}

fn binding_of(b: &CredTextBinding) -> Result<TextBinding> {
    Ok(TextBinding {
        account: b.account.clone(),
        scope_hmac: hash(&b.scope_hmac, "scope_hmac")?,
        kid: b.kid.clone(),
        name_hmac: hash(&b.name_hmac, "name_hmac")?,
        version: b.version,
    })
}

fn device_of(d: &CredDevice) -> Result<Device> {
    Ok(Device {
        device_id: d.device_id.clone(),
        device_pub: key32(&d.device_pub, "device_pub")?,
    })
}

/// A floor as the app stored it: a counter above 2^62 (or a hash at 0) is
/// `Credential{malformed}`, never a floor.
fn floor_of(f: &CredFloor) -> Result<Floor> {
    let hash = f.hash.as_deref().map(|h| hash(h, "hash")).transpose()?;
    Ok(Floor::new(f.counter, hash)?)
}

fn floor_info(f: &Floor) -> CredFloor {
    CredFloor {
        counter: f.counter(),
        hash: f.hash().map(|h| h.to_hex()),
    }
}

pub(crate) fn signed_of(s: &CredSigned) -> Signed {
    Signed {
        statement: s.statement.clone(),
        signature: s.signature.clone(),
    }
}

#[cfg(feature = "test-vectors")]
fn nonce24(nonce: &[u8]) -> Result<[u8; 24]> {
    nonce
        .try_into()
        .map_err(|_| malformed("a nonce is 24 bytes"))
}

impl From<RefKind> for CredRefKind {
    fn from(kind: RefKind) -> Self {
        match kind {
            RefKind::Value => CredRefKind::Value,
            RefKind::Connection => CredRefKind::Connection,
            RefKind::Names => CredRefKind::Names,
            RefKind::Tools => CredRefKind::Tools,
        }
    }
}

fn scope_of(scope: &CredScope) -> Result<Scope> {
    let kind = match scope.kind {
        CredScopeKind::Global => "global",
        CredScopeKind::Host => "host",
        CredScopeKind::Group => "group",
        CredScopeKind::Repo => "repo",
    };
    Ok(Scope::of(kind, scope.id.as_deref())?)
}

fn scope_info(scope: &Scope) -> CredScope {
    CredScope {
        kind: match scope {
            Scope::Global => CredScopeKind::Global,
            Scope::Host(_) => CredScopeKind::Host,
            Scope::Group(_) => CredScopeKind::Group,
            Scope::Repo(_) => CredScopeKind::Repo,
        },
        id: scope.id().map(str::to_owned),
    }
}

fn scopes_of(scopes: &[CredScope]) -> Result<Vec<Scope>> {
    scopes.iter().map(scope_of).collect()
}

fn list_of(list: &CredNamesList) -> Result<NamesList> {
    let entries = list
        .entries
        .iter()
        .map(|e| {
            Ok(Entry::new(
                Reference::parse(&e.reference)?,
                e.service.as_deref(),
                &e.description,
                scopes_of(&e.scopes)?,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    let defaults = list
        .defaults
        .iter()
        .map(|d| {
            Ok(DefaultFor::new(
                &d.service,
                Reference::parse(&d.reference)?,
                d.group_id.as_deref(),
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(NamesList::new(entries, defaults)?)
}

fn entry_info(entry: &Entry) -> CredListEntry {
    CredListEntry {
        reference: entry.reference().as_str().to_owned(),
        service: entry.service_member().map(str::to_owned),
        description: entry.description().to_owned(),
        scopes: entry.scopes().iter().map(scope_info).collect(),
    }
}

fn list_info(list: &NamesList) -> CredNamesList {
    CredNamesList {
        entries: list.entries().iter().map(entry_info).collect(),
        defaults: list
            .defaults()
            .iter()
            .map(|d| CredListDefault {
                service: d.service().to_owned(),
                reference: d.reference().as_str().to_owned(),
                group_id: d.group_id().map(str::to_owned),
            })
            .collect(),
    }
}

impl From<EntryKind> for CredToolsKind {
    fn from(kind: EntryKind) -> Self {
        match kind {
            EntryKind::Tool => CredToolsKind::Tool,
            EntryKind::Rule => CredToolsKind::Rule,
        }
    }
}

impl From<ToolsRefusal> for CredToolsRefusal {
    fn from(refused: ToolsRefusal) -> Self {
        CredToolsRefusal {
            code: match refused.code {
                ToolsCode::Count => CredToolsCode::Count,
                ToolsCode::Id => CredToolsCode::Id,
                ToolsCode::UnknownId => CredToolsCode::UnknownId,
                ToolsCode::IdTwice => CredToolsCode::IdTwice,
                ToolsCode::Member => CredToolsCode::Member,
                ToolsCode::Name => CredToolsCode::Name,
                ToolsCode::Command => CredToolsCode::Command,
                ToolsCode::Text => CredToolsCode::Text,
                ToolsCode::Scopes => CredToolsCode::Scopes,
                ToolsCode::Total => CredToolsCode::Total,
                ToolsCode::Size => CredToolsCode::Size,
            },
            kind: refused.kind.map(Into::into),
            index: refused.index.map(|index| index as u32),
        }
    }
}

impl From<McpCode> for CredMcpCode {
    fn from(code: McpCode) -> Self {
        match code {
            McpCode::Name => CredMcpCode::Name,
            McpCode::Member => CredMcpCode::Member,
            McpCode::Length => CredMcpCode::Length,
            McpCode::Address => CredMcpCode::Address,
            McpCode::Url => CredMcpCode::Url,
            McpCode::Command => CredMcpCode::Command,
            McpCode::Args => CredMcpCode::Args,
            McpCode::Off => CredMcpCode::Off,
            McpCode::Headers => CredMcpCode::Headers,
            McpCode::Query => CredMcpCode::Query,
            McpCode::Env => CredMcpCode::Env,
            McpCode::Sse => CredMcpCode::Sse,
            McpCode::Placeholder => CredMcpCode::Placeholder,
            McpCode::NotObject => CredMcpCode::NotObject,
            McpCode::NameTwice => CredMcpCode::NameTwice,
            McpCode::Size => CredMcpCode::Size,
            McpCode::Json => CredMcpCode::Json,
            McpCode::Servers => CredMcpCode::Servers,
        }
    }
}

impl From<McpRefusal> for CredMcpRefusal {
    fn from(refused: McpRefusal) -> Self {
        CredMcpRefusal {
            code: refused.code.into(),
            member: refused.member,
            name: refused.name,
        }
    }
}

/// The core's agent tools of a record.
fn tools_of(tools: &CredAgentTools) -> std::result::Result<AgentTools, ToolsRefusal> {
    let entry = |entry: &CredToolsEntry| ToolsEntry {
        id: entry.id.clone(),
        on: entry.on,
        // With one outside its rule the entry has none, which the core
        // refuses as its `scopes`, in that rule's turn.
        scopes: scopes_of(&entry.scopes).unwrap_or_default(),
        name: entry.name.clone(),
        command: entry.command.clone(),
        text: entry.text.clone(),
    };
    AgentTools::new(
        tools.tools.iter().map(entry).collect(),
        tools.rules.iter().map(entry).collect(),
    )
}

fn tools_info(tools: &AgentTools) -> CredAgentTools {
    let entries = |entries: &[ToolsEntry]| {
        entries
            .iter()
            .map(|entry| CredToolsEntry {
                id: entry.id.clone(),
                on: entry.on,
                scopes: entry.scopes.iter().map(scope_info).collect(),
                name: entry.name.clone(),
                command: entry.command.clone(),
                text: entry.text.clone(),
            })
            .collect()
    };
    CredAgentTools {
        tools: entries(tools.tools()),
        rules: entries(tools.rules()),
    }
}

/// The agent tools of a row, or of none.
fn tools_or_none(tools: Option<&CredAgentTools>) -> Result<AgentTools> {
    match tools {
        Some(tools) => Ok(tools_of(tools).map_err(Refusal::from)?),
        None => Ok(AgentTools::empty()),
    }
}

fn public_of(fields: &[CredField]) -> Vec<(String, String)> {
    let fields = fields.iter();
    fields.map(|f| (f.name.clone(), f.value.clone())).collect()
}

/// Secret fields its caller holds wiped, copied into the core's own wiped
/// strings.
fn secret_of(fields: &[CredField]) -> Vec<(String, Secret)> {
    let fields = fields.iter();
    fields
        .map(|f| (f.name.clone(), Secret::copy_of(&f.value)))
        .collect()
}

fn public_info(fields: &[(String, String)]) -> Vec<CredField> {
    let field = |(name, value): &(String, String)| CredField {
        name: name.clone(),
        value: value.clone(),
    };
    fields.iter().map(field).collect()
}

fn secret_info(fields: &[(String, Secret)]) -> Vec<CredField> {
    let field = |(name, value): &(String, Secret)| CredField {
        name: name.clone(),
        value: value.expose().to_owned(),
    };
    fields.iter().map(field).collect()
}

/// The core's content of a record its caller holds wiped: the secrets are
/// copied into the core's own wiped strings.
fn content_of(content: &CredContent) -> Result<Content> {
    let (content, sessions) = match content {
        CredContent::Value { value, sessions } => {
            (Content::value(Secret::copy_of(value))?, sessions)
        }
        CredContent::Connection {
            public_fields,
            secret_fields,
            sessions,
        } => (
            Content::connection(public_of(public_fields), secret_of(secret_fields))?,
            sessions,
        ),
        CredContent::Names { list } => return Ok(Content::names(list_of(list)?)),
        CredContent::Tools { tools } => {
            return Ok(Content::tools(tools_of(tools).map_err(Refusal::from)?));
        }
    };
    if sessions.is_empty() {
        Ok(content)
    } else {
        Ok(content.with_sessions(sessions.clone())?)
    }
}

fn content_info(content: &Content) -> CredContent {
    let sessions = content.sessions().to_vec();
    match content {
        Content::Value(value) => CredContent::Value {
            value: value.value().expose().to_owned(),
            sessions,
        },
        Content::Connection(connection) => CredContent::Connection {
            public_fields: public_info(connection.public()),
            secret_fields: secret_info(connection.secret()),
            sessions,
        },
        Content::Names(list) => CredContent::Names {
            list: list_info(list),
        },
        Content::Tools(tools) => CredContent::Tools {
            tools: tools_info(tools),
        },
    }
}

/// The core's key of a record its caller holds wiped: a copy in the
/// core's own wiped array.
fn key_of(key: &CredKey, what: &str) -> Result<CoreKey> {
    Ok(CoreKey::new(
        &key.kid,
        &*Zeroizing::new(key32(&key.key, what)?),
    )?)
}

fn stored_of(row: &CredStoredRow) -> StoredRow {
    StoredRow {
        row: signed_of(&row.row),
        value_c1: row.value_c1.clone(),
        name_c1: row.name_c1.clone(),
    }
}

/// The core's change of a record its caller holds wiped.
fn change_of(change: &CredChange) -> Result<Change> {
    Ok(match change {
        CredChange::Put {
            scope,
            reference,
            content,
        } => Change::Put {
            scope: scope_of(scope)?,
            reference: Reference::parse(reference)?,
            content: content_of(content)?,
        },
        CredChange::Delete { scope, reference } => Change::Delete {
            scope: scope_of(scope)?,
            reference: Reference::parse(reference)?,
        },
        CredChange::AddScope { scope, key } => Change::AddScope {
            scope: scope_of(scope)?,
            key: key_of(key, "a scope key")?,
        },
        CredChange::DeleteScope { scope } => Change::DeleteScope {
            scope: scope_of(scope)?,
        },
        CredChange::NewKey { scope, key } => Change::NewKey {
            scope: scope_of(scope)?,
            key: key_of(key, "a scope key")?,
        },
        CredChange::NewIndexKey { key } => Change::NewIndexKey {
            key: key_of(key, "an index key")?,
        },
        CredChange::Names { list } => Change::Names(list_of(list)?),
        CredChange::Tools { tools } => Change::Tools(tools_of(tools).map_err(Refusal::from)?),
        CredChange::RemoveSessions {
            scope,
            reference,
            sessions,
        } => Change::RemoveSessions {
            scope: scope_of(scope)?,
            reference: Reference::parse(reference)?,
            sessions: sessions.clone(),
        },
    })
}

fn key_to_grant_info(grant: &KeyToGrant) -> CredKeyToGrant {
    CredKeyToGrant {
        grant_type: grant.grant_type.into(),
        scope: grant.scope.as_ref().map(scope_info),
        scope_hmac: grant.scope_hmac.map(|h| h.to_hex()),
        kid: grant.kid.clone(),
        dir_counter: grant.dir_counter,
    }
}

fn key_to_grant_of(grant: &CredKeyToGrant) -> Result<KeyToGrant> {
    Ok(KeyToGrant {
        grant_type: grant.grant_type.into(),
        scope: grant.scope.as_ref().map(scope_of).transpose()?,
        scope_hmac: grant
            .scope_hmac
            .as_deref()
            .map(|h| hash(h, "scope_hmac"))
            .transpose()?,
        kid: grant.kid.clone(),
        dir_counter: grant.dir_counter,
    })
}

fn view_of(view: &CredListView) -> Result<ListView> {
    let groups: Vec<LiveGroup> = view
        .groups
        .iter()
        .map(|p| LiveGroup {
            group_id: p.group_id.clone(),
            hosts: p.hosts.clone(),
            repos: p.repos.clone(),
        })
        .collect();
    Ok(ListView::new(&view.hosts, &groups)?)
}

// ----------------------------------------------------------- derivations

/// A named value's name rule: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_name_valid(name: String) -> bool {
    names::name_ok(&name)
}

/// A service's rule: 1 to 32 characters of `[A-Za-z0-9 ._-]`, the first
/// and the last a letter or a digit.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_service_valid(service: String) -> bool {
    names::service_ok(&service)
}

/// A reference read by its rule: a `:` makes it a connection (the first
/// one ends the service, the rest a display name in its canonical form, an
/// MCP server's by its own rule too), `atem.names` and `atem.tools` in any
/// ASCII case are the list of names and the agent tools, anything else a
/// named value. `Credential{malformed}` for a service or a name outside
/// its rule.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_reference(reference: String) -> Result<CredReference> {
    let reference = Reference::parse(&reference)?;
    Ok(CredReference {
        kind: reference.kind().into(),
        service: reference.service().map(str::to_owned),
        key: reference.key(),
    })
}

/// The scopes a lookup takes, in order: the repo's, the group's, the
/// host's, then global, each present only when the caller has it (a
/// `local:` repo key is no repo). `Credential{malformed}` for an id
/// outside its scope's rule.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_read_order(
    repo_key: Option<String>,
    group_id: Option<String>,
    host_id: Option<String>,
) -> Result<Vec<CredScope>> {
    let order = Scope::read_order(repo_key.as_deref(), group_id.as_deref(), host_id.as_deref())?;
    Ok(order.iter().map(scope_info).collect())
}

/// `scope_hmac` of `scope` under the 32-byte index key
/// (`Credential{malformed}` for a scope outside its rule: a `global` with
/// an id, another without one, a host id outside the id rule, a group id
/// that isn't a lowercase UUID v4, a repo's id that isn't a repo key).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_scope_hmac(index_key: Vec<u8>, scope: CredScope) -> Result<String> {
    let keys = IndexKeys::derive(&*secret32(index_key, "an index key")?);
    Ok(keys.scope_hmac(&scope_of(&scope)?).to_hex())
}

/// `name_hmac` of `reference` (matched without regard to ASCII case) in
/// the scope `scope_hmac`, under the 32-byte index key; a reference
/// outside its rule is `Credential{malformed}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_name_hmac(index_key: Vec<u8>, scope_hmac: String, reference: String) -> Result<String> {
    let keys = IndexKeys::derive(&*secret32(index_key, "an index key")?);
    Ok(keys
        .name_hmac(&hash(&scope_hmac, "scope_hmac")?, &reference)?
        .to_hex())
}

// ---------------------------------------------------------------- values

/// A `c1.` text's associated data: `enc(label, account, scope_hmac, kid,
/// name_hmac, u64(version))`, the label `atem-cred-v1` (a value) or
/// `atem-cred-name-v1` (a display name).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_associated_data(kind: CredTextKind, binding: CredTextBinding) -> Result<Vec<u8>> {
    Ok(binding_of(&binding)?.associated_data(kind.into()))
}

/// The sealed JSON of what the row named `reference` in `scope` holds, as
/// `cred_seal_value` seals it: no white space, the members in the
/// document's order, those of a connection's fields by name.
/// `Credential{malformed}` for a content the row may not hold (a kind that
/// isn't its reference's, `sessions` outside a host scope, the list of
/// names or the agent tools outside `global`, an `Agora` or an `MCP`
/// connection's fields) or more than 65,536 bytes.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_content_json(
    reference: String,
    scope: CredScope,
    content: CredContent,
) -> Result<String> {
    let content = Zeroizing::new(content);
    let content = content_of(&content)?;
    content.check(&Reference::parse(&reference)?, &scope_of(&scope)?)?;
    Ok(content.to_json()?.as_str().to_owned())
}

/// A sealed value's JSON read strictly, by the rules that need neither its
/// reference nor its scope (`Credential{malformed}` with the reason).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_content_parse(json: String) -> Result<CredContent> {
    let json = Zeroizing::new(json);
    Ok(content_info(&Content::parse(&json)?))
}

/// Seals what the row named `reference` in `scope` holds, under the
/// 32-byte scope key `binding.kid` names, with a fresh random nonce: the
/// `c1.` text. Refused as `cred_content_json` refuses.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_value(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    reference: String,
    scope: CredScope,
    content: CredContent,
) -> Result<String> {
    // Both secrets are held wiped before any check can refuse.
    let scope_key = Zeroizing::new(scope_key);
    let content = Zeroizing::new(content);
    let key = held32(&scope_key, "a scope key")?;
    Ok(sealed::seal_value(
        &key,
        &binding_of(&binding)?,
        &Reference::parse(&reference)?,
        &scope_of(&scope)?,
        &content_of(&content)?,
    )?)
}

/// [`cred_seal_value`] with a given 24-byte nonce: for the known-answer
/// vectors only (feature `test-vectors`, never in an app's package).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_value_with_nonce(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    reference: String,
    scope: CredScope,
    content: CredContent,
    nonce: Vec<u8>,
) -> Result<String> {
    // Both secrets are held wiped before any check can refuse.
    let scope_key = Zeroizing::new(scope_key);
    let content = Zeroizing::new(content);
    let key = held32(&scope_key, "a scope key")?;
    Ok(sealed::seal_value_with_nonce(
        &key,
        &binding_of(&binding)?,
        &Reference::parse(&reference)?,
        &scope_of(&scope)?,
        &content_of(&content)?,
        &nonce24(&nonce)?,
    )?)
}

/// Opens the value of the row named `reference` in `scope` under the scope
/// key: `Credential{malformed}` for a text that doesn't read,
/// `Credential{mismatch}` for one naming another kid, not opening under
/// the binding, not the sealed JSON, or holding what this row may not.
///
/// **The content crosses the boundary as plain strings**: the core wipes
/// its own copy and the key argument, but what Swift, Kotlin or JS receive
/// is a platform string no one can wipe. Open a value only where it is
/// shown or used, and hold it no longer.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_open_value(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    reference: String,
    scope: CredScope,
    text: String,
) -> Result<CredContent> {
    let key = secret32(scope_key, "a scope key")?;
    let content = sealed::open_value(
        &key,
        &binding_of(&binding)?,
        &Reference::parse(&reference)?,
        &scope_of(&scope)?,
        &text,
    )?;
    Ok(content_info(&content))
}

/// Seals a row's display name, `reference` in its own spelling, under the
/// scope key, with a fresh random nonce: the `c1.` text.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_name(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    reference: String,
) -> Result<String> {
    let key = secret32(scope_key, "a scope key")?;
    Ok(value::seal_name(
        &key,
        &binding_of(&binding)?,
        &Reference::parse(&reference)?,
    )?)
}

/// [`cred_seal_name`] with a given 24-byte nonce: for the known-answer
/// vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_name_with_nonce(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    reference: String,
    nonce: Vec<u8>,
) -> Result<String> {
    let key = secret32(scope_key, "a scope key")?;
    Ok(value::seal_name_with_nonce(
        &key,
        &binding_of(&binding)?,
        &Reference::parse(&reference)?,
        &nonce24(&nonce)?,
    )?)
}

/// Opens a row's display name under the scope key: the reference in the
/// spelling it was written with (`Credential{mismatch}` for one that
/// doesn't open to a reference).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_open_name(
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    text: String,
) -> Result<String> {
    let key = secret32(scope_key, "a scope key")?;
    let reference = value::open_name(&key, &binding_of(&binding)?, &text)?;
    Ok(reference.as_str().to_owned())
}

/// SHA-256 of a `c1.` text's exact bytes: a row's `ct_hash` or
/// `name_ct_hash`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_ct_hash(text: String) -> String {
    value::ct_hash(&text).to_hex()
}

/// SHA-256 of a statement's bytes: a manifest's `manifest_hash`, the
/// directory hash a floor records.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_statement_hash(statement: Vec<u8>) -> String {
    Hash32::of(&statement).to_hex()
}

// ----------------------------------------------------- the list of names

/// The entry of `list` that holds `reference` in `scope`, if any.
/// `Credential{malformed}` for a list outside its rules.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_names_entry(
    list: CredNamesList,
    reference: String,
    scope: CredScope,
) -> Result<Option<CredListEntry>> {
    let list = list_of(&list)?;
    Ok(list
        .entry(&Reference::parse(&reference)?, &scope_of(&scope)?)
        .map(entry_info))
}

/// Whether `word` (no `:`) is a named value of `list`; else it is read as
/// a service.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_names_has_name(list: CredNamesList, word: String) -> Result<bool> {
    Ok(list_of(&list)?.has_name(&word))
}

/// What `service` alone means by `list`, for a session of `group_id`
/// (none: a session in no group): its default in that group, its
/// default everywhere, and the service's credentials.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_names_service_alone(
    list: CredNamesList,
    service: String,
    group_id: Option<String>,
) -> Result<CredServiceAlone> {
    let list = list_of(&list)?;
    let alone = list.service_alone(&service, group_id.as_deref());
    let text = |reference: &Reference| reference.as_str().to_owned();
    Ok(CredServiceAlone {
        group_default: alone.group_default.map(text),
        default_everywhere: alone.default.map(text),
        credentials: alone.credentials.iter().copied().map(text).collect(),
        only: alone.only().map(text),
    })
}

// ------------------------------------------------------- the agent tools

/// The built-in entries, in the order they have while the row doesn't hold
/// them.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_tools_built_in() -> Vec<CredBuiltInTool> {
    BUILT_IN
        .iter()
        .map(|b| CredBuiltInTool {
            id: b.id.to_owned(),
            kind: b.kind.into(),
            name: b.name.to_owned(),
            command: b.command.map(str::to_owned),
            text: b.text.map(str::to_owned),
            on: b.on,
        })
        .collect()
}

/// Every entry in the order agents see: the rules, then the tools, and in
/// each the built-in entries the row doesn't hold, everywhere and with their
/// default tick, before the row's own. `tools`: the row, none while there is
/// none. `Credential{malformed}` for a row outside its rules.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_tools_effective(tools: Option<CredAgentTools>) -> Result<Vec<CredShownTool>> {
    let shown = tools_or_none(tools.as_ref())?.effective().into_iter();
    Ok(shown
        .map(|entry| CredShownTool {
            id: entry.id,
            kind: entry.kind.into(),
            built_in: entry.built_in,
            text_changed: entry.text_changed,
            on: entry.on,
            scopes: entry.scopes.iter().map(scope_info).collect(),
            name: entry.name,
            command: entry.command,
            text: entry.text,
        })
        .collect())
}

/// The bytes of the texts that are on, the built-in ones included and
/// `memory` as 600: at most 8,192 in a row that is saved.
/// `Credential{malformed}` for a row outside its rules.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_tools_total(tools: Option<CredAgentTools>) -> Result<u32> {
    Ok(tools_or_none(tools.as_ref())?.total_bytes() as u32)
}

/// Why `tools` can't be saved, or none: the first rule broken, the tools
/// before the rules, each entry in its place. A commit that changes the
/// agent tools checks the same.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_tools_check(tools: CredAgentTools) -> Option<CredToolsRefusal> {
    let checked = tools_of(&tools).and_then(|tools| tools.check_to_save());
    checked.err().map(Into::into)
}

// ----------------------------------------------------------- MCP servers

/// Why the MCP server `name` (what stands after `MCP:`) with these fields
/// can't be saved, or none.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_mcp_check(
    name: String,
    public_fields: Vec<CredField>,
    secret_fields: Vec<CredField>,
) -> Option<CredMcpRefusal> {
    let secret_fields = Zeroizing::new(secret_fields);
    let checked = mcp::check(
        &name,
        &public_of(&public_fields),
        &secret_of(&secret_fields),
    );
    checked.err().map(Into::into)
}

/// The name agents see the MCP server `name` by: `atem_` and the name in
/// lowercase, with `_` for a space. The list of names takes no two servers
/// with the same one.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_mcp_agent_name(name: String) -> String {
    mcp::agent_name(&name)
}

/// Splits an address as the owner typed it into a server's `url` and
/// `query`, or says why it isn't allowed. `http` to this machine goes with
/// no query, and with no headers, which `cred_mcp_check` sees.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_mcp_split_address(address: String) -> CredMcpAddress {
    let address = Zeroizing::new(address);
    match mcp::split_address(&address) {
        Ok(split) => CredMcpAddress {
            url: Some(split.url),
            query: split.query.map(|query| query.expose().to_owned()),
            refusal: None,
        },
        Err(refused) => CredMcpAddress {
            url: None,
            query: None,
            refusal: Some(refused.into()),
        },
    }
}

/// The servers of pasted settings, one JSON object of at most 65,536 bytes:
/// `{"mcpServers":{…}}`, `{"servers":{…}}`, the servers themselves by name,
/// or one server alone, whose name is then empty (`name_refusal` `Name`).
/// Each comes with its connection's fields (a `url` is split as
/// `cred_mcp_split_address` does), or with why it can't be taken over; a
/// server with a refusal has no fields. One whose name isn't allowed, or
/// that agents would see as an earlier server's, has its fields and a
/// `name_refusal`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_mcp_read_pasted(text: String) -> CredPasted {
    let text = Zeroizing::new(text);
    let read = match mcp::read_pasted(&text) {
        Ok(read) => read,
        Err(refused) => {
            return CredPasted {
                servers: Vec::new(),
                refusal: Some(refused.into()),
            };
        }
    };
    let server = |server: mcp::PastedServer| {
        let (members, refusal) = match server.members {
            Ok(members) => (members, None),
            Err(refused) => (mcp::Members::default(), Some(refused.into())),
        };
        CredPastedServer {
            name: server.name,
            name_refusal: server.name_refusal.map(Into::into),
            public_fields: public_info(&members.public),
            secret_fields: secret_info(&members.secret),
            refusal,
        }
    };
    CredPasted {
        servers: read.into_iter().map(server).collect(),
        refusal: None,
    }
}

// ------------------------------------------------------------ statements

/// The statement's exact bytes (each its own signing input): a manifest's
/// entries and a directory's scopes sorted first, then the reader's own
/// parse (`Credential{malformed}` with its reason).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_statement_encode(statement: CredStatement) -> Result<Vec<u8>> {
    Ok(statement_of(&statement)?.encode())
}

/// `kind`'s strict parse of `statement` (`Credential{malformed}` with the
/// reason).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_statement_parse(kind: CredStatementKind, statement: Vec<u8>) -> Result<CredStatement> {
    Ok(statement_info(&Statement::parse(kind.into(), &statement)?))
}

/// `statement` of `kind` with its `signature`, against `log` at its head,
/// in the design's order: the parse, the signer's class (absent:
/// `signer_unknown`; removed, a service or no `manage`:
/// `signer_not_manager`; not P-256: `signer_not_p256`), the signature
/// (`bad_signature`), then the account (`mismatch`) and, given them, the
/// host's own `device` for a grant and a row's value `c1.` text (its kid
/// the row's, `ct_hash` its SHA-256).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_cred_statement(
    log: Arc<MembershipLog>,
    kind: CredStatementKind,
    statement: Vec<u8>,
    signature: Vec<u8>,
    device: Option<CredDevice>,
    value_c1: Option<String>,
) -> Result<CredStatement> {
    let device = device.as_ref().map(device_of).transpose()?;
    let context = Context {
        device: device.as_ref(),
        value_c1: value_c1.as_deref(),
    };
    let verified = verify_statement(&log.lock(), kind.into(), &statement, &signature, &context)?;
    Ok(statement_info(&verified))
}

/// A grant's parse, signer, signature and account **for any device**: the
/// Station's check of the grants it stores for every host. Never a host's
/// read, which `verify_cred_statement` does with the host's own `device`
/// (a grant without one is refused there).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_cred_grant_any_device(
    log: Arc<MembershipLog>,
    statement: Vec<u8>,
    signature: Vec<u8>,
) -> Result<CredGrant> {
    let grant = verify::verify_grant_any_device(&log.lock(), &statement, &signature)?;
    Ok(grant_info_record(&grant))
}

/// `atem cred get`'s exit code for a refusal code (6 for every integrity
/// failure, 1 for `signer_unknown`, 3 for `no_grant`, 2 for `not_listed`);
/// none for an unknown code.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_refusal_exit(code: String) -> Option<u8> {
    RefusalClass::of_code(&code).map(RefusalClass::exit)
}

// ---------------------------------------------------------------- grants

fn grant_for(
    account: String,
    grant_type: CredGrantType,
    device: &CredDevice,
    kid: String,
    scope_hmac: Option<String>,
) -> Result<GrantFor> {
    Ok(GrantFor {
        account,
        grant_type: grant_type.into(),
        device: device_of(device)?,
        kid,
        scope_hmac: scope_hmac
            .as_deref()
            .map(|h| hash(h, "scope_hmac"))
            .transpose()?,
    })
}

fn sealed_info(s: grant::SealedGrant) -> CredSealedGrant {
    CredSealedGrant {
        sealed_hash: s.sealed_hash().to_hex(),
        encapped_key: s.encapped_key.to_vec(),
        ciphertext: s.ciphertext,
    }
}

/// A grant's HPKE `info`: `enc("atem-cred-grant-info-v1", account, type,
/// device_id, device_pub, kid, scope_hmac)` (an index grant's `scope_hmac`
/// the empty field).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_grant_info(
    account: String,
    grant_type: CredGrantType,
    device: CredDevice,
    kid: String,
    scope_hmac: Option<String>,
) -> Result<Vec<u8>> {
    let g = grant_for(account, grant_type, &device, kid, scope_hmac)?;
    Ok(grant::grant_info(
        &g.account,
        g.grant_type,
        &g.device.device_id,
        &g.device.device_pub,
        &g.kid,
        g.scope_hmac.as_ref(),
    ))
}

/// Seals the 32-byte `key` to the host's device key (HPKE base mode, a
/// fresh ephemeral): the sealed key and its `sealed_hash`, for the grant
/// statement. **Authenticate the host's device key first** (e2e-encryption
/// "Before a manager seals a grant to a host": the certificate bound to the
/// host's newest current `add_host`), never take it from the Station's row.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_grant(
    account: String,
    grant_type: CredGrantType,
    device: CredDevice,
    kid: String,
    scope_hmac: Option<String>,
    key: Vec<u8>,
) -> Result<CredSealedGrant> {
    let key = secret32(key, "a granted key")?;
    let g = grant_for(account, grant_type, &device, kid, scope_hmac)?;
    Ok(sealed_info(grant::seal_grant(&g, &key)?))
}

/// [`cred_seal_grant`] with the ephemeral `DeriveKeyPair(ikm_e)`: for the
/// known-answer vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_grant_with_ikm(
    account: String,
    grant_type: CredGrantType,
    device: CredDevice,
    kid: String,
    scope_hmac: Option<String>,
    key: Vec<u8>,
    ikm_e: Vec<u8>,
) -> Result<CredSealedGrant> {
    // Both secrets are held wiped before any check can refuse.
    let (key, ikm_e) = (Zeroizing::new(key), Zeroizing::new(ikm_e));
    let key = held32(&key, "a granted key")?;
    let ikm_e = held32(&ikm_e, "ikm_e")?;
    let g = grant_for(account, grant_type, &device, kid, scope_hmac)?;
    Ok(sealed_info(grant::seal_grant_with_ikm(&g, &key, &ikm_e)?))
}

// --------------------------------------------------------- floors, reads

/// The floor after a verified grant's `dir_counter`: raised (its hash
/// cleared) when above, unchanged otherwise.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_floor_after_grant(floor: CredFloor, dir_counter: u64) -> Result<CredFloor> {
    Ok(floor_info(&floor_of(&floor)?.after_grant(dir_counter)?))
}

/// The floor after a verified directory at `counter` whose statement's
/// SHA-256 is `hash`, or `Credential{mismatch}` (below the floor, or other
/// bytes at it; the reason names the floor).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_floor_accept_directory(
    floor: CredFloor,
    counter: u64,
    hash_hex: String,
) -> Result<CredFloor> {
    let next = floor_of(&floor)?.accept_directory(counter, hash(&hash_hex, "hash")?)?;
    Ok(floor_info(&next))
}

/// A directory verified against `log`, then against `floor`: the directory
/// and the floor after it (record it before using anything of the
/// directory), or the refusal (the floor unchanged).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_check_directory(
    log: Arc<MembershipLog>,
    floor: CredFloor,
    directory: CredSigned,
) -> Result<CredCheckedDirectory> {
    let (next, d) = read::check_directory(&log.lock(), floor_of(&floor)?, &signed_of(&directory));
    Ok(CredCheckedDirectory {
        directory: directory_info(d?.directory()),
        floor: floor_info(&next),
    })
}

/// The directory checked again against the app's floor (the floor recorded
/// after `cred_check_directory` accepted it: the same bytes at its counter
/// pass), so a pin is only ever read from a verified directory.
fn verified_directory(
    log: &atem_client::membership::Membership,
    floor: &CredFloor,
    directory: &CredSigned,
) -> Result<read::VerifiedDirectory> {
    let (_, d) = read::check_directory(log, floor_of(floor)?, &signed_of(directory));
    Ok(d?)
}

/// The manifest of `scope_hmac` verified against `log`, then against the
/// pin of `directory` (the `CredSigned` of the directory, verified again
/// here against `log` and `floor`, the floor the app recorded when
/// `cred_check_directory` accepted it): `Pinned`, or `AbovePin` (fetch the
/// directory once more). Nothing is taken from unverified bytes.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_check_manifest(
    log: Arc<MembershipLog>,
    floor: CredFloor,
    directory: CredSigned,
    scope_hmac: String,
    manifest: CredSigned,
) -> Result<CredManifestPin> {
    let list = log.lock();
    let directory = verified_directory(&list, &floor, &directory)?;
    let pin = read::check_manifest(
        &list,
        &directory,
        &hash(&scope_hmac, "scope_hmac")?,
        &signed_of(&manifest),
    )?;
    Ok(match pin {
        ManifestPin::Pinned(m) => CredManifestPin::Pinned {
            manifest: manifest_info(&m),
        },
        ManifestPin::AbovePin(m) => CredManifestPin::AbovePin {
            manifest: manifest_info(&m),
        },
    })
}

/// The row of `name_hmac` verified against `log` with its value's `c1.`
/// text, then against its manifest pinned by its directory: `directory` is
/// verified again against `log` and `floor`, `manifest` against `log` and
/// exactly the directory's pin of `scope_hmac` (above it, `mismatch`), and
/// the row against the manifest's entry and kid and both `c1.` texts' kids
/// and hashes. Nothing is taken from unverified bytes.
#[cfg_attr(feature = "uniffi", uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn cred_check_row(
    log: Arc<MembershipLog>,
    floor: CredFloor,
    directory: CredSigned,
    scope_hmac: String,
    manifest: CredSigned,
    name_hmac: String,
    row: CredSigned,
    value_c1: String,
    name_c1: String,
) -> Result<CredRow> {
    let list = log.lock();
    let directory = verified_directory(&list, &floor, &directory)?;
    let manifest = match read::check_manifest(
        &list,
        &directory,
        &hash(&scope_hmac, "scope_hmac")?,
        &signed_of(&manifest),
    )? {
        ManifestPin::Pinned(m) => m,
        ManifestPin::AbovePin(_) => {
            return Err(Refusal::new(
                RefusalClass::Mismatch,
                "the manifest counter isn't the directory's pin",
            )
            .into());
        }
    };
    let r = read::check_row(
        &list,
        &manifest,
        &hash(&name_hmac, "name_hmac")?,
        &signed_of(&row),
        &value_c1,
        &name_c1,
    )?;
    Ok(row_info(&r))
}

/// Every check of "Reading" over one read's statements: the grants (a bad
/// one ignored, each raising the floor), the directory against the floor,
/// the index and scope grants at the pinned kids, the manifest as its pin
/// (the re-fetched directory for one above it), the row as its entry. The
/// outcome carries the floor after the read, refused or not.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_check_read(log: Arc<MembershipLog>, input: CredReadInput) -> Result<CredReadOutcome> {
    let device = device_of(&input.device)?;
    let grants: Vec<Signed> = input.grants.iter().map(signed_of).collect();
    let directory = signed_of(&input.directory);
    let refetch = input.refetch.as_ref().map(signed_of);
    let manifest = signed_of(&input.manifest);
    let row = signed_of(&input.row);
    let outcome = read::check_read(
        &log.lock(),
        &ReadInput {
            device: &device,
            floor: floor_of(&input.floor)?,
            grants: &grants,
            directory: &directory,
            refetch: refetch.as_ref(),
            scope_hmac: hash(&input.scope_hmac, "scope_hmac")?,
            name_hmac: hash(&input.name_hmac, "name_hmac")?,
            manifest: &manifest,
            row: &row,
            value_c1: &input.value_c1,
            name_c1: &input.name_c1,
        },
    );
    let (code, reason, row) = match &outcome.result {
        Ok(r) => (None, None, Some(row_info(r))),
        Err(e) => (Some(e.code().to_owned()), Some(e.reason.clone()), None),
    };
    Ok(CredReadOutcome {
        exit: outcome.exit(),
        code,
        reason,
        row,
        floor: floor_info(&outcome.floor),
    })
}

// ------------------------------------------------ the launch mode's rules

/// An Anthropic key: 1 to 4,096 bytes of visible ASCII.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_key_valid(value: String) -> bool {
    base_url::key_ok(&value)
}

/// `ANTHROPIC_BASE_URL`: `https://`, a DNS name WHATWG classifies as a
/// domain (never an IP literal), an optional `:port` (1–65535, no leading
/// zero) and path; visible ASCII, no `?` or `#`, at most 2,048 bytes.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_base_url_valid(value: String) -> bool {
    base_url::base_url_ok(&value)
}

/// The upstream when a scope holds no `ANTHROPIC_BASE_URL`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_default_upstream() -> String {
    base_url::DEFAULT_UPSTREAM.into()
}

/// The base URL when an OpenAI key's scope holds no `OPENAI_BASE_URL`
/// (Codex's `credentials` launch): `https://api.openai.com/v1`, its `/v1`
/// included, as OpenAI's SDKs take it (`OPENAI_BASE_URL` too: the
/// `cred_base_url_valid` rules, a value such as
/// `https://openrouter.ai/api/v1`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_default_openai_base_url() -> String {
    base_url::DEFAULT_OPENAI_BASE_URL.into()
}

// --------------------------------------------------------------- signing

/// Whether a manager may sign `counter` in a sequence whose highest
/// counter it can verify is `highest_verified`: above it, at most 2^33
/// above, at most 2^62 (`Credential{counter_refused}`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_check_counter(highest_verified: u64, counter: u64) -> Result<()> {
    Ok(core_sign::check_counter(highest_verified, counter)?)
}

/// A takeover's first counter: exactly 2^32 above the highest it read.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_takeover_counter(highest_read: u64) -> Result<u64> {
    Ok(core_sign::takeover_counter(highest_read)?)
}

/// A statement waiting for its signature (an immutable handle): `statement`
/// (its exact bytes, as `cred_statement_encode` makes them) of `kind`,
/// checked against the app's `log` at its head as `signer` (this app's
/// device-list `device_id`), to be signed by `key_id`. Refused, in this
/// order: `malformed`; `signer_mismatch` (the statement names another
/// signer); `signer_unknown`, `signer_not_manager`, `signer_not_p256` (only
/// a current manager whose `auth_key` is P-256 signs); `mismatch` (another
/// account). `sign_request()` is what the key signs: purpose `Credentials`,
/// **a fresh confirmation every time**, the label the statement's,
/// `input` the statement itself, no `body_json` (show `statement()`).
/// `finish(signature)` gives the signature normalized to low S once it
/// verifies under the signer's key over the held statement.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CredStatementRequest {
    request: CoreRequest,
    key_id: String,
}

impl CredStatementRequest {
    /// Checked under the log's lock, which is released on return.
    pub(crate) fn build(
        log: &MembershipLog,
        kind: CredStatementKind,
        statement: &[u8],
        signer: &str,
        key_id: String,
    ) -> Result<Self> {
        let request =
            core_sign::cred_statement_request(&log.lock(), kind.into(), statement, signer)?;
        Ok(CredStatementRequest { request, key_id })
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CredStatementRequest {
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        log: Arc<MembershipLog>,
        kind: CredStatementKind,
        statement: Vec<u8>,
        signer: String,
        key_id: String,
    ) -> Result<Arc<Self>> {
        Self::build(&log, kind, &statement, &signer, key_id).map(Arc::new)
    }

    /// What `key_id` signs (purpose `Credentials`, a fresh confirmation).
    pub fn sign_request(&self) -> SignRequest {
        crate::provider::sign_request(
            &KeyId::new(self.key_id.clone()),
            &self.request.signing_input(),
        )
    }

    /// The held statement's fields, for the confirmation.
    pub fn statement(&self) -> CredStatement {
        statement_info(self.request.statement())
    }

    /// The held statement's exact bytes.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.request.bytes().to_vec()
    }

    /// `signature` (P-256 64-byte `r‖s`, either S) normalized to low S once
    /// it verifies under the signer's key over the held statement
    /// (`Credential{bad_signature}` otherwise).
    pub fn finish(&self, signature: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.request.finish(&signature)?)
    }
}

pub(crate) fn sign_cred_statement_with(
    provider: &dyn KeyProvider,
    log: &MembershipLog,
    kind: CredStatementKind,
    statement: &[u8],
    signer: &str,
    key_id: String,
) -> Result<Vec<u8>> {
    // Built first: no log lock is held while the owner confirms.
    let request = CredStatementRequest::build(log, kind, statement, signer, key_id)?;
    Ok(core_sign::sign_cred_statement(
        provider,
        &KeyId::new(request.key_id.clone()),
        &request.request,
    )?)
}

/// `CredStatementRequest::new`, signed at once by `key_id` through the
/// app's provider (purpose `Credentials`, a fresh confirmation): the
/// signature (low S). The request's refusals, then
/// `Credential{signing_failed}` when the provider declines (the owner
/// cancelled) or fails, `Credential{bad_signature}` when `key_id` isn't
/// the signer's key in the log.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_cred_statement(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    log: Arc<MembershipLog>,
    kind: CredStatementKind,
    statement: Vec<u8>,
    signer: String,
    key_id: String,
) -> Result<Vec<u8>> {
    sign_cred_statement_with(
        &crate::provider::Platform(provider),
        &log,
        kind,
        &statement,
        &signer,
        key_id,
    )
}

// --------------------------------------------------------- a write, whole

/// One commit of credential writes (an immutable handle): what the Station
/// takes all or nothing. Built from the state the app verified and a list
/// of changes; the core seals the rows, sets every version and counter by
/// the rules, refuses a commit that breaks one, and **says which
/// confirmation the commit asks**, from the changes alone:
///
/// - `Routine` when every change is a connection's new version (the
///   same reference, in every scope its entries name, the list of names
///   unchanged; each row over its committed row, given in the scope's
///   `rows`, with the same public fields and the same `sessions`, none in
///   both included, so only the secret changes; not an MCP server's,
///   which the owner types) or `RemoveSessions`;
/// - `Routine` when the one change is `Names` and the new list is the
///   committed one with entries added, each a connection's with no scope
///   (a connection ticked as a whole: the entries it held, in their
///   order, and the defaults are as they were);
/// - `Routine` when the one change is `Tools` and only ticks, moves or
///   removes entries of the committed row (given in `rows`), puts a
///   built-in entry's original words back or adds one with them;
/// - `Routine` when every change puts a row of one MCP server over its
///   committed row, and only `off` differs;
/// - `Fresh` for every other commit.
///
/// `sign_requests()` carry that purpose (`CredentialsRoutine`, no
/// confirmation; or `Credentials`, a fresh confirmation every time), one
/// per statement in the order of `statements()`: the rows, the touched
/// manifests, the directory. `finish(signatures)` gives the signed
/// statements once every signature verifies.
///
/// `input.directory` is verified again here against `log` and
/// `input.floor` (the floor the app recorded when `cred_check_directory`
/// accepted it), and each scope's manifest against `log` and exactly the
/// directory's pin, so nothing is taken from unverified bytes; with no
/// directory, the floor must show none ever existed
/// (`Credential{counter_refused}` otherwise). Refused then, in this order:
/// a signer that may not sign (`signer_unknown`, `signer_not_manager`,
/// `signer_not_p256`); a state that isn't the directory's (`mismatch`); a
/// new index key beside another change (`malformed`), at a kid used before,
/// or without a scope or a stored row of the account (`mismatch`); a
/// change that breaks a rule (`malformed`; `not_listed` for a row to
/// delete or take sessions from that its manifest doesn't list); a counter
/// out of its rule (`counter_refused`); for a new index key, a stored row
/// whose display name isn't its name (`mismatch`); a commit over 15 MiB
/// (`too_large`).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CredCommit {
    commit: Commit,
    key_id: String,
}

impl CredCommit {
    /// Checked and built under the log's lock, which is released on
    /// return. `nonces` only for the known-answer vectors.
    pub(crate) fn build(
        log: &MembershipLog,
        input: CredCommitInput,
        changes: Vec<CredChange>,
        key_id: String,
        nonces: Option<Vec<Vec<u8>>>,
    ) -> Result<Self> {
        // Every secret handed in (the index key, each scope's key, each
        // change's content and key) is held wiped before any check can
        // refuse.
        let input = Zeroizing::new(input);
        let changes = Zeroizing::new(changes);
        let list = log.lock();
        let index = key_of(&input.index, "an index key")?;
        let directory = match &input.directory {
            Some(directory) => Some(verified_directory(&list, &input.floor, directory)?),
            None => {
                // The account's first directory is counter 1: never below
                // what the app's floor verified.
                core_sign::check_counter(floor_of(&input.floor)?.counter(), 1)?;
                None
            }
        };
        let hmacs = IndexKeys::derive(index.key());
        let mut scopes = Vec::with_capacity(input.scopes.len());
        for state in &input.scopes {
            let not_pinned = || {
                Refusal::new(
                    RefusalClass::Mismatch,
                    "a scope's manifest isn't the directory's pin",
                )
            };
            let scope = scope_of(&state.scope)?;
            let directory = directory.as_ref().ok_or_else(not_pinned)?;
            let manifest = match read::check_manifest(
                &list,
                directory,
                &hmacs.scope_hmac(&scope),
                &signed_of(&state.manifest),
            )? {
                ManifestPin::Pinned(manifest) => manifest,
                ManifestPin::AbovePin(_) => return Err(not_pinned().into()),
            };
            scopes.push(ScopeState {
                scope,
                key: key_of(&state.key, "a scope key")?,
                manifest,
                rows: state.rows.iter().map(stored_of).collect(),
            });
        }
        let changes = changes.iter().map(change_of).collect::<Result<Vec<_>>>()?;
        let input = CommitInput {
            list: &list,
            signer: &input.signer,
            index: &index,
            directory: directory.as_ref(),
            scopes: &scopes,
        };
        let commit = match nonces {
            None => commit::build_commit(&input, &changes)?,
            #[cfg(feature = "test-vectors")]
            Some(nonces) => with_nonces(&input, &changes, nonces)?,
            #[cfg(not(feature = "test-vectors"))]
            Some(_) => {
                return Err(malformed(
                    "nonces are given for the known-answer vectors only",
                ));
            }
        };
        Ok(CredCommit { commit, key_id })
    }

    fn purpose(&self) -> SigningPurpose {
        match self.commit.confirmation {
            Confirmation::Routine => SigningPurpose::CredentialsRoutine,
            Confirmation::Fresh => SigningPurpose::Credentials,
        }
    }

    /// The commit signed through a key provider of the core's (a software
    /// store: tests and tools, never a manager's key).
    #[cfg(feature = "wasm")]
    pub(crate) fn sign_through(&self, provider: &dyn KeyProvider) -> Result<Vec<CredSigned>> {
        let key = KeyId::new(self.key_id.clone());
        self.commit
            .requests()
            .map(|request| {
                Ok(CredSigned {
                    statement: request.bytes().to_vec(),
                    signature: core_sign::sign_cred_statement(provider, &key, request)?,
                })
            })
            .collect()
    }
}

#[cfg(feature = "test-vectors")]
fn with_nonces(
    input: &CommitInput<'_>,
    changes: &[Change],
    nonces: Vec<Vec<u8>>,
) -> Result<Commit> {
    let nonces = nonces
        .iter()
        .map(|nonce| nonce24(nonce))
        .collect::<Result<Vec<_>>>()?;
    let mut next = nonces.iter();
    let mut short = false;
    let commit = commit::build_commit_with_nonces(input, changes, &mut || {
        next.next().copied().unwrap_or_else(|| {
            short = true;
            [0; 24]
        })
    })?;
    if short || next.next().is_some() {
        return Err(malformed(
            "a commit takes two nonces for every row it seals",
        ));
    }
    Ok(commit)
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CredCommit {
    /// The commit of `changes` on `input`, to be signed by `key_id` (the
    /// signer's `auth_key`).
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        log: Arc<MembershipLog>,
        input: CredCommitInput,
        changes: Vec<CredChange>,
        key_id: String,
    ) -> Result<Arc<Self>> {
        Self::build(&log, input, changes, key_id, None).map(Arc::new)
    }

    /// Which confirmation the commit asks.
    pub fn confirmation(&self) -> CredConfirmation {
        match self.commit.confirmation {
            Confirmation::Routine => CredConfirmation::Routine,
            Confirmation::Fresh => CredConfirmation::Fresh,
        }
    }

    /// The rows written, by `scope_hmac` then `name_hmac`.
    pub fn rows(&self) -> Vec<CredCommitRow> {
        self.commit
            .rows
            .iter()
            .map(|row| CredCommitRow {
                scope: scope_info(&row.scope),
                scope_hmac: row.scope_hmac.to_hex(),
                name_hmac: row.name_hmac.to_hex(),
                value_c1: row.value_c1.clone(),
                name_c1: row.name_c1.clone(),
                statement: row.request.bytes().to_vec(),
            })
            .collect()
    }

    /// The rows deleted.
    pub fn deleted_rows(&self) -> Vec<CredDeletedRow> {
        self.commit
            .deleted_rows
            .iter()
            .map(|row| CredDeletedRow {
                scope_hmac: row.scope_hmac.to_hex(),
                name_hmac: row.name_hmac.to_hex(),
            })
            .collect()
    }

    /// The touched scopes' next manifests, each once, by `scope_hmac`.
    pub fn manifests(&self) -> Vec<Vec<u8>> {
        self.commit
            .manifests
            .iter()
            .map(|request| request.bytes().to_vec())
            .collect()
    }

    /// The `scope_hmac`s the new directory no longer holds, their rows gone
    /// with them: the scopes deleted, and with a new index key every one of
    /// the directory before (the scopes that stay are written under their
    /// new `scope_hmac`).
    pub fn deleted_scopes(&self) -> Vec<String> {
        self.commit
            .deleted_scopes
            .iter()
            .map(|scope| scope.to_hex())
            .collect()
    }

    /// The next directory.
    pub fn directory(&self) -> Vec<u8> {
        self.commit.directory.bytes().to_vec()
    }

    /// The keys this commit made (the index key with the account's first
    /// directory, an added scope's key, a scope's new key; with a new index
    /// key, every key again), each to grant to the hosts its scope covers
    /// (`cred_grant_request`).
    pub fn grants(&self) -> Vec<CredKeyToGrant> {
        self.commit.grants.iter().map(key_to_grant_info).collect()
    }

    /// What the commit puts into the Station's request, in bytes: each
    /// statement as base64 with its signature, each `c1.` text, and each
    /// key's grant to every host it may go to, at its size once sealed. At
    /// most 15 MiB.
    pub fn size(&self) -> u32 {
        self.commit.size() as u32
    }

    /// Every statement to sign, in the commit's order: the rows, the
    /// manifests, the directory.
    pub fn statements(&self) -> Vec<Vec<u8>> {
        self.commit
            .requests()
            .map(|request| request.bytes().to_vec())
            .collect()
    }

    /// What `key_id` signs, one request per statement of `statements()`:
    /// purpose `CredentialsRoutine` (no confirmation) for a routine commit,
    /// else `Credentials` (a fresh confirmation, which may cover the
    /// statements of this one commit); the label the statement's, `input`
    /// the statement itself, no `body_json`.
    pub fn sign_requests(&self) -> Vec<SignRequest> {
        let purpose = self.purpose();
        let key = KeyId::new(self.key_id.clone());
        self.commit
            .requests()
            .map(|request| SignRequest {
                purpose,
                fresh_confirmation: purpose.needs_fresh_confirmation(),
                ..crate::provider::sign_request(&key, &request.signing_input())
            })
            .collect()
    }

    /// The signed statements, in the order of `statements()`, once each
    /// signature (P-256 64-byte `r‖s`, either S; normalized to low S)
    /// verifies under the signer's key over its statement
    /// (`Credential{bad_signature}` otherwise; `Credential{malformed}` for
    /// another number of signatures).
    pub fn finish(&self, signatures: Vec<Vec<u8>>) -> Result<Vec<CredSigned>> {
        if signatures.len() != self.commit.requests().count() {
            return Err(malformed(
                "a commit takes one signature for each of its statements",
            ));
        }
        self.commit
            .requests()
            .zip(&signatures)
            .map(|(request, signature)| {
                Ok(CredSigned {
                    statement: request.bytes().to_vec(),
                    signature: request.finish(signature)?,
                })
            })
            .collect()
    }
}

#[cfg(all(feature = "uniffi", feature = "test-vectors"))]
#[uniffi::export]
impl CredCommit {
    /// `new` with given nonces (two per sealed row, the value's then the
    /// display name's, rows by `scope_hmac` then `name_hmac`): the
    /// known-answer vectors only (feature `test-vectors`).
    #[uniffi::constructor]
    pub fn with_nonces(
        log: Arc<MembershipLog>,
        input: CredCommitInput,
        changes: Vec<CredChange>,
        key_id: String,
        nonces: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        Self::build(&log, input, changes, key_id, Some(nonces)).map(Arc::new)
    }
}

/// `commit` signed at once through the app's provider, then finished: the
/// provider is asked each of `sign_requests()` in order (purpose
/// `CredentialsRoutine`, no confirmation, for a routine commit; else
/// `Credentials`, a fresh confirmation). `Credential{signing_failed}` when
/// the provider declines (the owner cancelled) or fails, nothing signed
/// after it; the rest as `finish`.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_cred_commit(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    commit: Arc<CredCommit>,
) -> Result<Vec<CredSigned>> {
    let signatures = commit
        .sign_requests()
        .into_iter()
        .map(|request| {
            provider.sign(request).map_err(|e| AtemError::Credential {
                code: RefusalClass::SigningFailed.code().into(),
                detail: e.to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    commit.finish(signatures)
}

/// The index key of a committed directory, as a key to grant (to a host
/// that lacks it): `directory` verified against `log` and the app's
/// `floor`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_key_to_grant_index(
    log: Arc<MembershipLog>,
    floor: CredFloor,
    directory: CredSigned,
) -> Result<CredKeyToGrant> {
    let directory = verified_directory(&log.lock(), &floor, &directory)?;
    Ok(key_to_grant_info(&KeyToGrant::index(&directory)))
}

/// The key of `scope` at the kid a committed directory pins, as a key to
/// grant: `directory` verified against `log` and the app's `floor`
/// (`Credential{mismatch}` when it doesn't hold the scope under `index`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_key_to_grant_scope(
    log: Arc<MembershipLog>,
    floor: CredFloor,
    directory: CredSigned,
    index: CredKey,
    scope: CredScope,
) -> Result<CredKeyToGrant> {
    let index = Zeroizing::new(index);
    let index = key_of(&index, "an index key")?;
    let directory = verified_directory(&log.lock(), &floor, &directory)?;
    Ok(key_to_grant_info(&KeyToGrant::scope(
        &directory,
        &index,
        &scope_of(&scope)?,
    )?))
}

fn grant_to_sign(sealed: grant::SealedGrant, request: &CoreRequest) -> CredGrantToSign {
    CredGrantToSign {
        sealed: sealed_info(sealed),
        statement: request.bytes().to_vec(),
    }
}

/// Seals `key` (the one `grant` names: `Credential{mismatch}` at another
/// kid) to one host and gives the grant's statement, checked against `log`
/// as `signer`: sign it with a `CredStatementRequest` of kind `Grant`
/// (purpose `Credentials`). `device` is a current host of `log`
/// (`Credential{mismatch}` for one the list doesn't hold or removed), and
/// a `host` scope's key goes to that host only (`Credential{mismatch}`
/// for any other device).
/// **Authenticate the host's device key first** (e2e-encryption "Before a
/// manager seals a grant to a host"), never take it from the Station's
/// row.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_grant_request(
    log: Arc<MembershipLog>,
    signer: String,
    grant: CredKeyToGrant,
    key: CredKey,
    device: CredDevice,
) -> Result<CredGrantToSign> {
    let key = Zeroizing::new(key);
    let key = key_of(&key, "a granted key")?;
    let (sealed, request) = commit::grant_request(
        &log.lock(),
        &signer,
        &key_to_grant_of(&grant)?,
        &key,
        &device_of(&device)?,
    )?;
    Ok(grant_to_sign(sealed, &request))
}

/// [`cred_grant_request`] with the ephemeral `DeriveKeyPair(ikm_e)`: for
/// the known-answer vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_grant_request_with_ikm(
    log: Arc<MembershipLog>,
    signer: String,
    grant: CredKeyToGrant,
    key: CredKey,
    device: CredDevice,
    ikm_e: Vec<u8>,
) -> Result<CredGrantToSign> {
    // Both secrets are held wiped before any check can refuse.
    let (key, ikm_e) = (Zeroizing::new(key), Zeroizing::new(ikm_e));
    let key = key_of(&key, "a granted key")?;
    let ikm_e = held32(&ikm_e, "ikm_e")?;
    let (sealed, request) = commit::grant_request_with_ikm(
        &log.lock(),
        &signer,
        &key_to_grant_of(&grant)?,
        &key,
        &device_of(&device)?,
        &ikm_e,
    )?;
    Ok(grant_to_sign(sealed, &request))
}

// -------------------------------------------------- who holds which key

/// The grants a device list calls for: for each current host of `view`,
/// the scopes among `scopes` (the scopes the directory holds) whose key it
/// holds: `global`, its own, its groups' and the repos its groups
/// hold. Every host listed also holds the index key.
/// `Credential{malformed}` for a view outside its rules (a host or a
/// group there twice, a group's host that isn't a current host).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_keys_called_for(
    view: CredListView,
    scopes: Vec<CredScope>,
) -> Result<Vec<CredHostKeys>> {
    let called = holders::keys_called_for(&view_of(&view)?, &scopes_of(&scopes)?);
    Ok(called
        .iter()
        .map(|host| CredHostKeys {
            host_id: host.host_id.clone(),
            scopes: host.scopes.iter().map(scope_info).collect(),
        })
        .collect())
}

/// What one entry of the device list calls for among `scopes` (the scopes
/// the directory holds): the scopes that get a new key because a host that
/// held it no longer does (it left a group, the group or a repo left
/// it, or it left the list), the scopes deleted (a removed group's, a
/// removed host's own), and whether the index key is rotated (a host left
/// the list).
///
/// Call it once per device-list entry: `before` is the list before that
/// entry and `after` the list after it. A view carries host ids only, so
/// across several entries a host removed and added again (the same id, new
/// device keys) is in both views, and the rotation its removal calls for
/// would be missed.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_change_calls_for(
    before: CredListView,
    after: CredListView,
    scopes: Vec<CredScope>,
) -> Result<CredKeyChanges> {
    let changes =
        holders::change_calls_for(&view_of(&before)?, &view_of(&after)?, &scopes_of(&scopes)?);
    Ok(CredKeyChanges {
        index_key: changes.index_key,
        new_keys: changes.new_keys.iter().map(scope_info).collect(),
        deleted: changes.deleted.iter().map(scope_info).collect(),
    })
}
