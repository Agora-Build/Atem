//! Account Credentials (`atem_client::credentials`; e2e-encryption.md
//! "Credentials formats (build step 5)", agreed with Astation on Atem #236,
//! comment 7671136081; owner decisions 2026-12-13 and 2026-12-14): the one
//! definition of the formats Astation's Mac and phones write with and a
//! host reads with.
//!
//! - **Derivations**: `cred_scope_hmac` (global, or a project's lowercase
//!   canonical key, never a `local:` one) and `cred_name_hmac` under the
//!   index key; `cred_name_valid`.
//! - **Values**: `cred_seal` and `cred_open` of a value or a display name
//!   (`c1.`, XChaCha20-Poly1305 under the scope key), `cred_ct_hash`.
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
//! - **Signing**: `CredStatementRequest` (an immutable handle: the
//!   statement held, `sign_request()` with purpose `Credentials`, a fresh
//!   confirmation every time; `finish(signature)`) and the synchronous
//!   `sign_cred_statement`; `cred_check_counter` and
//!   `cred_takeover_counter`, the counter rules a writer keeps.
//!
//! Every refusal is `AtemError::Credential{code, detail}`: `code` the
//! class (`malformed`, `signer_unknown`, `signer_not_manager`,
//! `signer_not_p256`, `bad_signature`, `mismatch`, `no_grant`,
//! `not_listed`, and the builder's `signer_mismatch`, `counter_refused`,
//! `signing_failed`), `detail` the reason in the vectors' words
//! (`cred_refusal_exit` maps a code to `atem cred get`'s exit code). Hashes
//! and hmacs are 64 lowercase hex characters; keys and statements are raw
//! bytes. In JS every counter, version and `dirCounter` is a `bigint` (a
//! counter goes to 2^62).
use std::sync::Arc;

use atem_client::KeyId;
use atem_client::credentials::floor::Floor;
use atem_client::credentials::grant::{self, GrantFor};
use atem_client::credentials::read::{self, ManifestPin, ReadInput, Signed};
use atem_client::credentials::sign::{self as core_sign, CredStatementRequest as CoreRequest};
use atem_client::credentials::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, Statement,
    StatementKind,
};
use atem_client::credentials::value::{self, CredText, TextBinding};
use atem_client::credentials::verify::{self, Context, Device};
use atem_client::credentials::{
    IndexKeys, Refusal, RefusalClass, Scope, base_url, names, verify_statement,
};
use atem_client::encoding::Hash32;
use atem_client::provider::KeyProvider;
use zeroize::Zeroizing;

use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::types::SignRequest;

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
    /// Which `c1.` text: a value, or a display name (its own associated
    /// data label and plaintext rule).
    pub enum CredTextKind {
        Value,
        DisplayName,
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
/// whatever it returns, and the key is held in a wiped array.
fn secret32(bytes: Vec<u8>, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(bytes);
    Ok(Zeroizing::new(key32(&bytes, what)?))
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

fn signed_of(s: &CredSigned) -> Signed {
    Signed {
        statement: s.statement.clone(),
        signature: s.signature.clone(),
    }
}

// ----------------------------------------------------------- derivations

/// The name rule: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_name_valid(name: String) -> bool {
    names::name_ok(&name)
}

/// `scope_hmac` under the 32-byte index key: global when `project_key` is
/// absent, else the project's (its lowercase canonical key, as
/// `project_key_of_remote` makes it; a `local:` key, an empty one or a
/// label is `Credential{malformed}`: a manager makes no scope for it).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_scope_hmac(index_key: Vec<u8>, project_key: Option<String>) -> Result<String> {
    let keys = IndexKeys::derive(&*secret32(index_key, "an index key")?);
    let scope = match project_key {
        None => Scope::Global,
        Some(key) => Scope::project(&key)?,
    };
    Ok(keys.scope_hmac(&scope).to_hex())
}

/// `name_hmac` of `name` (matched case-insensitively) in the scope
/// `scope_hmac`, under the 32-byte index key; a name outside the name rule
/// is `Credential{malformed}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_name_hmac(index_key: Vec<u8>, scope_hmac: String, name: String) -> Result<String> {
    let keys = IndexKeys::derive(&*secret32(index_key, "an index key")?);
    Ok(keys
        .name_hmac(&hash(&scope_hmac, "scope_hmac")?, &name)?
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

/// Seals a value (1 to 65,536 bytes of UTF-8, no NUL) or a display name
/// (the name in its own spelling) under the 32-byte scope key `binding.kid`
/// names, with a fresh random nonce: the `c1.` text.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal(
    kind: CredTextKind,
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    plaintext: String,
) -> Result<String> {
    let key = secret32(scope_key, "a scope key")?;
    let plaintext = Zeroizing::new(plaintext);
    Ok(value::seal(
        kind.into(),
        &key,
        &binding_of(&binding)?,
        &plaintext,
    )?)
}

/// [`cred_seal`] with a given 24-byte nonce: for the known-answer vectors
/// only (feature `test-vectors`, never in an app's package).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_seal_with_nonce(
    kind: CredTextKind,
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    plaintext: String,
    nonce: Vec<u8>,
) -> Result<String> {
    let nonce: [u8; 24] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| malformed("a nonce is 24 bytes"))?;
    Ok(value::seal_with_nonce(
        kind.into(),
        &*secret32(scope_key, "a scope key")?,
        &binding_of(&binding)?,
        &plaintext,
        &nonce,
    )?)
}

/// Opens a `c1.` text under the scope key: `Credential{malformed}` for a
/// text that doesn't read, `Credential{mismatch}` for one naming another
/// kid, not opening under the binding, or opening outside its rule.
///
/// **The plaintext crosses the boundary as a plain `String`**: the core
/// wipes its own copy and the key argument, but what Swift, Kotlin or JS
/// receive is a platform string no one can wipe. Open a value only where it
/// is shown or used, and hold it no longer.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_open(
    kind: CredTextKind,
    scope_key: Vec<u8>,
    binding: CredTextBinding,
    text: String,
) -> Result<String> {
    let key = secret32(scope_key, "a scope key")?;
    let plain = value::open(kind.into(), &key, &binding_of(&binding)?, &text)?;
    Ok(plain.as_str().to_owned())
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
    let key = secret32(key, "a granted key")?;
    let ikm_e = secret32(ikm_e, "ikm_e")?;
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
