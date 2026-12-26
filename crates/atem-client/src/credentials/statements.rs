//! The four credential statements, built and read strictly
//! (e2e-encryption.md "Credentials formats (build step 5)": "Statements",
//! "Lists", "Credential grants", and item 1 of "What a reader refuses").
//!
//! ```text
//! atem-cred-row-v1        = enc(label, account, signer, scope_hmac, kid, name_hmac,
//!                               u64(version), ct_hash, name_ct_hash)
//! atem-cred-manifest-v1   = enc(label, account, signer, scope_hmac, kid, u64(counter), entry…)
//!   entry                 = enc(name_hmac, u64(version), ct_hash)
//! atem-scope-directory-v1 = enc(label, account, signer, u64(counter), index_kid, entry…)
//!   entry                 = enc(scope_hmac, u64(manifest_counter), manifest_hash, kid)
//! atem-cred-grant-v1      = enc(label, account, signer, type, device_id, device_pub, kid,
//!                               scope_hmac, u64(dir_counter), sealed_hash)
//! ```
//!
//! Each statement is its own signing input (`enc([label, f1, …])`, no JSON
//! body): P-256 ECDSA over SHA-256 of its exact bytes by the `signer`'s
//! `auth_key`, 64-byte `r‖s` with low S ([`super::verify`]). Hmacs, digests
//! and `device_pub` are 32 raw bytes inside `enc` (64 lowercase hex outside
//! it); `u64` is 8 bytes big-endian. A list is one `enc` field per entry
//! after the fixed fields, each entry the `enc` of its parts, in strictly
//! ascending order of its first part (32 bytes, so also the order of the
//! encoded entries), 0 to 1,024 of them; there is no count field. Every
//! counter is 1 to 2^62; a `version` is at least 1.
//!
//! The parse refuses, in the generator's order (each reason the vectors'
//! words): a statement over 256 KiB, before anything is decoded; a
//! statement that isn't `enc` (`truncated`); an unexpected label;
//! fewer fields than the fixed ones, or any field beyond them in a row or a
//! grant; text that isn't UTF-8 or is empty, an id outside the id rule
//! (`[A-Za-z0-9._:-]{1,128}`, the device list's), a kid that isn't 8
//! lowercase hex characters, a `u64` that isn't 8 bytes, an hmac, digest or
//! `device_pub` that isn't 32 bytes; an entry that isn't exactly its parts;
//! more than 1,024 entries; entries out of order or repeated; a `version`,
//! counter or `dir_counter` of 0, or a counter above 2^62; a grant `type`
//! other than `index` and `scope`, an index grant naming a scope, a scope
//! grant whose `scope_hmac` isn't 32 bytes. The builders ([`Row::new`] and
//! the others) encode, then run this same parse, so a manager can't build
//! what a reader refuses.
use super::{COUNTER_MAX, CredResult, MAX_ENTRIES, Refusal};
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::{Hash32, dec, enc, u64_field};

/// Which statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatementKind {
    Row,
    Manifest,
    Directory,
    Grant,
}

impl StatementKind {
    /// Its signing label (the statement's first field).
    pub const fn label(self) -> SignLabel {
        match self {
            StatementKind::Row => SignLabel::CredRow,
            StatementKind::Manifest => SignLabel::CredManifest,
            StatementKind::Directory => SignLabel::ScopeDirectory,
            StatementKind::Grant => SignLabel::CredGrant,
        }
    }

    /// The vectors' `kind`.
    pub const fn as_str(self) -> &'static str {
        match self {
            StatementKind::Row => "row",
            StatementKind::Manifest => "manifest",
            StatementKind::Directory => "directory",
            StatementKind::Grant => "grant",
        }
    }

    pub fn parse(name: &str) -> Option<StatementKind> {
        match name {
            "row" => Some(StatementKind::Row),
            "manifest" => Some(StatementKind::Manifest),
            "directory" => Some(StatementKind::Directory),
            "grant" => Some(StatementKind::Grant),
            _ => None,
        }
    }

    /// The kind of a statement, by its label (`None` for any other first
    /// field, or bytes that aren't `enc`).
    pub fn of_statement(statement: &[u8]) -> Option<StatementKind> {
        let fields = statement_fields(statement).ok()?;
        let first = *fields.first()?;
        [
            StatementKind::Row,
            StatementKind::Manifest,
            StatementKind::Directory,
            StatementKind::Grant,
        ]
        .into_iter()
        .find(|k| k.label().as_str().as_bytes() == first)
    }
}

/// `atem-cred-row-v1`: one credential's version in one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub account: String,
    pub signer: String,
    pub scope_hmac: Hash32,
    pub kid: String,
    pub name_hmac: Hash32,
    pub version: u64,
    pub ct_hash: Hash32,
    pub name_ct_hash: Hash32,
}

/// One entry of a manifest: a name, its version and its value's `ct_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub name_hmac: Hash32,
    pub version: u64,
    pub ct_hash: Hash32,
}

/// `atem-cred-manifest-v1`: one scope's names at one counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub account: String,
    pub signer: String,
    pub scope_hmac: Hash32,
    pub kid: String,
    pub counter: u64,
    /// Strictly ascending by `name_hmac`.
    pub entries: Vec<ManifestEntry>,
}

/// One scope of a directory: the exact pin of its manifest (its counter,
/// the SHA-256 of its statement) and the scope's current kid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryPin {
    pub scope_hmac: Hash32,
    pub manifest_counter: u64,
    pub manifest_hash: Hash32,
    pub kid: String,
}

/// `atem-scope-directory-v1`: the account's scopes at one counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub account: String,
    pub signer: String,
    pub counter: u64,
    pub index_kid: String,
    /// Strictly ascending by `scope_hmac`.
    pub entries: Vec<DirectoryPin>,
}

/// A credential grant's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantType {
    /// The index key (`kid` the index key's, no `scope_hmac`).
    Index,
    /// A scope key (`kid` the scope key's, its `scope_hmac`).
    Scope,
}

impl GrantType {
    pub const fn as_str(self) -> &'static str {
        match self {
            GrantType::Index => "index",
            GrantType::Scope => "scope",
        }
    }

    pub fn parse(name: &str) -> Option<GrantType> {
        match name {
            "index" => Some(GrantType::Index),
            "scope" => Some(GrantType::Scope),
            _ => None,
        }
    }
}

/// `atem-cred-grant-v1`: an index or scope key sealed to one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub account: String,
    pub signer: String,
    pub grant_type: GrantType,
    pub device_id: String,
    pub device_pub: [u8; 32],
    pub kid: String,
    /// `None` for an index grant (the empty field), the scope's otherwise.
    pub scope_hmac: Option<Hash32>,
    pub dir_counter: u64,
    pub sealed_hash: Hash32,
}

/// Any of the four.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    Row(Row),
    Manifest(Manifest),
    Directory(Directory),
    Grant(Grant),
}

impl Statement {
    /// `kind`'s strict parse.
    pub fn parse(kind: StatementKind, statement: &[u8]) -> CredResult<Statement> {
        Ok(match kind {
            StatementKind::Row => Statement::Row(Row::parse(statement)?),
            StatementKind::Manifest => Statement::Manifest(Manifest::parse(statement)?),
            StatementKind::Directory => Statement::Directory(Directory::parse(statement)?),
            StatementKind::Grant => Statement::Grant(Grant::parse(statement)?),
        })
    }

    pub fn kind(&self) -> StatementKind {
        match self {
            Statement::Row(_) => StatementKind::Row,
            Statement::Manifest(_) => StatementKind::Manifest,
            Statement::Directory(_) => StatementKind::Directory,
            Statement::Grant(_) => StatementKind::Grant,
        }
    }

    pub fn account(&self) -> &str {
        match self {
            Statement::Row(s) => &s.account,
            Statement::Manifest(s) => &s.account,
            Statement::Directory(s) => &s.account,
            Statement::Grant(s) => &s.account,
        }
    }

    pub fn signer(&self) -> &str {
        match self {
            Statement::Row(s) => &s.signer,
            Statement::Manifest(s) => &s.signer,
            Statement::Directory(s) => &s.signer,
            Statement::Grant(s) => &s.signer,
        }
    }

    /// The exact bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Statement::Row(s) => s.encode(),
            Statement::Manifest(s) => s.encode(),
            Statement::Directory(s) => s.encode(),
            Statement::Grant(s) => s.encode(),
        }
    }

    /// What its signer signs: the statement itself, under its label.
    pub fn signing_input(&self) -> SigningInput {
        signing_input(self.kind().label(), &self.encode())
    }
}

/// `enc([label, f1, …])` as a [`SigningInput`]: the statement's own bytes.
pub(super) fn signing_input(label: SignLabel, statement: &[u8]) -> SigningInput {
    let fields = dec(statement).expect("an encoded statement is enc");
    SigningInput::fields(label, &fields[1..])
}

// ------------------------------------------------------------ the rules

const ID_MAX: usize = 128;

/// The device list's id rule: 1–128 bytes of `[A-Za-z0-9._:-]`.
pub fn id_ok(id: &str) -> bool {
    (1..=ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A kid: 8 lowercase hex characters.
pub fn kid_ok(kid: &str) -> bool {
    kid.len() == 8 && kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A statement's largest size: a directory of 1,024 scopes is about 105
/// KB, a manifest of 1,024 entries about 92 KB.
pub const MAX_STATEMENT_BYTES: usize = 256 * 1024;

/// A statement's fields, its size bounded before anything is decoded.
pub(super) fn statement_fields(statement: &[u8]) -> CredResult<Vec<&[u8]>> {
    if statement.len() > MAX_STATEMENT_BYTES {
        return Err(Refusal::malformed("a statement is at most 256 KiB"));
    }
    fields(statement)
}

fn fields(bytes: &[u8]) -> CredResult<Vec<&[u8]>> {
    dec(bytes).map_err(|_| Refusal::malformed("truncated"))
}

pub(super) fn label(fields: &[&[u8]], label: SignLabel) -> CredResult<()> {
    if fields.first().copied() != Some(label.as_str().as_bytes()) {
        return Err(Refusal::malformed("unexpected label"));
    }
    Ok(())
}

pub(super) fn text(field: &[u8], what: &str) -> CredResult<String> {
    let text = std::str::from_utf8(field)
        .map_err(|_| Refusal::malformed(format!("{what} is not UTF-8")))?;
    if text.is_empty() {
        return Err(Refusal::malformed(format!("{what} is empty")));
    }
    Ok(text.to_owned())
}

pub(super) fn id(field: &[u8], what: &str) -> CredResult<String> {
    let id = text(field, what)?;
    if !id_ok(&id) {
        return Err(Refusal::malformed(format!("{what} is outside the id rule")));
    }
    Ok(id)
}

fn kid(field: &[u8], what: &str) -> CredResult<String> {
    let kid = text(field, what)?;
    if !kid_ok(&kid) {
        return Err(Refusal::malformed(format!(
            "{what} isn't 8 lowercase hex characters"
        )));
    }
    Ok(kid)
}

/// A `u64` of at least 1; a counter (`capped`) also at most 2^62.
pub(super) fn number(field: &[u8], what: &str, capped: bool) -> CredResult<u64> {
    let bytes: [u8; 8] = field
        .try_into()
        .map_err(|_| Refusal::malformed(format!("{what} isn't 8 bytes")))?;
    let n = u64::from_be_bytes(bytes);
    if n == 0 {
        return Err(Refusal::malformed(format!("{what} is 0")));
    }
    if capped && n > COUNTER_MAX {
        return Err(Refusal::malformed(format!("{what} is above 2^62")));
    }
    Ok(n)
}

fn b32(field: &[u8], what: &str) -> CredResult<[u8; 32]> {
    field
        .try_into()
        .map_err(|_| Refusal::malformed(format!("{what} isn't 32 bytes")))
}

fn hash(field: &[u8], what: &str) -> CredResult<Hash32> {
    b32(field, what).map(Hash32)
}

fn ascending<'a>(mut keys: impl Iterator<Item = &'a [u8; 32]>, what: &str) -> CredResult<()> {
    let Some(mut previous) = keys.next() else {
        return Ok(());
    };
    for key in keys {
        if previous >= key {
            return Err(Refusal::malformed(format!(
                "{what} not in strictly ascending order"
            )));
        }
        previous = key;
    }
    Ok(())
}

fn entries_bound(count: usize) -> CredResult<()> {
    if count > MAX_ENTRIES {
        return Err(Refusal::malformed("more than 1,024 entries"));
    }
    Ok(())
}

// ------------------------------------------------------------- the row

impl Row {
    pub fn encode(&self) -> Vec<u8> {
        enc(&[
            SignLabel::CredRow.as_str().as_bytes(),
            self.account.as_bytes(),
            self.signer.as_bytes(),
            self.scope_hmac.as_bytes(),
            self.kid.as_bytes(),
            self.name_hmac.as_bytes(),
            &u64_field(self.version),
            self.ct_hash.as_bytes(),
            self.name_ct_hash.as_bytes(),
        ])
    }

    pub fn parse(statement: &[u8]) -> CredResult<Row> {
        let f = statement_fields(statement)?;
        label(&f, SignLabel::CredRow)?;
        if f.len() != 9 {
            return Err(Refusal::malformed(format!(
                "a row has 9 fields, not {}",
                f.len()
            )));
        }
        Ok(Row {
            account: text(f[1], "account")?,
            signer: id(f[2], "signer")?,
            scope_hmac: hash(f[3], "scope_hmac")?,
            kid: kid(f[4], "kid")?,
            name_hmac: hash(f[5], "name_hmac")?,
            version: number(f[6], "version", false)?,
            ct_hash: hash(f[7], "ct_hash")?,
            name_ct_hash: hash(f[8], "name_ct_hash")?,
        })
    }

    /// This row, checked by the reader's own parse.
    pub fn new(row: Row) -> CredResult<Row> {
        Row::parse(&row.encode())
    }

    pub fn signing_input(&self) -> SigningInput {
        signing_input(SignLabel::CredRow, &self.encode())
    }
}

// -------------------------------------------------------- the manifest

impl ManifestEntry {
    fn encode(&self) -> Vec<u8> {
        enc(&[
            self.name_hmac.as_bytes(),
            &u64_field(self.version),
            self.ct_hash.as_bytes(),
        ])
    }
}

impl Manifest {
    /// The entries in the order they are (a manifest built with
    /// [`Manifest::new`] sorts them first).
    pub fn encode(&self) -> Vec<u8> {
        let entries: Vec<Vec<u8>> = self.entries.iter().map(ManifestEntry::encode).collect();
        let counter = u64_field(self.counter);
        let mut all: Vec<&[u8]> = vec![
            SignLabel::CredManifest.as_str().as_bytes(),
            self.account.as_bytes(),
            self.signer.as_bytes(),
            self.scope_hmac.as_bytes(),
            self.kid.as_bytes(),
            &counter,
        ];
        all.extend(entries.iter().map(Vec::as_slice));
        enc(&all)
    }

    pub fn parse(statement: &[u8]) -> CredResult<Manifest> {
        let f = statement_fields(statement)?;
        label(&f, SignLabel::CredManifest)?;
        if f.len() < 6 {
            return Err(Refusal::malformed("a manifest has at least 6 fields"));
        }
        entries_bound(f.len() - 6)?;
        let account = text(f[1], "account")?;
        let signer = id(f[2], "signer")?;
        let scope_hmac = hash(f[3], "scope_hmac")?;
        let kid = kid(f[4], "kid")?;
        let counter = number(f[5], "counter", true)?;
        let mut entries = Vec::with_capacity(f.len() - 6);
        for raw in &f[6..] {
            let e = fields(raw)?;
            if e.len() != 3 {
                return Err(Refusal::malformed(format!(
                    "a manifest entry has 3 parts, not {}",
                    e.len()
                )));
            }
            entries.push(ManifestEntry {
                name_hmac: hash(e[0], "name_hmac")?,
                version: number(e[1], "version", false)?,
                ct_hash: hash(e[2], "ct_hash")?,
            });
        }
        ascending(entries.iter().map(|e| e.name_hmac.as_bytes()), "entries")?;
        Ok(Manifest {
            account,
            signer,
            scope_hmac,
            kid,
            counter,
            entries,
        })
    }

    /// This manifest with its entries sorted, checked by the reader's own
    /// parse (a name twice, a version or counter out of range, more than
    /// 1,024 entries: `malformed`).
    pub fn new(mut manifest: Manifest) -> CredResult<Manifest> {
        manifest
            .entries
            .sort_by(|a, b| a.name_hmac.0.cmp(&b.name_hmac.0));
        Manifest::parse(&manifest.encode())
    }

    /// The entry of `name_hmac`, if listed.
    pub fn entry(&self, name_hmac: &Hash32) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.name_hmac == *name_hmac)
    }

    /// `manifest_hash`: SHA-256 of the statement's bytes.
    pub fn hash(&self) -> Hash32 {
        Hash32::of(&self.encode())
    }

    pub fn signing_input(&self) -> SigningInput {
        signing_input(SignLabel::CredManifest, &self.encode())
    }
}

// ------------------------------------------------------- the directory

impl DirectoryPin {
    fn encode(&self) -> Vec<u8> {
        enc(&[
            self.scope_hmac.as_bytes(),
            &u64_field(self.manifest_counter),
            self.manifest_hash.as_bytes(),
            self.kid.as_bytes(),
        ])
    }
}

impl Directory {
    pub fn encode(&self) -> Vec<u8> {
        let entries: Vec<Vec<u8>> = self.entries.iter().map(DirectoryPin::encode).collect();
        let counter = u64_field(self.counter);
        let mut all: Vec<&[u8]> = vec![
            SignLabel::ScopeDirectory.as_str().as_bytes(),
            self.account.as_bytes(),
            self.signer.as_bytes(),
            &counter,
            self.index_kid.as_bytes(),
        ];
        all.extend(entries.iter().map(Vec::as_slice));
        enc(&all)
    }

    pub fn parse(statement: &[u8]) -> CredResult<Directory> {
        let f = statement_fields(statement)?;
        label(&f, SignLabel::ScopeDirectory)?;
        if f.len() < 5 {
            return Err(Refusal::malformed("a directory has at least 5 fields"));
        }
        entries_bound(f.len() - 5)?;
        let account = text(f[1], "account")?;
        let signer = id(f[2], "signer")?;
        let counter = number(f[3], "counter", true)?;
        let index_kid = kid(f[4], "index_kid")?;
        let mut entries = Vec::with_capacity(f.len() - 5);
        for raw in &f[5..] {
            let e = fields(raw)?;
            if e.len() != 4 {
                return Err(Refusal::malformed(format!(
                    "a directory entry has 4 parts, not {}",
                    e.len()
                )));
            }
            entries.push(DirectoryPin {
                scope_hmac: hash(e[0], "scope_hmac")?,
                manifest_counter: number(e[1], "manifest counter", true)?,
                manifest_hash: hash(e[2], "manifest_hash")?,
                kid: kid(e[3], "kid")?,
            });
        }
        ascending(entries.iter().map(|e| e.scope_hmac.as_bytes()), "entries")?;
        Ok(Directory {
            account,
            signer,
            counter,
            index_kid,
            entries,
        })
    }

    /// This directory with its scopes sorted, checked by the reader's own
    /// parse.
    pub fn new(mut directory: Directory) -> CredResult<Directory> {
        directory
            .entries
            .sort_by(|a, b| a.scope_hmac.0.cmp(&b.scope_hmac.0));
        Directory::parse(&directory.encode())
    }

    /// The pin of `scope_hmac`, if the directory holds the scope.
    pub fn pin(&self, scope_hmac: &Hash32) -> Option<&DirectoryPin> {
        self.entries.iter().find(|e| e.scope_hmac == *scope_hmac)
    }

    /// SHA-256 of the statement's bytes (what a floor records).
    pub fn hash(&self) -> Hash32 {
        Hash32::of(&self.encode())
    }

    pub fn signing_input(&self) -> SigningInput {
        signing_input(SignLabel::ScopeDirectory, &self.encode())
    }
}

// ----------------------------------------------------------- the grant

impl Grant {
    pub fn encode(&self) -> Vec<u8> {
        let scope: &[u8] = match &self.scope_hmac {
            Some(h) => h.as_bytes(),
            None => b"",
        };
        enc(&[
            SignLabel::CredGrant.as_str().as_bytes(),
            self.account.as_bytes(),
            self.signer.as_bytes(),
            self.grant_type.as_str().as_bytes(),
            self.device_id.as_bytes(),
            &self.device_pub,
            self.kid.as_bytes(),
            scope,
            &u64_field(self.dir_counter),
            self.sealed_hash.as_bytes(),
        ])
    }

    pub fn parse(statement: &[u8]) -> CredResult<Grant> {
        let f = statement_fields(statement)?;
        label(&f, SignLabel::CredGrant)?;
        if f.len() != 10 {
            return Err(Refusal::malformed(format!(
                "a grant has 10 fields, not {}",
                f.len()
            )));
        }
        let grant_type = GrantType::parse(&text(f[3], "type")?)
            .ok_or_else(|| Refusal::malformed("type is neither index nor scope"))?;
        let scope_hmac = match grant_type {
            GrantType::Index if !f[7].is_empty() => {
                return Err(Refusal::malformed("an index grant names a scope"));
            }
            GrantType::Index => None,
            GrantType::Scope => Some(hash(f[7], "scope_hmac")?),
        };
        Ok(Grant {
            account: text(f[1], "account")?,
            signer: id(f[2], "signer")?,
            grant_type,
            device_id: id(f[4], "device_id")?,
            device_pub: b32(f[5], "device_pub")?,
            kid: kid(f[6], "kid")?,
            scope_hmac,
            dir_counter: number(f[8], "dir_counter", true)?,
            sealed_hash: hash(f[9], "sealed_hash")?,
        })
    }

    /// This grant, checked by the reader's own parse.
    pub fn new(grant: Grant) -> CredResult<Grant> {
        Grant::parse(&grant.encode())
    }

    pub fn signing_input(&self) -> SigningInput {
        signing_input(SignLabel::CredGrant, &self.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> Row {
        Row {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            scope_hmac: Hash32([1; 32]),
            kid: "3c4d5e6f".into(),
            name_hmac: Hash32([2; 32]),
            version: 3,
            ct_hash: Hash32([3; 32]),
            name_ct_hash: Hash32([4; 32]),
        }
    }

    #[test]
    fn a_statement_round_trips_and_is_its_signing_input() {
        let r = Row::new(row()).unwrap();
        assert_eq!(Row::parse(&r.encode()).unwrap(), r);
        assert_eq!(r.signing_input().as_bytes(), r.encode().as_slice());
        assert_eq!(r.signing_input().label(), SignLabel::CredRow);
        assert_eq!(
            StatementKind::of_statement(&r.encode()),
            Some(StatementKind::Row)
        );
        assert_eq!(StatementKind::of_statement(b"\x00\x00"), None);
        let s = Statement::Row(r.clone());
        assert_eq!(s.signing_input(), r.signing_input());
        assert_eq!((s.account(), s.signer()), ("acct-1", "mgr-1"));
    }

    #[test]
    fn builders_sort_and_refuse_what_a_reader_refuses() {
        let e = |b: u8, v: u64| ManifestEntry {
            name_hmac: Hash32([b; 32]),
            version: v,
            ct_hash: Hash32([9; 32]),
        };
        let m = Manifest::new(Manifest {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            scope_hmac: Hash32([1; 32]),
            kid: "3c4d5e6f".into(),
            counter: 5,
            entries: vec![e(7, 1), e(3, 2)],
        })
        .unwrap();
        assert_eq!(m.entries[0].name_hmac, Hash32([3; 32]));
        assert_eq!(m.entry(&Hash32([7; 32])).unwrap().version, 1);
        assert!(m.entry(&Hash32([8; 32])).is_none());
        let twice = Manifest {
            entries: vec![e(3, 1), e(3, 2)],
            ..m.clone()
        };
        assert_eq!(
            Manifest::new(twice).unwrap_err().reason,
            "entries not in strictly ascending order"
        );
        let over = Manifest {
            counter: COUNTER_MAX + 1,
            ..m.clone()
        };
        assert_eq!(
            Manifest::new(over).unwrap_err().reason,
            "counter is above 2^62"
        );
        let at = Manifest {
            counter: COUNTER_MAX,
            ..m
        };
        assert!(Manifest::new(at).is_ok());
        let index_with_scope = Grant {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            grant_type: GrantType::Index,
            device_id: "dev-1".into(),
            device_pub: [5; 32],
            kid: "1d2e3f40".into(),
            scope_hmac: Some(Hash32([1; 32])),
            dir_counter: 7,
            sealed_hash: Hash32([6; 32]),
        };
        assert_eq!(
            Grant::new(index_with_scope.clone()).unwrap_err().reason,
            "an index grant names a scope"
        );
        let scope_without = Grant {
            grant_type: GrantType::Scope,
            scope_hmac: None,
            ..index_with_scope
        };
        assert_eq!(
            Grant::new(scope_without).unwrap_err().reason,
            "scope_hmac isn't 32 bytes"
        );
    }

    #[test]
    fn the_parse_names_the_first_field_that_fails() {
        // Empty text, the id rule, a kid's case, an enc that's cut.
        let mut r = row();
        r.account = String::new();
        assert_eq!(Row::new(r).unwrap_err().reason, "account is empty");
        let mut r = row();
        r.signer = "a".repeat(129);
        assert_eq!(
            Row::new(r).unwrap_err().reason,
            "signer is outside the id rule"
        );
        let mut r = row();
        r.kid = "3C4D5E6F".into();
        assert_eq!(
            Row::new(r).unwrap_err().reason,
            "kid isn't 8 lowercase hex characters"
        );
        let mut bytes = row().encode();
        bytes.pop();
        assert_eq!(Row::parse(&bytes).unwrap_err().reason, "truncated");
        assert_eq!(Row::parse(b"").unwrap_err().reason, "unexpected label");
        // Another statement's bytes: an unexpected label.
        let d = Directory::new(Directory {
            account: "acct-1".into(),
            signer: "mgr-1".into(),
            counter: 1,
            index_kid: "1d2e3f40".into(),
            entries: vec![],
        })
        .unwrap();
        assert_eq!(
            Row::parse(&d.encode()).unwrap_err().reason,
            "unexpected label"
        );
        assert_eq!(
            Manifest::parse(&enc(&[b"atem-cred-manifest-v1", b"acct-1"]))
                .unwrap_err()
                .reason,
            "a manifest has at least 6 fields"
        );
        assert_eq!(
            Directory::parse(&enc(&[b"atem-scope-directory-v1"]))
                .unwrap_err()
                .reason,
            "a directory has at least 5 fields"
        );
    }

    /// A statement's size is bounded before its fields are decoded: a 16 MB
    /// one allocates nothing for its fields.
    #[test]
    fn a_statement_is_at_most_256_kib() {
        let mut big = enc(&[b"atem-cred-manifest-v1"]);
        big.extend(enc(&[&vec![0u8; MAX_STATEMENT_BYTES]]));
        for parse in [
            |b: &[u8]| Row::parse(b).map(|_| ()),
            |b: &[u8]| Manifest::parse(b).map(|_| ()),
            |b: &[u8]| Directory::parse(b).map(|_| ()),
            |b: &[u8]| Grant::parse(b).map(|_| ()),
        ] {
            assert_eq!(
                parse(&big).unwrap_err().reason,
                "a statement is at most 256 KiB"
            );
        }
        assert_eq!(StatementKind::of_statement(&big), None);
        // A full manifest and a full directory fit.
        let full = Manifest::new(Manifest {
            account: "a".repeat(128),
            signer: "s".repeat(128),
            scope_hmac: Hash32([1; 32]),
            kid: "3c4d5e6f".into(),
            counter: COUNTER_MAX,
            entries: (0..MAX_ENTRIES as u32)
                .map(|i| {
                    let mut h = [0u8; 32];
                    h[..4].copy_from_slice(&i.to_be_bytes());
                    ManifestEntry {
                        name_hmac: Hash32(h),
                        version: u64::MAX,
                        ct_hash: Hash32([2; 32]),
                    }
                })
                .collect(),
        })
        .unwrap();
        assert!(full.encode().len() < MAX_STATEMENT_BYTES / 2);
        let dir = Directory::new(Directory {
            account: "a".repeat(128),
            signer: "s".repeat(128),
            counter: COUNTER_MAX,
            index_kid: "1d2e3f40".into(),
            entries: (0..MAX_ENTRIES as u32)
                .map(|i| {
                    let mut h = [0u8; 32];
                    h[..4].copy_from_slice(&i.to_be_bytes());
                    DirectoryPin {
                        scope_hmac: Hash32(h),
                        manifest_counter: COUNTER_MAX,
                        manifest_hash: Hash32([3; 32]),
                        kid: "3c4d5e6f".into(),
                    }
                })
                .collect(),
        })
        .unwrap();
        assert!(dir.encode().len() < MAX_STATEMENT_BYTES / 2);
    }

    #[test]
    fn the_id_and_kid_rules() {
        assert!(id_ok("mgr-1"));
        assert!(id_ok("a.b_c:d-9"));
        assert!(id_ok(&"x".repeat(128)));
        for bad in ["", "mgr 1", "é", &"x".repeat(129)] {
            assert!(!id_ok(bad), "{bad}");
        }
        assert!(kid_ok("1d2e3f40"));
        for bad in ["1D2E3F40", "1d2e3f4", "1d2e3f401", "1d2e3f4g"] {
            assert!(!kid_ok(bad), "{bad}");
        }
    }
}
