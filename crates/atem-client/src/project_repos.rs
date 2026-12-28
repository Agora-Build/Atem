//! A project's repos document (designs/projects.md §3): the Git repos of
//! one project, sealed under the account key, its signed `project_set`
//! holding only the SHA-256 of its bytes (`repos_hash`).
//!
//! ```json
//! {"project_id":"<UUID v4>","repos":["github.com/Agora-Build/Atem"],"salt":"<43 characters>","v":1}
//! ```
//!
//! - [`ReposDocument::build`] and [`ReposDocument::build_with_salt`]: a
//!   writer's exact bytes (canonical JSON, the repos sorted);
//! - [`ReposDocument::read`]: the strict reader, which keeps the bytes it
//!   read. A document's bytes are what its writer wrote, canonical or not:
//!   nobody encodes it again;
//! - [`repos_hash`], over those bytes;
//! - [`ReposDocument::seal`] and [`open`]: the field seal
//!   ([`crate::field_seal`]) with the project's id as the record and
//!   [`REPOS_FIELD`] as the field;
//! - [`accept`]: a host's acceptance of an opened document for a signed
//!   entry, in the contract's order.
//!
//! A document holds each repo's label, its remote's spelling
//! ([`crate::repo::is_repo_label`]): [`ReposDocument::labels`] is what is
//! shown, and [`ReposDocument::repos`], the repo keys, is what is compared.
//!
//! The repos are the account's, not secret keys: a document isn't wiped, but
//! its `Debug` names no repo. The salt keeps a holder of the signed list from
//! testing a guess of the repos against `repos_hash`.
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::canonical::{Numbers, jcs, parse_strict};
use crate::encoding::{Hash32, b64u, b64u_decode_array};
use crate::field_seal::{FieldRefusal, open_field, seal_field};
use crate::repo::is_repo_label;
use crate::session::wire::is_uuid_v4;

/// The field a document is sealed as (its record is the project's id).
pub const REPOS_FIELD: &str = "atem-project-repos-v1";
/// A document's largest size.
pub const MAX_DOCUMENT_BYTES: usize = 65_536;
/// The longest sealed text the Station keeps.
pub const MAX_SEALED_BYTES: usize = 131_072;
/// Most repos of one project.
pub const MAX_REPOS: usize = 256;
const VERSION: i64 = 1;

/// Which step of [`accept`] refused (a builder and the reader refuse
/// `Malformed`, the reader also `UnsupportedVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReposCode {
    /// 1. The bytes' SHA-256 isn't the entry's `repos_hash`.
    DigestMismatch,
    /// 2 and 4. Not strict JSON of at most 65,536 bytes, no integer `v`; or,
    ///    in version 1, not exactly the four fields within their rules.
    Malformed,
    /// 3. `v` is an integer other than `1`, whatever else the document
    ///    holds: a later version, for a newer Atem to read.
    UnsupportedVersion,
    /// 5. `project_id` isn't the entry's `id`.
    WrongProject,
}

impl ReposCode {
    /// The stable code (the vectors' and the bindings' `code`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ReposCode::DigestMismatch => "digest_mismatch",
            ReposCode::Malformed => "malformed",
            ReposCode::UnsupportedVersion => "unsupported_version",
            ReposCode::WrongProject => "wrong_project",
        }
    }
}

/// A refused document: its code and why, in the vectors' words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReposRefusal {
    pub code: ReposCode,
    pub reason: &'static str,
}

impl ReposRefusal {
    const fn new(code: ReposCode, reason: &'static str) -> Self {
        ReposRefusal { code, reason }
    }

    const fn malformed(reason: &'static str) -> Self {
        ReposRefusal::new(ReposCode::Malformed, reason)
    }

    pub const fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

impl std::fmt::Display for ReposRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.reason)
    }
}

impl std::error::Error for ReposRefusal {}

const TOO_LARGE: ReposRefusal = ReposRefusal::malformed("a repos document is at most 65,536 bytes");
const NOT_STRICT: ReposRefusal = ReposRefusal::malformed("a repos document isn't strict JSON");
const FIELDS: ReposRefusal =
    ReposRefusal::malformed("a repos document is exactly {v, project_id, salt, repos}");
const PROJECT_ID: ReposRefusal = ReposRefusal::malformed("project_id isn't a lowercase UUID v4");
const SALT: ReposRefusal =
    ReposRefusal::malformed("salt isn't 32 bytes (base64url without padding)");
const REPOS: ReposRefusal = ReposRefusal::malformed("repos isn't an array of strings");
const COUNT: ReposRefusal = ReposRefusal::malformed("a project has 1 to 256 repos");
const REPO: ReposRefusal = ReposRefusal::malformed("a repo isn't canonical");
const REPEATED: ReposRefusal = ReposRefusal::malformed("a repo is repeated");
const ORDER: ReposRefusal = ReposRefusal::malformed("repos aren't sorted by bytes, each once");
const NO_V: ReposRefusal = ReposRefusal::malformed("v is missing or isn't an integer");
const V: ReposRefusal = ReposRefusal::new(ReposCode::UnsupportedVersion, "v isn't 1");
const DIGEST: ReposRefusal = ReposRefusal::new(
    ReposCode::DigestMismatch,
    "the document's SHA-256 isn't the entry's repos_hash",
);
const PROJECT: ReposRefusal = ReposRefusal::new(
    ReposCode::WrongProject,
    "the document names another project than the entry",
);

/// `repos_hash`: SHA-256 of a document's exact bytes (lowercase hex with
/// [`Hash32::to_hex`]).
pub fn repos_hash(document: &[u8]) -> Hash32 {
    Hash32::of(document)
}

/// A repos document with its exact bytes, as written or read.
#[derive(Clone, PartialEq, Eq)]
pub struct ReposDocument {
    project_id: String,
    salt: [u8; 32],
    labels: Vec<String>,
    repos: Vec<String>,
    bytes: Vec<u8>,
}

/// The repo keys of `labels`, sorted by bytes (another order than the
/// labels'); refused: a string that is no label, two labels of one repo.
fn keys_of(labels: &[String]) -> Result<Vec<String>, ReposRefusal> {
    if !labels.iter().all(|label| is_repo_label(label)) {
        return Err(REPO);
    }
    let mut keys: Vec<String> = labels.iter().map(|l| l.to_ascii_lowercase()).collect();
    keys.sort_unstable();
    if keys.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(REPEATED);
    }
    Ok(keys)
}

impl std::fmt::Debug for ReposDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReposDocument({}, {} repos)",
            self.project_id,
            self.repos.len()
        )
    }
}

impl ReposDocument {
    /// A new document of `project_id` with the repos `labels` name (any
    /// order; a repo key is a label too) and a fresh salt from the OS's
    /// CSPRNG: build one whenever the repos change. Refused (`malformed`):
    /// an id that isn't a lowercase UUID v4, 0 or more than 256 repos, a
    /// label that isn't canonical, two of one repo, more than 65,536 bytes.
    pub fn build<S: AsRef<str>>(project_id: &str, labels: &[S]) -> Result<Self, ReposRefusal> {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Self::build_with_salt(project_id, &salt, labels)
    }

    /// [`ReposDocument::build`] with a given salt (32 bytes), never one of
    /// another document.
    pub fn build_with_salt<S: AsRef<str>>(
        project_id: &str,
        salt: &[u8],
        labels: &[S],
    ) -> Result<Self, ReposRefusal> {
        if !is_uuid_v4(project_id) {
            return Err(PROJECT_ID);
        }
        let salt: [u8; 32] = salt.try_into().map_err(|_| SALT)?;
        if !(1..=MAX_REPOS).contains(&labels.len()) {
            return Err(COUNT);
        }
        let mut labels: Vec<String> = labels.iter().map(|r| r.as_ref().to_owned()).collect();
        let repos = keys_of(&labels)?;
        labels.sort_unstable();
        let bytes = jcs(&json!({
            "v": VERSION, "project_id": project_id, "salt": b64u(&salt), "repos": labels,
        }))
        .expect("strings and a small integer are in the canonical domain")
        .into_bytes();
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(TOO_LARGE);
        }
        Ok(ReposDocument {
            project_id: project_id.to_owned(),
            salt,
            labels,
            repos,
            bytes,
        })
    }

    /// Reads a document strictly and keeps its bytes: at most 65,536 bytes
    /// of strict JSON with an integer `v` (`malformed`), `v` being `1`
    /// (`unsupported_version`, whatever the other members), then exactly the
    /// four fields, each within its rule (`malformed`).
    pub fn read(bytes: &[u8]) -> Result<Self, ReposRefusal> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(TOO_LARGE);
        }
        let value = parse_strict(bytes, MAX_DOCUMENT_BYTES, Numbers::IntegersOnly)
            .map_err(|_| NOT_STRICT)?;
        let fields = value.as_object().ok_or(FIELDS)?;
        let v = fields.get("v").and_then(Value::as_i64).ok_or(NO_V)?;
        if v != VERSION {
            return Err(V);
        }
        let field = |name: &str| fields.get(name).ok_or(FIELDS);
        let (project_id, salt, repos) = (field("project_id")?, field("salt")?, field("repos")?);
        if fields.len() != 4 {
            return Err(FIELDS);
        }
        let project_id = project_id
            .as_str()
            .filter(|id| is_uuid_v4(id))
            .ok_or(PROJECT_ID)?;
        let salt = salt
            .as_str()
            .and_then(|text| b64u_decode_array::<32>(text).ok())
            .ok_or(SALT)?;
        let labels: Vec<String> = repos
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or(REPOS)?;
        if !(1..=MAX_REPOS).contains(&labels.len()) {
            return Err(COUNT);
        }
        let repos = keys_of(&labels)?;
        if labels.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ORDER);
        }
        Ok(ReposDocument {
            project_id: project_id.to_owned(),
            salt,
            labels,
            repos,
            bytes: bytes.to_vec(),
        })
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    /// The repo keys, sorted by bytes: what a repo is compared with.
    pub fn repos(&self) -> &[String] {
        &self.repos
    }

    /// The repos as the document spells them, sorted by bytes: what is
    /// shown.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// The exact bytes: what is hashed and sealed.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The `repos_hash` its project's entry names.
    pub fn repos_hash(&self) -> Hash32 {
        repos_hash(&self.bytes)
    }

    /// The `e1.` text under `key`, the `K` generation `kid`: the bytes as
    /// they are, so a seal under a new key keeps `repos_hash`.
    pub fn seal(&self, kid: &str, key: &[u8; 32]) -> Result<String, FieldRefusal> {
        seal_field(kid, key, &self.project_id, REPOS_FIELD, &self.bytes)
    }
}

/// Opens the sealed copy of `project_id`'s document with the key `key_of`
/// gives for its kid ([`open_field`]). A text over [`MAX_SEALED_BYTES`] is
/// refused (`too_long`) before anything of it is read. What it gives is only what someone
/// holding `K` sealed for that project: pass it to [`accept`].
pub fn open<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    project_id: &str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, FieldRefusal> {
    if text.len() > MAX_SEALED_BYTES {
        return Err(FieldRefusal::TooLong);
    }
    open_field(key_of, project_id, REPOS_FIELD, text)
}

/// A host's acceptance of an opened document for a signed project entry
/// (`entry_hash` its `repos_hash`, `entry_id` its `id`), in the contract's
/// order, the first failing step deciding: the bytes' SHA-256
/// (`digest_mismatch`), strict JSON of at most 65,536 bytes with an integer
/// `v` (`malformed`), `v` being 1 (`unsupported_version`), exactly the
/// fields within their rules (`malformed`), the project (`wrong_project`).
pub fn accept(
    bytes: &[u8],
    entry_hash: &Hash32,
    entry_id: &str,
) -> Result<ReposDocument, ReposRefusal> {
    if repos_hash(bytes) != *entry_hash {
        return Err(DIGEST);
    }
    let document = ReposDocument::read(bytes)?;
    if document.project_id != entry_id {
        return Err(PROJECT);
    }
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
    const OTHER: &str = "9b1d6c04-52af-4e37-8d20-c7f3a86e4b15";
    const ATEM: &str = "github.com/agora-build/atem";

    fn document() -> ReposDocument {
        ReposDocument::build_with_salt(ID, &[1; 32], &[ATEM]).unwrap()
    }

    /// Each adjacent pair of the acceptance's order: bytes failing both
    /// steps are refused by the first.
    #[test]
    fn the_acceptance_keeps_its_order() {
        let good = document();
        let v2 = String::from_utf8(good.bytes().to_vec())
            .unwrap()
            .replace("\"v\":1", "\"v\":2");
        let code = |bytes: &[u8], hash: Hash32, id: &str| {
            accept(bytes, &hash, id).map_err(|refusal| refusal.code)
        };
        // 1 before 2: another digest, and not JSON.
        assert_eq!(
            code(b"{", good.repos_hash(), ID),
            Err(ReposCode::DigestMismatch)
        );
        let own = |text: &str, id: &str| {
            accept(text.as_bytes(), &repos_hash(text.as_bytes()), id)
                .map_err(|r| (r.code, r.reason))
        };
        // 2 before 3: trailing bytes, and v 2.
        assert_eq!(
            own(&format!("{v2}x"), ID),
            Err((ReposCode::Malformed, NOT_STRICT.reason))
        );
        // 3 before 4: v 2, and no salt.
        let v2_fields = v2.replace("\"salt\"", "\"pepper\"");
        assert_eq!(
            own(&v2_fields, ID),
            Err((ReposCode::UnsupportedVersion, V.reason))
        );
        // 4 before 5: no salt, and another project.
        let fields = v2_fields.replace("\"v\":2", "\"v\":1");
        assert_eq!(
            own(&fields, OTHER),
            Err((ReposCode::Malformed, FIELDS.reason))
        );
        assert_eq!(
            code(good.bytes(), good.repos_hash(), OTHER),
            Err(ReposCode::WrongProject)
        );
        assert_eq!(code(good.bytes(), good.repos_hash(), ID), Ok(good));
    }

    #[test]
    fn a_fresh_build_draws_its_salt_and_reads_back() {
        let a = ReposDocument::build(ID, &["github.com/b/b", ATEM]).unwrap();
        let b = ReposDocument::build(ID, &["github.com/b/b", ATEM]).unwrap();
        assert_ne!(a.salt(), b.salt());
        assert_ne!(a.repos_hash(), b.repos_hash());
        assert_eq!(a.repos(), [ATEM, "github.com/b/b"], "sorted");
        assert_eq!(a.labels(), a.repos(), "a key is a label");
        assert_eq!(ReposDocument::read(a.bytes()), Ok(a.clone()));
        assert!(!format!("{a:?}").contains("github"), "{a:?}");
    }

    /// The labels and the keys sort differently, and a session is matched
    /// by a binary search over the keys.
    #[test]
    fn a_document_keeps_the_spelling_and_sorts_its_keys() {
        let spelled = ["github.com/agora-build/atem", "github.com/Zed/Editor"];
        let document = ReposDocument::build(ID, &spelled).unwrap();
        assert_eq!(document.labels(), [spelled[1], spelled[0]]);
        assert_eq!(document.repos(), [ATEM, "github.com/zed/editor"]);
        assert_eq!(ReposDocument::read(document.bytes()), Ok(document));
        let twice = [ATEM, "github.com/Agora-Build/Atem"];
        assert_eq!(ReposDocument::build(ID, &twice), Err(REPEATED));
    }

    #[test]
    fn a_seal_is_bound_to_its_project_and_keeps_the_digest() {
        let document = document();
        for (kid, key) in [("0123abcd", [7u8; 32]), ("89abcdef", [8; 32])] {
            let text = document.seal(kid, &key).unwrap();
            let opened = open(|k| (k == kid).then_some(&key), ID, &text).unwrap();
            assert_eq!(
                accept(&opened, &document.repos_hash(), ID).unwrap(),
                document
            );
            assert_eq!(
                open(|_| Some(&key), OTHER, &text),
                Err(FieldRefusal::AuthFailed)
            );
        }
        // The Station's cap, before the text is even split.
        let long = |bytes: usize| open(|_| None, ID, &"x".repeat(bytes)).unwrap_err();
        assert_eq!(long(MAX_SEALED_BYTES), FieldRefusal::Malformed);
        assert_eq!(long(MAX_SEALED_BYTES + 1), FieldRefusal::TooLong);
    }

    #[test]
    fn the_size_and_count_bounds_are_exact() {
        // 256 keys: the filler of the last one brings the document to the cap.
        let mut keys: Vec<String> = (0..MAX_REPOS)
            .map(|i| format!("h/{i:03}{}", "a".repeat(240)))
            .collect();
        let size = |keys: &[String]| {
            ReposDocument::build_with_salt(ID, &[1; 32], keys).map(|d| d.bytes().len())
        };
        let room = MAX_DOCUMENT_BYTES - size(&keys).unwrap();
        keys[255].push_str(&"a".repeat(room));
        assert_eq!(size(&keys), Ok(MAX_DOCUMENT_BYTES));
        keys[255].push('a');
        assert_eq!(size(&keys), Err(TOO_LARGE));

        let short: Vec<String> = (0..=MAX_REPOS).map(|i| format!("h/{i}")).collect();
        assert!(size(&short[..MAX_REPOS]).is_ok());
        assert_eq!(size(&short), Err(COUNT));
        assert_eq!(size(&[]), Err(COUNT));
        assert_eq!(ReposDocument::read(b"\xff"), Err(NOT_STRICT));
    }
}
