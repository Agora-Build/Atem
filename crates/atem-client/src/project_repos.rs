//! A project's repos document (designs/projects.md §3): the Git repos of
//! one project, sealed under the account key, its signed `project_set`
//! holding only the SHA-256 of its bytes (`repos_hash`).
//!
//! ```json
//! {"project_id":"<UUID v4>","repos":["github.com/agora-build/atem"],"salt":"<43 characters>","v":1}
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
//! The repos are the account's, not keys: a document isn't wiped, but its
//! `Debug` names no repo. The salt keeps a holder of the signed list from
//! testing a guess of the repos against `repos_hash`.
use rand_core::{OsRng, RngCore};
use serde_json::json;
use zeroize::Zeroizing;

use crate::canonical::{Numbers, jcs, parse_strict};
use crate::encoding::{Hash32, b64u, b64u_decode_array};
use crate::field_seal::{FieldRefusal, open_field, seal_field};
use crate::project::project_key_of_remote;
use crate::session::wire::is_uuid_v4;

/// The field a document is sealed as (its record is the project's id).
pub const REPOS_FIELD: &str = "atem-project-repos-v1";
/// A document's largest size.
pub const MAX_DOCUMENT_BYTES: usize = 65_536;
/// Most repos of one project.
pub const MAX_REPOS: usize = 256;
const VERSION: u64 = 1;

/// Which step of [`accept`] refused (a builder and the reader refuse
/// `Malformed`, the reader also `UnsupportedVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReposCode {
    /// 1. The bytes' SHA-256 isn't the entry's `repos_hash`.
    DigestMismatch,
    /// 2. Not strict JSON of exactly the four fields within the bounds.
    Malformed,
    /// 3. `v` isn't `1`.
    UnsupportedVersion,
    /// 4. `project_id` isn't the entry's `id`.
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
const REPO_KEY: ReposRefusal = ReposRefusal::malformed("a repo key isn't canonical");
const REPEATED: ReposRefusal = ReposRefusal::malformed("a repo key is repeated");
const ORDER: ReposRefusal = ReposRefusal::malformed("repos aren't sorted by bytes, each once");
const V: ReposRefusal = ReposRefusal::new(ReposCode::UnsupportedVersion, "v isn't 1");
const DIGEST: ReposRefusal = ReposRefusal::new(
    ReposCode::DigestMismatch,
    "the document's SHA-256 isn't the entry's repos_hash",
);
const PROJECT: ReposRefusal = ReposRefusal::new(
    ReposCode::WrongProject,
    "the document names another project than the entry",
);

/// Whether `key` is a canonical repo key: a `<host>/<path>` that
/// [`project_key_of_remote`] leaves as it is (lowercase, no credentials,
/// port or `.git`; never `local:<folder>`).
pub fn repo_key_ok(key: &str) -> bool {
    key.trim() == key && project_key_of_remote(&format!("https://{key}")).as_deref() == Some(key)
}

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
    repos: Vec<String>,
    bytes: Vec<u8>,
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
    /// A new document of `project_id` with `repos` (any order) and a fresh
    /// salt from the OS's CSPRNG: build one whenever the repos change.
    /// Refused (`malformed`): an id that isn't a lowercase UUID v4, 0 or
    /// more than 256 repos, a repo key that isn't canonical or is repeated,
    /// more than 65,536 bytes.
    pub fn build<S: AsRef<str>>(project_id: &str, repos: &[S]) -> Result<Self, ReposRefusal> {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Self::build_with_salt(project_id, &salt, repos)
    }

    /// [`ReposDocument::build`] with a given salt (32 bytes), never one of
    /// another document.
    pub fn build_with_salt<S: AsRef<str>>(
        project_id: &str,
        salt: &[u8],
        repos: &[S],
    ) -> Result<Self, ReposRefusal> {
        if !is_uuid_v4(project_id) {
            return Err(PROJECT_ID);
        }
        let salt: [u8; 32] = salt.try_into().map_err(|_| SALT)?;
        if !(1..=MAX_REPOS).contains(&repos.len()) {
            return Err(COUNT);
        }
        let mut repos: Vec<String> = repos.iter().map(|r| r.as_ref().to_owned()).collect();
        if !repos.iter().all(|key| repo_key_ok(key)) {
            return Err(REPO_KEY);
        }
        repos.sort_unstable();
        if repos.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(REPEATED);
        }
        let bytes = jcs(&json!({
            "v": VERSION, "project_id": project_id, "salt": b64u(&salt), "repos": repos,
        }))
        .expect("strings and a small integer are in the canonical domain")
        .into_bytes();
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(TOO_LARGE);
        }
        Ok(ReposDocument {
            project_id: project_id.to_owned(),
            salt,
            repos,
            bytes,
        })
    }

    /// Reads a document strictly and keeps its bytes: at most 65,536 bytes
    /// of strict JSON, exactly the four fields, each within its rule
    /// (`malformed`), then `v` (`unsupported_version` for any value but
    /// `1`).
    pub fn read(bytes: &[u8]) -> Result<Self, ReposRefusal> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(TOO_LARGE);
        }
        let value = parse_strict(bytes, MAX_DOCUMENT_BYTES, Numbers::IntegersOnly)
            .map_err(|_| NOT_STRICT)?;
        let fields = value.as_object().filter(|o| o.len() == 4).ok_or(FIELDS)?;
        let field = |name: &str| fields.get(name).ok_or(FIELDS);
        let (v, project_id) = (field("v")?, field("project_id")?);
        let (salt, repos) = (field("salt")?, field("repos")?);
        let project_id = project_id
            .as_str()
            .filter(|id| is_uuid_v4(id))
            .ok_or(PROJECT_ID)?;
        let salt = salt
            .as_str()
            .and_then(|text| b64u_decode_array::<32>(text).ok())
            .ok_or(SALT)?;
        let repos: Vec<String> = repos
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or(REPOS)?;
        if !(1..=MAX_REPOS).contains(&repos.len()) {
            return Err(COUNT);
        }
        if !repos.iter().all(|key| repo_key_ok(key)) {
            return Err(REPO_KEY);
        }
        if repos.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ORDER);
        }
        if v.as_u64() != Some(VERSION) {
            return Err(V);
        }
        Ok(ReposDocument {
            project_id: project_id.to_owned(),
            salt,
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

    /// The repo keys, sorted by bytes.
    pub fn repos(&self) -> &[String] {
        &self.repos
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
/// gives for its kid ([`open_field`]). What it gives is only what someone
/// holding `K` sealed for that project: pass it to [`accept`].
pub fn open<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    project_id: &str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, FieldRefusal> {
    open_field(key_of, project_id, REPOS_FIELD, text)
}

/// A host's acceptance of an opened document for a signed project entry
/// (`entry_hash` its `repos_hash`, `entry_id` its `id`), in the contract's
/// order, the first failing step deciding: the bytes' SHA-256
/// (`digest_mismatch`), strict JSON within the bounds (`malformed`), `v`
/// (`unsupported_version`), the project (`wrong_project`).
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
        // 2 before 3: no salt, and v 2.
        let shape = v2.replace("\"salt\"", "\"pepper\"");
        assert_eq!(
            code(shape.as_bytes(), repos_hash(shape.as_bytes()), ID),
            Err(ReposCode::Malformed)
        );
        // 3 before 4: v 2, and another project.
        assert_eq!(
            code(v2.as_bytes(), repos_hash(v2.as_bytes()), OTHER),
            Err(ReposCode::UnsupportedVersion)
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
        assert_eq!(ReposDocument::read(a.bytes()), Ok(a.clone()));
        assert!(!format!("{a:?}").contains("github"), "{a:?}");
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

    #[test]
    fn a_repo_key_is_what_the_normalizer_leaves_alone() {
        for good in [ATEM, "git.example.com/a/b/c", "host/a b"] {
            assert!(repo_key_ok(good), "{good}");
        }
        for remote in [
            "git@github.com:Agora-Build/Atem.git",
            "https://u:p@github.com:443/Agora-Build/Atem.git/",
        ] {
            assert!(repo_key_ok(&project_key_of_remote(remote).unwrap()));
        }
        for bad in [
            "",
            "github.com",
            "github.com/",
            "/atem",
            "github.com/Agora-Build/atem",
            "github.com/agora-build/atem.git",
            "github.com/agora-build/atem/",
            "github.com:22/agora-build/atem",
            "git@github.com/agora-build/atem",
            "https://github.com/agora-build/atem",
            " github.com/agora-build/atem",
            "github.com/agora-build/atem\n",
            "local:atem",
        ] {
            assert!(!repo_key_ok(bad), "{bad:?}");
        }
    }
}
