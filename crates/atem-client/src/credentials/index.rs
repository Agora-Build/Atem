//! The index key's subkeys, the four scopes and the `scope_hmac` and
//! `name_hmac` (credentials.md "Scopes and keys", "Lookup";
//! e2e-encryption.md "Credentials formats (build step 5)": "Index subkeys",
//! "Scopes and names").
//!
//! ```text
//! I_name     = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-name-v1",  L = 32)
//! I_scope    = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-scope-v1", L = 32)
//! scope_hmac = HMAC-SHA256(I_scope, enc("global"))
//!            = HMAC-SHA256(I_scope, enc("host", host_id))
//!            = HMAC-SHA256(I_scope, enc("project", project_id))
//!            = HMAC-SHA256(I_scope, enc("repo", repo_key))
//! name_hmac  = HMAC-SHA256(I_name,  enc(scope_hmac, ascii_lowercase(reference)))
//! ```
//!
//! An empty salt is 32 zero bytes (RFC 5869). `scope_hmac` is 32 raw bytes
//! inside `name_hmac`'s input, as the HMAC gave it. The ids are those of
//! projects.md: a host's device-list id, a project's id (a lowercase UUID
//! v4) and a repo key (`crate::project::is_repo_key`: exactly what
//! `crate::project::project_key_of_remote` makes of a remote,
//! `github.com/agora-build/dialf`): never empty, never a remote as typed
//! or its original-case label (`github.com/Agora-Build/DialF`, which would
//! give another hmac), and never a `local:` key: a reader computes no
//! `scope_hmac` for one, and a manager refuses to make one.
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::names::Reference;
use super::statements::id_ok;
use super::{CredResult, Refusal};
use crate::domain::{IDX_NAME, IDX_SCOPE};
use crate::encoding::{Hash32, enc};
use crate::project::is_repo_key;
use crate::session::wire::is_uuid_v4;

/// A row's scope: its kind and, for all but `global`, its id (each checked
/// by its constructor).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Global,
    /// A host's device-list id.
    Host(String),
    /// A project's id.
    Project(String),
    /// A repo key.
    Repo(String),
}

impl Scope {
    /// A host's own scope. Refused (`malformed`): an id outside the device
    /// list's id rule.
    pub fn host(host_id: &str) -> CredResult<Scope> {
        if !id_ok(host_id) {
            return Err(Refusal::malformed("a host id is outside the id rule"));
        }
        Ok(Scope::Host(host_id.to_owned()))
    }

    /// A project's scope. Refused (`malformed`): an id that isn't a
    /// lowercase UUID v4.
    pub fn project(project_id: &str) -> CredResult<Scope> {
        if !is_uuid_v4(project_id) {
            return Err(Refusal::malformed("a project id is a lowercase UUID v4"));
        }
        Ok(Scope::Project(project_id.to_owned()))
    }

    /// A repo's scope, for its repo key ([`is_repo_key`]: exactly what
    /// `crate::project::project_key_of_remote` makes of some remote).
    /// Refused (`malformed`): anything else, so an empty key, a `local:`
    /// key (a checkout with no usable remote has no repo scope), a label
    /// and a remote as typed.
    pub fn repo(repo_key: &str) -> CredResult<Scope> {
        if !is_repo_key(repo_key) {
            return Err(Refusal::malformed(
                "a repo key is the canonical key of a remote, never a label",
            ));
        }
        Ok(Scope::Repo(repo_key.to_owned()))
    }

    /// The scope of a kind and an id as projects.md writes them (`id`
    /// absent for `global` only). Refused (`malformed`): another kind, an
    /// id that doesn't fit the kind.
    pub fn of(kind: &str, id: Option<&str>) -> CredResult<Scope> {
        match (kind, id) {
            ("global", None) => Ok(Scope::Global),
            ("global", Some(_)) => Err(Refusal::malformed("the global scope has no id")),
            ("host", Some(id)) => Scope::host(id),
            ("project", Some(id)) => Scope::project(id),
            ("repo", Some(id)) => Scope::repo(id),
            ("host" | "project" | "repo", None) => {
                Err(Refusal::malformed("a scope other than global has an id"))
            }
            _ => Err(Refusal::malformed(
                "a scope is global, host, project or repo",
            )),
        }
    }

    /// `global`, `host`, `project` or `repo`.
    pub const fn kind(&self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::Host(_) => "host",
            Scope::Project(_) => "project",
            Scope::Repo(_) => "repo",
        }
    }

    /// The scope's id (none for `global`).
    pub fn id(&self) -> Option<&str> {
        match self {
            Scope::Global => None,
            Scope::Host(id) | Scope::Project(id) | Scope::Repo(id) => Some(id),
        }
    }

    /// The scopes a lookup takes, in order (credentials.md "Lookup"): the
    /// repo's, the project's, the host's, then global, each present only
    /// when the caller has it (a `local:` key is no repo).
    pub fn read_order(
        repo_key: Option<&str>,
        project_id: Option<&str>,
        host_id: Option<&str>,
    ) -> CredResult<Vec<Scope>> {
        let mut order = Vec::with_capacity(4);
        if let Some(key) = repo_key.filter(|key| !key.starts_with("local:")) {
            order.push(Scope::repo(key)?);
        }
        if let Some(id) = project_id {
            order.push(Scope::project(id)?);
        }
        if let Some(id) = host_id {
            order.push(Scope::host(id)?);
        }
        order.push(Scope::Global);
        Ok(order)
    }

    /// `I_scope`'s input: `enc(kind)` for global, else `enc(kind, id)`.
    pub fn input(&self) -> Vec<u8> {
        match self.id() {
            None => enc(&[self.kind().as_bytes()]),
            Some(id) => enc(&[self.kind().as_bytes(), id.as_bytes()]),
        }
    }
}

/// The index key's two subkeys, derived once; the index key itself isn't
/// kept. On a host they live in the cred agent, which holds the opened
/// index grant; a manager holds the index key it made.
pub struct IndexKeys {
    i_name: Zeroizing<[u8; 32]>,
    i_scope: Zeroizing<[u8; 32]>,
}

impl IndexKeys {
    /// `I_name` and `I_scope` of `index_key`.
    pub fn derive(index_key: &[u8; 32]) -> IndexKeys {
        let hkdf = Hkdf::<Sha256>::new(None, index_key);
        let mut i_name = Zeroizing::new([0u8; 32]);
        let mut i_scope = Zeroizing::new([0u8; 32]);
        hkdf.expand(IDX_NAME.as_bytes(), &mut *i_name)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        hkdf.expand(IDX_SCOPE.as_bytes(), &mut *i_scope)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        IndexKeys { i_name, i_scope }
    }

    /// `I_name` (for the known-answer vectors).
    pub fn i_name(&self) -> &[u8; 32] {
        &self.i_name
    }

    /// `I_scope` (for the known-answer vectors).
    pub fn i_scope(&self) -> &[u8; 32] {
        &self.i_scope
    }

    /// `HMAC-SHA256(I_scope, scope.input())`.
    pub fn scope_hmac(&self, scope: &Scope) -> Hash32 {
        Hash32(hmac(&self.i_scope, &scope.input()))
    }

    /// `HMAC-SHA256(I_name, enc(scope_hmac, ascii_lowercase(reference)))`;
    /// a reference outside its rule is refused (`malformed`).
    pub fn name_hmac(&self, scope_hmac: &Hash32, reference: &str) -> CredResult<Hash32> {
        let lower = Reference::parse(reference)?.key();
        Ok(Hash32(hmac(
            &self.i_name,
            &enc(&[scope_hmac.as_bytes(), lower.as_bytes()]),
        )))
    }
}

impl std::fmt::Debug for IndexKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IndexKeys(..)")
    }
}

fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::hex;

    const PROJECT: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";

    #[test]
    fn the_scope_inputs_are_enc() {
        assert_eq!(hex(&Scope::Global.input()), "00000006676c6f62616c");
        assert_eq!(
            Scope::host("Genie-dc1649f-956631ec").unwrap().input(),
            enc(&[b"host", b"Genie-dc1649f-956631ec"])
        );
        assert_eq!(
            Scope::project(PROJECT).unwrap().input(),
            enc(&[b"project", PROJECT.as_bytes()])
        );
        assert_eq!(
            Scope::repo("github.com/agora-build/dialf").unwrap().input(),
            enc(&[b"repo", b"github.com/agora-build/dialf"])
        );
    }

    #[test]
    fn each_scope_takes_only_its_own_id() {
        for bad in ["", "has space", "caf\u{e9}", &"h".repeat(129)] {
            assert_eq!(Scope::host(bad).unwrap_err().code(), "malformed", "{bad}");
        }
        for bad in [
            "",
            "github.com/a/b",
            "3F0C9A52-7D1E-4B8A-9C46-2E5D8F71A0B3",
            "3f0c9a52-7d1e-1b8a-9c46-2e5d8f71a0b3",
        ] {
            assert_eq!(
                Scope::project(bad).unwrap_err().code(),
                "malformed",
                "{bad}"
            );
        }
        assert!(Scope::repo("github.com/agora-build/dialf").is_ok());
        for bad in [
            "",
            "local:scratch",
            "local:DialF",
            "github.com/Agora-Build/DialF",
            "github.com",
            "github.com/agora-build/dialf.git",
            "github.com/agora-build/dialf/",
            "github.com:443/agora-build/dialf",
            "github.com/agora-build/dial f",
        ] {
            assert_eq!(Scope::repo(bad).unwrap_err().code(), "malformed", "{bad}");
        }
    }

    #[test]
    fn a_scope_is_its_kind_and_id() {
        for scope in [
            Scope::Global,
            Scope::host("dev-1").unwrap(),
            Scope::project(PROJECT).unwrap(),
            Scope::repo("github.com/a/b").unwrap(),
        ] {
            assert_eq!(Scope::of(scope.kind(), scope.id()).unwrap(), scope);
        }
        for (kind, id) in [
            ("global", Some("x")),
            ("host", None),
            ("project", Some("github.com/a/b")),
            ("repo", Some("github.com/A/b")),
            ("Global", None),
            ("account", Some("x")),
        ] {
            assert_eq!(
                Scope::of(kind, id).unwrap_err().code(),
                "malformed",
                "{kind}"
            );
        }
    }

    #[test]
    fn the_lookup_order_is_repo_project_host_global() {
        assert_eq!(
            Scope::read_order(None, None, None).unwrap(),
            [Scope::Global]
        );
        assert_eq!(
            Scope::read_order(Some("local:scratch"), None, None).unwrap(),
            [Scope::Global]
        );
        assert_eq!(
            Scope::read_order(Some("github.com/a/b"), Some(PROJECT), Some("dev-1")).unwrap(),
            [
                Scope::Repo("github.com/a/b".into()),
                Scope::Project(PROJECT.into()),
                Scope::Host("dev-1".into()),
                Scope::Global
            ]
        );
        assert_eq!(
            Scope::read_order(None, Some(PROJECT), None).unwrap(),
            [Scope::Project(PROJECT.into()), Scope::Global]
        );
        assert!(Scope::read_order(Some("github.com/A/b"), None, None).is_err());
        assert!(Scope::read_order(None, Some("not-a-uuid"), None).is_err());
        assert!(Scope::read_order(None, None, Some("")).is_err());
    }

    #[test]
    fn a_name_hmac_binds_its_scope_and_ignores_ascii_case() {
        let keys = IndexKeys::derive(&[0x12; 32]);
        let global = keys.scope_hmac(&Scope::Global);
        let repo = keys.scope_hmac(&Scope::repo("github.com/a/b").unwrap());
        assert_ne!(global, repo);
        // One id under two kinds is two scopes.
        assert_ne!(
            keys.scope_hmac(&Scope::Host("x".into())),
            keys.scope_hmac(&Scope::Repo("x".into()))
        );
        let a = keys.name_hmac(&repo, "OPENAI_API_KEY").unwrap();
        assert_eq!(a, keys.name_hmac(&repo, "openai_api_key").unwrap());
        assert_ne!(a, keys.name_hmac(&global, "OPENAI_API_KEY").unwrap());
        // A connection hashes its whole reference.
        let c = keys.name_hmac(&repo, "Agora:Astation dev").unwrap();
        assert_eq!(c, keys.name_hmac(&repo, "AGORA:astation DEV").unwrap());
        assert_ne!(c, keys.name_hmac(&repo, "Agora:Astation").unwrap());
        assert_eq!(
            keys.name_hmac(&repo, "has space").unwrap_err().code(),
            "malformed"
        );
        assert_eq!(format!("{keys:?}"), "IndexKeys(..)");
    }
}
