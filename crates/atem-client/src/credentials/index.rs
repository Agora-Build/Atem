//! The index key's subkeys, scopes and the `scope_hmac` and `name_hmac`
//! (e2e-encryption.md "Credentials formats (build step 5)": "Index
//! subkeys", "Scopes and names", "Identifiers").
//!
//! ```text
//! I_name     = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-name-v1",  L = 32)
//! I_scope    = HKDF-SHA256(salt = empty, IKM = index key, info = "atem-idx-scope-v1", L = 32)
//! scope_hmac = HMAC-SHA256(I_scope, enc("global"))                    (global)
//!            = HMAC-SHA256(I_scope, enc("project", project_key))      (a project)
//! name_hmac  = HMAC-SHA256(I_name,  enc(scope_hmac, ascii_lowercase(name)))
//! ```
//!
//! An empty salt is 32 zero bytes (RFC 5869). `scope_hmac` is 32 raw bytes
//! inside `name_hmac`'s input, as the HMAC gave it. A project key is the
//! lowercase canonical key `crate::project::project_key_of_remote` makes
//! (`github.com/agora-build/dialf`), never empty, never a remote as typed
//! or its original-case label (`github.com/Agora-Build/DialF`, which would
//! give another hmac: #236 review M15), and never a `local:` key: a reader
//! computes no `scope_hmac` for one, and a manager refuses to make one.
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::names::{ascii_lowercase, name_ok};
use super::{CredResult, Refusal};
use crate::domain::{IDX_NAME, IDX_SCOPE};
use crate::encoding::{Hash32, enc};

/// A read's or a write's scope: the account's global scope, or a project's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    Global,
    /// A project's lowercase canonical key (checked by [`Scope::project`]).
    Project(String),
}

impl Scope {
    /// A project's scope, for its lowercase canonical key. Refused
    /// (`malformed`): an empty key, a `local:` key (a repository with no
    /// remote has no project scope) and a key that isn't its own lowercase
    /// (a label or a remote as typed, never the key).
    pub fn project(project_key: &str) -> CredResult<Scope> {
        if project_key.is_empty() {
            return Err(Refusal::malformed("a project key is never empty"));
        }
        if project_key.starts_with("local:") {
            return Err(Refusal::malformed("a local: project key has no scope"));
        }
        if project_key.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Refusal::malformed(
                "a project key is the lowercase canonical key, never a label",
            ));
        }
        Ok(Scope::Project(project_key.to_owned()))
    }

    /// The scopes a read takes, in order: the project's (when there is one
    /// and it isn't a `local:` key), then global (e2e-encryption.md
    /// "Reading" step 1, the `credentials` launch mode's "The project").
    pub fn read_order(project_key: Option<&str>) -> CredResult<Vec<Scope>> {
        match project_key {
            Some(key) if !key.starts_with("local:") => {
                Ok(vec![Scope::project(key)?, Scope::Global])
            }
            _ => Ok(vec![Scope::Global]),
        }
    }

    /// `I_scope`'s input: `enc("global")`, or `enc("project", project_key)`.
    pub fn input(&self) -> Vec<u8> {
        match self {
            Scope::Global => enc(&[b"global"]),
            Scope::Project(key) => enc(&[b"project", key.as_bytes()]),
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

    /// `HMAC-SHA256(I_name, enc(scope_hmac, ascii_lowercase(name)))`; a name
    /// outside the name rule is refused (`malformed`).
    pub fn name_hmac(&self, scope_hmac: &Hash32, name: &str) -> CredResult<Hash32> {
        if !name_ok(name) {
            return Err(Refusal::malformed("a name is outside the name rule"));
        }
        let lower = ascii_lowercase(name);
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

    #[test]
    fn the_scope_inputs_are_enc() {
        assert_eq!(hex(&Scope::Global.input()), "00000006676c6f62616c");
        assert_eq!(
            Scope::project("github.com/agora-build/dialf")
                .unwrap()
                .input(),
            enc(&[b"project", b"github.com/agora-build/dialf"])
        );
    }

    #[test]
    fn a_project_key_is_the_lowercase_canonical_key() {
        assert!(Scope::project("github.com/agora-build/dialf").is_ok());
        for bad in [
            "",
            "local:scratch",
            "local:DialF",
            "github.com/Agora-Build/DialF",
        ] {
            let r = Scope::project(bad).unwrap_err();
            assert_eq!(r.code(), "malformed", "{bad}");
        }
        assert_eq!(Scope::read_order(None).unwrap(), [Scope::Global]);
        assert_eq!(
            Scope::read_order(Some("local:scratch")).unwrap(),
            [Scope::Global]
        );
        assert_eq!(
            Scope::read_order(Some("github.com/a/b")).unwrap(),
            [Scope::Project("github.com/a/b".into()), Scope::Global]
        );
        assert!(Scope::read_order(Some("github.com/A/b")).is_err());
    }

    #[test]
    fn a_name_hmac_binds_its_scope_and_ignores_case() {
        let keys = IndexKeys::derive(&[0x12; 32]);
        let global = keys.scope_hmac(&Scope::Global);
        let project = keys.scope_hmac(&Scope::project("github.com/a/b").unwrap());
        assert_ne!(global, project);
        let a = keys.name_hmac(&project, "OPENAI_API_KEY").unwrap();
        assert_eq!(a, keys.name_hmac(&project, "openai_api_key").unwrap());
        assert_ne!(a, keys.name_hmac(&global, "OPENAI_API_KEY").unwrap());
        assert_eq!(
            keys.name_hmac(&project, "has space").unwrap_err().code(),
            "malformed"
        );
        assert_eq!(format!("{keys:?}"), "IndexKeys(..)");
    }
}
