//! What a host its account removed deletes (designs/credentials.md "A
//! removed host", designs/memory-and-vault-scopes.md "When things change"):
//! once it verified its own `remove_host` and its cred agent holds no key any
//! more. A pairing afterwards starts from fresh keys.
use anyhow::Result;

use crate::memory::trust::TrustStore;
use crate::memory::verification::wipe_file;
use crate::paths::CredPaths;

/// Deletes this host's device keys, those of earlier pairings too
/// (`<name>.retired-<stamp>`), its copies of the list of names and of the
/// directory of repo names, its defaults, its channel key, and what it
/// stores of the account's memory and skills, from the agents' files too.
/// Nothing left to delete is no error: it runs once more each time the
/// runtime starts.
pub fn delete(paths: &CredPaths) -> Result<()> {
    let lock = TrustStore::lock(&paths.trust)?;
    for entry in std::fs::read_dir(&paths.dir)?.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let gone = ["device_keys", "unlock_auth_key", "repo_names.json"];
        if gone.iter().any(|gone| name.starts_with(gone)) {
            wipe_file(&entry.path())?;
        }
    }
    crate::creds::names::forget(paths)?;
    drop(lock);
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    crate::session_protocol::membership::forget_host_key(&pairing)?;
    crate::memory::may_hold::settle(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_removed_host_keeps_no_key_and_no_name() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let cred = paths.trust.parent().unwrap().to_path_buf();
        let gone = [
            "device_keys",
            "device_keys.sealed",
            "device_keys.sealed.next",
            "device_keys.sealed.prev",
            "device_keys.sealed.swap",
            "device_keys.sealed.swap.kept-17",
            "device_keys.sealed.retired-1700000000",
            "unlock_auth_key",
            "unlock_auth_key.retired-1700000000",
            "cred_names.json",
            "cred_defaults.json",
            "repo_names.json",
            "repo_names.json.corrupt-1700000000",
            "../pairing/host_channel_key",
            "../pairing/enclave_key",
        ];
        for name in gone {
            crate::paths::write_test_file(&cred.join(name), "x");
        }
        crate::paths::write_test_file(&paths.trust, "{}");
        delete(&paths).unwrap();
        for name in gone {
            assert!(!cred.join(name).exists(), "{name}");
        }
        assert!(paths.trust.exists(), "what tells which account removed it");
        delete(&paths).unwrap();
    }
}
