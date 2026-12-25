//! What a host its account removed deletes (designs/credentials.md "A
//! removed host"): once it verified its own `remove_host` and its cred
//! agent holds no key any more. A pairing afterwards starts from fresh keys.
use anyhow::{Context, Result};

use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;

/// Deletes this host's device keys, its copy of the list of names and its
/// defaults, and its channel key. Nothing left to delete is no error: it
/// runs once more each time the runtime starts.
pub fn delete(paths: &CredPaths) -> Result<()> {
    let lock = TrustStore::lock(&paths.trust)?;
    let swap = &paths.device_keys_swap;
    let mut files = vec![
        paths.device_keys.clone(),
        paths.device_keys_sealed.clone(),
        paths.device_keys_next.clone(),
        paths.device_keys_prev.clone(),
        paths.unlock_auth_key.clone(),
        swap.clone(),
    ];
    // Files an unlock's swap set aside (`device_keys.sealed.swap.kept-<ms>`).
    if let (Some(dir), Some(name)) = (swap.parent(), swap.file_name().and_then(|n| n.to_str())) {
        let kept = format!("{name}.kept-");
        files.extend(
            std::fs::read_dir(dir)?
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with(&kept))
                .map(|entry| entry.path()),
        );
    }
    for path in files {
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("{} can't be removed", path.display()));
            }
            _ => {}
        }
    }
    crate::creds::names::forget(paths)?;
    drop(lock);
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    crate::session_protocol::membership::forget_host_key(&pairing)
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
            "unlock_auth_key",
            "cred_names.json",
            "cred_defaults.json",
            "../pairing/host_channel_key",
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
