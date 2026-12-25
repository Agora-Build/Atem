//! A repo's identity is the normalized Git `origin` URL, so two repos that
//! share a folder name never collide. Credentials in the URL are dropped.
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub struct RepoInfo {
    pub root: PathBuf,
    /// Lowercased match key (`github.com/agora-build/atem`): clones whose
    /// remotes differ only in case still share one repo.
    pub key: String,
    /// The same path as the remote spells it (`github.com/Agora-Build/Atem`),
    /// for display only.
    pub label: String,
}

impl RepoInfo {
    /// The key when it names a repo: a folder with no usable remote
    /// (`local:`) has no repo scope.
    pub fn repo_key(&self) -> Option<&str> {
        atem_client::repo::is_repo_key(&self.key).then_some(self.key.as_str())
    }

    /// Short display name for a repo key: this repo's own spelling when the
    /// key is this repo, else the stored (lowercase) key's last segment.
    pub fn name_for(&self, key: &str) -> String {
        if key == self.key { display_name(&self.label) } else { display_name(key) }.to_string()
    }
}

/// Short display name for `key`, using `repo`'s spelling when it is that repo.
pub fn repo_name(key: &str, repo: Option<&RepoInfo>) -> String {
    match repo {
        Some(r) => r.name_for(key),
        None => display_name(key).to_string(),
    }
}

/// The remote as `<host>/<path>` with its own capitalization
/// (`github.com/Agora-Build/Atem`); credentials, port, outer `/` and `.git` dropped.
/// None for a remote no repo key can be made of (one that would hold `@`,
/// `:`, `?` or `#` included): its folder gets a `local:` key.
pub fn remote_label(url: &str) -> Option<String> {
    atem_client::repo::remote_label(url)
}

/// What listings show for a repo this Atem can't name yet (an `h1.` hash
/// pulled from the relay; `Scope::is_unnamed`), also from inside its
/// checkout until a sync runs there.
pub const UNNAMED_REPO: &str = "(not known here yet)";

/// Short name for display: the last path segment (`atem`, `scratch`), or
/// `UNNAMED_REPO`.
pub fn display_name(key: &str) -> &str {
    if atem_client::repo::is_repo_key_hash(key) {
        return UNNAMED_REPO;
    }
    key.rsplit('/').next().unwrap_or(key).trim_start_matches("local:")
}

fn git(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(cwd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn dir_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "root".into())
}

pub fn detect_repo(cwd: &Path) -> Option<RepoInfo> {
    let root = PathBuf::from(git(cwd, &["rev-parse", "--show-toplevel"])?);
    let label = git(&root, &["remote", "get-url", "origin"])
        .and_then(|u| remote_label(&u))
        .unwrap_or_else(|| atem_client::repo::local_folder_key(&dir_name(&root)));
    // `local:` keys keep the folder name's case, as they always have.
    let key = if label.starts_with("local:") { label.clone() } else { label.to_ascii_lowercase() };
    Some(RepoInfo { root, key, label })
}

/// The repo key of a working directory: its repository's (normalized
/// remote), else `local:<folder>`. Also the repo an agent session is
/// launched in (atem-session-v1.md §R9.6 service `projects` scopes).
pub fn repo_key_for(cwd: &Path) -> String {
    detect_repo(cwd)
        .map(|r| r.key)
        .unwrap_or_else(|| atem_client::repo::local_folder_key(&dir_name(cwd)))
}

/// The repo key a remote or a repo key names.
pub fn repo_key_of(raw: &str) -> Option<String> {
    use atem_client::repo::repo_key_of_remote;
    repo_key_of_remote(raw).or_else(|| repo_key_of_remote(&format!("https://{raw}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_git(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new("git").arg("-C").arg(dir).args(args)
            .output().unwrap().status.success();
        assert!(ok, "git {:?} failed", args);
    }

    #[test]
    fn display_name_is_last_segment() {
        assert_eq!(display_name("github.com/agora-build/atem"), "atem");
        assert_eq!(display_name("local:scratch"), "scratch");
        assert_eq!(display_name("h1.0123abcd.abababababababababababababababababababababababababababababababab"), "(not known here yet)");
    }

    #[test]
    fn detects_repo_key_from_origin() {
        let td = tempfile::tempdir().unwrap();
        run_git(td.path(), &["init", "-q"]);
        run_git(td.path(), &["remote", "add", "origin", "git@github.com:Agora-Build/Atem.git"]);
        let sub = td.path().join("src");
        std::fs::create_dir(&sub).unwrap();
        let info = detect_repo(&sub).unwrap();
        assert_eq!(info.key, "github.com/agora-build/atem");
        assert_eq!(info.label, "github.com/Agora-Build/Atem");
        assert_eq!(info.root, td.path().canonicalize().unwrap());
    }

    #[test]
    fn label_keeps_the_remotes_case_and_key_does_not() {
        assert_eq!(remote_label("git@github.com:Agora-Build/Atem.git").as_deref(), Some("github.com/Agora-Build/Atem"));
        assert_eq!(remote_label("https://user:tok@github.com/Agora-Build/Atem.git/").as_deref(), Some("github.com/Agora-Build/Atem"));
        assert_eq!(atem_client::repo::repo_key_of_remote("git@github.com:Agora-Build/Atem.git").as_deref(), Some("github.com/agora-build/atem"));
    }

    /// A repo key holds none of `@`, `:`, `?` and `#` (designs/projects.md
    /// §3): an `origin` that would give one has no repo key, nothing of it
    /// is stripped or guessed, and its folder gets a `local:` key, as a
    /// repository with no usable `origin` is.
    #[test]
    fn an_origin_whose_key_would_hold_one_of_the_four_names_no_repo() {
        for origin in [
            "user:TOKEN@github.com/org/repo.git",
            "https://github.com/org/repo.git?x=1#frag",
            "https://github.com/org/repo@v1",
            "https://github.com/org/re:po",
            "https://github.com/org/repo?x=1",
            "https://github.com/org/repo#frag",
        ] {
            assert_eq!(remote_label(origin), None, "{origin}");
            let td = tempfile::tempdir().unwrap();
            run_git(td.path(), &["init", "-q"]);
            run_git(td.path(), &["remote", "add", "origin", origin]);
            let info = detect_repo(td.path()).unwrap();
            let folder = td
                .path()
                .canonicalize()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_string();
            assert_eq!(info.key, format!("local:{folder}"), "{origin}");
            assert_eq!(info.label, info.key, "{origin}");
            assert_eq!(repo_key_for(td.path()), info.key, "{origin}");
            assert_eq!(info.repo_key(), None, "{origin}");
        }
        // Credentials before the host were always dropped: still a repo key.
        let td = tempfile::tempdir().unwrap();
        run_git(td.path(), &["init", "-q"]);
        run_git(
            td.path(),
            &[
                "remote",
                "add",
                "origin",
                "https://user:TOKEN@github.com/org/repo.git",
            ],
        );
        let info = detect_repo(td.path()).unwrap();
        assert_eq!(info.key, "github.com/org/repo");
        assert_eq!(info.repo_key(), Some("github.com/org/repo"));
        assert_eq!(info.label, "github.com/org/repo");
    }

    #[test]
    fn repo_name_uses_this_repos_spelling_only_for_this_repo() {
        let repo = RepoInfo {
            root: PathBuf::from("/r"),
            key: "github.com/agora-build/atem".into(),
            label: "github.com/Agora-Build/Atem".into(),
        };
        assert_eq!(repo_name("github.com/agora-build/atem", Some(&repo)), "Atem");
        assert_eq!(repo_name("github.com/agora-build/astation", Some(&repo)), "astation");
        assert_eq!(repo_name("github.com/agora-build/atem", None), "atem");
    }

    #[test]
    fn falls_back_to_local_key_without_remote() {
        let td = tempfile::tempdir().unwrap();
        run_git(td.path(), &["init", "-q"]);
        let info = detect_repo(td.path()).unwrap();
        let name = td.path().canonicalize().unwrap().file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(info.key, format!("local:{}", name));
    }

    #[test]
    fn not_a_repo_returns_none() {
        let td = tempfile::tempdir().unwrap();
        assert!(detect_repo(td.path()).is_none());
        let name = td.path().file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(repo_key_for(td.path()), format!("local:{}", name));
    }
}
