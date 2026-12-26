//! The Station's two repos document calls (designs/projects.md §3) on the
//! crate's own fake HTTP server: `PUT /api/project-repos/<repos_hash>` for a
//! test's app, `GET` for the host, one sealed copy per digest. A `GET`
//! without a vault call's authentication (`?id=` and `Authorization:
//! session …`) is refused.
use super::cred_station::fake_http::{Answer, Asked, FakeHttp};
use atem_client::project_repos::{MAX_SEALED_BYTES, ReposDocument};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

const PATH: &str = "/api/project-repos/";

pub struct ProjectReposStation {
    pub http: FakeHttp,
}

impl ProjectReposStation {
    pub fn start() -> Self {
        let copies: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Default::default();
        let http = FakeHttp::start(move |asked| Some(answer(&copies, asked)));
        Self { http }
    }

    /// The app's `PUT` of `document`, sealed with `key` under `kid`.
    pub fn put(&self, document: &ReposDocument, kid: &str, key: &[u8; 32]) {
        let url = format!("{}{PATH}{}", self.http.base, document.repos_hash().to_hex());
        let sealed = document.seal(kid, key).unwrap();
        let sent = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reqwest::Client::new().put(url).body(sealed).send());
        assert_eq!(sent.unwrap().status().as_u16(), 204);
    }

    /// How often a host asked for `document`.
    pub fn asked(&self, document: &ReposDocument) -> usize {
        let path = format!("{PATH}{}", document.repos_hash().to_hex());
        self.http
            .asked()
            .iter()
            .filter(|asked| asked.method == "GET" && asked.path == path)
            .count()
    }
}

fn answer(copies: &Mutex<BTreeMap<String, Vec<u8>>>, asked: &Asked) -> Answer {
    let Some(digest) = asked.path.strip_prefix(PATH) else {
        return Answer::new(404, "");
    };
    let mut copies = copies.lock().unwrap();
    match asked.method.as_str() {
        "PUT" if asked.body.len() <= MAX_SEALED_BYTES => {
            copies.insert(digest.into(), asked.body.clone());
            Answer::new(204, "")
        }
        "GET" => {
            let session = asked.header("authorization").unwrap_or_default();
            if !session.starts_with("session ") || !asked.query.starts_with("id=") {
                return Answer::new(401, "");
            }
            match copies.get(digest) {
                Some(copy) => Answer::new(200, copy.clone()),
                None => Answer::new(404, ""),
            }
        }
        _ => Answer::new(400, ""),
    }
}

/// `document` kept on the host as one it accepted (its file named by the
/// digest, under the runtime's state directory), before the runtime starts.
pub fn keep(config: &Path, document: &ReposDocument) {
    let dir = config.join("runtime").join("project-repos");
    std::fs::create_dir_all(&dir).unwrap();
    for dir in [&config.join("runtime"), &dir] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.join(document.repos_hash().to_hex());
    std::fs::write(&path, document.bytes()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `dir` made a checkout whose `origin` is `github.com/agora-build/<repo>`:
/// that repo key.
pub fn checkout(dir: &Path, repo: &str) -> String {
    std::fs::create_dir_all(dir).unwrap();
    let url = format!("git@github.com:Agora-Build/{repo}.git");
    for args in [&["init", "-q"][..], &["remote", "add", "origin", &url]] {
        let git = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status();
        assert!(git.unwrap().success(), "git {args:?}");
    }
    format!("github.com/agora-build/{repo}")
}
