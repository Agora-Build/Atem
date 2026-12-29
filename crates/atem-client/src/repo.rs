//! The repo key (designs/groups.md §3) and its `h1.<kid>.<hash>` keyed
//! hash, sans-I/O.
//!
//! A repo key is what a Git remote names: the normalized `origin` remote
//! (`github.com/agora-build/atem`: ASCII lowercase, credentials, port,
//! outer `/` and `.git` dropped; none for a remote whose key would hold
//! `@`, `:`, `?` or `#`). A checkout with no usable `origin` has none;
//! Atem's memory files it under `local:<folder name>` instead (the
//! repository root's folder, or the working directory's when it isn't in a
//! repository; case kept). These are the same functions the host uses
//! (`memory::group` calls [`remote_label`] and [`repo_key_of_remote`]),
//! so an app computes exactly the value the host compares.
//!
//! Memory rows name their repo by `h1.<kid>.<hex HMAC-SHA256(K, key)>`
//! under a `K` generation; the cred agent makes that hash on the host. `K`
//! stays where the app keeps it: [`repo_key_hash_from_mac`] formats an HMAC
//! the platform computed over [`repo_key_hash_input`] under the key `kid`
//! names; [`repo_key_hash`] is the software form over a [`BackupKey`] (the
//! K-backup flows' key handle).
use hmac::{Hmac, Mac};
use sha2::Sha256;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use crate::backup::{BackupKey, kid_ok};
use crate::error::{Error, Result};
use crate::session::framing::is_white_space;

/// Whether `key` is a repo key: exactly what [`repo_key_of_remote`] makes
/// of some remote. The one rule a group's repos document is built and
/// read by ([`crate::group_repos`]):
///
/// - the normalizer leaves it unchanged (`<host>/<path>`, `A`-`Z` lowercase,
///   no credentials, port, outer `/` or `.git` ending);
/// - it holds no control or format character (Cc, Cf) and no White_Space
///   (Unicode 18.0.0, the data the framing and [`crate::identity`] use);
/// - it holds none of `@`, `:`, `?` and `#` ([`REPO_KEY_EXCLUDED`];
///   designs/groups.md §3), so no credential, port, query or fragment a
///   remote was written with is ever part of a key;
/// - it doesn't start with `local:` (a folder's key, [`local_folder_key`]).
pub fn is_repo_key(key: &str) -> bool {
    repo_key_of_remote(&format!("https://{key}")).as_deref() == Some(key)
}

/// Whether `label` is a repo as its remote spells it: exactly what
/// [`remote_label`] makes of some remote. Its repo key is the label with
/// `A`-`Z` lowercased, and a repo key is a label too.
pub fn is_repo_label(label: &str) -> bool {
    is_repo_key(&label.to_ascii_lowercase())
}

/// The key of the repo a host names `name` in its workspace answers
/// (designs/protocol/atem-host-work-v1.md, "Workspaces"): a label's is the
/// label with `A`-`Z` lowercased; any other name (`local:<folder>`) is its
/// own key, its case kept.
pub fn key_of_repo_name(name: &str) -> String {
    let key = name.to_ascii_lowercase();
    if is_repo_key(&key) {
        key
    } else {
        name.to_string()
    }
}

/// Of two labels of one repo, whether `label` is the one to show and not
/// `held`: the lesser by bytes. Capitals sort before lowercase letters, so a
/// remote's spelling wins over the bare key, and every device picks the same.
pub fn spells_better(label: &str, held: &str) -> bool {
    label < held
}

/// The four characters no repo key holds (designs/groups.md §3). A
/// remote whose normalized form would hold one has no repo key: nothing is
/// stripped or guessed.
const REPO_KEY_EXCLUDED: [char; 4] = ['@', ':', '?', '#'];

/// Whether a normalized remote holds only what a repo key may.
fn repo_text_ok(label: &str) -> bool {
    let folder_key = label
        .get(..6)
        .is_some_and(|start| start.eq_ignore_ascii_case("local:"));
    !folder_key
        && !label.chars().any(|c| {
            REPO_KEY_EXCLUDED.contains(&c)
                || is_white_space(c)
                || matches!(
                    c.general_category(),
                    GeneralCategory::Control | GeneralCategory::Format
                )
        })
}

/// `path` without outer `/`s and `.git` endings (in any ASCII case, since
/// the key is lowercased), stripped until neither applies.
fn strip_path(mut path: &str) -> &str {
    loop {
        path = path.trim_matches('/');
        match path
            .len()
            .checked_sub(4)
            .and_then(|at| path.split_at_checked(at))
        {
            Some((rest, end)) if end.eq_ignore_ascii_case(".git") => path = rest,
            _ => return path,
        }
    }
}

/// `host` without its port.
fn strip_port(mut host: &str) -> &str {
    while let Some((rest, port)) = host.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        host = rest;
    }
    host
}

/// The remote as `<host>/<path>` with its own capitalization
/// (`github.com/Agora-Build/Atem`); credentials, port, outer `/`s and `.git`
/// endings dropped, until none is left. `None` for a remote that names no
/// host and path (`file:///…`, a bare name, a local path with a `:` after a
/// `/`), and for one no repo key can be made of ([`is_repo_key`]: white
/// space or an invisible character in it, one of `@`, `:`, `?` and `#`
/// left after the credentials and the port were dropped, a host
/// `local:…`).
pub fn remote_label(url: &str) -> Option<String> {
    let u = url.trim_matches(is_white_space);
    let (host, path) = if let Some((_, rest)) = u.split_once("://") {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next().unwrap_or(authority);
        (strip_port(host), path)
    } else {
        // `[user@]host:path`; as Git reads it, a `/` before the first `:`
        // makes it a local path.
        let (left, path) = u.split_once(':').filter(|(left, _)| !left.contains('/'))?;
        (left.rsplit('@').next().unwrap_or(left), path)
    };
    let path = strip_path(path);
    if host.is_empty() || path.is_empty() {
        return None;
    }
    Some(format!("{host}/{path}")).filter(|label| repo_text_ok(label))
}

/// The repo key of a repository whose `origin` is `url`:
/// `git@github.com:Agora-Build/Atem.git` and
/// `https://github.com/Agora-Build/Atem` both become
/// `github.com/agora-build/atem` ([`remote_label`], `A`-`Z` lowercased and
/// every other character kept). Its output is always a repo key
/// ([`is_repo_key`]): none for a remote whose key would hold `@`, `:`, `?`
/// or `#` (`user:TOKEN@github.com/org/repo.git`, which Git reads as the
/// host `user`; `https://github.com/org/repo.git?x=1#frag`), while
/// `https://user:TOKEN@github.com/org/repo.git` is `github.com/org/repo`,
/// its credentials dropped with the rest of what stands before the host.
pub fn repo_key_of_remote(url: &str) -> Option<String> {
    remote_label(url).map(|s| s.to_ascii_lowercase())
}

/// What memory files a folder with no usable `origin` remote under (it has
/// no repo key): `local:<folder name>`, its case kept (the repository
/// root's folder name, or the working directory's outside a repository;
/// `root` for `/`).
pub fn local_folder_key(folder_name: &str) -> String {
    format!("local:{folder_name}")
}

/// The bytes the keyed hash covers: the key's UTF-8, nothing else (no
/// length prefix or label).
pub fn repo_key_hash_input(repo_key: &str) -> &[u8] {
    repo_key.as_bytes()
}

/// `h1.<kid>.<64 lowercase hex>` of a 32-byte HMAC-SHA256 the platform
/// computed under the `K` generation `kid` over
/// [`repo_key_hash_input`]. `kid` is 1–64 bytes of `[A-Za-z0-9_:-]` (no `.`:
/// it is the hash's separator).
pub fn repo_key_hash_from_mac(kid: &str, mac: &[u8]) -> Result<String> {
    if !kid_ok(kid) || kid.contains('.') {
        return Err(Error::Malformed("kid"));
    }
    if mac.len() != 32 {
        return Err(Error::Malformed("mac"));
    }
    Ok(format!("h1.{kid}.{}", crate::encoding::hex(mac)))
}

/// The software form: `h1.<kid>.<hex HMAC-SHA256(k, repo key)>` under
/// `key` (a `K` generation and its kid).
pub fn repo_key_hash(key: &BackupKey, repo_key: &str) -> Result<String> {
    keyed_hash(&key.kid, &key.k, repo_key_hash_input(repo_key))
}

/// The keyed hash of any value a row carries one of (a repo key, a fact's
/// content; [`crate::rows`]).
pub(crate) fn keyed_hash(kid: &str, key: &[u8; 32], value: &[u8]) -> Result<String> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts 32 bytes");
    mac.update(value);
    repo_key_hash_from_mac(kid, &mac.finalize().into_bytes())
}

/// Whether `text` is a keyed hash's form: `h1.<kid>.<64 lowercase hex>`.
pub fn is_repo_key_hash(text: &str) -> bool {
    let mut parts = text.splitn(3, '.');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("h1"), Some(kid), Some(hash))
            if kid_ok(kid) && !kid.contains('.')
                && hash.len() == 64
                && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    )
}

/// The kid a keyed hash names (`None` if it isn't one).
pub fn kid_of_repo_key_hash(text: &str) -> Option<&str> {
    is_repo_key_hash(text)
        .then(|| text.split('.').nth(1))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    /// The host's own vector (`memory::account_keys` `H1_VECTOR`): `h1.`
    /// of "github.com/agora/atem" under K = [7; 32], kid 0123abcd.
    const H1_VECTOR: &str =
        "h1.0123abcd.777eda018c9c9736a84728e10308571167773f209924bf052477a1283cfd7cb6";

    fn key(kid: &str, byte: u8) -> BackupKey {
        BackupKey {
            kid: kid.into(),
            k: Zeroizing::new([byte; 32]),
        }
    }

    #[test]
    fn the_hash_matches_the_hosts_vector() {
        let hash = repo_key_hash(&key("0123abcd", 7), "github.com/agora/atem").unwrap();
        assert_eq!(hash, H1_VECTOR);
        assert!(is_repo_key_hash(&hash));
        assert_eq!(kid_of_repo_key_hash(&hash), Some("0123abcd"));
        // Another generation is another hash.
        assert_ne!(
            repo_key_hash(&key("4567cdef", 8), "github.com/agora/atem").unwrap(),
            hash
        );
    }

    #[test]
    fn a_platform_mac_formats_the_same_value() {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&[7; 32]).unwrap();
        mac.update(repo_key_hash_input("github.com/agora/atem"));
        let bytes = mac.finalize().into_bytes();
        assert_eq!(
            repo_key_hash_from_mac("0123abcd", &bytes).unwrap(),
            H1_VECTOR
        );
        assert_eq!(
            repo_key_hash_from_mac("01.23", &bytes),
            Err(Error::Malformed("kid"))
        );
        assert_eq!(
            repo_key_hash_from_mac("", &bytes),
            Err(Error::Malformed("kid"))
        );
        assert_eq!(
            repo_key_hash_from_mac("0123abcd", &bytes[..31]),
            Err(Error::Malformed("mac"))
        );
    }

    #[test]
    fn remotes_normalize_as_the_host_does() {
        let want = Some("github.com/agora-build/atem".to_string());
        for url in [
            "git@github.com:Agora-Build/Atem.git",
            "https://github.com/Agora-Build/Atem",
            "https://github.com/Agora-Build/Atem.git/",
            "ssh://git@github.com:22/Agora-Build/Atem.git",
            "  https://user:tok@github.com/Agora-Build/Atem.git  ",
        ] {
            assert_eq!(repo_key_of_remote(url), want, "{url}");
        }
        assert_eq!(
            remote_label("git@github.com:Agora-Build/Atem.git").as_deref(),
            Some("github.com/Agora-Build/Atem")
        );
        for bad in ["", "file:///srv/repo.git", "justaname", "https://host/"] {
            assert_eq!(repo_key_of_remote(bad), None, "{bad}");
        }
        assert_eq!(local_folder_key("Scratch"), "local:Scratch");
        for (name, key) in [
            ("github.com/Agora-Build/Atem", "github.com/agora-build/atem"),
            ("github.com/agora-build/atem", "github.com/agora-build/atem"),
            // As the key does, only `A`-`Z`.
            ("GitHub.com/\u{c9}cole", "github.com/\u{c9}cole"),
            ("local:Scratch", "local:Scratch"),
            ("Local:Scratch", "Local:Scratch"),
        ] {
            assert_eq!(key_of_repo_name(name), key);
        }
        assert!(!is_repo_key_hash("h1.0123abcd.ZZ"));
        assert_eq!(kid_of_repo_key_hash("local:x"), None);
    }

    /// The normalizer's output is always a repo key, whatever the remote:
    /// `None`, or a key it leaves unchanged.
    #[test]
    fn every_key_the_normalizer_makes_is_a_repo_key() {
        for (remote, want) in [
            ("ssh://nas/srv/app/.git", Some("nas/srv/app")),
            ("git@nas:srv/app/.git", Some("nas/srv/app")),
            ("https://example.com/group/.git", Some("example.com/group")),
            ("https://host/a.git.git", Some("host/a")),
            ("https://host/a.git/.git//.git/", Some("host/a")),
            ("https://host/A.GIT", Some("host/a")),
            ("https://host//a//b//", Some("host/a//b")),
            ("https://host/.git", None),
            ("git@host:/.git/", None),
            ("https://u:p@host:443/a", Some("host/a")),
            ("https://host:22:33/a", Some("host/a")),
            ("https://:22/a", None),
            ("git@host:~/a.git", Some("host/~/a")),
            // `@`, `:`, `?` or `#` left in the key: no key, nothing
            // stripped or guessed.
            ("https://u:p@host:443/a@b:1", None),
            ("https://host:/a", None),
            ("https://host:abc/a", None),
            ("ssh://git@[::1]:22/a", None),
            ("https://host/x://y", None),
            ("user:TOKEN@github.com/org/repo.git", None),
            ("https://github.com/org/repo.git?x=1#frag", None),
            ("https://host/a@b", None),
            ("git@host:a:b", None),
            ("https://host/a?b", None),
            ("https://host/a#b", None),
            (
                "https://user:TOKEN@github.com/org/repo.git",
                Some("github.com/org/repo"),
            ),
            ("C:\\src\\Atem", Some("c/\\src\\atem")),
            ("/srv/a:b", None),
            ("./a:b/c", None),
            ("host/:a", None),
            (
                "https://GitHub.com/\u{c9}cole/\u{dc}ber",
                Some("github.com/\u{c9}cole/\u{dc}ber"),
            ),
            // KELVIN SIGN and a dotted I: Unicode lowercases them, ASCII not.
            ("https://host/\u{212a}\u{130}", Some("host/\u{212a}\u{130}")),
            ("\u{3000}https://host/a\u{a0}\n", Some("host/a")),
            ("https://host/a.git ", Some("host/a")),
            ("https://host/a b", None),
            ("https://host/a\u{a0}b", None),
            ("https://host/a\0b", None),
            ("https://host/a\nb", None),
            ("https://host/a\u{200b}", None),
            ("https://host/a\u{202e}b", None),
            ("\u{feff}host:a", None),
            ("https://local:x/y", None),
            ("https://LOCAL:x/y", None),
            ("local:x/y", Some("local/x/y")),
            ("https://local:80/y", Some("local/y")),
            ("https://host", None),
            ("https://@/a", None),
            (":a", None),
            ("", None),
        ] {
            let key = repo_key_of_remote(remote);
            assert_eq!(key.as_deref(), want, "{remote:?}");
            if let Some(key) = key {
                assert!(is_repo_key(&key), "{remote:?} gives {key:?}");
                assert_eq!(remote_label(remote).unwrap().to_ascii_lowercase(), key);
            }
        }
    }

    #[test]
    fn a_repo_key_is_what_the_normalizer_makes() {
        for good in [
            "github.com/agora-build/atem",
            "git.example.com/a/b/c",
            "host/\u{c9}",
        ] {
            assert!(is_repo_key(good), "{good}");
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
            "github.com/agora-build/a tem",
            "github.com/agora-build/a\u{200d}tem",
            "local:atem",
            "local:x/y",
            // None of the four: in the host or in the path.
            "github.com/agora-build/atem@v1",
            "github.com/agora-build/a:tem",
            "github.com/agora-build/atem?x=1",
            "github.com/agora-build/atem#frag",
            "user/token@github.com/org/repo",
            "github.com/org/repo.git?x=1#frag",
            "host:abc/a",
            "[::1]/a",
        ] {
            assert!(!is_repo_key(bad), "{bad:?}");
        }
        for c in REPO_KEY_EXCLUDED {
            assert!(!is_repo_key(&format!("host/a{c}b")), "{c:?} in the path");
            assert!(!is_repo_key(&format!("ho{c}st/a")), "{c:?} in the host");
        }
    }

    /// A label is a repo key with any of its ASCII letters in capitals.
    #[test]
    fn a_label_is_a_repo_key_as_its_remote_spells_it() {
        for good in [
            "github.com/Agora-Build/Atem",
            "GitHub.com/agora-build/atem",
            "github.com/agora-build/atem",
            "host/\u{c9}",
        ] {
            assert!(is_repo_label(good), "{good}");
            let remote = format!("https://{good}.git");
            assert_eq!(remote_label(&remote).as_deref(), Some(good));
        }
        for bad in ["", "Atem", "github.com/Agora-Build/Atem.GIT", "LOCAL:Atem"] {
            assert!(!is_repo_label(bad), "{bad:?}");
        }
        let key = "github.com/agora-build/atem";
        assert!(spells_better("github.com/Agora-Build/Atem", key));
        assert!(!spells_better(key, "github.com/Agora-Build/Atem"));
        assert!(!spells_better(key, key));
    }

    /// No key the normalizer makes holds `@`, `:`, `?` or `#`: a remote
    /// that would give one has no key, while credentials and a port before
    /// the path are dropped as before.
    #[test]
    fn a_repo_key_holds_none_of_the_four_characters() {
        for c in REPO_KEY_EXCLUDED {
            for remote in [
                format!("https://host/a{c}b"),
                format!("https://host/a/b{c}"),
                format!("git@host:a{c}b"),
                format!("ssh://git@host:22/{c}a"),
            ] {
                assert_eq!(repo_key_of_remote(&remote), None, "{remote:?}");
                assert_eq!(remote_label(&remote), None, "{remote:?}");
            }
        }
        for (remote, want) in [
            (
                "https://user:TOKEN@github.com/org/repo.git",
                "github.com/org/repo",
            ),
            (
                "https://user@github.com:8443/org/repo.git",
                "github.com/org/repo",
            ),
            ("ssh://git@github.com:22/org/repo", "github.com/org/repo"),
            ("git@github.com:org/repo.git", "github.com/org/repo"),
        ] {
            assert_eq!(repo_key_of_remote(remote).as_deref(), Some(want));
        }
    }
}
