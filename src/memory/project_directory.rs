//! The sealed project-name directory (e2e-encryption.md "The project-name
//! directory"; Atem's proposal on #234 7943962111 item 2, agreed with
//! Astation as a reserved vault, #234 7946663809): the project keys the
//! account's hosts use, so that a host that never used a project can still
//! name its `h1.` hash, and one host can finish a key's migration
//! (`remaining` 0) for the whole account. Only hosts write it.
//!
//! **The store** (everything about it is in this module, so a dedicated
//! Station store could replace it): a reserved vault per account, one whose
//! summary, sealed as every vault summary is, opens to [`NAME`]. Each entry
//! is one project key (`project_names.json`'s, never a label), sealed under
//! the current kid as the vault seals its entries (`e1.`, the vault's id as
//! the record, field `content`). Only the names are hidden: the relay sees
//! which vault the hosts read, how many entries it has and how long each
//! is. The Station doesn't stop two hosts from making one at
//! once (or a data-account merge from bringing two together): a reader takes
//! the names of every such vault, a writer appends to the oldest (the first
//! the Station lists: it lists by creation). Being a vault, it migrates with
//! the vault.
//!
//! - **Writing** ([`Directory::add`]): by every migration pass and every
//!   check for one (`crypto::migrate_account_in`), and by a sync whose host
//!   records names it hasn't confirmed published (`sync::sync_directory`):
//!   while the host can seal under the current kid (`enabling` or `on`, its
//!   `K` held, unlocked), the names its `project_names.json` records that the
//!   directory lacks (read first), sealed in one `Crypt` batch and posted
//!   [`POSTS_IN_FLIGHT`] at a time, at most [`MAX_ADD`] a call and never past
//!   [`MAX_NAMES`] in all; best effort. A duplicate a race leaves (each seal
//!   has its own nonce, so the Station can't dedupe) does no harm: a reader
//!   dedupes.
//! - **Reading** ([`Directory::load`], at most [`MAX_NAMES`] names): a
//!   migration pass, and a sync whose pull met a project hash it can't name
//!   or that has names to publish, hash each name under the kids they hold
//!   (`EncryptionContext::learn_names`) and record the mapping.
//!
//! An entry that doesn't open, isn't UTF-8 or isn't a project key
//! ([`valid_name`]) is skipped, counted for a log line its caller rate-limits
//! (`damaged_line`); one the relay served in plain text, or under a
//! kid the list doesn't name, is never read (`without_unreadable`). Agents
//! never get its contents: nothing applies or injects a vault, `atem vault`
//! hides it (`list` unless `--all`; `read`, `write` and `set-summary`
//! refuse it, and no summary may be set to [`NAME`]), and a message refuses
//! it as context.
use anyhow::{Result, anyhow};
use std::collections::BTreeSet;

use crate::memory::crypto::EncryptionContext;
use crate::vault_client::{VaultClient, VaultEntry, VaultListItem};

/// The directory vault's summary (sealed like any summary).
pub const NAME: &str = "atem.projects";

/// The longest project key an entry holds.
pub const MAX_NAME_BYTES: usize = 1024;

/// The most names a reader takes (the rest are left, with a log line) and
/// a writer lets the directory hold: 4,096 names, at most 4 MiB.
pub const MAX_NAMES: usize = 4096;

/// The most names one call adds (the rest wait for the next).
pub const MAX_ADD: usize = 64;

/// The entries a writer posts at once.
pub const POSTS_IN_FLIGHT: usize = 8;

/// A message's refusal of the directory as context.
pub const NOT_CONTEXT: &str =
    "that vault is Atem's project-name directory, which is never given to agents";

/// `atem vault read`, `write` and `set-summary`'s refusal of the directory.
pub const NOT_A_VAULT_COMMAND: &str = "that vault is Atem's project-name directory: `atem vault` doesn't read or write it (`atem vault list --all` lists it)";

/// `atem vault new` and `set-summary`'s refusal of the reserved summary.
pub const RESERVED_SUMMARY: &str =
    "`atem.projects` is reserved for Atem's project-name directory: choose another summary";

/// Whether `item` is a directory vault (its summary as opened).
pub fn is_directory(item: &VaultListItem) -> bool {
    item.summary == NAME
}

/// Whether `vault_id` is a directory vault: its own summary opens to
/// [`NAME`] (`VaultClient::summary_of`: no other vault's summary is opened,
/// so one that doesn't open never stops the check).
pub async fn is_reserved(vault: &VaultClient, vault_id: &str) -> Result<bool> {
    Ok(vault.summary_of(vault_id).await?.as_deref() == Some(NAME))
}

/// [`NOT_CONTEXT`] when `vault_id` is a directory vault: a message never
/// carries it to an agent.
pub async fn refuse_as_context(vault: &VaultClient, vault_id: &str) -> Result<()> {
    if is_reserved(vault, vault_id).await? {
        return Err(anyhow!(NOT_CONTEXT));
    }
    Ok(())
}

/// Whether a text is free of control, format and line or paragraph
/// separator characters, 1 to 256 bytes and not blank (the shared core's
/// rule for service text: what a folder name and each remote path segment
/// must be).
fn plain_text(text: &str) -> bool {
    atem_client::host_route::service_text_ok(text)
}

/// A project key an entry may hold, in one of the two forms Atem makes
/// (`atem_client::project`): a remote's `<host>/<path>`, ASCII lowercase, with no
/// white space and every segment non-empty plain text; or `local:<folder>`,
/// the folder name plain text with no `/` or surrounding white space. At most
/// [`MAX_NAME_BYTES`] bytes.
pub fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.starts_with("h1.") {
        return false;
    }
    if let Some(folder) = name.strip_prefix("local:") {
        return folder.trim() == folder && !folder.contains('/') && plain_text(folder);
    }
    name.contains('/')
        && !name.bytes().any(|b| b.is_ascii_uppercase())
        && !name.chars().any(char::is_whitespace)
        && name
            .split('/')
            .all(|segment| !segment.is_empty() && plain_text(segment))
}

/// The log line for `count` damaged entries of the directory vault
/// `vault_id`, skipped.
pub fn damaged_line(count: usize, vault_id: &str) -> String {
    format!(
        "atem: skipped {count} damaged entr{} of the project-name directory ({vault_id}): {}",
        if count == 1 { "y" } else { "ies" },
        "it doesn't open, isn't UTF-8 or isn't a project key"
    )
}

/// The log line for names past [`MAX_NAMES`] a reader left.
pub fn overflow_line(left: usize) -> String {
    format!(
        "atem: the project-name directory holds more than {MAX_NAMES} names; {left} were not read"
    )
}

/// How often one of the directory's log lines goes out (per key).
pub const LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// When each of the directory's log lines last went out, by key: the
/// runtime's (one process) rate limit; a sync's goes through its store
/// (`sync::log_hourly`), since each CLI command is a process of its own.
#[derive(Default)]
pub struct HourlyLog {
    last: std::collections::HashMap<String, std::time::Instant>,
}

impl HourlyLog {
    /// Whether the line for `key` goes out at `now`: the first, then once
    /// each [`LOG_EVERY`].
    pub fn due(&mut self, key: &str, now: std::time::Instant) -> bool {
        if self
            .last
            .get(key)
            .is_some_and(|at| now.saturating_duration_since(*at) < LOG_EVERY)
        {
            return false;
        }
        self.last.insert(key.to_owned(), now);
        true
    }
}

/// Writes `line` to this process's stderr (runtime.log for the runtime),
/// at most once an hour per `key`.
pub fn log_hourly(key: &str, line: &str) {
    use std::sync::{Mutex, OnceLock};
    static LOG: OnceLock<Mutex<HourlyLog>> = OnceLock::new();
    let due = LOG
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .due(key, std::time::Instant::now());
    if due {
        eprintln!("{line}");
    }
}

/// The directory as one read found it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Directory {
    /// The names it holds, across its vaults (at most [`MAX_NAMES`]).
    pub names: BTreeSet<String>,
    /// Per directory vault, the entries skipped as damaged (`damaged_line`).
    pub damaged: Vec<(String, usize)>,
    /// The names past [`MAX_NAMES`] it left (`overflow_line`).
    pub overflow: usize,
    /// Its vaults, by id, the oldest first (a writer appends to the first).
    vaults: Vec<String>,
    /// It was listed (a state counted): only then may `add` make a vault.
    listed: bool,
}

impl Directory {
    /// The account's directory through `vault`: every directory vault's
    /// current entries opened (one `Crypt` request per vault, entry by entry
    /// only when one of them doesn't open), their names deduplicated, at
    /// most [`MAX_NAMES`]. Empty, and never written, while the account's
    /// state seals nothing (no key or no state yet).
    pub async fn load(vault: &VaultClient) -> Result<Directory> {
        let context = vault.context().await?;
        if !context.should_encrypt() || context.kid.is_none() {
            return Ok(Directory::default());
        }
        // In the Station's order: by creation, the oldest first.
        let vaults: Vec<String> = vault
            .list()
            .await?
            .into_iter()
            .filter(is_directory)
            .map(|item| item.vault_id)
            .collect();
        let mut directory = Directory {
            vaults: vaults.clone(),
            listed: true,
            ..Directory::default()
        };
        for vault_id in vaults {
            let entries = vault.sealed_entries(&vault_id).await?;
            let id = vault_id.clone();
            let (names, damaged) = context
                .blocking(move |context| open_names(context, &id, entries))
                .await?;
            for name in names {
                if directory.names.len() < MAX_NAMES {
                    directory.names.insert(name);
                } else if !directory.names.contains(&name) {
                    directory.overflow += 1;
                }
            }
            if damaged > 0 {
                directory.damaged.push((vault_id, damaged));
            }
        }
        Ok(directory)
    }

    /// The names it holds, as a list.
    pub fn known(&self) -> Vec<String> {
        self.names.iter().cloned().collect()
    }

    /// Whether it holds [`MAX_NAMES`] names: a writer adds no more.
    pub fn full(&self) -> bool {
        self.names.len() >= MAX_NAMES
    }

    /// Whether it holds every valid one of `names`.
    pub fn holds_all<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> bool {
        names
            .into_iter()
            .filter(|name| valid_name(name))
            .all(|name| self.names.contains(name))
    }

    /// The log lines this read calls for (damaged entries, names past the
    /// cap), each with its rate-limit key.
    pub fn log_lines(&self) -> Vec<(String, String)> {
        let mut lines: Vec<(String, String)> = self
            .damaged
            .iter()
            .map(|(id, count)| (format!("directory-damaged:{id}"), damaged_line(*count, id)))
            .collect();
        if self.overflow > 0 {
            lines.push(("directory-overflow".into(), overflow_line(self.overflow)));
        }
        lines
    }

    /// Appends the valid ones of `names` the directory lacks to its oldest
    /// vault, made first when there is none: sealed in one `Crypt` batch,
    /// posted [`POSTS_IN_FLIGHT`] at a time, at most [`MAX_ADD`] (the rest
    /// for a later call) and never past [`MAX_NAMES`]; how many it added.
    /// Nothing while the host can't seal under the current kid
    /// (`EncryptionContext::can_seal`: never names in plain text), and
    /// nothing from a read that listed no vaults (no state counted then, so
    /// it can't know there's none: never a second directory).
    pub async fn add(
        &mut self,
        vault: &VaultClient,
        names: impl IntoIterator<Item = String>,
    ) -> Result<usize> {
        use futures_util::StreamExt;
        if !self.listed {
            return Ok(0);
        }
        let room = MAX_NAMES.saturating_sub(self.names.len()).min(MAX_ADD);
        let missing: Vec<String> = names
            .into_iter()
            .filter(|name| valid_name(name) && !self.names.contains(name))
            .collect::<BTreeSet<String>>()
            .into_iter()
            .take(room)
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }
        let context = vault.context().await?;
        if !context.can_seal() {
            return Ok(0);
        }
        let target = match self.vaults.first() {
            Some(id) => id.clone(),
            None => {
                let created = vault.create(NAME).await?;
                self.vaults.push(created.vault_id.clone());
                created.vault_id
            }
        };
        let (id, plain) = (target.clone(), missing.clone());
        let sealed = context
            .blocking(move |context| {
                let items: Vec<(&str, &str, &[u8])> = plain
                    .iter()
                    .map(|name| (id.as_str(), "content", name.as_bytes()))
                    .collect();
                context.seal_many(&items)
            })
            .await?;
        let posted: Vec<Result<()>> = futures_util::stream::iter(sealed)
            .map(|text| {
                let target = target.as_str();
                async move { vault.write_sealed(target, &text).await.map(|_| ()) }
            })
            .buffered(POSTS_IN_FLIGHT)
            .collect()
            .await;
        let mut added = 0;
        let mut failed = None;
        for (name, posted) in missing.into_iter().zip(posted) {
            match posted {
                Ok(()) => {
                    self.names.insert(name);
                    added += 1;
                }
                Err(error) => failed = failed.or(Some(error)),
            }
        }
        match failed {
            Some(error) => Err(error.context(format!("{added} added before the failure"))),
            None => Ok(added),
        }
    }
}

/// The names in `entries` of the directory vault `vault_id`, and how many
/// were skipped as damaged.
fn open_names(
    context: &EncryptionContext,
    vault_id: &str,
    entries: Vec<VaultEntry>,
) -> Result<(Vec<String>, usize)> {
    let entries = context.without_unreadable(
        entries,
        "project-name directory entries",
        |context, entry: &VaultEntry| context.unreadable_vault_field(&entry.content),
    );
    let sealed: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.kind == "content" && entry.content.starts_with("e1."))
        .map(|entry| entry.content.as_str())
        .collect();
    let opened: Vec<Option<Vec<u8>>> = {
        let items: Vec<(&str, &str, &str)> = sealed
            .iter()
            .map(|value| (vault_id, "content", *value))
            .collect();
        match context.open_many(&items) {
            Ok(opened) => opened.into_iter().map(Some).collect(),
            Err(error) if crate::memory::crypto::is_content_failure(&error) => items
                .iter()
                .map(|item| match context.open_many(std::slice::from_ref(item)) {
                    Ok(mut one) => Ok(one.pop()),
                    Err(error) if crate::memory::crypto::is_content_failure(&error) => Ok(None),
                    Err(error) => Err(error),
                })
                .collect::<Result<_>>()?,
            Err(error) => return Err(error),
        }
    };
    if opened.len() != sealed.len() {
        return Err(anyhow!("a directory entry was not opened"));
    }
    let mut names = Vec::new();
    let mut damaged = 0;
    for plain in opened {
        match plain.and_then(|bytes| String::from_utf8(bytes).ok()) {
            Some(name) if valid_name(&name) => names.push(name),
            _ => damaged += 1,
        }
    }
    Ok((names, damaged))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_an_entry_may_hold() {
        for name in [
            "github.com/agora-build/atem",
            "gitlab.example/a/b/c",
            "gh/org/repo",
            "local:scratch",
            "local:My Project",
            "local:Scratch",
            "local:プロジェクト",
        ] {
            assert!(valid_name(name), "{name}");
        }
        for name in [
            "",
            " github.com/a/b",
            "github.com/a/b\n",
            "github.com/a\u{0}b",
            "github.com/Agora/atem",
            "github.com/a b/c",
            "github.com//c",
            "github.com/a\u{202e}b",
            "atem",
            "plain sentence",
            "h1.0123abcd.00",
            "local:",
            "local: x",
            "local:a/b",
            "local:a\u{2028}b",
            "local:a\u{200b}b",
            &format!("x.y/{}", "x".repeat(MAX_NAME_BYTES)),
        ] {
            assert!(!valid_name(name), "{name:?}");
        }
        assert_eq!(
            damaged_line(1, "v-1"),
            "atem: skipped 1 damaged entry of the project-name directory (v-1): it doesn't open, isn't UTF-8 or isn't a project key"
        );
        assert!(damaged_line(2, "v-1").contains("2 damaged entries"));
    }

    #[test]
    fn a_line_goes_out_once_an_hour_per_key() {
        let mut log = HourlyLog::default();
        let now = std::time::Instant::now();
        assert!(log.due("v-1", now));
        assert!(!log.due("v-1", now + LOG_EVERY / 2), "within the hour");
        assert!(log.due("v-2", now), "another key");
        assert!(log.due("v-1", now + LOG_EVERY));
    }

    #[test]
    fn a_read_counts_its_log_lines() {
        let directory = Directory {
            damaged: vec![("v-1".into(), 2)],
            overflow: 3,
            ..Directory::default()
        };
        let lines = directory.log_lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, "directory-damaged:v-1");
        assert_eq!(lines[1].1, overflow_line(3));
        assert!(Directory::default().log_lines().is_empty());
    }
}
