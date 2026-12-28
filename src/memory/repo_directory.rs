//! The directory of repo names (memory-and-vault-scopes.md "The directory of
//! repo names"; e2e-encryption.md): the repo keys the account's hosts use, so
//! that a host that never used a repo can still name its `h1.` hash, and one
//! host can finish a key's migration (`remaining` 0) for the whole account.
//! A manager's app adds a repo it saves the first row for, too.
//!
//! **The store** (everything about it is in this module, so a dedicated
//! Station store could replace it): a reserved vault per account, in the
//! global scope, one whose summary, sealed as every vault summary is, opens
//! to [`NAME`]. Each entry is one repo's label, its name as Git spells it,
//! sealed as the shared core seals a directory entry
//! (`atem_client::rows::directory`); in lowercase it is the repo key. Only
//! the names are hidden: the relay
//! sees which vault that is, how many entries it has and how long each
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
//!   `K` held, unlocked), the names its `repo_names.json` records that the
//!   directory lacks or spells worse (read first), sealed in one `Crypt`
//!   batch and posted [`POSTS_IN_FLIGHT`] at a time, at most [`MAX_ADD`] a
//!   call and never past [`MAX_NAMES`] in all; best effort. A duplicate a race leaves (each seal
//!   has its own nonce, so the Station can't dedupe) does no harm: a reader
//!   dedupes.
//! - **Reading** ([`Directory::load`], at most [`MAX_NAMES`] names): a
//!   migration pass, and a sync whose pull met a repo hash it can't name
//!   or that has names to publish, hash each name under the kids they hold
//!   (`EncryptionContext::learn_names`) and record the mapping. A sync also
//!   records the spelling of the repos named here.
//!
//! An entry that doesn't open or isn't a label is skipped, counted for a
//! log line its caller rate-limits (`damaged_line`); one under a listed key
//! this host doesn't hold stops the read; one the relay served in
//! plain text, or under a kid the list doesn't name, is never read
//! (`without_unreadable`). Agents never get its contents: nothing applies or
//! injects a vault, `atem vault` hides it (`list` unless `--all`; `read` and
//! `write` refuse it, and no summary may be set to [`NAME`]), and a message
//! refuses it as context.
use anyhow::{Result, anyhow};
use std::collections::BTreeMap;

use atem_client::repo::{is_repo_label, spells_better};

use crate::memory::crypto::EncryptionContext;
use crate::memory::model::Scope;
use crate::memory::row_ops::VaultField;
use crate::vault_client::{VaultClient, VaultEntry, VaultListItem};

/// The directory vault's summary (sealed like any summary).
pub use atem_client::rows::directory::SUMMARY as NAME;

/// The most names a reader takes (the rest are left, with a log line) and
/// a writer lets the directory hold: 4,096 names, at most 4 MiB.
pub const MAX_NAMES: usize = 4096;

/// The most names one call adds (the rest wait for the next).
pub const MAX_ADD: usize = 64;

/// The entries a writer posts at once.
pub const POSTS_IN_FLIGHT: usize = 8;

/// A message's refusal of the directory as context.
pub const NOT_CONTEXT: &str =
    "that vault is Atem's directory of repo names, which is never given to agents";

/// `atem vault read` and `write`'s refusal of the directory.
pub const NOT_A_VAULT_COMMAND: &str = "that vault is Atem's directory of repo names: `atem vault` doesn't read or write it (`atem vault list --all` lists it)";

/// `atem vault new` and `write --summary`'s refusal of the reserved summary.
pub const RESERVED_SUMMARY: &str =
    "`atem.repos` is reserved for Atem's directory of repo names: choose another summary";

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

/// The log line for `count` damaged entries of the directory vault
/// `vault_id`, skipped.
pub fn damaged_line(count: usize, vault_id: &str) -> String {
    format!(
        "atem: skipped {count} damaged entr{} of the directory of repo names ({vault_id}): {}",
        if count == 1 { "y" } else { "ies" },
        "it doesn't open or isn't a repo's name"
    )
}

/// The log line for names past [`MAX_NAMES`] a reader left.
pub fn overflow_line(left: usize) -> String {
    format!(
        "atem: the directory of repo names holds more than {MAX_NAMES} names; {left} were not read"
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
    /// The labels it holds, across its vaults, by repo key (at most
    /// [`MAX_NAMES`]); of several of one repo, the one that spells it best.
    names: BTreeMap<String, String>,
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
    /// current entries opened (one `Crypt` request per vault), their names
    /// deduplicated, at most [`MAX_NAMES`]. Empty, and never written, while
    /// the account's state seals nothing (no key or no state yet).
    pub async fn load(vault: &VaultClient) -> Result<Directory> {
        let context = vault.context().await?;
        if context.kid.is_none() {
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
            for label in names {
                let known = directory.names.contains_key(&label.to_ascii_lowercase());
                if known || directory.names.len() < MAX_NAMES {
                    directory.take(label);
                } else {
                    directory.overflow += 1;
                }
            }
            if damaged > 0 {
                directory.damaged.push((vault_id, damaged));
            }
        }
        Ok(directory)
    }

    /// Keeps `label`, unless it holds one of that repo that spells it as well.
    fn take(&mut self, label: String) {
        if !self.holds(&label) {
            self.names.insert(label.to_ascii_lowercase(), label);
        }
    }

    /// Whether it names `label`'s repo, spelled that well or better.
    fn holds(&self, label: &str) -> bool {
        self.names
            .get(&label.to_ascii_lowercase())
            .is_some_and(|held| !spells_better(label, held))
    }

    /// The repo keys it names.
    pub fn known(&self) -> Vec<String> {
        self.names.keys().cloned().collect()
    }

    /// The labels it holds, by repo key.
    pub fn labels(&self) -> &BTreeMap<String, String> {
        &self.names
    }

    /// Whether it holds [`MAX_NAMES`] names: a writer adds no more.
    pub fn full(&self) -> bool {
        self.names.len() >= MAX_NAMES
    }

    /// Whether it holds every label of `labels` ([`Directory::holds`]).
    pub fn holds_all<'a>(&self, labels: impl IntoIterator<Item = &'a String>) -> bool {
        labels
            .into_iter()
            .filter(|label| is_repo_label(label))
            .all(|label| self.holds(label))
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

    /// Appends those of `labels` (one a repo) the directory lacks, or holds
    /// in a worse spelling, to its oldest vault, made first when there is
    /// none: sealed in one `Crypt` batch, posted [`POSTS_IN_FLIGHT`] at a
    /// time, at most [`MAX_ADD`] (the rest for a later call) and never past
    /// [`MAX_NAMES`]; how many it added.
    /// Nothing while the host can't seal under the current kid
    /// (`EncryptionContext::can_seal`: never names in plain text), and
    /// nothing from a read that listed no vaults (no state counted then, so
    /// it can't know there's none: never a second directory).
    pub async fn add(
        &mut self,
        vault: &VaultClient,
        labels: impl IntoIterator<Item = String>,
    ) -> Result<usize> {
        use futures_util::StreamExt;
        if !self.listed {
            return Ok(0);
        }
        let room = MAX_NAMES.saturating_sub(self.names.len()).min(MAX_ADD);
        let missing: Vec<String> = labels
            .into_iter()
            .filter(|label| is_repo_label(label) && !self.holds(label))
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
                let created = vault.create(&Scope::Global, NAME).await?;
                self.vaults.push(created.vault_id.clone());
                created.vault_id
            }
        };
        let (id, plain) = (target.clone(), missing.clone());
        let sealed = context
            .blocking(move |context| {
                let items: Vec<(&str, VaultField, &str)> = plain
                    .iter()
                    .map(|name| (id.as_str(), VaultField::RepoName, name.as_str()))
                    .collect();
                context.seal_vault(&items)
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
        for (label, posted) in missing.into_iter().zip(posted) {
            match posted {
                Ok(()) => {
                    self.take(label);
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

/// The labels in `entries` of the directory vault `vault_id`, and how many
/// entries were skipped as damaged.
fn open_names(
    context: &EncryptionContext,
    vault_id: &str,
    entries: Vec<VaultEntry>,
) -> Result<(Vec<String>, usize)> {
    let entries = context.without_unreadable(
        entries,
        "entries of the directory of repo names",
        |context, entry: &VaultEntry| context.unreadable_text(&entry.content),
    );
    let sealed: Vec<(&str, VaultField, &str)> = entries
        .iter()
        .filter(|entry| entry.kind == "content" && entry.content.starts_with("e1."))
        .map(|entry| (vault_id, VaultField::Entry, entry.content.as_str()))
        .collect();
    let mut names = Vec::new();
    let mut damaged = 0;
    for name in context.open_vault(&sealed)? {
        match name {
            Some(name) if is_repo_label(&name) => names.push(name),
            _ => damaged += 1,
        }
    }
    Ok((names, damaged))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::fake_astation::{ASTATION_ID, UnlockedDevice, make_listed};
    use crate::memory::row_ops::UNAVAILABLE_KID;

    const KID: &str = "0123abcd";
    const NEXT: &str = "89abcdef";
    const REPO: &str = "github.com/agora/atem";

    /// A host that holds [`KID`]'s key, current while the account migrates
    /// to it.
    fn host(dir: &tempfile::TempDir) -> UnlockedDevice {
        let mut device = UnlockedDevice::new(dir.path());
        device.set_key(EncryptionMode::Enabling, KID, [7; 32]);
        device
    }

    fn context(device: &UnlockedDevice) -> EncryptionContext {
        EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone())
            .unwrap()
    }

    fn entry(content: String) -> VaultEntry {
        VaultEntry {
            seq: 1,
            entry_no: 1,
            version: 1,
            kind: "content".into(),
            writer_id: "dev-2".into(),
            content,
            created_at: "2026-12-25T00:00:00Z".into(),
        }
    }

    /// An entry under a listed key this host doesn't hold stops the read: it
    /// isn't damaged, and a writer that skipped it would add its name again.
    #[test]
    fn an_entry_under_a_key_this_host_lacks_stops_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let device = host(&dir);
        make_listed(&device.paths, &device.server.astation, NEXT);
        let sealed = atem_client::rows::vault::seal_entry(NEXT, &[8; 32], "v-1", REPO).unwrap();
        let error = open_names(&context(&device), "v-1", vec![entry(sealed)]).unwrap_err();
        assert!(format!("{error:#}").contains(UNAVAILABLE_KID), "{error:#}");
    }

    /// The current key hasn't arrived yet: what an older one sealed still
    /// opens. An entry that holds no repo key is counted as damaged.
    #[test]
    fn entries_open_under_an_older_key_before_the_current_one_is_here() {
        let dir = tempfile::tempdir().unwrap();
        let mut device = host(&dir);
        let texts = [
            ("v-1", VaultField::RepoName, REPO),
            ("v-1", VaultField::Entry, "no repo key"),
        ];
        let sealed = context(&device).seal_vault(&texts).unwrap();
        device.state(EncryptionMode::Enabling, Some(NEXT));
        let rotated = context(&device);
        assert_eq!(rotated.kid.as_deref(), Some(NEXT));
        assert!(rotated.seal_vault(&texts).is_err(), "its key isn't here");
        let entries = sealed.into_iter().map(entry).collect();
        let (names, damaged) = open_names(&rotated, "v-1", entries).unwrap();
        assert_eq!((names, damaged), (vec![REPO.to_string()], 1));
    }

    #[test]
    fn the_line_for_damaged_entries() {
        assert_eq!(
            damaged_line(1, "v-1"),
            "atem: skipped 1 damaged entry of the directory of repo names (v-1): it doesn't open or isn't a repo's name"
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
