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
//! the record, field `content`); the relay sees neither the names nor which
//! vault holds them. The Station doesn't stop two hosts from making one at
//! once (or a data-account merge from bringing two together): a reader takes
//! the names of every such vault, a writer appends to the oldest (the first
//! the Station lists: it lists by creation). Being a vault, it migrates with
//! the vault.
//!
//! - **Writing** ([`Directory::add`]): at each sync, while the host can seal
//!   under the current kid (`enabling` or `on`, its `K` held, unlocked), the
//!   names its `project_names.json` records that the directory lacks (read
//!   first), each appended as an entry; best effort. A duplicate a race
//!   leaves (each seal has its own nonce, so the Station can't dedupe) does
//!   no harm: a reader dedupes.
//! - **Reading** ([`Directory::load`]): a migration pass, and a pull that
//!   meets a project hash it can't name, hash each name under the kids they
//!   hold (`EncryptionContext::learn_names`) and record the mapping.
//!
//! An entry that doesn't open, isn't UTF-8 or isn't a project key is
//! skipped, with a log line; one the relay served in plain text, or under a
//! kid the list doesn't name, is never read (`without_unreadable`). Agents
//! never get its contents: nothing applies or injects a vault, `atem vault`
//! hides it (`list` unless `--all`; `read`, `write` and `set-summary`
//! refuse it), and a message refuses it as context.
use anyhow::{Result, anyhow};
use std::collections::BTreeSet;

use crate::memory::crypto::EncryptionContext;
use crate::vault_client::{VaultClient, VaultEntry, VaultListItem};

/// The directory vault's summary (sealed like any summary).
pub const NAME: &str = "atem.projects";

/// The longest project key an entry holds.
pub const MAX_NAME_BYTES: usize = 1024;

/// A message's refusal of the directory as context.
pub const NOT_CONTEXT: &str =
    "that vault is Atem's project-name directory, which is never given to agents";

/// `atem vault read`, `write` and `set-summary`'s refusal of the directory.
pub const NOT_A_VAULT_COMMAND: &str = "that vault is Atem's project-name directory: `atem vault` doesn't read or write it (`atem vault list --all` lists it)";

/// Whether `item` is a directory vault (its summary as opened).
pub fn is_directory(item: &VaultListItem) -> bool {
    item.summary == NAME
}

/// Whether `vault_id` is, in the account's `list`, a directory vault.
pub fn reserved(list: &[VaultListItem], vault_id: &str) -> bool {
    list.iter()
        .any(|item| item.vault_id == vault_id && is_directory(item))
}

/// [`NOT_CONTEXT`] when `vault_id` is, in the account's `list`, a
/// directory vault: a message never carries it to an agent.
pub fn refuse_as_context(list: &[VaultListItem], vault_id: &str) -> Result<()> {
    if reserved(list, vault_id) {
        return Err(anyhow!(NOT_CONTEXT));
    }
    Ok(())
}

/// A project key an entry may hold: 1 to [`MAX_NAME_BYTES`] bytes, no
/// control character or surrounding white space, and not a project hash
/// (`h1.`).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && !name.chars().any(char::is_control)
        && !name.starts_with("h1.")
}

/// The runtime.log line for `count` damaged entries of the directory vault
/// `vault_id`, skipped (at most once an hour per vault: `DamagedLog`).
pub fn damaged_line(count: usize, vault_id: &str) -> String {
    format!(
        "atem: skipped {count} damaged entr{} of the project-name directory ({vault_id}): {}",
        if count == 1 { "y" } else { "ies" },
        "it doesn't open, isn't UTF-8 or isn't a project key"
    )
}

/// How often the damaged-entry line is written per directory vault.
pub const DAMAGED_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// When the damaged-entry line last went out for each directory vault.
#[derive(Default)]
pub struct DamagedLog {
    last: std::collections::HashMap<String, std::time::Instant>,
}

impl DamagedLog {
    /// Whether the line for `vault_id` goes out at `now`: the first, then
    /// once each [`DAMAGED_LOG_EVERY`] (every sync and migration pass reads
    /// the directory).
    pub fn due(&mut self, vault_id: &str, now: std::time::Instant) -> bool {
        if self
            .last
            .get(vault_id)
            .is_some_and(|at| now.saturating_duration_since(*at) < DAMAGED_LOG_EVERY)
        {
            return false;
        }
        self.last.insert(vault_id.to_owned(), now);
        true
    }
}

/// Logs `count` damaged entries of `vault_id` (`damaged_line`), at most once
/// an hour per vault.
fn log_damaged(count: usize, vault_id: &str) {
    use std::sync::{Mutex, OnceLock};
    static LOG: OnceLock<Mutex<DamagedLog>> = OnceLock::new();
    let due = LOG
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .due(vault_id, std::time::Instant::now());
    if due {
        eprintln!("{}", damaged_line(count, vault_id));
    }
}

/// The directory as one read found it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Directory {
    /// The names it holds, across its vaults.
    pub names: BTreeSet<String>,
    /// The entries skipped as damaged (`damaged_line`).
    pub damaged: usize,
    /// Its vaults, by id (a writer appends to the first).
    vaults: Vec<String>,
}

impl Directory {
    /// The account's directory through `vault`: every directory vault's
    /// current entries opened (one `Crypt` request per vault, entry by entry
    /// only when one of them doesn't open), their names deduplicated. Empty
    /// while the account's state seals nothing (no key or no state yet).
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
            ..Directory::default()
        };
        for vault_id in vaults {
            let entries = vault.sealed_entries(&vault_id).await?;
            let (names, damaged) = context
                .blocking(move |context| open_names(context, &vault_id, entries))
                .await?;
            directory.names.extend(names);
            directory.damaged += damaged;
        }
        Ok(directory)
    }

    /// The names it holds, as a list.
    pub fn known(&self) -> Vec<String> {
        self.names.iter().cloned().collect()
    }

    /// Appends each of `names` the directory lacks (a valid project key, not
    /// a hash) to its oldest vault, made first when there is none; how many
    /// it added. Nothing while the host can't seal under the current kid
    /// (`EncryptionContext::can_seal`: never names in plain text).
    pub async fn add(
        &mut self,
        vault: &VaultClient,
        names: impl IntoIterator<Item = String>,
    ) -> Result<usize> {
        let missing: BTreeSet<String> = names
            .into_iter()
            .filter(|name| valid_name(name) && !self.names.contains(name))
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
        let mut added = 0;
        for name in missing {
            vault.write(&target, &name, None).await?;
            self.names.insert(name);
            added += 1;
        }
        Ok(added)
    }
}

/// The names in `entries` of the directory vault `vault_id`, and how many
/// were skipped as damaged (logged once).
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
    if damaged > 0 {
        log_damaged(damaged, vault_id);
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
            "local:scratch",
            "gitlab.example/a/b/c",
        ] {
            assert!(valid_name(name), "{name}");
        }
        for name in [
            "",
            " github.com/a/b",
            "github.com/a/b\n",
            "github.com/a\u{0}b",
            "h1.0123abcd.00",
            &"x".repeat(MAX_NAME_BYTES + 1),
        ] {
            assert!(!valid_name(name), "{name:?}");
        }
        assert!(valid_name(&"x".repeat(MAX_NAME_BYTES)));
        assert_eq!(
            damaged_line(1, "v-1"),
            "atem: skipped 1 damaged entry of the project-name directory (v-1): it doesn't open, isn't UTF-8 or isn't a project key"
        );
        assert!(damaged_line(2, "v-1").contains("2 damaged entries"));
    }

    #[test]
    fn the_damaged_line_goes_out_once_an_hour_per_vault() {
        let mut log = DamagedLog::default();
        let now = std::time::Instant::now();
        assert!(log.due("v-1", now));
        assert!(
            !log.due("v-1", now + DAMAGED_LOG_EVERY / 2),
            "within the hour"
        );
        assert!(log.due("v-2", now), "another vault");
        assert!(log.due("v-1", now + DAMAGED_LOG_EVERY));
    }

    #[test]
    fn the_directory_is_never_an_agents_context() {
        let item = |id: &str, summary: &str| VaultListItem {
            vault_id: id.into(),
            summary: summary.into(),
        };
        assert!(reserved(&[item("v-2", NAME)], "v-2"));
        let list = [
            item("v-1", "notes"),
            item("v-2", NAME),
            item("v-3", "atem.projects "),
        ];
        assert!(refuse_as_context(&list, "v-1").is_ok());
        assert!(refuse_as_context(&list, "v-3").is_ok(), "another summary");
        assert!(refuse_as_context(&list, "v-9").is_ok(), "not listed");
        assert_eq!(
            refuse_as_context(&list, "v-2").unwrap_err().to_string(),
            NOT_CONTEXT
        );
    }
}
