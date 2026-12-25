//! End-to-end encryption for relay-backed memory, skills, and vaults.
//! Local knowledge.db remains plaintext; transforms happen only at HTTP edges.
//! `K` lives only in the cred agent: `EncryptionContext` reads
//! the mode and kid from what counts on the host (K rotation v2: the
//! agent's `KeyStatus` at its committed device list) and asks the agent to
//! seal, open and hash. Also: private atomic file writes for every key file.

use anyhow::{anyhow, bail, Result};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atem_client::account_key::KeyMode;
use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::SkillFile;
use zeroize::Zeroizing;

use crate::memory::cred_agent::CredAgentApi;
use crate::memory::model::{content_hash, HeldSkill, Memory, PulledSkill, Scope, Skill, WireMemory};
use crate::memory::repo_names::RepoNames;
use crate::memory::row_ops::{open_len, seal_len, CryptOp, CryptOut, VaultField};
use crate::memory::skill_wire::WireSkill;
use crate::paths::CredPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    /// The counting state is `enabling` (a migration under its kid).
    Enabling,
    /// The counting state is `on`, or none counts yet (sealed writes wait).
    On,
}


#[cfg(unix)]
fn set_mode_600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode_600(_path: &Path) -> Result<()> { Ok(()) }

/// A temp name beside `path` that no other writer (thread or process) uses:
/// `.<name>.<pid>.<counter>.<random>.tmp`.
fn unique_temp(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let random = rand::RngCore::next_u32(&mut OsRng);
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    path.with_file_name(format!(
        ".{name}.{}.{}.{random:08x}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ))
}

/// A temp of `path` (see `unique_temp`) that its writer left behind: the
/// writer's process is gone, or the temp is over an hour old (a write takes
/// milliseconds; the pid may have been reused). Not followed if a symlink.
#[cfg(unix)]
fn is_stale_temp(path: &Path, entry: &fs::DirEntry) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(name) = path.file_name().map(|name| name.to_string_lossy().into_owned()) else { return false };
    let entry_name = entry.file_name().to_string_lossy().into_owned();
    let Some(rest) = entry_name.strip_prefix(&format!(".{name}.")).and_then(|rest| rest.strip_suffix(".tmp")) else {
        return false;
    };
    // `<pid>.<counter>.<random>`
    let parts: Vec<&str> = rest.split('.').collect();
    let [pid, counter, random] = parts[..] else { return false };
    let (Ok(pid), true, true) = (
        pid.parse::<u32>(),
        !counter.is_empty() && counter.bytes().all(|byte| byte.is_ascii_digit()),
        random.len() == 8 && random.bytes().all(|byte| byte.is_ascii_hexdigit()),
    ) else {
        return false;
    };
    let Ok(meta) = entry.path().symlink_metadata() else { return false };
    if meta.uid() != unsafe { libc::getuid() } || meta.is_dir() {
        return false;
    }
    let gone = pid == 0
        || i32::try_from(pid).is_err()
        || (unsafe { libc::kill(pid as libc::pid_t, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));
    let old = meta.modified().ok().and_then(|time| time.elapsed().ok())
        .is_some_and(|age| age > std::time::Duration::from_secs(3600));
    gone || old
}

/// Deletes the temps of `path` that crashed writers left behind (they can
/// hold secrets: a sealed file's or a plain key file's bytes). Best effort.
pub(crate) fn sweep_stale_temps(path: &Path) {
    for temp in stale_temps(path) {
        let _ = fs::remove_file(temp);
    }
}

/// The temps of `path` that crashed writers left behind (`is_stale_temp`),
/// for a caller that settles them itself.
pub(crate) fn stale_temps(path: &Path) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
        entries
            .flatten()
            .filter(|entry| is_stale_temp(path, entry))
            .map(|entry| entry.path())
            .collect()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Vec::new()
    }
}

#[cfg(test)]
thread_local! {
    static FAILING_WRITES: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    static FAILING_AFTER_RENAME: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Test hook: `write_private` to `path` renames the new bytes into place,
/// then fails (as a failed directory fsync would: the outcome on disk is
/// uncertain), on this thread until the guard is dropped.
#[cfg(test)]
pub(crate) fn fail_after_rename(path: &Path) -> FailingAfterRename {
    FAILING_AFTER_RENAME.with(|failing| failing.borrow_mut().push(path.to_path_buf()));
    FailingAfterRename(path.to_path_buf())
}

#[cfg(test)]
pub(crate) struct FailingAfterRename(PathBuf);

#[cfg(test)]
impl Drop for FailingAfterRename {
    fn drop(&mut self) {
        FAILING_AFTER_RENAME.with(|failing| failing.borrow_mut().retain(|path| *path != self.0));
    }
}

/// Test hook: `write_private` to `path` fails on this thread until the
/// guard is dropped.
#[cfg(test)]
pub(crate) fn fail_writes_to(path: &Path) -> FailingWrite {
    FAILING_WRITES.with(|failing| failing.borrow_mut().push(path.to_path_buf()));
    FailingWrite(path.to_path_buf())
}

#[cfg(test)]
pub(crate) struct FailingWrite(PathBuf);

#[cfg(test)]
impl Drop for FailingWrite {
    fn drop(&mut self) {
        FAILING_WRITES.with(|failing| failing.borrow_mut().retain(|path| *path != self.0));
    }
}

/// Writes `bytes` to `path` as a 0600 file: a fresh temp file with a name of
/// its own (never a stale one or a symlink, never another writer's), fsync,
/// rename, then fsync the directory.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(test)]
    if FAILING_WRITES.with(|failing| failing.borrow().iter().any(|failing| failing == path)) {
        bail!("injected write failure for {}", path.display());
    }
    if let Some(parent) = path.parent() { crate::paths::create_private_dir(parent)?; }
    sweep_stale_temps(path);
    let temp = unique_temp(path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&temp)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    set_mode_600(path)?;
    #[cfg(test)]
    if FAILING_AFTER_RENAME.with(|failing| failing.borrow().iter().any(|failing| failing == path)) {
        bail!("injected directory fsync failure for {}", path.display());
    }
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn valid_kid(kid: &str) -> bool {
    kid.len() == 8 && kid.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Most bytes and operations one `Crypt` request carries; bigger batches are
/// split. The agent's frames are bounded by the same numbers
/// (agent_frame.rs).
pub(crate) const CRYPT_BATCH_BYTES: usize = 2 << 20;
pub(crate) const CRYPT_BATCH_OPS: usize = 1024;
/// Most bytes one op may carry (`wire_len`, request and reply): well below
/// the agent's 8 MiB line limit, so a field never makes the agent hang up.
pub(crate) const CRYPT_OP_MAX_BYTES: usize = 6 << 20;

const UNKNOWN_REPO: &str = "encrypted repo name is unknown on this Atem";
const UNKNOWN_REPO_ADVICE: &str = "sync from a device that used it first";

/// What `EncryptionContext::learn_repos` found for pulled repo hashes this
/// Atem couldn't name.
#[derive(Debug, Default, PartialEq)]
pub struct RepoNaming {
    /// `(hash, repo key)` for the hashes it can name now.
    pub named: Vec<(String, String)>,
    /// Unnamed hashes it can never name: another kid's (a rotation). A
    /// migration delivers what is still live under them again, with a fresh
    /// seq, under the current key.
    pub stale: Vec<String>,
    /// Of `stale`, those under a kid this host drops (unlisted, or retired
    /// by an applied `on`: `EncryptionContext::drops_kid`): no migration of
    /// this host's moves their rows, and a pull drops them
    /// (`drops_repo`), so the memories a store keeps under them go too
    /// (`Store::resolve_repos`); a host that names the repo migrates
    /// them, and the pull brings them back under the new hash.
    pub dropped: Vec<String>,
}

/// What a batch adds to one step of its `Crypt` work: its ops, their bytes
/// as `run` counts them (`CryptOp::wire_len`), and its largest op. For
/// planning batches only: `run` splits at the limits itself, so a wrong
/// estimate costs a request, never a result.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cost {
    pub ops: usize,
    pub bytes: usize,
    pub largest: usize,
}

impl Cost {
    fn one(bytes: usize) -> Self {
        Self { ops: 1, bytes, largest: bytes }
    }
}

impl std::ops::AddAssign for Cost {
    fn add_assign(&mut self, other: Self) {
        self.ops += other.ops;
        self.bytes += other.bytes;
        self.largest = self.largest.max(other.largest);
    }
}

/// An item's cost in each dependent `Crypt` step of its batch, in order:
/// opening (a migration's), then sealing.
pub(crate) type Steps = [Cost; 2];

/// Most `Crypt` requests' worth a planned group holds per step: what a
/// group of relay chunks may be sealed or opened together in (and so how
/// far sealing runs ahead of the relay).
pub(crate) const GROUP_REQUESTS: usize = 4;

/// Whether some op of `steps` is over the agent's limit for one op: `run`
/// refuses the whole batch holding it.
pub(crate) fn too_large(steps: &Steps) -> bool {
    steps.iter().any(|step| step.largest > CRYPT_OP_MAX_BYTES)
}

/// Whole relay chunks gathered into one group of `Crypt` work (F2): each
/// step stays within `GROUP_REQUESTS` requests' worth (ops, bytes, and
/// items: an op with no sealed field costs nothing), the first chunk always
/// fits, and a chunk with an op over the agent's limit is a group of its own
/// (so it fails alone, as it did when each chunk was sealed alone).
///
/// `run` splits each step of a group at the agent's limits, op by op, in
/// order. Sealing whole chunks together this way never takes more requests
/// than sealing each chunk alone: packing ops in order into requests, a
/// sequence never needs more requests than its parts packed apart.
#[derive(Debug, Default)]
struct Budget {
    steps: Steps,
    items: usize,
}

impl Budget {
    fn fits(&self, chunk: &Steps, items: usize) -> bool {
        self.items == 0
            || (!too_large(chunk)
                && self.items + items <= GROUP_REQUESTS * CRYPT_BATCH_OPS
                && self.steps.iter().zip(chunk).all(|(used, more)| {
                    used.ops + more.ops <= GROUP_REQUESTS * CRYPT_BATCH_OPS
                        && used.bytes + more.bytes <= GROUP_REQUESTS * CRYPT_BATCH_BYTES
                }))
    }

    fn add(&mut self, chunk: &Steps, items: usize) {
        for (used, more) in self.steps.iter_mut().zip(chunk) {
            *used += *more;
        }
        self.items += items;
    }

    /// No chunk may join after one with an op over the agent's limit.
    fn closed(&self) -> bool {
        too_large(&self.steps)
    }
}

/// The one rule that plans a group, a relay chunk at a time (F2): the push
/// (`sync::read_group`) and the migration (`plan_groups`) both use it. A
/// group takes whole chunks within its `Budget`; a run's first group is its
/// first chunk alone, so the first POST starts as soon as it is sealed (wall
/// time first: this can cost one request more than packing it with the next
/// chunks).
#[derive(Debug, Default)]
pub(crate) struct Planner {
    budget: Budget,
    chunks: usize,
    one_chunk: bool,
}

impl Planner {
    /// A group's planner; `first`: the run's first group (one chunk).
    pub(crate) fn new(first: bool) -> Self {
        Self { one_chunk: first, ..Self::default() }
    }

    /// Whether the next chunk (its steps and its item count) joins this
    /// group; it is counted in when it does.
    pub(crate) fn take(&mut self, chunk: &Steps, items: usize) -> bool {
        let joins = self.chunks == 0
            || (!self.one_chunk && !self.budget.closed() && self.budget.fits(chunk, items));
        if joins {
            self.budget.add(chunk, items);
            self.chunks += 1;
        }
        joins
    }
}

/// The steps of `items` together.
pub(crate) fn total<T>(items: &[T], cost: impl Fn(&T) -> Steps) -> Steps {
    items.iter().map(cost).fold(Steps::default(), |mut sum, item| {
        for (sum, more) in sum.iter_mut().zip(item) {
            *sum += more;
        }
        sum
    })
}

/// `items`, sent to the relay `chunk` at a time, in groups of whole chunks
/// planned by `Planner` (F2): never more `Crypt` requests than sealing each
/// chunk alone, and the first chunk alone.
pub(crate) fn plan_groups<T>(items: &[T], chunk: usize, cost: impl Fn(&T) -> Steps) -> Vec<std::ops::Range<usize>> {
    let mut groups = Vec::new();
    let (mut start, mut planner) = (0, Planner::new(true));
    for (index, part) in items.chunks(chunk.max(1)).enumerate() {
        let at = index * chunk.max(1);
        let part_cost = total(part, &cost);
        if !planner.take(&part_cost, part.len()) {
            groups.push(start..at);
            (start, planner) = (at, Planner::new(false));
            planner.take(&part_cost, part.len());
        }
    }
    if start < items.len() {
        groups.push(start..items.len());
    }
    groups
}

/// What `seal_memories` asks the agent for `memory`.
pub(crate) fn memory_seal_cost(memory: &Memory) -> Cost {
    Cost::one(seal_len([memory.content.len()]))
}

/// What `seal_skills` asks the agent for `skill`.
pub(crate) fn skill_seal_cost(skill: &Skill) -> Cost {
    Cost::one(seal_len(skill.files.iter().flat_map(|(path, bytes)| [path.len(), bytes.len()])))
}

/// What a skill's scope alone costs (a delete, a purge): the hash of a repo.
pub(crate) fn scope_cost(scope: &Scope) -> Cost {
    match scope {
        Scope::Repo(repo) if !scope.is_unnamed() => Cost::one(open_len([repo.len()])),
        _ => Cost::default(),
    }
}

/// What a migration asks the agent for a fact: opened, then sealed again
/// (as many bytes each way).
pub(crate) fn memory_rewrite_cost(memory: &WireMemory) -> Steps {
    [Cost::one(open_len([memory.content.len()])); 2]
}

/// [`memory_rewrite_cost`] of a skill version.
pub(crate) fn skill_rewrite_cost(skill: &WireSkill) -> Steps {
    [Cost::one(open_len(skill.files.iter().flat_map(|(path, file)| [path.len(), file.len()]))); 2]
}

/// One Astation's encryption state, and a handle on the cred agent, which
/// holds `K` and does every seal, open and keyed hash: this process never
/// sees `K`. Mode and kid come from what counts on the host (K rotation v2,
/// the agent's `KeyStatus`: the counting state of the current kid, `kids[0]`
/// of the newest `k_backup` at the committed head); with no state counting
/// (no key yet, a key this host lacks, no state signed for it) the mode is
/// `on` with no kid: nothing goes out or is read in plain text, and every
/// seal is refused by the agent (`NO_KEY_YET`, `MISSING_KEY`,
/// `WAITING_FOR_STATE`), so sealed writes queue. An unverified device gets
/// no context ([`NOT_VERIFIED`]: it syncs nothing). Methods that reach the
/// agent block on its socket: from async code run them inside `blocking`.
#[derive(Clone)]
pub struct EncryptionContext {
    pub mode: EncryptionMode,
    pub data_account: String,
    pub kid: Option<String>,
    /// The agent was locked when this context read what counts.
    locked: bool,
    astation_id: String,
    agent: Arc<dyn CredAgentApi>,
    /// The profile's: the repo names, and the committed device list beside.
    paths: CredPaths,
    /// The kids the newest `k_backup` lists, and those an applied `on`
    /// retired (`KeyReport::retired_by_on`: never what the agent retires
    /// failing closed), as the agent gave them: what a verified host drops
    /// unread (`drops_kid`).
    listed: Vec<String>,
    retired_by_on: Vec<String>,
    /// The kids whose `K` the agent holds and hasn't retired (failing
    /// closed included): what it hashes a repo key under by name, to name
    /// a hash under an older kid (`learn_names`).
    hashable: Vec<String>,
}

impl std::fmt::Debug for EncryptionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionContext")
            .field("mode", &self.mode)
            .field("data_account", &self.data_account)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The cred agent answered an op with another kind of result.
fn unexpected() -> anyhow::Error {
    anyhow!("the cred agent answered another operation than the one asked")
}

/// What counts on this host, as the cred agent last said it, remembered per
/// process to build contexts (review 1 of PR B, performance; plan R2). An
/// entry serves while every file what counts derives from is the version
/// it was read at (the agent's own rule, `FileVersion` with
/// `RACY_WINDOW`: cred/state.json, the floor, the sealed files, the
/// committed list with its freeze marker, fault record and mirror) and for
/// at most `MAX_AGE`, which bounds what changes in the agent's memory only
/// (a lock or an unlock, a `K` whose write failed). Safe: the agent derives
/// what counts again at every `Crypt` and seals only under its current kid,
/// so a stale entry can only try a seal the agent refuses (the write
/// queues) or label a `SealState` with an older kid (the live check before
/// the POST then seals again); never plain text ("verified" comes from
/// cred/state.json, in the key) nor an older kid's seal. The checks before
/// a POST of ops sealed ahead (`for_astation_live`) and a migration's
/// `confirm_current` never read it.
mod memo {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crate::memory::cred_agent::{CredAgentApi, FileVersion, KeyReport, RACY_WINDOW};
    use crate::paths::CredPaths;

    /// The longest an entry serves.
    pub const MAX_AGE: Duration = Duration::from_secs(1);

    struct Entry {
        key: Vec<FileVersion>,
        at: Instant,
        report: KeyReport,
    }

    fn entries() -> &'static Mutex<HashMap<PathBuf, Entry>> {
        static ENTRIES: OnceLock<Mutex<HashMap<PathBuf, Entry>>> = OnceLock::new();
        ENTRIES.get_or_init(Default::default)
    }

    /// The versions of the files what counts derives from, or `None` (keep
    /// nothing) when one can't be looked at or changed within the window.
    fn key(paths: &CredPaths) -> Option<Vec<FileVersion>> {
        let pairing = crate::memory::custody::pairing_of(paths);
        [
            paths.trust.clone(),
            paths.retired_kids.clone(),
            paths.device_keys_sealed.clone(),
            paths.device_keys_next.clone(),
            paths.device_keys_prev.clone(),
            pairing.membership.clone(),
            pairing.freeze.clone(),
            pairing.fault.clone(),
            crate::session_protocol::membership::journal_of(&pairing).join("membership_fault"),
        ]
        .iter()
        .map(|path| FileVersion::of(path, RACY_WINDOW))
        .collect()
    }

    /// What counts for `paths`' profile: the remembered report while it
    /// serves, else `agent`'s, remembered.
    pub fn report(paths: &CredPaths, agent: &dyn CredAgentApi) -> anyhow::Result<KeyReport> {
        let key = key(paths);
        if let Some(key) = &key {
            let entries = entries().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = entries.get(&paths.dir)
                && entry.key == *key
                && entry.at.elapsed() < MAX_AGE
            {
                return Ok(entry.report.clone());
            }
        }
        let at = Instant::now();
        let report = agent.key_status()?;
        let mut entries = entries().lock().unwrap_or_else(|e| e.into_inner());
        match key {
            Some(key) => {
                entries.insert(
                    paths.dir.clone(),
                    Entry {
                        key,
                        at,
                        report: report.clone(),
                    },
                );
            }
            None => {
                entries.remove(&paths.dir);
            }
        }
        Ok(report)
    }
}

/// Why a verified host drops a row or field unread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unreadable {
    /// A protected field the relay served in plain text (R-18: plain text
    /// is never accepted).
    Plain,
    /// A field sealed under a kid the committed list's newest `k_backup`
    /// doesn't name, or under one an applied `on` retired (owner decision
    /// 2026-12-21): no more trustworthy than plain text once `on` counts,
    /// since a removed device may hold that key, and never opened again.
    Kid,
    /// A row's repo hash this host can't name under such a kid
    /// (`EncryptionContext::drops_repo`): a name is learned only by hashing
    /// under a kid it holds and hasn't retired, so it never will. A host
    /// that recorded the name keeps the row.
    Repo,
}

impl Unreadable {
    fn why(self) -> &'static str {
        match self {
            Unreadable::Plain => "the relay served in plain text",
            Unreadable::Kid => "sealed under a key this host doesn't list or that an `on` retired",
            Unreadable::Repo => {
                "under a repo this host can't name, hashed under a key it doesn't list or that an `on` retired"
            }
        }
    }

    /// Why that keeps them out, for the log line.
    fn because(self) -> &'static str {
        match self {
            Unreadable::Plain | Unreadable::Kid => {
                "a verified host never reads them: encryption is the only mode"
            }
            Unreadable::Repo => {
                "it can never learn that name; a host that recorded it keeps them"
            }
        }
    }
}

/// The runtime.log line for rows dropped unread: one per kind and reason
/// at most once a minute (`SkipLog`), so the count is the one batch's that
/// wrote it: at least that many.
pub(crate) fn skip_line(what: &str, why: Unreadable, count: usize) -> String {
    format!(
        "atem: skipped at least {count} {what} {} ({})",
        why.why(),
        why.because()
    )
}

/// When the last line for each kind and reason went out.
#[derive(Default)]
pub(crate) struct SkipLog {
    last: std::collections::HashMap<(&'static str, Unreadable), std::time::Instant>,
}

impl SkipLog {
    /// Whether a line for `what` and `why` goes out at `now`: the first, and
    /// then one a minute.
    pub(crate) fn due(
        &mut self,
        what: &'static str,
        why: Unreadable,
        now: std::time::Instant,
    ) -> bool {
        let key = (what, why);
        if self.last.get(&key).is_some_and(|at| {
            now.saturating_duration_since(*at) < std::time::Duration::from_secs(60)
        }) {
            return false;
        }
        self.last.insert(key, now);
        true
    }
}

/// Logs `count` rows of `what` dropped for `why` (`skip_line`), at most once
/// a minute per kind and reason.
pub(crate) fn skipped(what: &'static str, why: Unreadable, count: usize) {
    use std::sync::{Mutex, OnceLock};
    static LOG: OnceLock<Mutex<SkipLog>> = OnceLock::new();
    if count == 0 {
        return;
    }
    let due = LOG
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .due(what, why, std::time::Instant::now());
    if due {
        eprintln!("{}", skip_line(what, why, count));
    }
}

/// The kid a sealed field names (`<prefix>.<kid>.<…>`), if it is one.
fn field_kid<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = value.strip_prefix(prefix)?.strip_prefix('.')?;
    rest.split_once('.').map(|(kid, _)| kid)
}

/// What a device that isn't verified gets for any relay data (memory,
/// skills, vault): it syncs nothing, so the relay can neither plant plain
/// text in it nor read its data (encryption is the only mode, #130).
pub const NOT_VERIFIED: &str = "This device isn't verified. Run `atem pair` first.";

/// The one gate for relay data: `Err(NOT_VERIFIED)` unless this profile
/// (`paths`) is verified with `astation_id`; else this host's `atem_id` as
/// that verification bound it, which every relay call names as `?id=`
/// (memory-and-vault-scopes.md "Who calls"). Every encryption context is
/// built through the same check.
pub fn require_verified(paths: &CredPaths, astation_id: &str) -> Result<String> {
    let trust = crate::memory::trust::TrustStore::load_from(&paths.trust)?;
    match trust.verified(astation_id) {
        Some(entry) => Ok(entry.device_id.clone()),
        None => bail!(NOT_VERIFIED),
    }
}

/// A protected field already under `kid` (empty, or `<prefix>.<kid>.`):
/// what the read-back checks (`migration::verify_field`), so a migration
/// leaves it as it is (re-review 2 of PR B, I-1 (a)). The relay can't forge
/// a seal under a kid it holds no key for; the read-back still opens it.
pub(crate) fn under_kid(value: &str, prefix: &str, kid: &str) -> bool {
    value.is_empty() || field_kid(value, prefix) == Some(kid)
}

/// A memory or skill row as the relay keeps it.
pub trait WireRow: Send + 'static {
    /// The kind of row, for a log line.
    const WHAT: &'static str;
    fn scope(&self) -> &RowScope;
    fn content_hash(&self) -> &str;
    /// Every text of it that is opened.
    fn texts(&self) -> Vec<&str>;
    fn seq(&self) -> i64;

    /// Its protected fields, each with its prefix.
    fn fields(&self) -> Vec<(&str, &'static str)> {
        let hashes = [(self.scope().repo(), "h1"), (self.content_hash(), "h1")];
        let texts = self.texts().into_iter().map(|text| (text, "e1"));
        hashes.into_iter().chain(texts).collect()
    }

    /// Whether every one of them is under `kid`.
    fn is_under(&self, kid: &str) -> bool {
        self.fields().iter().all(|(value, prefix)| under_kid(value, prefix, kid))
    }
}

impl WireRow for WireMemory {
    const WHAT: &'static str = "memory rows";
    fn scope(&self) -> &RowScope {
        &self.scope
    }
    fn content_hash(&self) -> &str {
        &self.content_hash
    }
    fn texts(&self) -> Vec<&str> {
        vec![&self.content]
    }
    fn seq(&self) -> i64 {
        self.seq
    }
}

impl WireRow for WireSkill {
    const WHAT: &'static str = "skill versions";
    fn scope(&self) -> &RowScope {
        &self.scope
    }
    fn content_hash(&self) -> &str {
        &self.content_hash
    }
    fn texts(&self) -> Vec<&str> {
        self.files.iter().flat_map(|(path, file)| [path, file]).collect()
    }
    fn seq(&self) -> i64 {
        self.seq
    }
}

impl EncryptionContext {
    pub fn for_astation(astation_id: &str) -> Result<Self> {
        Self::for_astation_with(
            astation_id,
            &CredPaths::default_paths(),
            crate::memory::cred_agent::default_agent(),
        )
    }

    /// What counts for `astation_id` in `paths`' profile, read through the
    /// per-process memo (`memo`). Blocking (the agent's socket): from async
    /// code, call it inside `cred_agent::blocking`.
    pub(crate) fn for_astation_with(astation_id: &str, paths: &CredPaths, agent: Arc<dyn CredAgentApi>) -> Result<Self> {
        Self::build(astation_id, paths, agent, false)
    }

    /// [`EncryptionContext::for_astation_with`] asking the agent now (the
    /// live check before a POST of ops sealed ahead).
    pub(crate) fn for_astation_live(
        astation_id: &str,
        paths: &CredPaths,
        agent: Arc<dyn CredAgentApi>,
    ) -> Result<Self> {
        Self::build(astation_id, paths, agent, true)
    }

    fn build(
        astation_id: &str,
        paths: &CredPaths,
        agent: Arc<dyn CredAgentApi>,
        live: bool,
    ) -> Result<Self> {
        let trust = crate::memory::trust::TrustStore::load_from(&paths.trust)?;
        // An unverified device syncs nothing (`require_verified`).
        let Some(entry) = trust.verified(astation_id) else {
            bail!(NOT_VERIFIED)
        };
        let report = if live {
            agent.key_status()?
        } else {
            memo::report(paths, agent.as_ref())?
        };
        let status = report.status;
        let (mode, kid) = match status.state {
            Some(KeyMode::On) => (EncryptionMode::On, status.current_kid.clone()),
            Some(KeyMode::Enabling) => (EncryptionMode::Enabling, status.current_kid.clone()),
            None => (EncryptionMode::On, None),
        };
        Ok(Self {
            mode,
            data_account: entry.data_account.clone(),
            kid,
            locked: status.locked,
            astation_id: astation_id.into(),
            agent,
            paths: paths.clone(),
            listed: status.listed.clone(),
            retired_by_on: report.retired_by_on.clone(),
            hashable: status
                .held
                .iter()
                .filter(|kid| !status.retired.contains(kid))
                .cloned()
                .collect(),
        })
    }

    /// The kids the newest `k_backup` lists at the committed head, as this
    /// context read them (a newly listed kid starts the pull over,
    /// `Store::cursors_for_kids`).
    pub fn listed_kids(&self) -> &[String] {
        &self.listed
    }

    /// Whether a sealed field under `value`'s kid is dropped unread, by a
    /// pull and a migration alike: a kid the list doesn't name, or one an
    /// applied `on` retired (`KeyReport::retired_by_on`), which never opens
    /// again, so a replayed old row can stall no migration. Any other listed
    /// kid that doesn't open (one whose `K` the host lacks, or one retired
    /// only failing closed) stops the pull and fails the pass, as before. Not
    /// while the agent is locked (nothing opens then, and the pull stops as
    /// before).
    fn drops_kid(&self, value: &str, prefix: &str) -> bool {
        if self.locked {
            return false;
        }
        field_kid(value, prefix).is_some_and(|kid| {
            !self.listed.iter().any(|k| k == kid)
                || self.retired_by_on.iter().any(|k| k == kid)
        })
    }

    /// Why this context never reads `value`, a text a row or a vault
    /// carries sealed: the relay served it in plain text (encryption is the
    /// only mode, #130; C1 of review 1 of PR B), or it is sealed under a kid
    /// it drops (`drops_kid`).
    pub fn unreadable_text(&self, value: &str) -> Option<Unreadable> {
        if !value.is_empty() && !value.starts_with("e1.") {
            return Some(Unreadable::Plain);
        }
        self.drops_kid(value, "e1").then_some(Unreadable::Kid)
    }

    /// Whether a row under the repo `scope` names is dropped unread by its
    /// hash: one `names` (repo_names.json) can't name, under a kid this host
    /// drops (`drops_kid`: unlisted, or retired by an applied `on`). Naming
    /// is a lookup, and repo_names.json keeps every kid's hashes (never
    /// pruned at an `on`), so a host that recorded the name keeps the row: a
    /// pull applies it, a migration moves it under the new kid. One that
    /// didn't can never learn it, since names are learned only by hashing
    /// under a kid it holds and hasn't retired (`learn_names`), so it is
    /// never left or counted in `remaining` either.
    pub fn drops_repo(&self, names: &RepoNames, scope: &RowScope) -> bool {
        !self.names_repo(names, scope) && self.drops_kid(scope.repo(), "h1")
    }

    /// Why this context drops `row` unread, if it does: one of its texts
    /// (`unreadable_text`), or its repo (`drops_repo`). It is dropped: not
    /// applied, never migrated, and the pull's cursor passes it. Only what
    /// is opened counts for the kid: the content hash is computed again from
    /// the opened content.
    pub fn unreadable(&self, names: &RepoNames, row: &impl WireRow) -> Option<Unreadable> {
        let mut texts = row.texts().into_iter();
        texts.find_map(|text| self.unreadable_text(text)).or_else(|| {
            self.drops_repo(names, row.scope())
                .then_some(Unreadable::Repo)
        })
    }

    /// Runs `work` on a blocking thread: it may reach the cred agent (socket
    /// I/O and autostart must not stall the runtime).
    pub async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let context = self.clone();
        crate::memory::cred_agent::blocking(move || work(&context)).await
    }

    /// `ops` in as few `Crypt` requests as the budget allows, results in order.
    fn run(&self, ops: Vec<CryptOp>) -> Result<Vec<CryptOut>> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(bytes) = ops.iter().map(CryptOp::wire_len).find(|len| *len > CRYPT_OP_MAX_BYTES) {
            bail!("a row is too large to encrypt ({bytes} bytes sealed)");
        }
        let mut results = Vec::with_capacity(ops.len());
        let mut batch = Vec::new();
        let mut bytes = 0;
        for op in ops {
            let size = op.wire_len();
            if !batch.is_empty() && (bytes + size > CRYPT_BATCH_BYTES || batch.len() >= CRYPT_BATCH_OPS) {
                results.extend(self.agent.crypt(&self.astation_id, std::mem::take(&mut batch))?);
                bytes = 0;
            }
            bytes += size;
            batch.push(op);
        }
        results.extend(self.agent.crypt(&self.astation_id, batch)?);
        Ok(results)
    }

    /// Whether what this context read still lets fields sealed under
    /// `mode` and `kid` go out: fails as a locked agent's `Crypt` does while
    /// the cred agent is locked; `false` when the current kid or its state
    /// moved since (K rotation v2: they are sealed again, never sent under
    /// an older kid).
    pub fn confirm_sealed_under(&self, mode: EncryptionMode, kid: Option<&str>) -> Result<bool> {
        if self.locked {
            bail!(crate::memory::cred_agent::LOCKED);
        }
        Ok(self.mode == mode && self.kid.as_deref() == kid && kid.is_some())
    }

    /// A live check against the cred agent (one `KeyStatus`) for a pass
    /// that holds this context throughout (a migration): it is still
    /// unlocked, and the current kid is still this context's, else the
    /// pass stops (K rotation v2: a migration under a replaced kid reports
    /// nothing).
    pub fn confirm_current(&self) -> Result<()> {
        let status = self.agent.key_status()?.status;
        if status.locked {
            bail!(crate::memory::cred_agent::LOCKED);
        }
        if status.current_kid != self.kid {
            bail!(KEY_CHANGED);
        }
        Ok(())
    }

    /// Whether the counting state is `on` (a kid named): not migrating, and
    /// not a verified host whose account has no key or no state yet.
    pub fn counting_on(&self) -> bool {
        self.mode == EncryptionMode::On && self.kid.is_some()
    }

    /// Whether the agent seals under the current kid now: a state counts
    /// (`enabling` or `on`), the agent is unlocked and holds that kid's `K`,
    /// not retired. The directory of repo names is written only then.
    pub fn can_seal(&self) -> bool {
        !self.locked
            && self
                .kid
                .as_ref()
                .is_some_and(|kid| self.hashable.contains(kid))
    }

    /// `scopes` as rows carry them: a repo by its hash under the current
    /// kid, which the agent makes (remembered in repo_names.json).
    pub fn row_scopes(&self, scopes: Vec<Scope>) -> Result<Vec<RowScope>> {
        let ops = scopes
            .iter()
            .filter(|scope| matches!(scope, Scope::Repo(_)) && !scope.is_unnamed())
            .map(|scope| CryptOp::RowScope { scope: scope.clone(), kid: None })
            .collect();
        let mut hashed = self.sealed(ops, |out| match out {
            CryptOut::RowScope { scope } => Some(scope),
            _ => None,
        }, |scope| scope)?.into_iter();
        scopes.iter().map(|scope| scope.row(|_| hashed.next().ok_or_else(unexpected))).collect()
    }

    /// Runs `ops`, each sealing under a scope, reads each result (`read`),
    /// and remembers the hash each named repo got (`scope`: the result's).
    fn sealed<T>(
        &self,
        ops: Vec<CryptOp>,
        read: impl Fn(CryptOut) -> Option<T>,
        scope: impl Fn(&T) -> &RowScope,
    ) -> Result<Vec<T>> {
        let repos: Vec<Option<String>> = ops
            .iter()
            .map(|op| match op {
                CryptOp::SealFact { scope, .. }
                | CryptOp::SealSkill { scope, .. }
                | CryptOp::RowScope { scope, .. } => match scope {
                    Scope::Repo(repo) if !scope.is_unnamed() => Some(repo.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let results = self
            .run(ops)?
            .into_iter()
            .map(|out| read(out).ok_or_else(unexpected))
            .collect::<Result<Vec<T>>>()?;
        self.remember(
            repos
                .into_iter()
                .zip(&results)
                .filter_map(|(repo, sealed)| Some((scope(sealed).repo().to_string(), repo?)))
                .collect(),
        )?;
        Ok(results)
    }

    /// Every memory sealed for the relay, in one batch of agent requests. A
    /// deleted one has no text: only its scope is hashed.
    pub fn seal_memories(&self, memories: Vec<Memory>) -> Result<Vec<WireMemory>> {
        let ops = memories
            .iter()
            .map(|memory| {
                let scope = memory.scope.clone();
                match memory.content.as_str() {
                    "" => CryptOp::RowScope { scope, kid: None },
                    content => CryptOp::SealFact {
                        id: memory.id.clone(),
                        scope,
                        content: Zeroizing::new(content.into()),
                    },
                }
            })
            .collect();
        let sealed = self.sealed(
            ops,
            |out| match out {
                CryptOut::Fact { scope, content, content_hash } => Some((scope, content, content_hash)),
                CryptOut::RowScope { scope } => Some((scope, String::new(), String::new())),
                _ => None,
            },
            |(scope, ..)| scope,
        )?;
        Ok(memories
            .into_iter()
            .zip(sealed)
            .map(|(memory, (scope, content, hash))| memory.with(scope, content, hash))
            .collect())
    }

    /// Every skill version sealed for the relay, in one batch of agent
    /// requests.
    pub fn seal_skills(&self, skills: Vec<Skill>) -> Result<Vec<WireSkill>> {
        let ops = skills
            .iter()
            .map(|skill| {
                Ok(CryptOp::SealSkill {
                    scope: skill.scope.clone(),
                    name: skill.name.clone(),
                    version: u64::try_from(skill.version)?,
                    files: skill
                        .files
                        .iter()
                        .map(|(path, bytes)| SkillFile {
                            path: Zeroizing::new(path.clone()),
                            bytes: Zeroizing::new(bytes.clone()),
                        })
                        .collect(),
                })
            })
            .collect::<Result<_>>()?;
        let sealed = self.sealed(
            ops,
            |out| match out {
                CryptOut::Skill { scope, files, content_hash } => Some((scope, files, content_hash)),
                _ => None,
            },
            |(scope, ..)| scope,
        )?;
        Ok(skills
            .into_iter()
            .zip(sealed)
            .map(|(skill, (scope, files, hash))| WireSkill::sealed(skill, scope, files, hash))
            .collect())
    }

    /// `rows` without those this context drops unread (`judge`: plain text,
    /// a retired or unlisted kid, or a repo it can't name under one), with
    /// one runtime.log line for `what` and each reason at most once a minute
    /// (`skipped`): plain text would let the relay inject instructions into
    /// the managed blocks agents read, so a verified host drops it before
    /// any agent call.
    pub fn without_unreadable<T>(
        &self,
        rows: Vec<T>,
        what: &'static str,
        judge: impl Fn(&Self, &T) -> Option<Unreadable>,
    ) -> Vec<T> {
        let mut counts = std::collections::HashMap::new();
        let kept: Vec<T> = rows
            .into_iter()
            .filter(|row| match judge(self, row) {
                None => true,
                Some(why) => {
                    *counts.entry(why).or_insert(0) += 1;
                    false
                }
            })
            .collect();
        for (why, count) in counts {
            skipped(what, why, count);
        }
        kept
    }

    /// `rows` this context reads (`unreadable`), and repo_names.json, read
    /// only when one of them is under a repo.
    fn readable<R: WireRow>(&self, rows: Vec<R>) -> Result<(Vec<R>, RepoNames)> {
        let names = if rows.iter().any(|row| !row.scope().repo().is_empty()) {
            self.repo_names()?
        } else {
            RepoNames::default()
        };
        let rows = self.without_unreadable(rows, R::WHAT, |context, row| context.unreadable(&names, row));
        Ok((rows, names))
    }

    /// `row` as this host keeps it: a repo by its key. One it has no name
    /// for stays the hash when `keep_unnamed` (a pull keeps such a row, never
    /// applies it, and names it once this Atem learns the repo), else is an
    /// error (`unknown_repo`: a migration writes the row back under its
    /// repo).
    fn scope_of(&self, names: &RepoNames, row: &RowScope, keep_unnamed: bool) -> Result<Scope> {
        match names.name(&self.data_account, row.repo()) {
            Some(repo) => Ok(Scope::Repo(repo.into())),
            None if !keep_unnamed && !row.repo().is_empty() => bail!(self.unknown_repo(row.repo())),
            None => Ok(Scope::from(row)),
        }
    }

    /// Plain memories from relay rows, without those it drops unread. One
    /// that doesn't open fails them all.
    pub fn open_memories(&self, rows: Vec<WireMemory>, keep_unnamed: bool) -> Result<Vec<Memory>> {
        let (rows, names) = self.readable(rows)?;
        let ops = rows
            .iter()
            .map(|row| CryptOp::OpenFact { id: row.id.clone(), content: row.content.clone() })
            .collect();
        let opened = self.run(ops)?;
        rows.into_iter()
            .zip(opened)
            .map(|(row, out)| {
                let content = match out {
                    CryptOut::Opened { mut text } => std::mem::take(&mut *text),
                    CryptOut::Unopened { why } => bail!("memory {} doesn't open: {why}", row.id),
                    _ => return Err(unexpected()),
                };
                let hash = if content.is_empty() { String::new() } else { content_hash(&content) };
                let scope = self.scope_of(&names, &row.scope, keep_unnamed)?;
                Ok(row.with(scope, content, hash))
            })
            .collect()
    }

    /// Plain skill versions from relay rows, without those it drops unread.
    /// One whose files don't open on any device (they fail to authenticate,
    /// or are malformed inside a well-formed row) is held, not the page. Any
    /// other failure fails the page: a locked agent, or a listed kid whose
    /// `K` this device doesn't hold yet (it stops, with the way to get the
    /// key, rather than skip rows it could read later).
    pub fn open_skills(&self, rows: Vec<WireSkill>, keep_unnamed: bool) -> Result<Vec<PulledSkill>> {
        let (rows, names) = self.readable(rows)?;
        let ops = rows
            .iter()
            .map(|row| {
                Ok(CryptOp::OpenSkill {
                    scope: row.scope.clone(),
                    name: row.name.clone(),
                    version: u64::try_from(row.version)?,
                    files: row.files.clone(),
                })
            })
            .collect::<Result<_>>()?;
        let opened = self.run(ops).map_err(with_key_guidance)?;
        rows.into_iter()
            .zip(opened)
            .map(|(row, out)| {
                let scope = self.scope_of(&names, &row.scope, keep_unnamed)?;
                Ok(match out {
                    CryptOut::Files { files } => {
                        let files = files.into_iter().map(|mut file| {
                            (std::mem::take(&mut *file.path), std::mem::take(&mut *file.bytes))
                        });
                        PulledSkill::Row(row.opened(scope, files.collect()))
                    }
                    CryptOut::Unopened { why } => PulledSkill::Held(HeldSkill {
                        scope,
                        name: row.name,
                        version: row.version,
                        seq: row.seq,
                        reason: why,
                    }),
                    _ => return Err(unexpected()),
                })
            })
            .collect()
    }

    /// [`EncryptionContext::open_skills`] outside a pull (the migration, its
    /// read-back, a restored version): a version that doesn't open is an
    /// error naming it, with the way to remove it.
    pub fn open_every_skill(&self, rows: Vec<WireSkill>, keep_unnamed: bool) -> Result<Vec<Skill>> {
        self.open_skills(rows, keep_unnamed)?
            .into_iter()
            .map(|row| match row {
                PulledSkill::Row(skill) => Ok(skill),
                PulledSkill::Held(held) => {
                    let remove = held.scope.flag(|id| self.project_address(id)).map(|flag| {
                        format!(
                            " Remove that version with `atem skill rm {} --purge --version {} {flag}`, then try again.",
                            held.name, held.version
                        )
                    });
                    bail!(
                        "skill {} v{} ({}) can't be opened on this device ({}), so this can't finish.{}",
                        held.name, held.version, held.scope.name(), held.reason, remove.unwrap_or_default()
                    )
                }
            })
            .collect()
    }

    /// The address of project `id` at the committed device list.
    fn project_address(&self, id: &str) -> Option<String> {
        let pairing = crate::memory::custody::pairing_of(&self.paths);
        let (list, _) = crate::session_protocol::membership::committed_head(&pairing).ok()?;
        list.project(id).map(|project| project.address.clone())
    }

    /// One version (`atem skill restore`, `skill_version`). One this context
    /// drops unread is an error saying so.
    pub fn open_skill(&self, skill: WireSkill) -> Result<Skill> {
        if let Some(why) = self.unreadable(&self.repo_names()?, &skill) {
            bail!(
                "skill {} v{} is {}, which a verified host never reads",
                skill.name,
                skill.version,
                why.why()
            );
        }
        self.open_every_skill(vec![skill], false)?
            .pop()
            .ok_or_else(|| anyhow!("decryption returned nothing"))
    }

    /// Vault texts sealed, each for its vault's id and field.
    pub fn seal_vault(&self, texts: &[(&str, VaultField, &str)]) -> Result<Vec<String>> {
        let ops = texts
            .iter()
            .map(|(id, field, text)| CryptOp::SealVault {
                id: (*id).into(),
                field: *field,
                text: Zeroizing::new((*text).into()),
            })
            .collect();
        self.run(ops)?
            .into_iter()
            .map(|out| match out {
                CryptOut::Sealed { text } => Ok(text),
                _ => Err(unexpected()),
            })
            .collect()
    }

    /// Vault texts opened, each for its vault's id and field; `None` for one
    /// that doesn't open whatever key this host gets.
    pub fn open_vault(&self, texts: &[(&str, VaultField, &str)]) -> Result<Vec<Option<String>>> {
        let ops = texts
            .iter()
            .map(|(id, field, text)| CryptOp::OpenVault {
                id: (*id).into(),
                field: *field,
                text: (*text).into(),
            })
            .collect();
        self.run(ops)?
            .into_iter()
            .map(|out| match out {
                CryptOut::Opened { mut text } => Ok(Some(std::mem::take(&mut *text))),
                CryptOut::Unopened { .. } => Ok(None),
                _ => Err(unexpected()),
            })
            .collect()
    }

    /// The error of a strict open (a migration's rewrite, a restored
    /// version) that meets the repo hash `hash` it can't name. It names
    /// the hash's kid (nothing else of the relay's text), so a failing pass
    /// says which key's rows it was. Under a kid this host holds and hasn't
    /// retired (or while the agent is locked): the name is unknown here, and
    /// a device that used it records it. Under one it lacks (listed but its
    /// `K` not held, or retired only failing closed): no name can be learned
    /// until it holds the key, so it says so. Under one it drops: never
    /// learned here (a row like that is dropped before the opening,
    /// `drops_repo`).
    fn unknown_repo(&self, hash: &str) -> String {
        let kid = atem_client::repo::kid_of_repo_key_hash(hash).unwrap_or_default();
        if self.locked || self.hashable.iter().any(|held| held == kid) {
            format!("{UNKNOWN_REPO} (a repo hash under {kid}); {UNKNOWN_REPO_ADVICE}")
        } else if self.drops_kid(hash, "h1") {
            format!(
                "{UNKNOWN_REPO} (a repo hash under {kid}, a key this host doesn't list or that an `on` retired: no name can be learned for it here)"
            )
        } else {
            format!(
                "this host lacks key {kid} (or can't use it now), which an encrypted repo name is hashed under; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the key, then sync again"
            )
        }
    }

    /// Names what it can of the pulled repo hashes `hashes`, learning
    /// first: every repo key it knows and those of the directory of repo
    /// names (`known`) hashed under each kid an unnamed hash names that
    /// the agent holds (`learn_names`), and, when one under the current kid
    /// still has no name, it hashes under that kid, and records in
    /// repo_names.json (which also feeds the credential-project reports),
    /// `current` (the checkout a sync runs in) and every repo key it
    /// knows only under another kid (after a rotation). Best effort: a
    /// locked agent leaves them for a later sync.
    pub fn learn_repos(&self, hashes: &[String], current: Option<&str>, known: &[String]) -> Result<RepoNaming> {
        let mut names = self.learn_names(hashes.iter().map(String::as_str), known)?;
        let account = self.data_account.as_str();
        let kid_of = atem_client::repo::kid_of_repo_key_hash;
        if let Some(kid) = self.kid.as_deref()
            && hashes.iter().any(|hash| names.name(account, hash).is_none() && kid_of(hash) == Some(kid))
        {
            let learn: std::collections::BTreeSet<String> = names.repos(account).into_iter()
                .chain(current.map(str::to_string))
                .filter(|repo| atem_client::repo::is_repo_key(repo) && !names.hashed_under(account, kid, repo))
                .collect();
            if !learn.is_empty() && self.row_scopes(learn.into_iter().map(Scope::Repo).collect()).is_ok() {
                names = self.repo_names()?;
            }
        }
        let mut naming = RepoNaming::default();
        for hash in hashes {
            match names.name(account, hash) {
                Some(name) => naming.named.push((hash.clone(), name.to_string())),
                None if kid_of(hash) != self.kid.as_deref() => {
                    if self.drops_kid(hash, "h1") {
                        naming.dropped.push(hash.clone());
                    }
                    naming.stale.push(hash.clone())
                }
                None => {}
            }
        }
        Ok(naming)
    }

    /// Puts every repo that is a hash this Atem has named since it was
    /// pulled back under its name, so a push sends it like any other (hashed
    /// under the current kid). One it still can't name stays the hash it
    /// came as.
    pub fn name_scopes<'a>(&self, scopes: impl IntoIterator<Item = &'a mut Scope>) -> Result<()> {
        let unnamed: Vec<&mut Scope> = scopes.into_iter().filter(|scope| scope.is_unnamed()).collect();
        if unnamed.is_empty() { return Ok(()); }
        let names = self.repo_names()?;
        for scope in unnamed {
            if let Some(name) = names.name(&self.data_account, scope.id()) {
                *scope = Scope::Repo(name.to_string());
            }
        }
        Ok(())
    }

    /// Learns the names of the `h1.` repo hashes among `hashes` that
    /// repo_names.json has none for: every repo key it records for the
    /// account, and those in `known` (the directory's), hashed under each
    /// kid those hashes name that the agent holds and hasn't retired, and
    /// recorded. So a host that used a repo under one key names its rows
    /// under another (a migration's older kid), and one that never used it
    /// names it from the directory. repo_names.json as it is then. A hash
    /// under a kid the agent doesn't hold stays unnamed.
    pub fn learn_names<'a>(
        &self,
        hashes: impl IntoIterator<Item = &'a str>,
        known: &[String],
    ) -> Result<RepoNames> {
        let names = self.repo_names()?;
        let account = self.data_account.as_str();
        let kids: std::collections::BTreeSet<&str> = hashes
            .into_iter()
            .filter(|hash| names.name(account, hash).is_none())
            .filter_map(atem_client::repo::kid_of_repo_key_hash)
            .filter(|kid| self.hashable.iter().any(|held| held == kid))
            .collect();
        if kids.is_empty() {
            return Ok(names);
        }
        let repos: std::collections::BTreeSet<String> = names
            .repos(account)
            .into_iter()
            .chain(known.iter().cloned())
            .filter(|repo| atem_client::repo::is_repo_key(repo))
            .collect();
        let hashed = names.hashed(account);
        let ops: Vec<CryptOp> = kids
            .iter()
            .flat_map(|kid| repos.iter().map(move |repo| (kid.to_string(), repo.clone())))
            .filter(|pair| !hashed.contains(pair))
            .map(|(kid, repo)| CryptOp::RowScope {
                scope: Scope::Repo(repo),
                kid: Some(kid),
            })
            .collect();
        if ops.is_empty() {
            return Ok(names);
        }
        self.sealed(ops, |out| match out {
            CryptOut::RowScope { scope } => Some(scope),
            _ => None,
        }, |scope| scope)?;
        self.repo_names()
    }

    /// Whether `names` (repo_names.json) lets this host name the repo
    /// `scope` carries: none, or one it records a name for.
    pub fn names_repo(&self, names: &RepoNames, scope: &RowScope) -> bool {
        scope.repo().is_empty() || names.name(&self.data_account, scope.repo()).is_some()
    }

    /// Whether a migration leaves a row under `scope` as it is (counted in
    /// `remaining`): a repo `names` can't name, under a kid this host holds
    /// (it could hash a name under it). A hash under a listed kid this host
    /// doesn't hold isn't left: the row fails the pass as any row under that
    /// kid does (its content can't be opened either), with the way to get
    /// the key, never counted as a repo this host never used. Nor is one
    /// under a kid this host drops (unlisted, or retired by an applied
    /// `on`): this host can never learn its name, so its row is dropped
    /// unread before this is asked (`drops_repo`), never counted; a host
    /// that recorded the name migrates it.
    pub fn leaves(&self, names: &RepoNames, scope: &RowScope) -> bool {
        !self.names_repo(names, scope)
            && atem_client::repo::kid_of_repo_key_hash(scope.repo())
                .is_some_and(|kid| self.hashable.iter().any(|held| held == kid))
    }

    /// The digest of the repo names repo_names.json records for this
    /// account (`names`): what a later pass compares to tell whether it
    /// could name more (`migration::PassInputs`).
    pub fn names_digest(&self, names: &RepoNames) -> atem_client::encoding::Hash32 {
        let repos = names.repos(&self.data_account);
        crate::memory::migration::names_digest(repos.iter().map(String::as_str))
    }

    /// repo_names.json.
    pub fn repo_names(&self) -> Result<RepoNames> {
        RepoNames::load_from(&self.paths.repo_names)
    }

    /// The repo keys repo_names.json records for this account (never the
    /// labels): what a sync adds to the directory of repo names.
    pub fn recorded_repos(&self) -> Result<Vec<String>> {
        Ok(self.repo_names()?.repos(&self.data_account))
    }

    /// The digest of those repo keys (`names_digest`): what a sync's
    /// mark of the directory compares.
    pub fn recorded_digest(&self) -> Result<atem_client::encoding::Hash32> {
        Ok(self.names_digest(&self.repo_names()?))
    }

    fn remember(&self, names: Vec<(String, String)>) -> Result<()> {
        crate::memory::repo_names::remember(&self.paths.repo_names, &self.data_account, names)
    }
}

/// A pass held one context while the account's current kid moved (a
/// manager rotated `K`): it stops, and the next pass seals under the new
/// kid (K rotation v2).
pub const KEY_CHANGED: &str = "the account's current key changed during this pass; it stops (the next sync seals under the new key)";

/// A field under a key id this device doesn't hold (a device lagging a key
/// rotation, `row_ops::UNAVAILABLE_KID`): the way to get the key.
pub(crate) const KEY_NOT_HELD: &str = "a skill is sealed under a key id this device doesn't hold; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the current key from Astation, then sync again (if every device reports this, the row is under a key no device keeps)";

fn with_key_guidance(error: anyhow::Error) -> anyhow::Error {
    if format!("{error:#}").contains(crate::memory::row_ops::UNAVAILABLE_KID) {
        error.context(KEY_NOT_HELD)
    } else {
        error
    }
}

/// What counts now, read live (never the memo).
async fn live_context(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: &Arc<dyn CredAgentApi>,
) -> Result<EncryptionContext> {
    let (astation_id, cred, agent) = (
        astation_id.to_string(),
        src.paths.cred.clone(),
        agent.clone(),
    );
    crate::memory::cred_agent::blocking(move || {
        EncryptionContext::for_astation_live(&astation_id, &cred, agent)
    })
    .await
}

/// Migrates `astation_id`'s relay data (memory, skills, vault) under the
/// counting `enabling` state for the profile `src`, with `agent` (K rotation
/// v2): every row sealed under an older listed kid that isn't retired is
/// sealed again under the counting kid, a row already under it is left as
/// it is, and a row the relay served in plain text is skipped (never read
/// or sealed: encryption is the only mode); then everything is read back.
/// A memory row or skill version under a repo this host can't name is
/// left as it is (never rewritten or dropped) and counted: the rows left,
/// the report's `remaining` (a host that can name them, or the directory
/// of repo names, finishes them; a later pass after this host learns the
/// names too). One whose repo hash it can't name and is under a kid this
/// host drops (unlisted, or retired by an applied `on`) is dropped unread
/// instead, never counted: this host can never learn that name
/// (`EncryptionContext::drops_repo`), and a host that recorded it migrates
/// the row. It reads the directory first (`repo_directory`), whose names it
/// hashes under the rows' kids.
/// `None` when no `enabling` state counts. A kid that
/// moves during the pass stops it (`KEY_CHANGED`). Callers run it through
/// `migration::migrate_and_report`.
pub async fn migrate_account_in(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: Arc<dyn CredAgentApi>,
    unchanged: Option<&crate::memory::migration::PassInputs>,
) -> Result<Option<Pass>> {
    use crate::memory::migration::{PassInputs, names_digest};
    let encryption = live_context(astation_id, src, &agent).await?;
    if encryption.mode != EncryptionMode::Enabling || encryption.kid.is_none() {
        return Ok(None);
    }
    let (knowledge, vault) = relay_clients(astation_id, src, &agent)?;
    let log = crate::memory::repo_directory::log_hourly;
    // The directory of repo names first: this host's names published (every
    // v2 host's pass runs, whatever its owner and agents do; only while it
    // can seal under the current kid), then the pass names what any host
    // recorded there. One that doesn't read leaves those rows for a later
    // pass.
    let (known, directory) = match crate::memory::repo_directory::Directory::load(&vault).await {
        Ok(mut directory) => {
            for (key, line) in directory.log_lines() {
                log(&key, &line);
            }
            let recorded = encryption
                .blocking(|encryption| encryption.recorded_repos())
                .await?;
            if let Err(error) = directory.add(&vault, recorded).await {
                log(
                    "directory-publish",
                    &format!("atem: the directory of repo names wasn't updated ({error:#}); the migration goes on"),
                );
            }
            let known = directory.known();
            let digest = names_digest(known.iter().map(String::as_str));
            (known, Some(digest))
        }
        Err(error) => {
            log(
                "directory-read",
                &format!("atem: the directory of repo names wasn't read ({error:#}); the migration names what this host knows"),
            );
            (Vec::new(), None)
        }
    };
    if let Some(last) = unchanged {
        let names = encryption
            .blocking(|encryption| encryption.recorded_digest())
            .await?;
        // A directory that didn't read tells nothing: the hourly pass goes.
        if names == last.names && directory.is_none_or(|digest| Some(digest) == last.directory) {
            return Ok(Some(Pass::Unchanged));
        }
    }
    let rewritten = knowledge
        .migrate_encryption(&known)
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    vault.migrate_encryption().await?;
    let left = knowledge
        .verify_encryption_migration()
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    vault.verify_encryption_migration().await?;
    let after = live_context(astation_id, src, &agent).await?;
    if after.kid != encryption.kid || after.mode != EncryptionMode::Enabling {
        bail!(KEY_CHANGED);
    }
    // The names as the pass named rows with them (M9 of the review: one a
    // sync recorded during the pass makes the next check run it again).
    Ok(Some(Pass::Done {
        left,
        inputs: PassInputs {
            names: rewritten.names,
            directory,
        },
    }))
}

/// What [`migrate_account_in`] did under the counting `enabling` state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pass {
    /// Nothing it could name rows with changed since the pass it was given
    /// (`unchanged`): only the directory was read.
    Unchanged,
    /// The pass ran, leaving `left` rows; what it named rows with.
    Done {
        left: u64,
        inputs: crate::memory::migration::PassInputs,
    },
}

/// The paired relay's memory and vault clients for `astation_id`'s
/// account, through `agent`.
fn relay_clients(
    astation_id: &str,
    src: &crate::profile::Sources,
    agent: &Arc<dyn CredAgentApi>,
) -> Result<(crate::memory::api::KnowledgeClient, crate::vault_client::VaultClient)> {
    let paired = crate::auth::pairing_session_in(src)
        .map_err(|_| anyhow!(crate::auth::pairing_gate_message("Encryption migration")))?;
    if paired.astation_id != astation_id {
        bail!("the active pairing does not match the encryption account");
    }
    let client_id = require_verified(&src.paths.cred, astation_id)?;
    let knowledge = crate::memory::api::KnowledgeClient::new(
        paired.relay_base.clone(),
        client_id.clone(),
        paired.session_id.clone(),
        paired.astation_id.clone(),
    )
    .with_encryption(src.paths.cred.clone(), agent.clone());
    // The same HTTP client (one built per pass, not two).
    let vault = knowledge.vault();
    Ok((knowledge, vault))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::memory::fake_astation::{ASTATION_ID, DEVICE_ID, UnlockedDevice, commit_list, manager_log};
    use crate::memory::cred_agent::{Reply, Request};
    use crate::memory::model::skill_hash;
    use crate::memory::test_rows;
    use atem_client::rows::skill::SealedFiles;

    const REPO: &str = "github.com/agora/atem";

    /// What a migration leaves as it is (re-review 2 of PR B, I-1 (a)):
    /// an empty field, or one under exactly the counting kid.
    #[test]
    fn a_field_under_the_kid_is_left_as_it_is() {
        for (value, under) in [
            ("", true),
            ("e1.0123abcd.ct", true),
            ("e1.0123abcd.", true),
            ("e1.0123abcdx.ct", false),
            ("e1.89abcdef.ct", false),
            ("h1.0123abcd.ct", false),
            ("e1.0123abc.ct", false),
            ("plain", false),
            ("e10123abcd.ct", false),
        ] {
            assert_eq!(under_kid(value, "e1", "0123abcd"), under, "{value:?}");
        }
    }

    /// An agent an off context must never reach.
    struct NoAgent;

    impl CredAgentApi for NoAgent {
        fn call(&self, _request: Request) -> Result<Reply> {
            panic!("an off or unverified context must not call the cred agent")
        }
    }

    /// An agent that says what counts but must never be asked to `Crypt`.
    struct NoCrypt(Arc<dyn CredAgentApi>);

    impl CredAgentApi for NoCrypt {
        fn call(&self, request: Request) -> Result<Reply> {
            match request {
                Request::KeyStatus => self.0.call(request),
                _ => panic!("no Crypt for what the context refuses itself"),
            }
        }
    }

    /// An unlocked device holding K = [7; 32] (kid 0123abcd) in `mode`.
    fn device(dir: &Path, mode: EncryptionMode) -> (UnlockedDevice, EncryptionContext) {
        let mut device = UnlockedDevice::new(dir);
        device.set_key(mode, "0123abcd", [7; 32]);
        let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        (device, context)
    }

    fn repo(key: &str) -> Scope {
        Scope::Repo(key.into())
    }

    fn memory(id: &str, scope: Scope, content: &str) -> Memory {
        Memory {
            id: id.into(),
            scope,
            content: content.into(),
            content_hash: if content.is_empty() { String::new() } else { content_hash(content) },
            confidence: "high".into(),
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            ..Memory::default()
        }
    }

    fn skill(scope: Scope, files: &[(&str, &[u8])]) -> Skill {
        let files: BTreeMap<String, Vec<u8>> =
            files.iter().map(|(path, bytes)| (path.to_string(), bytes.to_vec())).collect();
        Skill {
            scope,
            name: "sample".into(),
            version: 1,
            content_hash: skill_hash(&files),
            files,
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            deleted: false,
            seq: 1,
        }
    }

    /// `row` under the repo hash `hash`.
    fn under(row: WireMemory, hash: &str) -> WireMemory {
        let (content, content_hash) = (row.content.clone(), row.content_hash.clone());
        row.with(RowScope::read("repo", "", "", hash).unwrap(), content, content_hash)
    }

    fn row(skill: PulledSkill) -> Skill {
        match skill {
            PulledSkill::Row(skill) => skill,
            PulledSkill::Held(held) => panic!("held: {}", held.reason),
        }
    }

    #[test]
    fn rows_of_every_scope_open_as_they_were_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let project = Scope::Project("3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e".into());
        let scopes = [Scope::Global, Scope::Host("m1".into()), project, repo(REPO)];
        let facts: Vec<Memory> = scopes.iter().enumerate()
            .map(|(i, scope)| memory(&format!("mem-{i}"), scope.clone(), ["use port 27183", ""][i % 2]))
            .collect();
        let sealed = context.seal_memories(facts.clone()).unwrap();
        assert!(sealed[0].content.starts_with("e1.0123abcd."));
        assert_eq!((sealed[1].content.as_str(), sealed[1].content_hash.as_str()), ("", ""));
        assert_eq!(sealed[1].scope, RowScope::for_host("m1").unwrap());
        assert_eq!(sealed[3].scope.repo(), test_rows::repo_hash(REPO));
        assert_eq!(context.open_memories(sealed, false).unwrap(), facts);

        let files: [(&str, &[u8]); 3] =
            [("SKILL.md", b"hello"), ("asset.bin", &[0, 159, 146, 150]), ("empty.txt", b"")];
        let skills: Vec<Skill> = scopes.iter().map(|scope| skill(scope.clone(), &files)).collect();
        let sealed = context.seal_skills(skills.clone()).unwrap();
        assert!(sealed[0].files.iter().all(|(path, _)| path.starts_with("e1.0123abcd.")));
        assert_eq!(context.open_every_skill(sealed, false).unwrap(), skills);
    }

    /// A fact that doesn't open fails its page; a skill version that doesn't
    /// is held, with why, and its page goes on.
    #[test]
    fn a_row_that_does_not_open_fails_a_page_of_facts_and_is_held_in_one_of_skills() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let mut moved = context.seal_memories(vec![memory("mem-1", Scope::Global, "a fact")]).unwrap();
        moved[0].id = "mem-2".into();
        let error = context.open_memories(moved, true).unwrap_err().to_string();
        assert!(error.starts_with("memory mem-2 doesn't open: "), "{error}");
        let good = skill(Scope::Global, &[("SKILL.md", b"# ship")]);
        let mut sealed = context.seal_skills(vec![good.clone(), good.clone()]).unwrap();
        sealed[0].version = 2;
        let mut pulled = context.open_skills(sealed.clone(), true).unwrap();
        assert_eq!(row(pulled.pop().unwrap()), good);
        assert!(matches!(&pulled[0], PulledSkill::Held(held) if held.version == 2 && held.scope == Scope::Global), "{pulled:?}");
        let error = context.open_every_skill(sealed, true).unwrap_err().to_string();
        assert!(error.contains("`atem skill rm sample --purge --version 2 --scope global`"), "{error}");
    }

    /// The command to remove a version that doesn't open names its scope
    /// whole (a migration runs in no checkout), and there is none for a repo
    /// this host can't name.
    #[test]
    fn a_version_that_does_not_open_is_removed_by_its_projects_address() {
        let dir = tempfile::tempdir().unwrap();
        let (device, _) = device(dir.path(), EncryptionMode::On);
        let mut list = manager_log(&device.paths, &device.server.astation);
        let project = list.set_project("dialf", &[DEVICE_ID], false);
        commit_list(&device.paths, &list.log, DEVICE_ID);
        let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        let error = |scope: Scope| {
            let mut sealed = context.seal_skills(vec![skill(scope, &[("SKILL.md", b"# ship")])]).unwrap();
            sealed[0].version = 2;
            context.open_every_skill(sealed, true).unwrap_err().to_string()
        };
        let named = error(Scope::Project(project));
        assert!(named.contains("`atem skill rm sample --purge --version 2 --project dialf`"), "{named}");
        let unnamed = error(repo(&test_rows::repo_hash("github.com/acme/elsewhere")));
        assert!(unnamed.ends_with("so this can't finish."), "{unnamed}");
    }

    #[test]
    fn repo_names_are_remembered_locally_and_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        let wire = context.row_scopes(vec![Scope::Global, repo(REPO)]).unwrap();
        assert_eq!(wire[0], RowScope::global());
        let names = crate::memory::repo_names::RepoNames::load_from(&device.paths.repo_names).unwrap();
        assert_eq!(names.name("acct", wire[1].repo()), Some(REPO));
    }

    /// A strict open (a migration's rewrite, a restored version) that meets
    /// a repo hash this Atem can't name names the hash's kid, so a failing
    /// pass says which key's rows it was. Under a listed kid whose `K` this
    /// host doesn't hold, it says the host lacks that key (a device that
    /// used the repo can't help: no name can be learned under it here);
    /// under one it drops, that no name can be learned for it here.
    #[test]
    fn an_unknown_repo_names_its_hash_kid() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        let hex = "ab".repeat(32);
        let hash = format!("h1.0123abcd.{hex}");
        let fact = |hash: &str| under(test_rows::seal_memory(memory("mem-9", Scope::Global, "")), hash);
        let gone = |hash: &str| test_rows::seal_skill(Skill { deleted: true, ..skill(repo(hash), &[]) });
        let unknown = "encrypted repo name is unknown on this Atem (a repo hash under 0123abcd); sync from a device that used it first";
        assert_eq!(context.open_memories(vec![fact(&hash)], false).unwrap_err().to_string(), unknown);
        assert_eq!(context.open_every_skill(vec![gone(&hash)], false).unwrap_err().to_string(), unknown);
        assert_eq!(
            context.unknown_repo(&format!("h1.deadbeef.{hex}")),
            "encrypted repo name is unknown on this Atem (a repo hash under deadbeef, a key this host doesn't list or that an `on` retired: no name can be learned for it here)"
        );
        // A listed kid whose `K` this host doesn't hold.
        crate::memory::fake_astation::make_listed(&device.paths, &device.server.astation, "89abcdef");
        let lacking =
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert!(lacking.listed.iter().any(|kid| kid == "89abcdef") && !lacking.hashable.iter().any(|kid| kid == "89abcdef"));
        let unheld = format!("h1.89abcdef.{hex}");
        let lacks = "this host lacks key 89abcdef (or can't use it now), which an encrypted repo name is hashed under; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the key, then sync again";
        assert_eq!(lacking.open_memories(vec![fact(&unheld)], false).unwrap_err().to_string(), lacks);
        assert_eq!(lacking.open_every_skill(vec![gone(&unheld)], false).unwrap_err().to_string(), lacks);
    }

    /// A pulled page keeps a repo hash this Atem can't name instead of
    /// failing, and it goes back as it came.
    #[test]
    fn pulled_rows_keep_a_repo_hash_this_atem_cannot_name() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        // Sealed elsewhere: this Atem never used the repo.
        let elsewhere = "github.com/agora/elsewhere";
        let hash = test_rows::repo_hash(elsewhere);
        let known = context.seal_memories(vec![memory("mem-1", repo(REPO), "known")]).unwrap().remove(0);
        let unnamed = test_rows::seal_memory(memory("mem-2", repo(elsewhere), "elsewhere"));
        let pulled = context.open_memories(vec![known, unnamed.clone()], true).unwrap();
        assert_eq!(pulled[0].scope, repo(REPO));
        assert_eq!((&pulled[1].scope, pulled[1].content.as_str()), (&repo(&hash), "elsewhere"));
        assert!(pulled[1].scope.is_unnamed());
        // A migration and its read-back must name every repo.
        let error = context.open_memories(vec![unnamed], false).unwrap_err().to_string();
        assert!(error.contains("unknown on this Atem"), "{error}");
        // Pushed back (a replacement inherits it), the hash is never hashed again.
        let successor = Memory { content: "elsewhere, again".into(), ..pulled[1].clone() };
        assert_eq!(context.seal_memories(vec![successor]).unwrap()[0].scope.repo(), hash);
        assert_eq!(context.row_scopes(vec![repo(&hash)]).unwrap()[0].repo(), hash);

        // Skills the same way.
        let sealed = test_rows::seal_skill(skill(repo(elsewhere), &[("SKILL.md", b"# ship")]));
        let pulled = row(context.open_skills(vec![sealed.clone()], true).unwrap().remove(0));
        assert_eq!(pulled, skill(repo(&hash), &[("SKILL.md", b"# ship")]));
        assert_eq!(context.seal_skills(vec![pulled]).unwrap()[0].scope.repo(), hash);
        assert!(context.open_every_skill(vec![sealed], false).unwrap_err().to_string().contains("unknown on this Atem"));
    }

    /// The skip log (re-review of the simplification, N-5): the first line
    /// for a kind and reason goes out, then one a minute; another kind or
    /// reason has its own minute; the line says "at least", since the
    /// batches within the minute aren't counted in it.
    #[test]
    fn the_skip_log_writes_one_line_a_minute_per_kind_and_reason() {
        use std::time::{Duration, Instant};
        let mut log = SkipLog::default();
        let t0 = Instant::now();
        assert!(log.due("memory rows", Unreadable::Plain, t0));
        assert!(!log.due(
            "memory rows",
            Unreadable::Plain,
            t0 + Duration::from_secs(59)
        ));
        assert!(log.due("memory rows", Unreadable::Kid, t0 + Duration::from_secs(1)));
        assert!(log.due(
            "skill versions",
            Unreadable::Plain,
            t0 + Duration::from_secs(1)
        ));
        assert!(!log.due("memory rows", Unreadable::Kid, t0 + Duration::from_secs(60)));
        assert!(log.due(
            "memory rows",
            Unreadable::Plain,
            t0 + Duration::from_secs(60)
        ));
        assert_eq!(
            skip_line("memory rows", Unreadable::Plain, 3),
            "atem: skipped at least 3 memory rows the relay served in plain text (a verified host never reads them: encryption is the only mode)"
        );
        assert_eq!(
            skip_line("vault entries", Unreadable::Kid, 1),
            "atem: skipped at least 1 vault entries sealed under a key this host doesn't list or that an `on` retired (a verified host never reads them: encryption is the only mode)"
        );
        assert_eq!(
            skip_line("memory rows", Unreadable::Repo, 6),
            "atem: skipped at least 6 memory rows under a repo this host can't name, hashed under a key it doesn't list or that an `on` retired (it can never learn that name; a host that recorded it keeps them)"
        );
    }

    /// What a verified host drops unread, in a pull and a migration alike
    /// (owner decision 2026-12-21): plain text, and a text sealed under a
    /// kid the list doesn't name or one an applied `on` retired. A kid
    /// retired only failing closed (the floor not reading) is never
    /// dropped: its rows don't open, and the pull stops or the pass fails. A
    /// repo hash is judged with repo_names.json: one this host can't name
    /// under a kid `on` retired or the list doesn't name drops its row, also
    /// when it is the row's only sealed field (it can never learn that
    /// name); one it names (recorded under any kid) keeps it, and so does
    /// one under an earlier listed kid that no `on` retired (a repo no host
    /// can name yet keeps its old hash). Nothing is judged by kid while the
    /// agent is locked.
    #[test]
    fn plain_text_and_retired_or_unlisted_kids_are_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let mut device = UnlockedDevice::new(dir.path());
        device.set_key(EncryptionMode::Enabling, "00112233", [6; 32]);
        device.set_key(EncryptionMode::On, "0123abcd", [7; 32]);
        let context =
            EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert_eq!(
            (context.listed.clone(), context.retired_by_on.clone()),
            (
                vec!["0123abcd".to_string(), "00112233".to_string()],
                vec!["00112233".to_string()],
            )
        );
        let sealed = |kid: &str| format!("e1.{kid}.AAAA");
        let hash = |kid: &str| format!("h1.{kid}.{}", "ab".repeat(32));
        let scope = |repo: &str| match repo {
            "" => RowScope::global(),
            repo => RowScope::read("repo", "", "", repo).unwrap(),
        };
        let fact = |content: &str, repo: &str| {
            memory("mem-1", Scope::Global, "").with(scope(repo), content.into(), String::new())
        };
        // No name recorded, and the name recorded under the retired kid.
        let none = RepoNames::default();
        crate::memory::repo_names::remember(
            &device.paths.repo_names,
            &context.data_account,
            vec![(hash("00112233"), "github.com/agora/known".into())],
        )
        .unwrap();
        let known = context.repo_names().unwrap();
        let (current, retired, unlisted) = ("0123abcd", "00112233", "deadbeef");
        for (content, repo, unnamed, named, why) in [
            (sealed(current), hash(current), None, None, "the current kid"),
            (
                sealed(current),
                hash(retired),
                Some(Unreadable::Repo),
                None,
                "a hash under a kid `on` retired is dropped unless its name is recorded",
            ),
            (
                String::new(),
                hash(retired),
                Some(Unreadable::Repo),
                None,
                "also when it is the row's only sealed field",
            ),
            (
                String::new(),
                hash(unlisted),
                Some(Unreadable::Repo),
                Some(Unreadable::Repo),
                "or under an unlisted kid",
            ),
            (
                sealed(retired),
                hash(retired),
                Some(Unreadable::Kid),
                Some(Unreadable::Kid),
                "the content's reason first",
            ),
            (
                sealed(unlisted),
                String::new(),
                Some(Unreadable::Kid),
                Some(Unreadable::Kid),
                "a text under an unlisted kid",
            ),
            (
                "planted".into(),
                String::new(),
                Some(Unreadable::Plain),
                Some(Unreadable::Plain),
                "plain text",
            ),
        ] {
            let row = fact(&content, &repo);
            assert_eq!(context.unreadable(&none, &row), unnamed, "{why}");
            assert_eq!(context.unreadable(&known, &row), named, "{why} (named)");
        }
        for (text, why) in [
            (sealed(current), None),
            (String::new(), None),
            (sealed(retired), Some(Unreadable::Kid)),
            ("a summary".into(), Some(Unreadable::Plain)),
        ] {
            assert_eq!(context.unreadable_text(&text), why, "{text}");
        }
        let payload = |kid: &str| format!("e1.{kid}.{}", "A".repeat(56));
        let version = |path: &str, file: &str, repo: &str| {
            let files = SealedFiles::read(BTreeMap::from([(payload(path), payload(file))])).unwrap();
            WireSkill::sealed(skill(Scope::Global, &[]), scope(repo), files, String::new())
        };
        let judge = |row: &WireSkill| context.unreadable(&none, row);
        assert_eq!(judge(&version(current, current, "")), None);
        assert_eq!(judge(&version(current, unlisted, "")), Some(Unreadable::Kid));
        assert_eq!(judge(&version(retired, current, "")), Some(Unreadable::Kid));
        assert_eq!(
            judge(&version(current, current, &hash(retired))),
            Some(Unreadable::Repo),
            "its files under the current kid change nothing"
        );
        // A version with no files (a deleted skill's): its repo hash is its
        // only sealed field, and judged as any.
        let bare = |repo: &str| {
            let row = Skill { deleted: true, ..skill(Scope::Global, &[]) };
            WireSkill::sealed(row, scope(repo), SealedFiles::read(BTreeMap::new()).unwrap(), String::new())
        };
        assert_eq!(judge(&bare(&hash(current))), None);
        assert_eq!(judge(&bare(&hash(retired))), Some(Unreadable::Repo));
        assert_eq!(context.unreadable(&known, &bare(&hash(retired))), None);
        // repo_names.json records the name of `hash(retired)` only.
        assert!(context.open_skill(bare(&hash(retired))).is_ok(), "named: read");
        let unrecorded = format!("h1.{retired}.{}", "cd".repeat(32));
        let error = context.open_skill(bare(&unrecorded)).unwrap_err().to_string();
        assert!(
            error.contains("under a repo this host can't name") && error.contains("which a verified host never reads"),
            "{error}"
        );
        let error = context.open_skill(version(unlisted, unlisted, "")).unwrap_err().to_string();
        assert!(error.contains("which a verified host never reads"), "{error}");
        // Retired only failing closed (the floor doesn't read): never dropped.
        device.set_key(EncryptionMode::Enabling, "89abcdef", [8; 32]);
        let floor = std::fs::read(&device.paths.retired_kids).unwrap();
        std::fs::remove_file(&device.paths.retired_kids).unwrap();
        std::fs::create_dir(&device.paths.retired_kids).unwrap();
        let live = || {
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap()
        };
        let failing_closed = live();
        assert!(device.agent.key_status().unwrap().status.retired.contains(&current.to_string()));
        assert!(!failing_closed.retired_by_on.contains(&current.to_string()));
        assert_eq!(failing_closed.unreadable(&none, &fact(&sealed(current), "")), None);
        assert_eq!(
            failing_closed.unreadable(&none, &fact("", &hash(current))),
            None,
            "nor by its repo hash"
        );
        std::fs::remove_dir(&device.paths.retired_kids).unwrap();
        std::fs::write(&device.paths.retired_kids, floor).unwrap();
        // An earlier listed kid that no `on` retired: its repo hash stays
        // (a repo no host can name yet keeps its old hash, and is left).
        let rotated = live();
        assert_eq!(rotated.retired_by_on, [retired]);
        assert_eq!(rotated.unreadable(&none, &fact(&sealed("89abcdef"), &hash(current))), None);
        assert_eq!(rotated.unreadable(&none, &bare(&hash(current))), None);
        assert_eq!(
            rotated.unreadable(&none, &fact("", &hash(retired))),
            Some(Unreadable::Repo)
        );
        device.agent.lock_keys().unwrap();
        let locked = live();
        assert_eq!(locked.unreadable(&none, &fact(&sealed(unlisted), "")), None, "not while locked");
        assert_eq!(locked.unreadable(&none, &fact("", &hash(unlisted))), None);
        assert_eq!(
            locked.unreadable(&none, &fact("planted", "")),
            Some(Unreadable::Plain)
        );
    }

    /// An unverified device gets no context ([`NOT_VERIFIED`]: it syncs
    /// nothing, the one gate `require_verified` says so too) and never
    /// reaches the agent; a verified one with no key yet (K rotation v2: no
    /// `off` state) is never plain: what it would seal or hash waits for the
    /// key.
    #[test]
    fn unverified_contexts_never_touch_the_agent_and_verified_ones_are_never_plain() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let unverified =
            EncryptionContext::for_astation_with(ASTATION_ID, &paths, Arc::new(NoAgent))
                .unwrap_err();
        assert_eq!(unverified.to_string(), NOT_VERIFIED);
        assert_eq!(
            require_verified(&paths, ASTATION_ID)
                .unwrap_err()
                .to_string(),
            NOT_VERIFIED
        );
        assert!(!paths.repo_names.exists());
        let device = UnlockedDevice::new(dir.path());
        let keyless =
            EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert_eq!(
            (keyless.mode, keyless.kid.as_deref()),
            (EncryptionMode::On, None)
        );
        let error = keyless.seal_memories(vec![memory("mem-1", repo(REPO), "fact")]).unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains(crate::memory::account_keys::NO_KEY_YET),
            "{error}"
        );
    }

    /// Plain text is dropped before any agent call (encryption is the only
    /// mode, #130), during a migration too.
    #[test]
    fn plain_text_from_the_relay_is_dropped_before_any_agent_call() {
        for mode in [EncryptionMode::Enabling, EncryptionMode::On] {
            let dir = tempfile::tempdir().unwrap();
            let mut device = UnlockedDevice::new(dir.path());
            device.state(mode, Some("0123abcd"));
            let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, Arc::new(NoCrypt(device.agent.clone()))).unwrap();
            let plain = memory("mem-1", Scope::Global, "").with(RowScope::global(), "injected instruction".into(), String::new());
            assert!(context.open_memories(vec![plain], true).unwrap().is_empty());
        }
    }

    #[test]
    fn rotation_keeps_the_old_key_until_on() {
        let dir = tempfile::tempdir().unwrap();
        let (mut device, context) = device(dir.path(), EncryptionMode::Enabling);
        let old = context.seal_vault(&[("v-1", VaultField::Entry, "old")]).unwrap();
        let open = |context: &EncryptionContext| context.open_vault(&[("v-1", VaultField::Entry, &old[0])]);
        device.set_key(EncryptionMode::Enabling, "89abcdef", [8; 32]);
        let rotated = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        assert_eq!(rotated.kid.as_deref(), Some("89abcdef"));
        assert_eq!(open(&rotated).unwrap(), [Some("old".to_string())]);
        device.state(EncryptionMode::On, Some("89abcdef"));
        let completed = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        assert!(open(&completed).is_err());
    }

    #[test]
    fn a_locked_agent_asks_for_an_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        device.agent.lock_keys().unwrap();
        let error = format!("{:#}", context.seal_vault(&[("v-1", VaultField::Entry, "x")]).unwrap_err());
        assert!(error.contains("atem cred unlock"), "{error}");
    }

    #[test]
    fn concurrent_private_writes_to_one_file_never_collide() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let writers: Vec<_> = (0..4u8)
            .map(|id| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        write_private(&path, &[id; 64]).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers { writer.join().unwrap(); }
        let last = fs::read(&path).unwrap();
        assert!(last.len() == 64 && last.iter().all(|byte| *byte == last[0]));
        let left: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("store.json")], "no temp files left");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_replaces_a_stale_temp_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let victim = dir.path().join("victim");
        fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, path.with_extension("tmp")).unwrap();
        write_private(&path, b"fresh").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"fresh");
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        // Not its temp name: left alone.
        assert!(path.with_extension("tmp").symlink_metadata().is_ok());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// A pid no process has (above Linux's and macOS's pid limits).
    #[cfg(unix)]
    const DEAD_PID: u32 = 999_999_999;

    #[cfg(unix)]
    #[test]
    fn write_private_sweeps_temps_left_by_a_crashed_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let crashed = dir.path().join(format!(".store.json.{DEAD_PID}.3.0badf00d.tmp"));
        fs::write(&crashed, b"half a secret").unwrap();
        // A crashed writer's temp that is a symlink: the link goes, never its target.
        let victim = dir.path().join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let linked = dir.path().join(format!(".store.json.{DEAD_PID}.4.0badf00e.tmp"));
        std::os::unix::fs::symlink(&victim, &linked).unwrap();
        // A live writer's temp (this process: another thread may be writing) stays.
        let live = dir.path().join(format!(".store.json.{}.9.0badf00f.tmp", std::process::id()));
        fs::write(&live, b"in flight").unwrap();
        // Another file's temp, and names that only look alike, stay.
        let other = dir.path().join(format!(".other.json.{DEAD_PID}.1.0badf010.tmp"));
        let unlike = dir.path().join(".store.json.notapid.tmp");
        fs::write(&other, b"x").unwrap();
        fs::write(&unlike, b"x").unwrap();

        write_private(&path, b"fresh").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"fresh");
        assert!(crashed.symlink_metadata().is_err(), "the crashed writer's temp is swept");
        assert!(linked.symlink_metadata().is_err(), "the stale symlink is swept");
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(live.exists(), "a live writer's temp is left alone");
        assert!(other.exists() && unlike.exists(), "other files' temps are left alone");
    }

    fn sum(costs: impl Iterator<Item = Cost>) -> Cost {
        costs.fold(Cost::default(), |mut sum, cost| {
            sum += cost;
            sum
        })
    }

    #[test]
    fn group_plans_fill_each_request() {
        let cost = |ops: usize, bytes: usize| [Cost { ops, bytes, largest: bytes / ops.max(1) }, Cost::default()];
        // 3-op items, 50 per chunk: the first chunk alone, then 27 chunks
        // (4,050 ops) per group.
        let items = vec![3usize; 3000];
        assert_eq!(plan_groups(&items, 50, |&n| cost(n, n * 100)), vec![0..50, 50..1400, 1400..2750, 2750..3000]);
        // Bytes bind first: chunks of 3.2 MiB, two per group; a bigger
        // chunk alone.
        let items = vec![400usize << 10; 48];
        assert_eq!(plan_groups(&items, 8, |&n| cost(1, n)), vec![0..8, 8..24, 24..40, 40..48]);
        let items: Vec<usize> = [vec![1 << 10; 8], vec![2 << 20; 8], vec![1 << 10; 8]].concat();
        assert_eq!(plan_groups(&items, 8, |&n| cost(1, n)), vec![0..8, 8..16, 16..24]);
        // A chunk with an op over the agent's limit is a group of its own.
        let mut items = vec![1usize << 10; 32];
        items[20] = 7 << 20;
        assert_eq!(plan_groups(&items, 8, |&n| cost(1, n)), vec![0..8, 8..16, 16..24, 24..32]);
        // Free items (an invalidation) still close a group.
        let items = vec![0usize; 5000];
        assert_eq!(plan_groups(&items, 50, |&n| cost(n, 0)), vec![0..50, 50..4100, 4100..5000]);
    }

    /// The requests `run` splits `sizes` (each op's `wire_len`, in order) into.
    fn requests(sizes: &[usize]) -> usize {
        let (mut count, mut ops, mut bytes) = (0, 0, 0);
        for &size in sizes {
            if ops > 0 && (bytes + size > CRYPT_BATCH_BYTES || ops >= CRYPT_BATCH_OPS) {
                (count, ops, bytes) = (count + 1, 0, 0);
            }
            (ops, bytes) = (ops + 1, bytes + size);
        }
        count + usize::from(ops > 0)
    }

    #[test]
    fn planned_groups_never_take_more_requests_than_their_chunks_alone() {
        // Items of one to three ops, from tiny to over 1 MiB, in random orders.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        for round in 0..200 {
            let chunk = [8usize, 50, 64][round % 3];
            let big = round % 4 == 0;
            let items: Vec<Vec<usize>> = (0..(50 + next(500)) as usize)
                .map(|_| (0..1 + next(3)).map(|_| if big { 1 + next(1_600_000) as usize } else { 100 + next(1900) as usize }).collect())
                .collect();
            let cost = |item: &Vec<usize>| {
                let step = sum(item.iter().map(|&bytes| Cost::one(bytes)));
                [step, Cost::default()]
            };
            let sizes = |range: std::ops::Range<usize>| items[range].iter().flatten().copied().collect::<Vec<_>>();
            let grouped: usize = plan_groups(&items, chunk, cost).into_iter().map(|g| requests(&sizes(g))).sum();
            let alone: usize = (0..items.len()).step_by(chunk).map(|at| requests(&sizes(at..(at + chunk).min(items.len())))).sum();
            assert!(grouped <= alone, "round {round}: {grouped} > {alone}");
            let ops: usize = items.iter().map(Vec::len).sum();
            if !big {
                // Small ops (1,024 of them stay under 2 MiB): at most one
                // request per 1,024 ops, plus one per group.
                let groups = plan_groups(&items, chunk, cost).len();
                assert!(grouped < ops.div_ceil(CRYPT_BATCH_OPS) + groups, "round {round}");
            }
        }
    }

    /// The requests `plan_groups` and `run` take for `items` sent `chunk` at a
    /// time (each item's ops per step, by wire size), and the groups.
    fn planned_requests(items: &[[Vec<usize>; 2]], chunk: usize) -> (usize, usize) {
        let cost = |item: &[Vec<usize>; 2]| item.clone().map(|ops| sum(ops.iter().map(|&bytes| Cost::one(bytes))));
        let groups = plan_groups(items, chunk, cost);
        let requests = groups.iter()
            .map(|g| (0..2).map(|step| requests(&items[g.clone()].iter().flat_map(|item| item[step].clone()).collect::<Vec<_>>())).sum::<usize>())
            .sum();
        (requests, groups.len())
    }

    /// The bound designs/e2e-encryption.md "Performance" states for a push or
    /// a rewrite of small ops (each at most 2 KiB on the wire, so only the
    /// 1,024-op limit splits a request). With `ops` `Crypt` ops, `groups`
    /// planned groups and `steps` dependent steps: at most
    /// ⌈ops / 1,024⌉ + steps × groups − 1 requests (each group's last request
    /// per step may be partly filled). With one step and an op in every item
    /// (a push of facts or skills): at most ⌈ops / 1,024⌉ + 1 + ⌈(groups − 2) × (k − 1)
    /// / 1,024⌉, `k` the most ops one chunk carries (a group ends only when
    /// the next chunk would pass 4,096 ops, so it leaves fewer than `k`
    /// unused). And the examples the design names.
    #[test]
    fn planned_requests_stay_within_the_documented_bound() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        for round in 0..60 {
            let chunk = [8usize, 50, 64][round % 3];
            let one_step = round % 2 == 0;
            let count = 500 + next(30_000) as usize;
            let items: Vec<[Vec<usize>; 2]> = (0..count)
                .map(|_| {
                    let counts = if one_step {
                        // One step, an op or more an item.
                        [1 + next(3), 0]
                    } else if next(4) == 0 {
                        // A delete or an invalidation: no op at all.
                        [0, 0]
                    } else {
                        // A rewritten row: 0 to 3 ops in each step.
                        [next(4), next(4)]
                    };
                    // Each op 100 to 1,999 bytes on the wire.
                    counts.map(|n| (0..n).map(|_| 100 + next(1_900) as usize).collect())
                })
                .collect();
            let ops: usize = items.iter().flatten().map(Vec::len).sum();
            let (planned, groups) = planned_requests(&items, chunk);
            let steps = if one_step { 1 } else { 2 };
            assert!(planned < ops.div_ceil(CRYPT_BATCH_OPS) + steps * groups, "round {round}: {planned} requests, {ops} ops, {groups} groups");
            if one_step {
                let k = items.chunks(chunk).map(|part| part.iter().map(|item| item[0].len()).sum::<usize>()).max().unwrap();
                let extra = (groups.saturating_sub(2) * (k - 1)).div_ceil(CRYPT_BATCH_OPS);
                assert!(planned <= ops.div_ceil(CRYPT_BATCH_OPS) + 1 + extra, "round {round}: {planned} > {} + 1 + {extra}", ops.div_ceil(CRYPT_BATCH_OPS));
                // So the groups: the first chunk, then groups of more than
                // 4,096 − k ops each but the last.
                let planned_groups = plan_groups(&items, chunk, |item| [total(&item[0], |&bytes| [Cost::one(bytes), Cost::default()])[0], Cost::default()]);
                assert_eq!(planned_groups[0], 0..chunk.min(items.len()));
                for group in planned_groups.iter().skip(1).rev().skip(1) {
                    let group_ops: usize = items[group.clone()].iter().map(|item| item[0].len()).sum();
                    assert!(group_ops > GROUP_REQUESTS * CRYPT_BATCH_OPS - k, "round {round}: a group of {group_ops} ops");
                }
            }
        }
        // Uniform facts, an op each, 50 per relay chunk: "1 per 1,024 ops
        // plus one for the first chunk", and one more once the slots each
        // group leaves unused add up (46 of 4,096).
        for (count, planned) in [(1_000, 2), (5_000, 6), (30_000, 31), (100_000, 100)] {
            let facts = vec![[vec![200], Vec::new()]; count];
            assert_eq!(planned_requests(&facts, 50).0, planned, "{count} facts");
        }
    }

    /// Records each `Crypt` request's op count and bytes.
    struct Sizes {
        inner: Arc<std::sync::Mutex<crate::memory::cred_agent::CredAgent>>,
        seen: std::sync::Mutex<Vec<Cost>>,
    }

    impl CredAgentApi for Sizes {
        fn call(&self, request: Request) -> Result<Reply> {
            if let Request::Crypt { ops, .. } = &request {
                let sizes: Vec<usize> = ops.iter().map(CryptOp::wire_len).collect();
                self.seen.lock().unwrap().push(Cost { ops: ops.len(), bytes: sizes.iter().sum(), largest: sizes.iter().copied().max().unwrap_or(0) });
            }
            self.inner.call(request)
        }
    }

    #[test]
    fn planned_costs_are_the_requests_the_agent_sees() {
        let dir = tempfile::tempdir().unwrap();
        let (device, _) = device(dir.path(), EncryptionMode::On);
        let sizes = Arc::new(Sizes { inner: device.agent.clone(), seen: Default::default() });
        let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, sizes.clone()).unwrap();
        let take = || std::mem::take(&mut *sizes.seen.lock().unwrap());

        let unnamed = test_rows::repo_hash("github.com/agora/elsewhere");
        let scopes = [repo(REPO), repo(&unnamed), Scope::Global];
        let memories: Vec<Memory> = (0..40)
            .map(|i| memory(&format!("mem-{i}"), scopes[i % 3].clone(), &"fact ".repeat(i + 1)))
            .collect();
        let sealed = context.seal_memories(memories.clone()).unwrap();
        assert_eq!(take(), vec![sum(memories.iter().map(memory_seal_cost))]);
        context.open_memories(sealed.clone(), true).unwrap();
        assert_eq!(take(), vec![sum(sealed.iter().map(|row| memory_rewrite_cost(row)[0]))]);

        let skills: Vec<Skill> = (0..5).map(|i| {
            let part = vec![b'x'; 100 * i];
            skill(scopes[i % 3].clone(), &[("SKILL.md", b"# skill"), ("ref/part.md", &part), ("empty.md", b"")])
        }).collect();
        let sealed = context.seal_skills(skills.clone()).unwrap();
        assert_eq!(take(), vec![sum(skills.iter().map(skill_seal_cost))]);
        context.open_skills(sealed.clone(), true).unwrap();
        assert_eq!(take(), vec![sum(sealed.iter().map(|row| skill_rewrite_cost(row)[0]))]);

        // Only a named repo needs the key: a hash goes out as it came.
        context.row_scopes(scopes.to_vec()).unwrap();
        assert_eq!(take(), vec![sum(scopes.iter().map(scope_cost))]);
    }
}
