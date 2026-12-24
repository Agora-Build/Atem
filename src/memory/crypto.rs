//! End-to-end encryption for relay-backed memory, skills, and vaults.
//! Local knowledge.db remains plaintext; transforms happen only at HTTP edges.
//! `K` lives only in the cred agent: `EncryptionContext` reads
//! the mode and kid from what counts on the host (K rotation v2: the
//! agent's `KeyStatus` at its committed device list) and asks the agent to
//! seal, open and hash. Also: private atomic file writes for every key file.

use anyhow::{anyhow, bail, Context, Result};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::memory::account_keys::{CryptOp, CryptOut};
use atem_client::account_key::KeyMode;
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::model::{content_hash, is_unresolved_project, skill_hash, HeldSkill, Memory, PulledSkill, Scope, Skill};
use crate::memory::project_names::ProjectNames;
use crate::paths::CredPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    /// The tests' plain baseline only (`EncryptionContext::plain_for_test`):
    /// plain, never the cred agent. Not in a production build: a verified
    /// host always seals, and an unverified device gets no context
    /// (`NOT_VERIFIED`).
    #[cfg(test)]
    Off,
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
/// split. One skill (at most `MAX_SKILL_BYTES`, 1 MiB) always fits. The
/// agent's frames are bounded by the same numbers (agent_frame.rs).
pub(crate) const CRYPT_BATCH_BYTES: usize = 2 << 20;
pub(crate) const CRYPT_BATCH_OPS: usize = 1024;
/// Most bytes one op may carry (`wire_len`, request and reply): well below
/// the agent's 8 MiB line limit, so a field never makes the agent hang up.
pub(crate) const CRYPT_OP_MAX_BYTES: usize = 6 << 20;

const UNKNOWN_PROJECT: &str = "encrypted project name is unknown on this Atem";
const UNKNOWN_PROJECT_ADVICE: &str = "sync from a device that used it first";
const MALFORMED_PROJECT: &str = "relay sent a malformed project hash; refusing it";

/// What `EncryptionContext::learn_project_names` found for pulled project
/// hashes this Atem couldn't name.
#[derive(Debug, Default, PartialEq)]
pub struct ProjectNaming {
    /// `(hash, name)` for the hashes it can name now.
    pub named: Vec<(String, String)>,
    /// Unnamed hashes it can never name: another kid's (a rotation), or any
    /// while not encrypting. A migration delivers what is still live under
    /// them again, with a fresh seq, under the current key or in plain.
    pub stale: Vec<String>,
    /// Of `stale`, those under a kid this host drops (unlisted, or retired
    /// by an applied `on`: `EncryptionContext::drops_kid`): no migration of
    /// this host's moves their rows, and a pull drops them
    /// (`drops_project`), so the memories a store keeps under them go too
    /// (`Store::resolve_projects`); a host that names the project migrates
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

    fn seal(record: &str, field: usize, plain: usize) -> Self {
        if plain == 0 { return Self::default(); }
        Self::one(CryptOp::seal_wire_len(record.len(), field, plain))
    }

    fn open(record: &str, field: usize, value: usize) -> Self {
        if value == 0 { return Self::default(); }
        Self::one(CryptOp::open_wire_len(record.len(), field, value))
    }

    fn hash(value: usize) -> Self {
        Self::one(CryptOp::keyed_hash_wire_len(value))
    }
}

impl std::ops::Add for Cost {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self { ops: self.ops + other.ops, bytes: self.bytes + other.bytes, largest: self.largest.max(other.largest) }
    }
}

impl std::ops::AddAssign for Cost {
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}

/// An item's cost in each dependent `Crypt` step of its batch, in order:
/// opening, then sealing (paths and hashes), then a skill's files (sealed
/// under their sealed paths, so after the paths).
pub(crate) type Steps = [Cost; 3];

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

/// What `encrypt_memories` asks the agent for `memory`.
pub(crate) fn memory_seal_cost(memory: &Memory) -> Cost {
    let mut cost = project_hash_cost(&memory.project);
    if !memory.content.is_empty() {
        cost += Cost::hash(memory.content.len()) + Cost::seal(&memory.id, "content".len(), memory.content.len());
    }
    cost
}

/// What `decrypt_memories` asks the agent for `memory`.
pub(crate) fn memory_open_cost(memory: &Memory) -> Cost {
    if !memory.content.starts_with("e1.") { return Cost::default(); }
    Cost::open(&memory.id, "content".len(), memory.content.len())
}

/// A skill's content hash: hex SHA-256 (`skill_hash`).
const SKILL_HASH_LEN: usize = 64;

/// What `encrypt_skills` asks the agent for `skill`, in its two requests:
/// paths and hashes, then the files.
pub(crate) fn skill_seal_cost(skill: &Skill) -> [Cost; 2] {
    let record = skill_record(skill);
    let mut first = Cost::hash(SKILL_HASH_LEN) + project_hash_cost(&skill.project);
    let mut files = Cost::default();
    for (path, bytes) in &skill.files {
        first += Cost::seal(&record, "path".len(), path.len());
        files += Cost::seal(&record, "file:".len() + crate::memory::account_keys::sealed_len(path.len()), bytes.len());
    }
    [first, files]
}

/// What `decrypt_skills` asks the agent for `skill`.
pub(crate) fn skill_open_cost(skill: &Skill) -> Cost {
    if !skill.files.keys().any(|path| path.starts_with("e1.")) { return Cost::default(); }
    let record = skill_record(skill);
    skill.files.iter()
        .map(|(path, bytes)| Cost::open(&record, "path".len(), path.len()) + Cost::open(&record, "file:".len() + path.len(), bytes.len()))
        .fold(Cost::default(), |sum, cost| sum + cost)
}

/// What `wire_projects` asks the agent for `project`.
pub(crate) fn project_hash_cost(project: &str) -> Cost {
    if hashed_project(project) { Cost::hash(project.len()) } else { Cost::default() }
}

/// Whether `project` goes to the relay as its keyed hash while encrypting:
/// not empty, and not a hash this Atem can't name (`is_unresolved_project`),
/// which goes out as it came.
fn hashed_project(project: &str) -> bool {
    !project.is_empty() && !is_unresolved_project(project)
}

/// One Astation's encryption mode, and a handle on the cred agent, which
/// holds `K` and does every seal, open and keyed hash: this process never
/// sees `K`. Mode and kid come from what counts on the host (K rotation v2,
/// the agent's `KeyStatus`: the counting state of the current kid, `kids[0]`
/// of the newest `k_backup` at the committed head); with no state counting
/// (no key yet, a key this host lacks, no state signed for it) the mode is
/// `on` with no kid: nothing goes out or is read in plain text, and every
/// seal is refused by the agent (`NO_KEY_YET`, `MISSING_KEY`,
/// `WAITING_FOR_STATE`), so sealed writes queue. An unverified device gets
/// no context ([`NOT_VERIFIED`]: it syncs nothing); `off` is the tests'
/// plain baseline only (`plain_for_test`). Methods that reach the agent
/// block on its socket: from async code run them inside `blocking`.
#[derive(Clone)]
pub struct EncryptionContext {
    pub mode: EncryptionMode,
    pub data_account: String,
    pub kid: Option<String>,
    /// The agent was locked when this context read what counts.
    locked: bool,
    astation_id: String,
    /// `None` while encryption is off.
    agent: Option<Arc<dyn CredAgentApi>>,
    names_path: PathBuf,
    /// This device is verified with the Astation (what counts comes from
    /// the cred agent's key book); only the tests' plain baseline isn't.
    verified: bool,
    /// The kids the newest `k_backup` lists, and those an applied `on`
    /// retired (`KeyReport::retired_by_on`: never what the agent retires
    /// failing closed), as the agent gave them: what a verified host drops
    /// unread (`drops_kid`).
    listed: Vec<String>,
    retired_by_on: Vec<String>,
    /// The kids whose `K` the agent holds and hasn't retired (failing
    /// closed included): what it hashes a named kid under
    /// (`CryptOp::keyed_hash_under`), to name a project hash under an older
    /// kid (`learn_names`).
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

fn next_text(results: &mut impl Iterator<Item = CryptOut>) -> Result<String> {
    results.next().ok_or_else(|| anyhow!("the cred agent answered too few operations"))?.into_text()
}

fn next_plain(results: &mut impl Iterator<Item = CryptOut>) -> Result<Vec<u8>> {
    Ok(results.next().ok_or_else(|| anyhow!("the cred agent answered too few operations"))?.into_plain()?.to_vec())
}

#[cfg(test)]
fn one<T>(items: Vec<T>) -> Result<T> {
    items.into_iter().next().ok_or_else(|| anyhow!("encryption returned nothing"))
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
    /// A memory row's or skill version's project hash this host can't name
    /// under such a kid (`EncryptionContext::drops_project`): a name is
    /// learned only by hashing under a kid it holds and hasn't retired, so
    /// it never will. A host that recorded the name keeps the row.
    Project,
}

impl Unreadable {
    fn why(self) -> &'static str {
        match self {
            Unreadable::Plain => "the relay served in plain text",
            Unreadable::Kid => "sealed under a key this host doesn't list or that an `on` retired",
            Unreadable::Project => {
                "under a project this host can't name, hashed under a key it doesn't list or that an `on` retired"
            }
        }
    }

    /// Why that keeps them out, for the log line.
    fn because(self) -> &'static str {
        match self {
            Unreadable::Plain | Unreadable::Kid => {
                "a verified host never reads them: encryption is the only mode"
            }
            Unreadable::Project => {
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
pub const NOT_VERIFIED: &str = "This device isn't verified. Run `atem pair verify` first.";

/// The one gate for relay data: `Err(NOT_VERIFIED)` unless this profile
/// (`paths`) is verified with `astation_id`. Every encryption context is
/// built through it, and the CLI asks it before a sync or a vault command.
pub fn require_verified(paths: &CredPaths, astation_id: &str) -> Result<()> {
    let trust = crate::memory::trust::TrustStore::load_from(&paths.trust)?;
    if trust.verified(astation_id).is_none() {
        bail!(NOT_VERIFIED);
    }
    Ok(())
}

/// A protected field the relay sent in plain text: not empty and without
/// its sealed prefix (`e1.`, `h1.`).
fn plain_field(value: &str, prefix: &str) -> bool {
    !value.is_empty() && !value.starts_with(prefix)
}

/// A memory row with a protected field in plain text (its content or
/// project).
pub fn plain_memory(memory: &Memory) -> bool {
    plain_field(&memory.content, "e1.") || plain_field(&memory.project, "h1.")
}

/// A skill row with a protected field in plain text (its project or a file
/// path).
pub fn plain_skill(skill: &Skill) -> bool {
    plain_field(&skill.project, "h1.") || skill.files.keys().any(|path| plain_field(path, "e1."))
}

/// A protected field already under `kid` (empty, or `<prefix>.<kid>.`):
/// what the read-back checks (`migration::verify_field`), so a migration
/// leaves it as it is (re-review 2 of PR B, I-1 (a)). The relay can't forge
/// a seal under a kid it holds no key for; the read-back still opens it.
pub(crate) fn under_kid(value: &str, prefix: &str, kid: &str) -> bool {
    value.is_empty()
        || value
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('.'))
            .and_then(|rest| rest.strip_prefix(kid))
            .is_some_and(|rest| rest.starts_with('.'))
}

/// A memory row whose protected fields are all under `kid`.
pub fn memory_under_kid(memory: &Memory, kid: &str) -> bool {
    under_kid(&memory.content, "e1", kid)
        && under_kid(&memory.project, "h1", kid)
        && under_kid(&memory.content_hash, "h1", kid)
}

/// A skill version whose protected fields are all under `kid`: its project
/// and hash, every file's path and content.
pub fn skill_under_kid(skill: &Skill, kid: &str) -> bool {
    under_kid(&skill.project, "h1", kid)
        && under_kid(&skill.content_hash, "h1", kid)
        && skill.files.iter().all(|(path, content)| {
            under_kid(path, "e1", kid)
                && std::str::from_utf8(content).is_ok_and(|text| under_kid(text, "e1", kid))
        })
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
            agent: Some(agent),
            names_path: paths.project_names.clone(),
            verified: true,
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

    /// The tests' plain baseline: `off`, never the agent. No build makes
    /// one; an unverified device gets [`NOT_VERIFIED`].
    #[cfg(test)]
    pub(crate) fn plain_for_test(astation_id: &str, paths: &CredPaths) -> Self {
        Self {
            mode: EncryptionMode::Off,
            data_account: astation_id.into(),
            kid: None,
            locked: false,
            astation_id: astation_id.into(),
            agent: None,
            names_path: paths.project_names.clone(),
            verified: false,
            listed: Vec::new(),
            retired_by_on: Vec::new(),
            hashable: Vec::new(),
        }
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

    /// Why this context drops `memory` unread by what it would open, if it
    /// does: a verified host never reads, applies or seals a row the relay
    /// served with a protected field in plain text (encryption is the only
    /// mode, #130; C1 of review 1 of PR B), or whose content is sealed under
    /// a kid it drops (`drops_kid`). It is dropped: not applied, never
    /// migrated, and the pull's cursor passes it. Only what is opened counts
    /// for the kid here. The project hash is a lookup in project_names.json,
    /// which keeps every kid's hashes: judged with those names
    /// ([`EncryptionContext::unreadable_memory_named`], what pulls, a
    /// migration pass and its read-back use). The content hash is computed
    /// again from the opened content, so its kid doesn't count.
    pub fn unreadable_memory(&self, memory: &Memory) -> Option<Unreadable> {
        if !self.should_encrypt() {
            return None;
        }
        if plain_memory(memory) {
            return Some(Unreadable::Plain);
        }
        self.drops_kid(&memory.content, "e1")
            .then_some(Unreadable::Kid)
    }

    /// [`EncryptionContext::unreadable_memory`] for a skill version (what is
    /// opened: every file's path and content).
    pub fn unreadable_skill(&self, skill: &Skill) -> Option<Unreadable> {
        if !self.should_encrypt() {
            return None;
        }
        if plain_skill(skill) {
            return Some(Unreadable::Plain);
        }
        let kid = skill.files.iter().any(|(path, content)| {
            self.drops_kid(path, "e1")
                || std::str::from_utf8(content)
                    .is_ok_and(|text| self.drops_kid(text, "e1"))
        });
        kid.then_some(Unreadable::Kid)
    }

    /// Whether a row whose project is `project` is dropped unread by its
    /// project hash: one `names` (project_names.json) can't name, under a
    /// kid this host drops (`drops_kid`: unlisted, or retired by an applied
    /// `on`). Naming is a lookup, and project_names.json keeps every kid's
    /// hashes (never pruned at an `on`), so a host that recorded the name
    /// names it still and keeps the row: a pull applies it, a migration
    /// moves it under the new kid. One that didn't can never learn it, since
    /// names are learned only by hashing under a kid it holds and hasn't
    /// retired (`learn_names`), so it is never left or counted in
    /// `remaining` either; also when the hash is the row's only sealed field
    /// (a fact with empty content, a skill version with no files). A
    /// malformed `h1.<x>.<y>` whose `<x>` isn't listed is dropped the same
    /// way. Not while not encrypting, nor while the agent is locked.
    pub fn drops_project(&self, names: &ProjectNames, project: &str) -> bool {
        self.should_encrypt()
            && !self.names_project(names, project)
            && self.drops_kid(project, "h1")
    }

    /// What pulls, a migration pass and its read-back drop of `memory`:
    /// [`EncryptionContext::unreadable_memory`], else its project hash
    /// judged with `names` ([`EncryptionContext::drops_project`]).
    pub fn unreadable_memory_named(&self, names: &ProjectNames, memory: &Memory) -> Option<Unreadable> {
        self.unreadable_memory(memory).or_else(|| {
            self.drops_project(names, &memory.project)
                .then_some(Unreadable::Project)
        })
    }

    /// [`EncryptionContext::unreadable_memory_named`] for a skill version.
    pub fn unreadable_skill_named(&self, names: &ProjectNames, skill: &Skill) -> Option<Unreadable> {
        self.unreadable_skill(skill).or_else(|| {
            self.drops_project(names, &skill.project)
                .then_some(Unreadable::Project)
        })
    }

    /// [`EncryptionContext::unreadable_memory`] for one vault field (its
    /// summary, or one entry version's content).
    pub fn unreadable_vault_field(&self, value: &str) -> Option<Unreadable> {
        if !self.should_encrypt() {
            return None;
        }
        if plain_field(value, "e1.") {
            return Some(Unreadable::Plain);
        }
        self.drops_kid(value, "e1")
            .then_some(Unreadable::Kid)
    }

    /// Whether a migration (or its read-back) leaves `memory` out unread
    /// (`unreadable_memory_named`, with `names`).
    pub fn skips_memory(&self, names: &ProjectNames, memory: &Memory) -> bool {
        self.unreadable_memory_named(names, memory).is_some()
    }

    /// [`EncryptionContext::skips_memory`] for a skill version.
    pub fn skips_skill(&self, names: &ProjectNames, skill: &Skill) -> bool {
        self.unreadable_skill_named(names, skill).is_some()
    }

    /// [`EncryptionContext::skips_memory`] for one vault field.
    pub fn skips_vault_field(&self, value: &str) -> bool {
        self.unreadable_vault_field(value)
            .is_some()
    }

    /// Runs `work` on a blocking thread when it may reach the cred agent
    /// (socket I/O and autostart must not stall the runtime); inline
    /// when encryption is off.
    pub async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.agent.is_none() {
            return work(self);
        }
        let context = self.clone();
        crate::memory::cred_agent::blocking(move || work(&context)).await
    }

    /// `ops` in as few `Crypt` requests as the budget allows, results in order.
    fn run(&self, ops: Vec<CryptOp>) -> Result<Vec<CryptOut>> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let agent = self.agent.as_deref().ok_or_else(|| anyhow!(crate::memory::account_keys::ENCRYPTION_OFF))?;
        if let Some(op) = ops.iter().find(|op| op.wire_len() > CRYPT_OP_MAX_BYTES) {
            bail!("a field is too large to encrypt ({} bytes)", op.field_len());
        }
        let mut results = Vec::with_capacity(ops.len());
        let mut batch = Vec::new();
        let mut bytes = 0;
        for op in ops {
            let size = op.wire_len();
            if !batch.is_empty() && (bytes + size > CRYPT_BATCH_BYTES || batch.len() >= CRYPT_BATCH_OPS) {
                results.extend(agent.crypt(&self.astation_id, std::mem::take(&mut batch))?);
                bytes = 0;
            }
            bytes += size;
            batch.push(op);
        }
        results.extend(agent.crypt(&self.astation_id, batch)?);
        Ok(results)
    }

    /// Whether what this context read still lets fields sealed under
    /// `mode` and `kid` go out: fails as a locked agent's `Crypt` does while
    /// the cred agent is locked; `false` when the current kid or its state
    /// moved since (K rotation v2: they are sealed again, never sent under
    /// an older kid). Nothing to confirm without an agent (encryption off).
    pub fn confirm_sealed_under(&self, mode: EncryptionMode, kid: Option<&str>) -> Result<bool> {
        if self.agent.is_none() {
            return Ok(true);
        }
        if self.locked {
            bail!(crate::memory::cred_agent::LOCKED);
        }
        Ok(self.mode == mode && self.kid.as_deref() == kid && kid.is_some())
    }

    /// A live check against the cred agent (one `KeyStatus`) for a pass
    /// that holds this context throughout (a migration): it is still
    /// unlocked, and the current kid is still this context's, else the
    /// pass stops (K rotation v2: a migration under a replaced kid reports
    /// nothing). Nothing to confirm without an agent (encryption off).
    pub fn confirm_current(&self) -> Result<()> {
        let Some(agent) = &self.agent else { return Ok(()) };
        let status = agent.key_status()?.status;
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

    pub fn should_encrypt(&self) -> bool {
        matches!(self.mode, EncryptionMode::Enabling | EncryptionMode::On)
    }

    /// Whether the agent seals under the current kid now: a state counts
    /// (`enabling` or `on`), the agent is unlocked and holds that kid's `K`,
    /// not retired. The project-name directory is written only then.
    pub fn can_seal(&self) -> bool {
        self.should_encrypt()
            && !self.locked
            && self
                .kid
                .as_ref()
                .is_some_and(|kid| self.hashable.contains(kid))
    }

    /// Whether this device is verified with the Astation (its mode comes
    /// from what counts in the cred agent's key book); only the tests'
    /// plain baseline isn't.
    pub(crate) fn verified(&self) -> bool {
        self.verified
    }

    pub fn wire_project(&self, project: &str) -> Result<String> {
        if project.is_empty() { return Ok(project.to_string()); }
        Ok(self.wire_projects(&[project.to_string()])?.remove(0))
    }

    /// Project keys as the relay sees them (`h1.` hashes while encrypting),
    /// remembered in project_names.json. Empty stays empty, and a project
    /// this Atem can't name (`is_unresolved_project`) stays the hash it came as.
    pub fn wire_projects(&self, projects: &[String]) -> Result<Vec<String>> {
        if !self.should_encrypt() {
            // The tests' plain baseline: plain, nothing remembered (K
            // rotation v2: no production context is `off`).
            return Ok(projects.to_vec());
        }
        let ops = projects.iter()
            .filter(|project| !project.is_empty() && !is_unresolved_project(project))
            .map(|project| CryptOp::keyed_hash(project.as_bytes()))
            .collect();
        let mut results = self.run(ops)?.into_iter();
        let mut names = Vec::new();
        let wire = projects.iter()
            .map(|project| {
                if project.is_empty() || is_unresolved_project(project) { return Ok(project.clone()); }
                let hash = next_text(&mut results)?;
                names.push((hash.clone(), project.clone()));
                Ok(hash)
            })
            .collect::<Result<Vec<_>>>()?;
        self.remember(names)?;
        Ok(wire)
    }

    pub fn seal(&self, record: &str, field: &str, plain: &[u8]) -> Result<String> {
        Ok(self.seal_many(&[(record, field, plain)])?.remove(0))
    }

    /// `e1.` fields for `(record, field, plain)`; empty plain text stays empty.
    pub fn seal_many(&self, items: &[(&str, &str, &[u8])]) -> Result<Vec<String>> {
        let ops = items.iter()
            .filter(|(_, _, plain)| !plain.is_empty())
            .map(|(record, field, plain)| CryptOp::seal(record, field, plain))
            .collect();
        let mut results = self.run(ops)?.into_iter();
        items.iter()
            .map(|(_, _, plain)| if plain.is_empty() { Ok(String::new()) } else { next_text(&mut results) })
            .collect()
    }

    #[cfg(test)]
    pub fn open(&self, record: &str, field: &str, value: &str) -> Result<Vec<u8>> {
        Ok(self.open_many(&[(record, field, value)])?.remove(0))
    }

    /// The bytes of `(record, field, e1. value)`; an empty value stays empty.
    pub fn open_many(&self, items: &[(&str, &str, &str)]) -> Result<Vec<Vec<u8>>> {
        let ops = items.iter()
            .filter(|(_, _, value)| !value.is_empty())
            .map(|(record, field, value)| CryptOp::open(record, field, value))
            .collect();
        let mut results = self.run(ops)?.into_iter();
        items.iter()
            .map(|(_, _, value)| if value.is_empty() { Ok(Vec::new()) } else { next_plain(&mut results) })
            .collect()
    }

    #[cfg(test)]
    pub fn keyed_hash(&self, value: &[u8]) -> Result<String> {
        let mut results = self.run(vec![CryptOp::keyed_hash(value)])?.into_iter();
        next_text(&mut results)
    }

    #[cfg(test)]
    pub fn encrypt_memory(&self, memory: Memory) -> Result<Memory> {
        one(self.encrypt_memories(vec![memory])?)
    }

    /// Every memory's project and content hash and sealed content, in one
    /// batch of agent requests. A project this Atem can't name (a fact pulled
    /// for a project never used here) goes back as the hash it came as.
    pub fn encrypt_memories(&self, memories: Vec<Memory>) -> Result<Vec<Memory>> {
        if !self.should_encrypt() { return Ok(memories); }
        let hashed = |memory: &Memory| !memory.project.is_empty() && !memory.has_unresolved_project();
        let mut ops = Vec::new();
        for memory in &memories {
            if hashed(memory) { ops.push(CryptOp::keyed_hash(memory.project.as_bytes())); }
            if !memory.content.is_empty() {
                ops.push(CryptOp::keyed_hash(memory.content.as_bytes()));
                ops.push(CryptOp::seal(&memory.id, "content", memory.content.as_bytes()));
            }
        }
        let mut results = self.run(ops)?.into_iter();
        let mut names = Vec::new();
        let mut encrypted = Vec::with_capacity(memories.len());
        for mut memory in memories {
            if hashed(&memory) {
                let hash = next_text(&mut results)?;
                names.push((hash.clone(), std::mem::replace(&mut memory.project, hash)));
            }
            if memory.content.is_empty() {
                memory.content_hash = String::new();
            } else {
                memory.content_hash = next_text(&mut results)?;
                memory.content = next_text(&mut results)?;
            }
            encrypted.push(memory);
        }
        self.remember(names)?;
        Ok(encrypted)
    }

    /// `rows` without those this context drops unread (`judge`: plain text,
    /// a retired or unlisted kid, or a project hash it can't name under
    /// one), with one runtime.log line for `what`
    /// and each reason at most once a minute (`skipped`): plain text would
    /// let the relay inject instructions into the managed blocks agents
    /// read, so a verified host drops it before any agent call.
    pub fn without_unreadable<T>(
        &self,
        rows: Vec<T>,
        what: &'static str,
        judge: impl Fn(&Self, &T) -> Option<Unreadable>,
    ) -> Vec<T> {
        let (mut plain, mut kid, mut project) = (0, 0, 0);
        let kept: Vec<T> = rows
            .into_iter()
            .filter(|row| match judge(self, row) {
                None => true,
                Some(Unreadable::Plain) => {
                    plain += 1;
                    false
                }
                Some(Unreadable::Kid) => {
                    kid += 1;
                    false
                }
                Some(Unreadable::Project) => {
                    project += 1;
                    false
                }
            })
            .collect();
        skipped(what, Unreadable::Plain, plain);
        skipped(what, Unreadable::Kid, kid);
        skipped(what, Unreadable::Project, project);
        kept
    }

    #[cfg(test)]
    pub fn decrypt_memory(&self, memory: Memory) -> Result<Memory> {
        one(self.decrypt_memories(vec![memory])?)
    }

    /// Plain memories from relay rows; every project must have a name here
    /// (the rows a migration writes back under their project).
    pub fn decrypt_memories(&self, memories: Vec<Memory>) -> Result<Vec<Memory>> {
        self.open_memories(memories, false)
    }

    /// A pulled page: like `decrypt_memories`, except that a well-formed
    /// project hash this Atem has no name for stays as it is (unresolved:
    /// kept, never applied, named once this Atem learns it), so one fact
    /// from a project never used here can't stop the pull. One under a kid
    /// it drops goes with its row (`drops_project`: it never learns it).
    pub fn decrypt_pulled_memories(&self, memories: Vec<Memory>) -> Result<Vec<Memory>> {
        self.open_memories(memories, true)
    }

    fn open_memories(&self, memories: Vec<Memory>, keep_unresolved: bool) -> Result<Vec<Memory>> {
        #[cfg(test)]
        if self.mode == EncryptionMode::Off { return Ok(memories); }
        let names = if memories.iter().any(|memory| memory.project.starts_with("h1.")) { Some(self.names()?) } else { None };
        // Without a hash among them, no project is judged.
        let memories = self.without_unreadable(memories, "memory rows", |context, memory| match &names {
            Some(names) => context.unreadable_memory_named(names, memory),
            None => context.unreadable_memory(memory),
        });
        let ops = memories.iter()
            .filter(|memory| memory.content.starts_with("e1."))
            .map(|memory| CryptOp::open(&memory.id, "content", &memory.content))
            .collect();
        let mut results = self.run(ops)?.into_iter();
        memories.into_iter()
            .map(|mut memory| {
                if memory.project.starts_with("h1.") {
                    memory.project = self.project_name(names.as_ref(), memory.project, keep_unresolved)?;
                }
                if memory.content.starts_with("e1.") {
                    memory.content = String::from_utf8(next_plain(&mut results)?)
                        .context("memory content is not UTF-8")?;
                }
                if memory.content_hash.starts_with("h1.") {
                    memory.content_hash = content_hash(&memory.content);
                }
                Ok(memory)
            })
            .collect()
    }

    #[cfg(test)]
    pub fn encrypt_skill(&self, skill: Skill) -> Result<Skill> {
        one(self.encrypt_skills(vec![skill])?)
    }

    /// Two batches: every file path with the project and content hashes,
    /// then every file's bytes bound to its encrypted path. A project this
    /// Atem can't name goes back as the hash it came as.
    pub fn encrypt_skills(&self, skills: Vec<Skill>) -> Result<Vec<Skill>> {
        Ok(self.encrypt_skills_with_projects(skills, &[])?.0)
    }

    /// `encrypt_skills`, and `projects` as `wire_projects` makes them, with
    /// their hashes in the skills' first batch: a push of skills with their
    /// deletes and purges is two agent requests, not three.
    pub fn encrypt_skills_with_projects(&self, skills: Vec<Skill>, projects: &[String]) -> Result<(Vec<Skill>, Vec<String>)> {
        if !self.should_encrypt() { return Ok((skills, self.wire_projects(projects)?)); }
        let hashed = |skill: &Skill| hashed_project(&skill.project);
        let mut ops = Vec::new();
        for skill in &skills {
            let record = skill_record(skill);
            for path in skill.files.keys() {
                if !path.is_empty() { ops.push(CryptOp::seal(&record, "path", path.as_bytes())); }
            }
            if hashed(skill) { ops.push(CryptOp::keyed_hash(skill.project.as_bytes())); }
            ops.push(CryptOp::keyed_hash(skill_hash(&skill.files).as_bytes()));
        }
        ops.extend(projects.iter().filter(|project| hashed_project(project)).map(|project| CryptOp::keyed_hash(project.as_bytes())));
        let mut results = self.run(ops)?.into_iter();
        let mut names = Vec::new();
        let mut staged = Vec::with_capacity(skills.len());
        for skill in skills {
            let paths = skill.files.keys()
                .map(|path| if path.is_empty() { Ok(String::new()) } else { next_text(&mut results) })
                .collect::<Result<Vec<_>>>()?;
            let project = if !hashed(&skill) {
                skill.project.clone()
            } else {
                let hash = next_text(&mut results)?;
                names.push((hash.clone(), skill.project.clone()));
                hash
            };
            let hash = next_text(&mut results)?;
            staged.push((skill, paths, project, hash));
        }
        let wire = projects.iter()
            .map(|project| {
                if !hashed_project(project) { return Ok(project.clone()); }
                let hash = next_text(&mut results)?;
                names.push((hash.clone(), project.clone()));
                Ok(hash)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut ops = Vec::new();
        for (skill, paths, _, _) in &staged {
            let record = skill_record(skill);
            for ((_, bytes), path) in skill.files.iter().zip(paths) {
                if !bytes.is_empty() { ops.push(CryptOp::seal(&record, &format!("file:{path}"), bytes)); }
            }
        }
        let mut results = self.run(ops)?.into_iter();
        let mut encrypted = Vec::with_capacity(staged.len());
        for (mut skill, paths, project, hash) in staged {
            let mut files = std::collections::BTreeMap::new();
            for ((_, bytes), path) in skill.files.iter().zip(paths) {
                let sealed = if bytes.is_empty() { String::new() } else { next_text(&mut results)? };
                files.insert(path, sealed.into_bytes());
            }
            skill.files = files;
            skill.project = project;
            skill.content_hash = hash;
            encrypted.push(skill);
        }
        self.remember(names)?;
        Ok((encrypted, wire))
    }

    /// One version (`atem skill restore`, `skill_version`). One the relay
    /// served in plain text, or under a retired or unlisted kid (its files,
    /// or a project hash this host can't name), is never read: an error
    /// saying so.
    pub fn decrypt_skill(&self, skill: Skill) -> Result<Skill> {
        let names = std::sync::OnceLock::new();
        let why = if skill.project.starts_with("h1.") {
            self.unreadable_skill_named(self.cached_names(&names)?, &skill)
        } else {
            self.unreadable_skill(&skill)
        };
        if let Some(why) = why {
            bail!(
                "skill {} v{} is {}, which a verified host never reads",
                skill.name,
                skill.version,
                why.why()
            );
        }
        self.decrypt_skills(vec![skill])?.into_iter().next().ok_or_else(|| anyhow!("decryption returned nothing"))
    }

    /// Plain skills from relay rows; every project must have a name here
    /// (the rows a migration writes back, and a restored version).
    pub fn decrypt_skills(&self, skills: Vec<Skill>) -> Result<Vec<Skill>> {
        self.open_skills(skills, false)
    }

    /// A pulled page, or a migration's read-back of rows already under its
    /// kid: a well-formed project hash this Atem has no name for stays as it
    /// is (see `decrypt_pulled_memories`). Sync uses `open_pulled_skills`,
    /// which also holds rows that don't open.
    pub fn decrypt_pulled_skills(&self, skills: Vec<Skill>) -> Result<Vec<Skill>> {
        self.open_skills(skills, true)
    }

    fn open_skills(&self, skills: Vec<Skill>, keep_unresolved: bool) -> Result<Vec<Skill>> {
        #[cfg(test)]
        if self.mode == EncryptionMode::Off { return Ok(skills); }
        let names = std::sync::OnceLock::new();
        let skills = self.readable_skills(skills, &names)?;
        let opened = self.open_skill_rows(&skills, keep_unresolved, &names)
            .map_err(|e| self.explain_unreadable(&skills, e))?;
        Ok(skills.into_iter().zip(opened).map(|(skill, opened)| opened.apply(skill)).collect())
    }

    /// `skills` without those this context drops unread
    /// (`unreadable_skill_named`), project_names.json read into `names` only
    /// when a row's project is a hash (without one, no project is judged).
    fn readable_skills(&self, skills: Vec<Skill>, names: &std::sync::OnceLock<ProjectNames>) -> Result<Vec<Skill>> {
        let names = if skills.iter().any(|skill| skill.project.starts_with("h1.")) { Some(self.cached_names(names)?) } else { None };
        Ok(self.without_unreadable(skills, "skill versions", |context, skill| match names {
            Some(names) => context.unreadable_skill_named(names, skill),
            None => context.unreadable_skill(skill),
        }))
    }

    /// `error` from opening `skills` outside a pull (the migration, its
    /// read-back, a restored version), made actionable. A row whose files
    /// don't open is named, with the way to remove it (the migration can't
    /// finish over it; its completion rules are unchanged). A key this
    /// device doesn't hold says how to get it. Anything else is as it was.
    fn explain_unreadable(&self, skills: &[Skill], error: anyhow::Error) -> anyhow::Error {
        if content_failure(&error).is_none() {
            return with_key_guidance(error);
        }
        let Ok(opened) = self.open_or_hold(skills, &std::sync::OnceLock::new()) else { return error };
        let Some((skill, reason)) = skills.iter().zip(&opened).find_map(|(skill, opened)| opened.as_ref().err().map(|reason| (skill, *reason))) else {
            return error;
        };
        let (flag, where_) = if skill.scope == Scope::Project { (" --scope project", " in that project's checkout") } else { ("", "") };
        anyhow!(
            "skill {} v{} ({}) can't be opened on this device ({reason}), so this can't finish. Remove that version with `atem skill rm {} --purge --version {}{flag}`{where_}, then try again.",
            skill.name, skill.version, skill.scope.as_str(), skill.name, skill.version
        )
    }

    /// A pulled page's skill rows opened (`decrypt_pulled_skills`), with any
    /// row whose files don't open here held instead (`PulledSkill::Held`):
    /// they fail to authenticate or are malformed inside a well-formed row
    /// (`content_failure`). The page is one `Crypt` request; only when it
    /// fails that way is it bisected (`open_or_hold`) to find the rows to
    /// hold. Rows the relay served in plain text, or under a retired or
    /// unlisted kid (their files, or a project hash this host can't name),
    /// are dropped first (`readable_skills`). Any other
    /// failure fails the page: a locked agent, or a listed kid whose `K`
    /// this device doesn't hold yet (it stops, with the way to get the key,
    /// rather than skip rows it could read later). `names` is
    /// project_names.json, read once for the pull.
    pub fn open_pulled_skills(&self, skills: Vec<Skill>, names: &std::sync::OnceLock<ProjectNames>) -> Result<Vec<PulledSkill>> {
        #[cfg(test)]
        if self.mode == EncryptionMode::Off { return Ok(skills.into_iter().map(PulledSkill::Row).collect()); }
        let skills = self.readable_skills(skills, names)?;
        let opened = self.open_or_hold(&skills, names).map_err(with_key_guidance)?;
        skills.into_iter().zip(opened)
            .map(|(skill, opened)| Ok(match opened {
                Ok(opened) => PulledSkill::Row(opened.apply(skill)),
                Err(reason) => {
                    let project = self.pulled_project(skill.project, names)?;
                    PulledSkill::Held(HeldSkill {
                        scope: skill.scope, project, name: skill.name, version: skill.version, seq: skill.seq,
                        reason: reason.to_string(),
                    })
                }
            }))
            .collect()
    }

    /// `skills` opened, or for each row whose files don't open here the
    /// reason (`content_failure`). One `Crypt` request; a request that fails
    /// because of a row's content is split in two and each half tried
    /// again, so one bad row among n costs about 2·log₂(n) requests more,
    /// and only after a failure. Any other failure stops it.
    fn open_or_hold(&self, skills: &[Skill], names: &std::sync::OnceLock<ProjectNames>) -> Result<Vec<std::result::Result<OpenedSkill, &'static str>>> {
        match self.open_skill_rows(skills, true, names) {
            Ok(opened) => Ok(opened.into_iter().map(Ok).collect()),
            Err(e) => match content_failure(&e) {
                Some(reason) if skills.len() == 1 => Ok(vec![Err(reason)]),
                Some(_) => {
                    let (first, second) = skills.split_at(skills.len() / 2);
                    let mut opened = self.open_or_hold(first, names)?;
                    opened.extend(self.open_or_hold(second, names)?);
                    Ok(opened)
                }
                None => Err(e),
            },
        }
    }

    /// The project of a held row as its readable versions would be stored:
    /// its name if this Atem has one, else the hash (see `project_name`).
    fn pulled_project(&self, project: String, names: &std::sync::OnceLock<ProjectNames>) -> Result<String> {
        if !project.starts_with("h1.") { return Ok(project); }
        self.project_name(Some(self.cached_names(names)?), project, true)
    }

    /// project_names.json from `cache`, read into it the first time.
    fn cached_names<'a>(&self, cache: &'a std::sync::OnceLock<ProjectNames>) -> Result<&'a ProjectNames> {
        if let Some(names) = cache.get() { return Ok(names); }
        let names = self.names()?;
        Ok(cache.get_or_init(|| names))
    }

    /// What opening `skills` changes in each row (its project named, its
    /// files opened, its content hash made plain), from references, so a
    /// page that fails is still whole for `open_pulled_skills`.
    fn open_skill_rows(&self, skills: &[Skill], keep_unresolved: bool, names: &std::sync::OnceLock<ProjectNames>) -> Result<Vec<OpenedSkill>> {
        if self.should_encrypt() && skills.iter().any(plain_skill) {
            bail!(
                "a skill version the relay served in plain text reached the opening; it is never read"
            );
        }
        let names = if skills.iter().any(|skill| skill.project.starts_with("h1.")) { Some(self.cached_names(names)?) } else { None };
        let sealed = |skill: &Skill| skill.files.keys().any(|path| path.starts_with("e1."));
        let mut ops = Vec::new();
        for skill in skills.iter().filter(|skill| sealed(skill)) {
            let record = skill_record(skill);
            for (path, bytes) in &skill.files {
                if !path.is_empty() { ops.push(CryptOp::open(&record, "path", path)); }
                let envelope = std::str::from_utf8(bytes).map_err(|_| MalformedSkillField(SKILL_CIPHERTEXT_NOT_UTF8))?;
                if !envelope.is_empty() { ops.push(CryptOp::open(&record, &format!("file:{path}"), envelope)); }
            }
        }
        let mut results = self.run(ops)?.into_iter();
        skills.iter()
            .map(|skill| {
                let project = if skill.project.starts_with("h1.") {
                    Some(self.project_name(names, skill.project.clone(), keep_unresolved)?)
                } else {
                    None
                };
                let files = if sealed(skill) {
                    let mut files = std::collections::BTreeMap::new();
                    for (path, bytes) in &skill.files {
                        let plain_path = if path.is_empty() { Vec::new() } else { next_plain(&mut results)? };
                        let plain_path = String::from_utf8(plain_path).map_err(|_| MalformedSkillField(SKILL_PATH_NOT_UTF8))?;
                        let plain = if bytes.is_empty() { Vec::new() } else { next_plain(&mut results)? };
                        files.insert(plain_path, plain);
                    }
                    Some(files)
                } else {
                    None
                };
                let content_hash = skill.content_hash.starts_with("h1.")
                    .then(|| skill_hash(files.as_ref().unwrap_or(&skill.files)));
                Ok(OpenedSkill { project, files, content_hash })
            })
            .collect()
    }

    /// The name of the `h1.` project `hash` from `names`. Without one, a
    /// well-formed hash stays as it is when `keep_unresolved`; anything else
    /// fails the page (`unknown_project`).
    fn project_name(&self, names: Option<&crate::memory::project_names::ProjectNames>, hash: String, keep_unresolved: bool) -> Result<String> {
        match names.and_then(|names| names.name(&self.data_account, &hash)) {
            Some(name) => Ok(name.to_string()),
            None if !keep_unresolved => bail!(self.unknown_project(&hash)),
            None if !is_unresolved_project(&hash) => bail!(MALFORMED_PROJECT),
            None => Ok(hash),
        }
    }

    /// The error of a strict open (a migration's rewrite, a restored
    /// version) that meets the project hash `hash` it can't name. It names
    /// the hash's kid when the hash is well formed (nothing else of the
    /// relay's text), so a failing pass says which key's rows it was. Under
    /// a kid this host holds and hasn't retired (or while the agent is
    /// locked): the name is unknown here, and a device that used it records
    /// it. Under one it lacks (listed but its `K` not held, or retired only
    /// failing closed): no name can be learned until it holds the key, so
    /// it says so. Under one it drops: never learned here (a row like that
    /// is dropped before the opening, `drops_project`).
    fn unknown_project(&self, hash: &str) -> String {
        let Some(kid) = atem_client::project::kid_of_project_hash(hash) else {
            return format!("{UNKNOWN_PROJECT}; {UNKNOWN_PROJECT_ADVICE}");
        };
        if self.locked || self.hashable.iter().any(|held| held == kid) {
            format!("{UNKNOWN_PROJECT} (a project hash under {kid}); {UNKNOWN_PROJECT_ADVICE}")
        } else if self.drops_kid(hash, "h1") {
            format!(
                "{UNKNOWN_PROJECT} (a project hash under {kid}, a key this host doesn't list or that an `on` retired: no name can be learned for it here)"
            )
        } else {
            format!(
                "this host lacks key {kid} (or can't use it now), which an encrypted project name is hashed under; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the key, then sync again"
            )
        }
    }

    /// Names what it can of the pulled project hashes `hashes`, learning
    /// first: every project key it knows and those of the project-name
    /// directory (`known`) hashed under each kid an unnamed hash names that
    /// the agent holds (`learn_names`), and, when one under the current kid
    /// still has no name, it hashes under that kid, and records in
    /// project_names.json (which also feeds the credential-project reports),
    /// `current` (the checkout a sync runs in) and every project key it
    /// knows only under another kid (after a rotation). Best effort: a
    /// locked agent leaves them for a later sync. While not encrypting
    /// nothing is hashed.
    pub fn learn_project_names(&self, hashes: &[String], current: Option<&str>, known: &[String]) -> Result<ProjectNaming> {
        let mut names = if self.should_encrypt() {
            self.learn_names(hashes.iter().map(String::as_str), known)?
        } else {
            self.names()?
        };
        let account = self.data_account.as_str();
        let unnamed_current = hashes.iter().any(|hash| {
            names.name(account, hash).is_none()
                && self.kid.is_some()
                && atem_client::project::kid_of_project_hash(hash) == self.kid.as_deref()
        });
        if let Some(kid) = self.kid.as_deref()
            && self.should_encrypt()
            && unnamed_current {
            let learn: std::collections::BTreeSet<String> = names.projects(account).into_iter()
                .chain(current.map(str::to_string))
                .filter(|project| !project.is_empty() && !is_unresolved_project(project) && !names.hashed_under(account, kid, project))
                .collect();
            if !learn.is_empty() && self.wire_projects(&learn.into_iter().collect::<Vec<_>>()).is_ok() {
                names = self.names()?;
            }
        }
        let mut naming = ProjectNaming::default();
        for hash in hashes {
            match names.name(account, hash) {
                Some(name) => naming.named.push((hash.clone(), name.to_string())),
                None if !self.should_encrypt()
                    || atem_client::project::kid_of_project_hash(hash) != self.kid.as_deref() => {
                    if self.drops_project(&names, hash) {
                        naming.dropped.push(hash.clone());
                    }
                    naming.stale.push(hash.clone())
                }
                None => {}
            }
        }
        Ok(naming)
    }

    /// Puts every project that is a hash this Atem has named since it was
    /// pulled back under its name, so a push sends it like any other (hashed
    /// under the current kid while encrypting, plain while not). One it
    /// still can't name stays the hash it came as.
    pub fn name_hashes<'a>(&self, projects: impl IntoIterator<Item = &'a mut String>) -> Result<()> {
        let hashes: Vec<&mut String> = projects.into_iter().filter(|project| is_unresolved_project(project)).collect();
        if hashes.is_empty() { return Ok(()); }
        let names = self.names()?;
        for project in hashes {
            if let Some(name) = names.name(&self.data_account, project) {
                *project = name.to_string();
            }
        }
        Ok(())
    }

    /// Learns the names of the `h1.` project hashes among `hashes` that
    /// project_names.json has none for: every project key it records for the
    /// account, and those in `known` (the project-name directory's), hashed
    /// under each kid those hashes name that the agent holds and hasn't
    /// retired (`CryptOp::keyed_hash_under`), and recorded. So a host that
    /// used a project under one key names its rows under another (a
    /// migration's older kid), and one that never used it names it from the
    /// directory. project_names.json as it is then. A hash under a kid the
    /// agent doesn't hold stays unnamed.
    pub fn learn_names<'a>(
        &self,
        hashes: impl IntoIterator<Item = &'a str>,
        known: &[String],
    ) -> Result<ProjectNames> {
        let names = self.names()?;
        let account = self.data_account.as_str();
        let kids: std::collections::BTreeSet<&str> = hashes
            .into_iter()
            .filter(|hash| names.name(account, hash).is_none())
            .filter_map(atem_client::project::kid_of_project_hash)
            .filter(|kid| self.hashable.iter().any(|held| held == kid))
            .collect();
        if kids.is_empty() || self.agent.is_none() {
            return Ok(names);
        }
        let projects: std::collections::BTreeSet<String> = names
            .projects(account)
            .into_iter()
            .chain(known.iter().cloned())
            .filter(|project| !project.is_empty() && !is_unresolved_project(project))
            .collect();
        let hashed = names.hashed(account);
        let pairs: Vec<(&str, &String)> = kids
            .iter()
            .flat_map(|kid| projects.iter().map(move |project| (*kid, project)))
            .filter(|(kid, project)| !hashed.contains(&((*kid).to_owned(), (*project).clone())))
            .collect();
        if pairs.is_empty() {
            return Ok(names);
        }
        let ops = pairs
            .iter()
            .map(|(kid, project)| CryptOp::keyed_hash_under(project.as_bytes(), kid))
            .collect();
        let mut results = self.run(ops)?.into_iter();
        let learned = pairs
            .into_iter()
            .map(|(_, project)| Ok((next_text(&mut results)?, project.clone())))
            .collect::<Result<Vec<_>>>()?;
        self.remember(learned)?;
        self.names()
    }

    /// Whether `names` (project_names.json) lets this host name `project`:
    /// not an `h1.` hash, or one it records a name for.
    pub fn names_project(&self, names: &ProjectNames, project: &str) -> bool {
        !project.starts_with("h1.") || names.name(&self.data_account, project).is_some()
    }

    /// Whether a migration leaves a row whose project is `project` as it is
    /// (counted in `remaining`): a project hash `names` can't name, under a
    /// kid this host holds (it could hash a name under it) or a malformed
    /// one. A hash under a listed kid this host doesn't hold isn't left: the
    /// row fails the pass as any row under that kid does (its content can't
    /// be opened either), with the way to get the key, never counted as a
    /// project this host never used. Nor is a hash `names` can't name under
    /// a kid this host drops (unlisted, or retired by an applied `on`): this
    /// host can never learn its name, so its row is dropped unread before
    /// this is asked (`drops_project`), never counted; a host that recorded
    /// the name migrates it.
    pub fn leaves(&self, names: &ProjectNames, project: &str) -> bool {
        !self.names_project(names, project)
            && atem_client::project::kid_of_project_hash(project)
                .is_none_or(|kid| self.hashable.iter().any(|held| held == kid))
    }

    /// The digest of the project names project_names.json records for this
    /// account (`names`): what a later pass compares to tell whether it
    /// could name more (`migration::PassInputs`).
    pub fn names_digest(&self, names: &ProjectNames) -> atem_client::encoding::Hash32 {
        let projects = names.projects(&self.data_account);
        crate::memory::migration::names_digest(projects.iter().map(String::as_str))
    }

    /// project_names.json (a migration's read-back judges each page by it).
    pub fn project_names(&self) -> Result<ProjectNames> {
        self.names()
    }

    /// The project keys project_names.json records for this account (never
    /// the labels): what a sync adds to the project-name directory.
    pub fn recorded_projects(&self) -> Result<Vec<String>> {
        Ok(self.names()?.projects(&self.data_account))
    }

    /// The digest of those project keys (`names_digest`): what a sync's
    /// mark of the directory compares.
    pub fn recorded_digest(&self) -> Result<atem_client::encoding::Hash32> {
        Ok(self.names_digest(&self.names()?))
    }

    fn remember(&self, names: Vec<(String, String)>) -> Result<()> {
        crate::memory::project_names::remember(&self.names_path, &self.data_account, names)
    }

    fn names(&self) -> Result<crate::memory::project_names::ProjectNames> {
        crate::memory::project_names::ProjectNames::load_from(&self.names_path)
    }
}

/// What opening one skill row changes (`open_skill_rows`); `None` keeps
/// the row's own value.
struct OpenedSkill {
    project: Option<String>,
    files: Option<std::collections::BTreeMap<String, Vec<u8>>>,
    content_hash: Option<String>,
}

impl OpenedSkill {
    fn apply(self, mut skill: Skill) -> Skill {
        if let Some(project) = self.project { skill.project = project; }
        if let Some(files) = self.files { skill.files = files; }
        if let Some(content_hash) = self.content_hash { skill.content_hash = content_hash; }
        skill
    }
}

const SKILL_CIPHERTEXT_NOT_UTF8: &str = "skill ciphertext is not UTF-8";
const SKILL_PATH_NOT_UTF8: &str = "skill path is not UTF-8";

/// A skill field this side finds malformed (its ciphertext or its opened
/// path isn't UTF-8): a content failure by kind (`content_failure`).
#[derive(Debug)]
struct MalformedSkillField(&'static str);

impl std::fmt::Display for MalformedSkillField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for MalformedSkillField {}

/// The errors that say a field's content doesn't open here: it fails to
/// authenticate, or is malformed inside a well-formed row. The two this
/// side finds have a kind (`MalformedSkillField`). The cred agent gives no
/// error kind, only text, so its failures are matched against the shared
/// constants it uses itself (`account_keys::FIELD_CONTENT_FAILURES`), and
/// anything else (another build's wording, a locked agent, a key this
/// device doesn't hold) is not a content failure: the caller stops.
fn content_failure(error: &anyhow::Error) -> Option<&'static str> {
    content_failure_of(error)
}

/// Whether `error` says a field's content doesn't open here
/// (`content_failure`): the project-name directory skips such an entry.
pub(crate) fn is_content_failure(error: &anyhow::Error) -> bool {
    content_failure_of(error).is_some()
}

fn content_failure_of(error: &anyhow::Error) -> Option<&'static str> {
    if let Some(local) = error.downcast_ref::<MalformedSkillField>() {
        return Some(local.0);
    }
    let text = format!("{error:#}");
    crate::memory::account_keys::FIELD_CONTENT_FAILURES.iter()
        .find(|failure| text.contains(**failure))
        .copied()
}

/// A pass held one context while the account's current kid moved (a
/// manager rotated `K`): it stops, and the next pass seals under the new
/// kid (K rotation v2).
pub const KEY_CHANGED: &str = "the account's current key changed during this pass; it stops (the next sync seals under the new key)";

/// A field under a key id this device doesn't hold (a device lagging a key
/// rotation, `FIELD_UNAVAILABLE_KID`): the way to get the key.
pub(crate) const KEY_NOT_HELD: &str = "a skill is sealed under a key id this device doesn't hold; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the current key from Astation, then sync again (if every device reports this, the row is under a key no device keeps)";

fn with_key_guidance(error: anyhow::Error) -> anyhow::Error {
    if format!("{error:#}").contains(crate::memory::account_keys::FIELD_UNAVAILABLE_KID) {
        error.context(KEY_NOT_HELD)
    } else {
        error
    }
}

fn skill_record(skill: &Skill) -> String {
    format!("{}:{}:{}", skill.scope.as_str(), skill.name, skill.version)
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
/// A memory row or skill version under a project this host can't name is
/// left as it is (never rewritten or dropped) and counted: the rows left,
/// the report's `remaining` (a host that can name them, or the
/// project-name directory, finishes them; a later pass after this host
/// learns the names too). One whose project hash it can't name and is
/// under a kid this host drops (unlisted, or retired by an applied `on`)
/// is dropped unread instead, never counted: this host can never learn
/// that name (`EncryptionContext::drops_project`), and a host that recorded
/// it migrates the row. It reads the project-name directory first
/// (`project_directory`), whose names it hashes under the rows' kids. Vault
/// fields carry no project, so a vault (the directory too) migrates whole.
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
    let log = crate::memory::project_directory::log_hourly;
    // The project-name directory first: this host's names published (every
    // v2 host's pass runs, whatever its owner and agents do; only while it
    // can seal under the current kid), then the pass names what any host
    // recorded there. One that doesn't read leaves those rows for a later
    // pass.
    let (known, directory) = match crate::memory::project_directory::Directory::load(&vault).await {
        Ok(mut directory) => {
            for (key, line) in directory.log_lines() {
                log(&key, &line);
            }
            let recorded = encryption
                .blocking(|encryption| encryption.recorded_projects())
                .await?;
            if let Err(error) = directory.add(&vault, recorded).await {
                log(
                    "directory-publish",
                    &format!("atem: the project-name directory wasn't updated ({error:#}); the migration goes on"),
                );
            }
            let known = directory.known();
            let digest = names_digest(known.iter().map(String::as_str));
            (known, Some(digest))
        }
        Err(error) => {
            log(
                "directory-read",
                &format!("atem: the project-name directory wasn't read ({error:#}); the migration names what this host knows"),
            );
            (Vec::new(), None)
        }
    };
    if let Some(last) = unchanged {
        let names = encryption
            .blocking(|encryption| Ok(encryption.names_digest(&encryption.project_names()?)))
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
    let client_id = src
        .config
        .instance_id
        .clone()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(crate::config::AtemConfig::ensure_instance_id);
    let knowledge = crate::memory::api::KnowledgeClient::new(
        paired.relay_base.clone(),
        client_id.clone(),
        paired.session_id.clone(),
        paired.astation_id.clone(),
    )
    .with_encryption(src.paths.cred.clone(), agent.clone());
    // The same HTTP client (one built per pass, not two).
    let vault = knowledge
        .vault()
        .ok_or_else(|| anyhow!("the vault client wasn't made"))?;
    Ok((knowledge, vault))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::memory::fake_astation::{ASTATION_ID, UnlockedDevice};
    use crate::memory::cred_agent::{Reply, Request};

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

    fn memory(id: &str, project: &str, content: &str) -> Memory {
        Memory {
            id: id.into(),
            scope: crate::memory::model::Scope::Project,
            project: project.into(),
            content: content.into(),
            content_hash: content_hash(content),
            confidence: "high".into(),
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            ..Memory::default()
        }
    }

    #[test]
    fn envelope_round_trip_and_tamper_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let sealed = context.seal("mem-1", "content", b"hello").unwrap();
        assert!(sealed.starts_with("e1.0123abcd."));
        assert_eq!(context.open("mem-1", "content", &sealed).unwrap(), b"hello");
        assert!(context.open("mem-2", "content", &sealed).is_err());
        let mut bad = sealed.into_bytes();
        let last = bad.len() - 2;
        bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
        assert!(context.open("mem-1", "content", std::str::from_utf8(&bad).unwrap()).is_err());
        assert!(context.keyed_hash(b"x").unwrap().starts_with("h1.0123abcd."));
    }

    #[test]
    fn memory_and_binary_skill_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let plain = memory("mem-1", "github.com/agora/atem", "use port 27183");
        let encrypted = context.encrypt_memory(plain.clone()).unwrap();
        assert!(encrypted.content.starts_with("e1.0123abcd."));
        assert!(encrypted.project.starts_with("h1.0123abcd."));
        assert_eq!(context.decrypt_memory(encrypted).unwrap(), plain);

        let files = BTreeMap::from([
            ("SKILL.md".to_string(), b"hello".to_vec()),
            ("asset.bin".to_string(), vec![0, 159, 146, 150]),
            ("empty.txt".to_string(), Vec::new()),
        ]);
        let skill = Skill {
            scope: crate::memory::model::Scope::Global,
            project: String::new(),
            name: "sample".into(),
            version: 1,
            content_hash: skill_hash(&files),
            files,
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            deleted: false,
            seq: 1,
        };
        let encrypted = context.encrypt_skill(skill.clone()).unwrap();
        assert!(encrypted.files.keys().all(|path| path.starts_with("e1.0123abcd.")));
        assert_eq!(context.decrypt_skill(encrypted).unwrap(), skill);
    }

    #[test]
    fn batches_keep_order_and_empty_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let plain = vec![
            memory("mem-1", "github.com/agora/atem", "first"),
            Memory { content_hash: String::new(), ..memory("mem-2", "", "") },
            memory("mem-3", "github.com/agora/dialf", "third"),
        ];
        let encrypted = context.encrypt_memories(plain.clone()).unwrap();
        assert_eq!(encrypted[1].content, "");
        assert_eq!(encrypted[1].content_hash, "");
        assert_eq!(encrypted[1].project, "");
        assert_eq!(context.decrypt_memories(encrypted).unwrap(), plain);
        let sealed = context.seal_many(&[("v", "summary", b"s"), ("v", "content", b""), ("v", "content", b"c")]).unwrap();
        assert_eq!(sealed[1], "");
        let items: Vec<(&str, &str, &str)> = vec![("v", "summary", &sealed[0]), ("v", "content", &sealed[1]), ("v", "content", &sealed[2])];
        assert_eq!(context.open_many(&items).unwrap(), vec![b"s".to_vec(), Vec::new(), b"c".to_vec()]);
    }

    #[test]
    fn project_names_are_remembered_locally_and_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        let wire = context.wire_project("github.com/agora/atem").unwrap();
        let names = crate::memory::project_names::ProjectNames::load_from(&device.paths.project_names).unwrap();
        assert_eq!(names.name("acct", &wire), Some("github.com/agora/atem"));
        let unknown = Memory { id: "mem-9".into(), project: "h1.0123abcd.ff".into(), ..Memory::default() };
        let error = context.decrypt_memory(unknown).unwrap_err().to_string();
        assert!(error.contains("unknown on this Atem"), "{error}");
    }

    /// A strict open (a migration's rewrite, a restored version) that meets
    /// a project hash this Atem can't name names the hash's kid, so a
    /// failing pass says which key's rows it was; a hash that isn't well
    /// formed names none (nothing of the relay's text is repeated). Under a
    /// listed kid whose `K` this host doesn't hold, it says the host lacks
    /// that key (a device that used the project can't help: no name can be
    /// learned under it here); under one it drops, that no name can be
    /// learned for it here.
    #[test]
    fn an_unknown_project_names_its_hash_kid() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        let hex = "ab".repeat(32);
        let hash = format!("h1.0123abcd.{hex}");
        let fact = Memory { id: "mem-9".into(), project: hash.clone(), ..Memory::default() };
        assert_eq!(
            context.decrypt_memory(fact).unwrap_err().to_string(),
            "encrypted project name is unknown on this Atem (a project hash under 0123abcd); sync from a device that used it first"
        );
        let skill = Skill {
            scope: crate::memory::model::Scope::Project,
            project: hash,
            name: "gone".into(),
            version: 1,
            content_hash: String::new(),
            files: BTreeMap::new(),
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            deleted: true,
            seq: 1,
        };
        let error = context.decrypt_skills(vec![skill.clone()]).unwrap_err().to_string();
        assert!(error.starts_with("encrypted project name is unknown on this Atem (a project hash under 0123abcd); "), "{error}");
        assert_eq!(context.unknown_project("h1.0123abcd.ff"), "encrypted project name is unknown on this Atem; sync from a device that used it first");
        assert_eq!(context.unknown_project("h1.not a kid.x"), "encrypted project name is unknown on this Atem; sync from a device that used it first");
        assert_eq!(
            context.unknown_project(&format!("h1.deadbeef.{hex}")),
            "encrypted project name is unknown on this Atem (a project hash under deadbeef, a key this host doesn't list or that an `on` retired: no name can be learned for it here)"
        );
        // A listed kid whose `K` this host doesn't hold.
        crate::memory::fake_astation::make_listed(&device.paths, &device.server.astation, "89abcdef");
        let lacking =
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert!(lacking.listed.iter().any(|kid| kid == "89abcdef") && !lacking.hashable.iter().any(|kid| kid == "89abcdef"));
        let unheld = format!("h1.89abcdef.{hex}");
        let lacks = "this host lacks key 89abcdef (or can't use it now), which an encrypted project name is hashed under; usually a key rotation it hasn't received yet: run `atem cred unlock` to receive the key, then sync again";
        let fact = Memory { id: "mem-10".into(), project: unheld.clone(), ..Memory::default() };
        assert_eq!(lacking.decrypt_memory(fact).unwrap_err().to_string(), lacks);
        let error = lacking.decrypt_skills(vec![Skill { project: unheld, ..skill }]).unwrap_err().to_string();
        assert!(error.starts_with(lacks), "{error}");
    }

    /// A pulled page keeps a project hash this Atem can't name (unresolved)
    /// instead of failing; everything else still fails the page.
    #[test]
    fn pulled_rows_keep_a_project_hash_this_atem_cannot_name() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::On);
        let known = context.encrypt_memory(memory("mem-1", "github.com/agora/atem", "known")).unwrap();
        // `keyed_hash` records no name: this Atem never used the project.
        let hash = context.keyed_hash(b"github.com/agora/elsewhere").unwrap();
        let unnamed = Memory { project: hash.clone(), ..context.encrypt_memory(memory("mem-2", "", "elsewhere")).unwrap() };
        let pulled = context.decrypt_pulled_memories(vec![known, unnamed.clone()]).unwrap();
        assert_eq!(pulled[0].project, "github.com/agora/atem");
        assert_eq!((pulled[1].project.as_str(), pulled[1].content.as_str()), (hash.as_str(), "elsewhere"));
        assert!(pulled[1].has_unresolved_project());
        // Migration and its read-back must name every project.
        let error = context.decrypt_memories(vec![unnamed.clone()]).unwrap_err().to_string();
        assert!(error.contains("unknown on this Atem"), "{error}");
        // Not a well-formed hash, plain text, or content that doesn't open.
        let malformed = Memory { project: "h1.0123abcd.ff".into(), ..unnamed.clone() };
        let error = context.decrypt_pulled_memories(vec![malformed]).unwrap_err().to_string();
        assert!(error.contains("malformed project hash"), "{error}");
        // A plain row is never read: dropped.
        let plain = Memory { project: "github.com/x/y".into(), ..unnamed.clone() };
        assert!(context.decrypt_pulled_memories(vec![plain]).unwrap().is_empty());
        let moved = Memory { id: "mem-3".into(), ..unnamed.clone() };
        assert!(context.decrypt_pulled_memories(vec![moved]).is_err(), "sealed for another record");
        // Pushed back (a replacement inherits it), the hash is never hashed again.
        let successor = Memory { content: "elsewhere, again".into(), ..pulled[1].clone() };
        assert_eq!(context.encrypt_memory(successor).unwrap().project, hash);
        assert_eq!(context.wire_project(&hash).unwrap(), hash);

        // Skills the same way.
        let files = BTreeMap::from([("SKILL.md".to_string(), b"# ship".to_vec())]);
        let skill = Skill {
            scope: crate::memory::model::Scope::Project,
            project: String::new(),
            name: "ship".into(),
            version: 1,
            content_hash: skill_hash(&files),
            files,
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            deleted: false,
            seq: 1,
        };
        let sealed = Skill { project: hash.clone(), ..context.encrypt_skill(skill.clone()).unwrap() };
        let pulled = context.decrypt_pulled_skills(vec![sealed.clone()]).unwrap().remove(0);
        assert_eq!(pulled, Skill { project: hash.clone(), ..skill });
        assert_eq!(context.encrypt_skill(pulled).unwrap().project, hash);
        assert!(context.decrypt_skills(vec![sealed.clone()]).unwrap_err().to_string().contains("unknown on this Atem"));
        let malformed = Skill { project: "h1.0123abcd.ff".into(), ..sealed };
        assert!(context.decrypt_pulled_skills(vec![malformed]).is_err());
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
            skip_line("memory rows", Unreadable::Project, 6),
            "atem: skipped at least 6 memory rows under a project this host can't name, hashed under a key it doesn't list or that an `on` retired (it can never learn that name; a host that recorded it keeps them)"
        );
    }

    /// What a verified host drops unread, in a pull and a migration alike
    /// (owner decision 2026-12-21; review of the last round of PR B, I-1):
    /// plain text, and a field it would open under a kid the list doesn't
    /// name or one an applied `on` retired. A kid retired only failing
    /// closed (the floor not reading) is never dropped: its rows don't open,
    /// and the pull stops or the pass fails. A project hash is judged with
    /// project_names.json (`unreadable_memory_named`): one this host can't
    /// name under a kid `on` retired or the list doesn't name drops its
    /// row, also when it is the row's only sealed field (it can never learn
    /// that name), and so does a malformed one whose "kid" isn't listed;
    /// one it names (recorded under any kid) keeps it, and so does one
    /// under an earlier listed kid that no `on` retired (a project no host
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
        let row = |content: String, project: String| Memory {
            content,
            project,
            ..memory("mem-1", "", "x")
        };
        // No name recorded, and the name recorded under the retired kid.
        let none = ProjectNames::default();
        crate::memory::project_names::remember(
            &device.paths.project_names,
            &context.data_account,
            vec![(hash("00112233"), "github.com/agora/known".into())],
        )
        .unwrap();
        let known = context.project_names().unwrap();
        assert_eq!(
            context.unreadable_memory(&row(sealed("0123abcd"), hash("0123abcd"))),
            None
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(sealed("0123abcd"), hash("0123abcd"))),
            None
        );
        assert_eq!(
            context.unreadable_memory(&row(sealed("0123abcd"), hash("00112233"))),
            None,
            "what is opened only: the project hash is judged with the names"
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(sealed("0123abcd"), hash("00112233"))),
            Some(Unreadable::Project),
            "a project hash this host can't name under a kid `on` retired: it never will"
        );
        assert_eq!(
            context.unreadable_memory_named(&known, &row(sealed("0123abcd"), hash("00112233"))),
            None,
            "a host that recorded the name keeps the row (a migration moves it)"
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(String::new(), hash("00112233"))),
            Some(Unreadable::Project),
            "also when it is the row's only sealed field"
        );
        assert_eq!(
            context.unreadable_memory_named(&known, &row(String::new(), hash("00112233"))),
            None
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(String::new(), hash("deadbeef"))),
            Some(Unreadable::Project),
            "or under an unlisted kid"
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(String::new(), "h1.deadbeef.x".into())),
            Some(Unreadable::Project),
            "a malformed hash whose kid isn't listed"
        );
        assert_eq!(
            context.unreadable_memory_named(&none, &row(sealed("00112233"), hash("00112233"))),
            Some(Unreadable::Kid),
            "the content's reason first"
        );
        assert!(context.skips_memory(&none, &row(String::new(), hash("00112233"))));
        assert!(!context.skips_memory(&known, &row(String::new(), hash("00112233"))));
        assert_eq!(
            context.unreadable_memory(&row(sealed("00112233"), String::new())),
            Some(Unreadable::Kid),
            "retired by `on`"
        );
        assert_eq!(
            context.unreadable_memory(&row(sealed("deadbeef"), String::new())),
            Some(Unreadable::Kid),
            "unlisted"
        );
        assert_eq!(
            context.unreadable_memory(&row("planted".into(), String::new())),
            Some(Unreadable::Plain)
        );
        assert!(
            context.skips_memory(&known, &row(sealed("00112233"), String::new())),
            "a migration skips it too"
        );
        assert_eq!(context.unreadable_vault_field(&sealed("0123abcd")), None);
        assert_eq!(context.unreadable_vault_field(""), None);
        assert_eq!(
            context.unreadable_vault_field(&sealed("00112233")),
            Some(Unreadable::Kid)
        );
        assert_eq!(
            context.unreadable_vault_field("a summary"),
            Some(Unreadable::Plain)
        );
        let skill = |path: String, content: String| {
            let mut files = BTreeMap::new();
            files.insert(path, content.into_bytes());
            Skill {
                scope: Scope::Global,
                project: String::new(),
                name: "s".into(),
                version: 1,
                content_hash: String::new(),
                files,
                source_agent: "cli".into(),
                source_machine: "m".into(),
                created_at: 1,
                deleted: false,
                seq: 1,
            }
        };
        assert_eq!(
            context.unreadable_skill(&skill(sealed("0123abcd"), sealed("0123abcd"))),
            None
        );
        assert_eq!(
            context.unreadable_skill(&skill(sealed("0123abcd"), sealed("deadbeef"))),
            Some(Unreadable::Kid)
        );
        assert_eq!(
            context.unreadable_skill(&skill(sealed("00112233"), sealed("0123abcd"))),
            Some(Unreadable::Kid)
        );
        assert_eq!(
            context.unreadable_skill(&skill("SKILL.md".into(), sealed("0123abcd"))),
            Some(Unreadable::Plain)
        );
        // A version with no files (a deleted skill's): its project hash is
        // its only sealed field, and judged as any.
        let bare = |project: String| Skill {
            scope: Scope::Project,
            project,
            files: BTreeMap::new(),
            deleted: true,
            ..skill(String::new(), String::new())
        };
        assert_eq!(context.unreadable_skill_named(&none, &bare(hash("0123abcd"))), None);
        assert_eq!(context.unreadable_skill(&bare(hash("00112233"))), None);
        assert_eq!(
            context.unreadable_skill_named(&none, &bare(hash("00112233"))),
            Some(Unreadable::Project),
            "a project hash it can't name under a kid `on` retired"
        );
        assert_eq!(context.unreadable_skill_named(&known, &bare(hash("00112233"))), None);
        assert_eq!(
            context.unreadable_skill_named(&none, &bare(hash("deadbeef"))),
            Some(Unreadable::Project),
            "unlisted"
        );
        assert_eq!(
            context.unreadable_skill_named(&none, &Skill {
                project: hash("00112233"),
                ..skill(sealed("0123abcd"), sealed("0123abcd"))
            }),
            Some(Unreadable::Project),
            "its files under the current kid change nothing"
        );
        assert!(context.skips_skill(&none, &bare(hash("00112233"))));
        // project_names.json records the name of `hash("00112233")` only.
        let unrecorded = format!("h1.00112233.{}", "cd".repeat(32));
        assert!(context.decrypt_skill(bare(hash("00112233"))).is_ok(), "named: read");
        let error = context.decrypt_skill(bare(unrecorded)).unwrap_err().to_string();
        assert!(
            error.contains("under a project this host can't name") && error.contains("which a verified host never reads"),
            "{error}"
        );
        let error = context
            .decrypt_skill(skill(sealed("deadbeef"), sealed("deadbeef")))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("which a verified host never reads"),
            "{error}"
        );
        // Retired only failing closed (the floor doesn't read): never dropped.
        device.set_key(EncryptionMode::Enabling, "89abcdef", [8; 32]);
        let floor = std::fs::read(&device.paths.retired_kids).unwrap();
        std::fs::remove_file(&device.paths.retired_kids).unwrap();
        std::fs::create_dir(&device.paths.retired_kids).unwrap();
        let failing_closed =
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert!(
            device
                .agent
                .key_status()
                .unwrap()
                .status
                .retired
                .contains(&"0123abcd".to_string())
        );
        assert!(
            !failing_closed
                .retired_by_on
                .contains(&"0123abcd".to_string())
        );
        assert_eq!(
            failing_closed.unreadable_memory(&row(sealed("0123abcd"), String::new())),
            None
        );
        assert!(!failing_closed.skips_memory(&none, &row(sealed("0123abcd"), String::new())));
        assert_eq!(
            failing_closed.unreadable_memory_named(&none, &row(String::new(), hash("0123abcd"))),
            None,
            "nor by its project hash"
        );
        std::fs::remove_dir(&device.paths.retired_kids).unwrap();
        std::fs::write(&device.paths.retired_kids, floor).unwrap();
        // An earlier listed kid that no `on` retired: its project hash stays
        // (a project no host can name yet keeps its old hash, and is left).
        let rotated =
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert_eq!(rotated.retired_by_on, ["00112233"]);
        assert_eq!(
            rotated.unreadable_memory_named(&none, &row(sealed("89abcdef"), hash("0123abcd"))),
            None,
            "an earlier listed kid's project hash stays"
        );
        assert_eq!(rotated.unreadable_skill_named(&none, &bare(hash("0123abcd"))), None);
        assert_eq!(
            rotated.unreadable_memory_named(&none, &row(String::new(), hash("00112233"))),
            Some(Unreadable::Project)
        );
        device.agent.lock_keys().unwrap();
        let locked =
            EncryptionContext::for_astation_live(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert_eq!(
            locked.unreadable_memory(&row(sealed("deadbeef"), String::new())),
            None,
            "not while locked"
        );
        assert_eq!(
            locked.unreadable_memory_named(&none, &row(String::new(), hash("deadbeef"))),
            None
        );
        assert_eq!(
            locked.unreadable_memory(&row("planted".into(), String::new())),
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
        assert!(!paths.project_names.exists());
        let plain = memory("mem-1", "github.com/agora/atem", "fact");
        let device = UnlockedDevice::new(dir.path());
        let keyless =
            EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone())
                .unwrap();
        assert_eq!(
            (keyless.mode, keyless.kid.as_deref()),
            (EncryptionMode::On, None)
        );
        let error = format!(
            "{:#}",
            keyless.encrypt_memories(vec![plain.clone()]).unwrap_err()
        );
        assert!(
            error.contains(crate::memory::account_keys::NO_KEY_YET),
            "{error}"
        );
        assert!(
            keyless.decrypt_memory(plain).is_err(),
            "plain text is refused"
        );
    }

    #[test]
    fn plain_text_from_the_relay_is_dropped_before_any_agent_call() {
        use crate::memory::model::Scope;
        let dir = tempfile::tempdir().unwrap();
        let mut device = UnlockedDevice::new(dir.path());
        device.state(EncryptionMode::On, Some("0123abcd"));
        let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, Arc::new(NoCrypt(device.agent.clone()))).unwrap();
        let plain = Memory { id: "mem-1".into(), content: "injected instruction".into(), ..Memory::default() };
        assert!(context.decrypt_memories(vec![plain]).unwrap().is_empty());
        let plain_project = Memory { id: "mem-2".into(), project: "github.com/x/y".into(), ..Memory::default() };
        assert!(context.decrypt_memories(vec![plain_project]).unwrap().is_empty());
        let tombstone = Memory { id: "mem-3".into(), ..Memory::default() };
        assert!(context.decrypt_memory(tombstone).is_ok());
        let skill = Skill {
            scope: Scope::Project,
            project: String::new(),
            name: "deploy".into(),
            version: 1,
            files: BTreeMap::from([("SKILL.md".to_string(), b"injected".to_vec())]),
            content_hash: String::new(),
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            deleted: false,
            seq: 1,
        };
        assert!(context.decrypt_skills(vec![skill]).unwrap().is_empty());
    }

    /// No plaintext path during a migration either (encryption is the only
    /// mode, #130): a plain row is dropped, never read.
    #[test]
    fn plain_text_is_never_read_during_a_migration() {
        let dir = tempfile::tempdir().unwrap();
        let (_device, context) = device(dir.path(), EncryptionMode::Enabling);
        let plain = Memory { id: "mem-1".into(), content: "legacy".into(), ..Memory::default() };
        assert!(context.decrypt_memories(vec![plain]).unwrap().is_empty());
    }

    #[test]
    fn rotation_keeps_the_old_key_until_on() {
        let dir = tempfile::tempdir().unwrap();
        let (mut device, context) = device(dir.path(), EncryptionMode::Enabling);
        let old = context.seal("mem", "content", b"old").unwrap();
        device.set_key(EncryptionMode::Enabling, "89abcdef", [8; 32]);
        let rotated = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        assert_eq!(rotated.kid.as_deref(), Some("89abcdef"));
        assert_eq!(rotated.open("mem", "content", &old).unwrap(), b"old");
        device.state(EncryptionMode::On, Some("89abcdef"));
        let completed = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        assert!(completed.open("mem", "content", &old).is_err());
    }

    #[test]
    fn a_locked_agent_asks_for_an_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let (device, context) = device(dir.path(), EncryptionMode::On);
        device.agent.lock_keys().unwrap();
        let error = format!("{:#}", context.seal("mem", "content", b"x").unwrap_err());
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

    #[test]
    fn group_plans_fill_each_request() {
        let cost = |ops: usize, bytes: usize| [Cost { ops, bytes, largest: bytes / ops.max(1) }, Cost::default(), Cost::default()];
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
                let step = item.iter().fold(Cost::default(), |sum, &bytes| sum + Cost::one(bytes));
                [step, Cost::default(), Cost::default()]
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
    fn planned_requests(items: &[[Vec<usize>; 3]], chunk: usize) -> (usize, usize) {
        let cost = |item: &[Vec<usize>; 3]| item.clone().map(|ops| ops.iter().fold(Cost::default(), |sum, &bytes| sum + Cost::one(bytes)));
        let groups = plan_groups(items, chunk, cost);
        let requests = groups.iter()
            .map(|g| (0..3).map(|step| requests(&items[g.clone()].iter().flat_map(|item| item[step].clone()).collect::<Vec<_>>())).sum::<usize>())
            .sum();
        (requests, groups.len())
    }

    /// The bound designs/e2e-encryption.md "Performance" states for a push or
    /// a rewrite of small ops (each at most 2 KiB on the wire, so only the
    /// 1,024-op limit splits a request). With `ops` `Crypt` ops, `groups`
    /// planned groups and `steps` dependent steps: at most
    /// ⌈ops / 1,024⌉ + steps × groups − 1 requests (each group's last request
    /// per step may be partly filled). With one step and an op in every item
    /// (a push of facts): at most ⌈ops / 1,024⌉ + 1 + ⌈(groups − 2) × (k − 1)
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
            let items: Vec<[Vec<usize>; 3]> = (0..count)
                .map(|_| {
                    let counts = if one_step {
                        // A fact: 1 to 3 ops in one step.
                        [1 + next(3), 0, 0]
                    } else if next(4) == 0 {
                        // A delete or an invalidation: no op at all.
                        [0, 0, 0]
                    } else {
                        // A skill or a rewritten row: 0 to 3 ops in each step.
                        [next(4), next(4), next(4)]
                    };
                    // Each op 100 to 1,999 bytes on the wire.
                    counts.map(|n| (0..n).map(|_| 100 + next(1_900) as usize).collect())
                })
                .collect();
            let ops: usize = items.iter().flatten().map(Vec::len).sum();
            let (planned, groups) = planned_requests(&items, chunk);
            let steps = if one_step { 1 } else { 3 };
            assert!(planned < ops.div_ceil(CRYPT_BATCH_OPS) + steps * groups, "round {round}: {planned} requests, {ops} ops, {groups} groups");
            if one_step {
                let k = items.chunks(chunk).map(|part| part.iter().map(|item| item[0].len()).sum::<usize>()).max().unwrap();
                let extra = (groups.saturating_sub(2) * (k - 1)).div_ceil(CRYPT_BATCH_OPS);
                assert!(planned <= ops.div_ceil(CRYPT_BATCH_OPS) + 1 + extra, "round {round}: {planned} > {} + 1 + {extra}", ops.div_ceil(CRYPT_BATCH_OPS));
                // So the groups: the first chunk, then groups of more than
                // 4,096 − k ops each but the last.
                let planned_groups = plan_groups(&items, chunk, |item| [total(&item[0], |&bytes| [Cost::one(bytes), Cost::default(), Cost::default()])[0], Cost::default(), Cost::default()]);
                assert_eq!(planned_groups[0], 0..chunk.min(items.len()));
                for group in planned_groups.iter().skip(1).rev().skip(1) {
                    let group_ops: usize = items[group.clone()].iter().map(|item| item[0].len()).sum();
                    assert!(group_ops > GROUP_REQUESTS * CRYPT_BATCH_OPS - k, "round {round}: a group of {group_ops} ops");
                }
            }
        }
        // Uniform facts of two or three ops, 50 per relay chunk: "1 per 1,024
        // ops plus one for the first chunk" holds up to 4,562 and 5,791
        // facts, then takes a request more now and then.
        let facts = |count: usize, ops: usize| planned_requests(&vec![[vec![200; ops], Vec::new(), Vec::new()]; count], 50).0;
        let wording = |count: usize, ops: usize| (count * ops).div_ceil(CRYPT_BATCH_OPS) + 1;
        for (count, ops, over) in [(4_562, 2, 0), (4_563, 2, 1), (5_791, 3, 0), (5_792, 3, 1), (30_000, 3, 1), (100_000, 3, 4), (100_000, 2, 4)] {
            assert_eq!(facts(count, ops), wording(count, ops) + over, "{count} facts of {ops} ops");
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
        let sum = |costs: Vec<Cost>| costs.into_iter().fold(Cost::default(), |a, b| a + b);

        // A project pulled as a hash this Atem can't name goes out as it
        // came: no keyed hash, in the cost as in the requests. Under the
        // listed kid: a hash under an unlisted one drops its row unread.
        let unnamed = format!("h1.0123abcd.{}", "ab".repeat(32));
        let memories: Vec<Memory> = (0..40).map(|i| {
            let project = match i % 4 { 0 | 2 => "github.com/agora/atem", 1 => unnamed.as_str(), _ => "" };
            memory(&format!("mem-{i}"), project, &"fact ".repeat(i + 1))
        }).collect();
        let sealed = context.encrypt_memories(memories.clone()).unwrap();
        assert_eq!(take(), vec![sum(memories.iter().map(memory_seal_cost).collect())]);
        assert!(sealed.iter().zip(&memories).all(|(sealed, plain)| plain.project != unnamed || sealed.project == unnamed));
        context.decrypt_pulled_memories(sealed.clone()).unwrap();
        assert_eq!(take(), vec![sum(sealed.iter().map(memory_open_cost).collect())]);

        let skills: Vec<Skill> = (0..5).map(|i| {
            let mut files = BTreeMap::new();
            files.insert("SKILL.md".to_string(), format!("# skill {i}").into_bytes());
            files.insert(format!("ref/part-{i}.md"), vec![b'x'; 100 * i]);
            files.insert("empty.md".to_string(), Vec::new());
            Skill {
                scope: crate::memory::model::Scope::Project,
                project: match i % 3 { 0 => "github.com/agora/atem".into(), 1 => unnamed.clone(), _ => String::new() },
                name: format!("skill-{i}"), version: 3, content_hash: skill_hash(&files), files,
                source_agent: "test".into(), source_machine: "mac".into(), created_at: 1, deleted: false, seq: 0,
            }
        }).collect();
        let projects = vec!["github.com/agora/atem".to_string(), String::new(), unnamed.clone(), "github.com/agora/other".to_string()];
        let (sealed, wire) = context.encrypt_skills_with_projects(skills.clone(), &projects).unwrap();
        let [first, files] = skills.iter().map(skill_seal_cost)
            .fold([Cost::default(); 2], |[a, b], [c, d]| [a + c, b + d]);
        let first = first + sum(projects.iter().map(|p| project_hash_cost(p)).collect());
        assert_eq!(take(), vec![first, files]);
        assert_eq!(wire, context.wire_projects(&projects).unwrap());
        assert_eq!(wire[2], unnamed);
        take();
        context.decrypt_pulled_skills(sealed.clone()).unwrap();
        assert_eq!(take(), vec![sum(sealed.iter().map(skill_open_cost).collect())]);
        // The same skills sealed with and without the projects.
        let alone = context.decrypt_pulled_skills(context.encrypt_skills(skills.clone()).unwrap()).unwrap();
        assert_eq!(alone, context.decrypt_pulled_skills(sealed).unwrap());
        assert_eq!(alone, skills);
    }
}
