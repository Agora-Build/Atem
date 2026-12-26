//! This user's profile: where its files are (`paths.rs` is the layout), its
//! settings, the `Sources` every command reads, and its start ([`ready`]).
use anyhow::{Context, Result, anyhow, bail};
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use atem_client::identity::{DisplayName, atem_id_ok};

use crate::config::AtemConfig;
use crate::daemon;
use crate::paths::{self, CredPaths, ProfilePaths};

impl ProfilePaths {
    /// This user's profile.
    pub fn default_paths() -> Self {
        Self::in_dir(&AtemConfig::config_dir())
    }
}

impl CredPaths {
    /// This user's cred directory.
    pub fn default_paths() -> Self {
        Self::in_dir(&AtemConfig::config_dir())
    }
}

/// A profile: its settings and files, and which running processes may be
/// asked about it. `current()` is this user's profile;
/// `in_dir` a profile directory (tests).
#[derive(Debug, Clone)]
pub struct Sources {
    /// Connection settings (`pair` connects with them).
    pub config: AtemConfig,
    /// Every file of the profile.
    pub paths: ProfilePaths,
    /// Ask an already running cred agent whether the keys are unlocked
    /// (never starts one). Off in tests, so they never reach the user's agent.
    pub query_agent: bool,
    /// Ask an already running `atem runtime` here for its link and sessions
    /// (never starts one). `None` in tests unless they set it.
    pub runtime: Option<crate::runtime::client::Locator>,
    /// What this process may do about the runtime's service
    /// (`service::find`). `None` in tests.
    pub service: Option<crate::service::Lookup>,
}

impl Sources {
    /// This user's profile: `config.toml` with its env overrides and the
    /// profile's files.
    pub fn current() -> Result<Self> {
        Ok(Self {
            config: AtemConfig::load()?,
            paths: ProfilePaths::default_paths(),
            query_agent: true,
            runtime: Some(crate::runtime::client::Locator::default_paths()),
            service: crate::service::find(),
        })
    }

    /// A profile directory: its `config.toml` (no env overrides), and every
    /// file in it. Never queries a cred agent.
    #[cfg(test)]
    pub fn in_dir(dir: &Path) -> Self {
        let paths = ProfilePaths::in_dir(dir);
        let config = std::fs::read_to_string(&paths.config)
            .ok()
            .and_then(|content| toml::from_str(&content).ok())
            .unwrap_or_default();
        Self {
            config,
            paths,
            query_agent: false,
            runtime: None,
            service: None,
        }
    }
}

/// The start of every command that reads or writes the profile (`main`),
/// before anything else looks at it. A profile without this layout's mark is
/// an older Atem's: it is set aside whole, a new one is made with the mark,
/// and two lines say so. The host stays the same one ([`identity`]); nothing
/// else in the older profile is read, converted or removed, and nothing is
/// moved while a process of the older Atem works in it.
pub fn ready() -> Result<()> {
    if let Some(note) = ready_in(&AtemConfig::config_dir(), make)? {
        eprintln!("{note}");
    }
    Ok(())
}

/// Whether there is a profile of this layout, for a command that must not
/// make one or set one aside (`atem --version`).
pub fn is_ready() -> bool {
    is_current(&AtemConfig::config_dir()).unwrap_or(false)
}

/// [`ready`] for the profile at `dir`, which `make` makes; what to say.
fn ready_in(dir: &Path, make: impl Fn(&Path, &str) -> io::Result<()>) -> Result<Option<String>> {
    if is_current(dir)? {
        return Ok(None);
    }
    refuse_another_users(dir)?;
    // One command does it; any other waits here and then finds it done.
    if let Some(parent) = dir.parent() {
        paths::create_private_dir(parent)
            .with_context(|| format!("couldn't make {}", parent.display()))?;
    }
    let lock = paths::profile_lock(dir);
    let lock =
        daemon::lock_waiting(&lock).with_context(|| format!("couldn't lock {}", lock.display()));
    if is_current(dir)? {
        return Ok(None);
    }
    let (taken, free) = older_profiles(dir)?;
    let mut kept = taken.as_deref().map(identity).unwrap_or_default();
    let old =
        holds_files(dir, &kept).with_context(|| format!("couldn't read {}", dir.display()))?;
    let unchanged = || {
        format!(
            "couldn't set the older Atem's profile aside, so it is unchanged; move what {} holds to {} yourself, then run this command again",
            dir.display(),
            free.display()
        )
    };
    // Held to the end. With nothing to move the mark needs no lock: a mounted
    // volume may be in a directory this user can't write.
    let _lock = match lock {
        Err(error) if old => return Err(error.context(unchanged())),
        lock => lock.ok(),
    };
    if old {
        refuse_while_in_use(dir)?;
        let own = identity(dir);
        if !own.is_empty() {
            kept = own;
        }
        std::fs::rename(dir, &free).with_context(unchanged)?;
    }
    if let Err(error) = make(dir, &kept) {
        let mut why = format!("couldn't make a new profile at {}: {error}", dir.display());
        if old {
            // Back to where it was. Only what `make` wrote is ever removed.
            if is_kept(dir, &kept) {
                let _ = std::fs::remove_file(ProfilePaths::in_dir(dir).config);
            }
            let _ = std::fs::remove_dir(dir);
            why += &match std::fs::rename(&free, dir) {
                Ok(()) => "; the older Atem's is back in its place".to_string(),
                Err(error) => format!(
                    "; the older Atem's is whole in {} (moving it back: {error})",
                    free.display()
                ),
            };
        }
        bail!(why);
    }
    // With nothing moved now, a command that ended right after its move
    // hasn't said where to.
    let aside = if old { Some(free) } else { taken };
    Ok(aside.map(|aside| {
        format!(
            "This version of Atem starts with a new profile; the older one's files are in {}.\nRun `atem pair` to pair this host again.",
            aside.display()
        )
    }))
}

/// Whether the profile at `dir` has this layout's mark. A higher number is a
/// newer Atem's, whose profile this one leaves alone.
fn is_current(dir: &Path) -> Result<bool> {
    let mark = ProfilePaths::in_dir(dir).mark;
    let bytes = match std::fs::read(&mark) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(anyhow!(error).context(format!("couldn't read {}", mark.display())));
        }
    };
    let layout: Option<u32> = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim().parse().ok());
    match layout {
        Some(layout) if layout > paths::LAYOUT => bail!(
            "a newer Atem made the profile {} (layout {layout}; this one knows {}), so nothing was changed; use that version",
            dir.display(),
            paths::LAYOUT
        ),
        layout => Ok(layout == Some(paths::LAYOUT)),
    }
}

/// An error when the profile at `dir` is another user's, as with `sudo` and
/// that user's HOME: what this user moves and makes, its owner can't use.
fn refuse_another_users(dir: &Path) -> Result<()> {
    // SAFETY: geteuid has no failure.
    let own = unsafe { libc::geteuid() };
    match dir.metadata() {
        Ok(meta) if meta.uid() != own => bail!(
            "the profile {} belongs to another user (uid {}, this is {own}), so nothing was changed; run this as the user whose profile it is",
            dir.display(),
            meta.uid()
        ),
        _ => Ok(()),
    }
}

/// The new `config.toml` of a host whose profile is set aside at `dir`: the
/// older one's `instance_id`, `atem_id` and `display_name`, each if it is one
/// by its rule today (designs/atem-identity.md), and nothing else. "" when
/// there is none, as on a new host.
fn identity(dir: &Path) -> String {
    let older = std::fs::read_to_string(ProfilePaths::in_dir(dir).config)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
        .unwrap_or_default();
    let rules: [(&str, fn(&str) -> bool); 3] = [
        ("instance_id", |id| !id.is_empty()),
        ("atem_id", atem_id_ok),
        ("display_name", |name| DisplayName::new(name).is_ok()),
    ];
    let kept: toml::Table = rules
        .into_iter()
        .filter_map(|(key, valid)| {
            let value = older.get(key)?;
            valid(value.as_str()?).then(|| (key.to_string(), value.clone()))
        })
        .collect();
    toml::to_string(&kept).unwrap_or_default()
}

/// A new profile at `dir`: its directory, a `config.toml` with the identity
/// `kept` if there is one, and last the mark.
pub(crate) fn make(dir: &Path, kept: &str) -> io::Result<()> {
    paths::create_private_dir(dir)?;
    let files = ProfilePaths::in_dir(dir);
    if !kept.is_empty() {
        daemon::write_private(&files.config, kept.as_bytes())?;
    }
    daemon::write_private(&files.mark, format!("{}\n", paths::LAYOUT).as_bytes())?;
    // The move and the mark outlast a power cut. Some file systems can't
    // sync a directory.
    for dir in [Some(dir), dir.parent()].into_iter().flatten() {
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// Whether `dir` holds files of an older Atem: anything but what a [`make`]
/// that was cut short leaves (`daemon::write_private`'s temporary files, a
/// `config.toml` with the identity `kept`) and a volume's own `lost+found`.
fn holds_files(dir: &Path, kept: &str) -> io::Result<bool> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let name = entry?.file_name();
        let name = name.as_encoded_bytes();
        let none = name.starts_with(b"layout.tmp")
            || name.starts_with(b"config.tmp")
            || name == b"lost+found"
            || (name == b"config.toml" && is_kept(dir, kept));
        if !none {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the `config.toml` in `dir` is the one [`make`] writes for `kept`.
fn is_kept(dir: &Path, kept: &str) -> bool {
    !kept.is_empty()
        && std::fs::read(ProfilePaths::in_dir(dir).config)
            .is_ok_and(|bytes| bytes == kept.as_bytes())
}

/// The last profile set aside from `dir`, if there is one, and the name the
/// next one gets: free, whatever kind of file the others are.
fn older_profiles(dir: &Path) -> Result<(Option<PathBuf>, PathBuf)> {
    let mut taken = None;
    let mut n = 1;
    loop {
        let path = paths::older_profile(dir, n);
        if !exists(&path)? {
            return Ok((taken, path));
        }
        taken = Some(path);
        n += 1;
    }
}

fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(false)
        }
        Err(error) => Err(anyhow!(error).context(format!("couldn't look at {}", path.display()))),
    }
}

/// An error that names every process of an older Atem that works in `dir`:
/// its runtime, its cred agent and its workers. Each holds a lock there, with
/// its process id in it, from before it does anything until it exits. No
/// `atem` command of this build stops one, so `kill` does; it is offered only
/// for a process confirmed to be that one (the number may be of another
/// machine or container that shares the profile, and on macOS none can be).
fn refuse_while_in_use(dir: &Path) -> Result<()> {
    let mut locks = vec![
        (
            "its runtime".to_string(),
            "runtime",
            crate::runtime::files(dir, None).lock,
        ),
        (
            "its cred agent".to_string(),
            "cred-agent",
            CredPaths::in_dir(dir).agent_lock,
        ),
    ];
    let workers = crate::runtime::worker::workers_dir(&crate::runtime::state_dir(dir));
    if exists(&workers)? {
        let unread = || format!("couldn't read {}", workers.display());
        for entry in std::fs::read_dir(&workers).with_context(unread)? {
            let lock = entry.with_context(unread)?.path();
            if lock
                .extension()
                .is_some_and(|extension| extension == "lock")
            {
                let session = lock.file_stem().unwrap_or_default().to_string_lossy();
                let name = format!("the worker of its session {session}");
                locks.push((name, "worker", lock));
            }
        }
    }
    let mut running = Vec::new();
    let mut confirmed = Vec::new();
    let mut named = false;
    for (name, subcommand, lock) in locks {
        match daemon::lock_is_held(&lock) {
            Some(false) => {}
            None if !exists(&lock)? => {}
            None => bail!(
                "couldn't tell whether an older Atem still runs: {} can't be opened. Nothing was moved",
                lock.display()
            ),
            Some(true) => match daemon::read_lock_pid(&lock) {
                Some(pid) => {
                    named = true;
                    let mut line = format!("  {name}, process {pid}");
                    if daemon::confirmed_atem_pid(pid, subcommand) {
                        confirmed.push(pid.to_string());
                    } else {
                        line += " by its lock file (check that process before you stop it)";
                    }
                    running.push(line);
                }
                None => running.push(format!("  {name}, which is starting or stopping")),
            },
        }
    }
    if running.is_empty() {
        return Ok(());
    }
    running.sort();
    let next = if named {
        let how = match confirmed.as_slice() {
            [] => "Stop it".to_string(),
            pids => format!("To stop it, run `kill {}`", pids.join(" ")),
        };
        format!(
            "Stopping it ends the work of the agents in its sessions. If you are an agent, don't: tell your user.\n{how}, then run this command again."
        )
    } else {
        "Run this command again in a moment.".to_string()
    };
    bail!(
        "an older Atem still runs with the profile {}, so nothing was moved:\n{}\n{next}",
        dir.display(),
        running.join("\n")
    )
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
