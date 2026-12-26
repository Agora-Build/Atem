//! This user's profile: where its files are (`paths.rs` is the layout), its
//! settings, the `Sources` every command reads, and its start ([`ready`]).
use anyhow::{Context, Result, anyhow, bail};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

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
/// and two lines say so. Nothing in it is read, converted or removed, and
/// nothing is moved while a process of the older Atem works in it.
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
fn ready_in(dir: &Path, make: impl Fn(&Path) -> io::Result<()>) -> Result<Option<String>> {
    if is_current(dir)? {
        return Ok(None);
    }
    // One command does it; any other waits here and then finds it done.
    if let Some(parent) = dir.parent() {
        paths::create_private_dir(parent)
            .with_context(|| format!("couldn't make {}", parent.display()))?;
    }
    let lock = paths::profile_lock(dir);
    let _lock =
        daemon::lock_waiting(&lock).with_context(|| format!("couldn't lock {}", lock.display()))?;
    if is_current(dir)? {
        return Ok(None);
    }
    let old = holds_files(dir).with_context(|| format!("couldn't read {}", dir.display()))?;
    let (taken, free) = older_profiles(dir)?;
    if old {
        refuse_while_in_use(dir)?;
        std::fs::rename(dir, &free).with_context(|| {
            format!(
                "couldn't set the older Atem's profile aside, so it is unchanged; move what {} holds away yourself, then run this command again",
                dir.display()
            )
        })?;
    }
    if let Err(error) = make(dir) {
        let mut why = format!("couldn't make a new profile at {}: {error}", dir.display());
        if old {
            // Back to where it was. Only an empty directory is ever removed.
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

/// Whether the profile at `dir` has this layout's mark.
fn is_current(dir: &Path) -> Result<bool> {
    let mark = ProfilePaths::in_dir(dir).mark;
    match std::fs::read(&mark) {
        Ok(bytes) => Ok(bytes.trim_ascii() == paths::LAYOUT.to_string().as_bytes()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(anyhow!(error).context(format!("couldn't read {}", mark.display()))),
    }
}

/// A new profile at `dir`: its directory and the mark.
pub(crate) fn make(dir: &Path) -> io::Result<()> {
    paths::create_private_dir(dir)?;
    let mark = ProfilePaths::in_dir(dir).mark;
    daemon::write_private(&mark, format!("{}\n", paths::LAYOUT).as_bytes())?;
    // The move and the mark outlast a power cut. Some file systems can't
    // sync a directory.
    for dir in [Some(dir), dir.parent()].into_iter().flatten() {
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// Whether `dir` holds anything but a mark whose writing was cut short
/// (`daemon::write_private`'s temporary file).
fn holds_files(dir: &Path) -> io::Result<bool> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        if !entry?
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"layout.tmp")
        {
            return Ok(true);
        }
    }
    Ok(false)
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
/// `atem` command of this build stops one, so `kill` does.
fn refuse_while_in_use(dir: &Path) -> Result<()> {
    let mut locks = vec![
        (
            "its runtime".to_string(),
            crate::runtime::files(dir, None).lock,
        ),
        (
            "its cred agent".to_string(),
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
                locks.push((format!("the worker of its session {session}"), lock));
            }
        }
    }
    let mut running = Vec::new();
    let mut pids = Vec::new();
    for (name, lock) in locks {
        match daemon::lock_is_held(&lock) {
            Some(false) => {}
            None if !exists(&lock)? => {}
            None => bail!(
                "couldn't tell whether an older Atem still runs: {} can't be opened. Nothing was moved",
                lock.display()
            ),
            Some(true) => match daemon::read_lock_pid(&lock) {
                Some(pid) => {
                    running.push(format!("  {name}, process {pid}"));
                    pids.push(pid.to_string());
                }
                None => running.push(format!("  {name}, which is starting or stopping")),
            },
        }
    }
    if running.is_empty() {
        return Ok(());
    }
    running.sort();
    let stop = if pids.is_empty() {
        "Run this command again in a moment.".to_string()
    } else {
        format!(
            "Stop it with `kill {}` (an agent's session ends with its worker), then run this command again.",
            pids.join(" ")
        )
    };
    bail!(
        "an older Atem still runs with the profile {}, so nothing was moved:\n{}\n{stop}",
        dir.display(),
        running.join("\n")
    )
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
