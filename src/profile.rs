//! This user's profile: where its files are (`paths.rs` is the layout), its
//! settings, the `Sources` every command reads, and its start ([`ready`]).
use anyhow::{Context, Result, anyhow, bail};
use std::io::{self, ErrorKind};
use std::path::Path;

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
/// before anything else looks at it: a new user gets one with this layout's
/// mark. Files without the mark aren't this Atem's: an error, and nothing
/// changes.
pub fn ready() -> Result<()> {
    ready_in(&AtemConfig::config_dir())
}

/// Whether there is a profile of this layout, for a command that must not
/// make one (`atem --version`).
pub fn is_ready() -> bool {
    is_current(&AtemConfig::config_dir()).unwrap_or(false)
}

/// [`ready`] for the profile at `dir`.
fn ready_in(dir: &Path) -> Result<()> {
    // Before the mark is looked for: it is a profile's first file, so whoever
    // sees another one, of a first command at the same time, sees it too.
    let held = holds_files(dir).with_context(|| format!("couldn't read {}", dir.display()))?;
    if is_current(dir)? {
        return Ok(());
    }
    if held {
        bail!(
            "{} holds files but no `layout` file of this version of Atem, so nothing was changed; move them elsewhere, then run this command again",
            dir.display()
        );
    }
    make(dir).with_context(|| format!("couldn't make a profile at {}", dir.display()))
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

/// A new profile at `dir`: its directory and the mark.
pub(crate) fn make(dir: &Path) -> io::Result<()> {
    paths::create_private_dir(dir)?;
    let mark = ProfilePaths::in_dir(dir).mark;
    daemon::write_private(&mark, format!("{}\n", paths::LAYOUT).as_bytes())
}

/// Whether `dir` holds files: anything but what a [`make`] that was cut short
/// leaves (`daemon::write_private`'s temporary file), the boot service's log,
/// which is opened before its runtime runs, and a mounted volume's own
/// `lost+found`.
fn holds_files(dir: &Path) -> io::Result<bool> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let name = entry?.file_name();
        let name = name.as_encoded_bytes();
        let none =
            name.starts_with(b"layout.tmp") || matches!(name, b"runtime.log" | b"lost+found");
        if !none {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
