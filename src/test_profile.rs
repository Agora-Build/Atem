//! Tests never reach the user's real profile (`~/.config/atem`), runtime
//! dir or cred agent: under `cfg(test)` every function that resolves them
//! asks here, and this panics unless the test injected a temp profile
//! (`use_dir`) or a cred agent (`use_agent`) on its thread. `blocking`
//! carries them to its worker thread (`carry`/`Carried::enter`).

use crate::memory::cred_agent::CredAgentApi;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

thread_local! {
    static DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    static AGENT: RefCell<Option<Arc<dyn CredAgentApi>>> = const { RefCell::new(None) };
}

/// What a test's panic says.
pub const REAL_PROFILE: &str =
    "a test reached the real atem profile; inject a temp one with test_profile::use_dir";
pub const REAL_AGENT: &str =
    "a test reached the real cred agent; inject one with test_profile::use_agent";

/// Restores the previous injection when dropped.
#[must_use]
pub struct Scope {
    dir: Option<PathBuf>,
    agent: Option<Arc<dyn CredAgentApi>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        DIR.with(|d| *d.borrow_mut() = self.dir.take());
        AGENT.with(|a| *a.borrow_mut() = self.agent.take());
    }
}

fn scope() -> Scope {
    Scope {
        dir: DIR.with(|d| d.borrow().clone()),
        agent: AGENT.with(|a| a.borrow().clone()),
    }
}

/// `dir` stands in for `~/.config/atem` on this thread.
pub fn use_dir(dir: &Path) -> Scope {
    let scope = scope();
    DIR.with(|d| *d.borrow_mut() = Some(dir.to_path_buf()));
    scope
}

/// `agent` stands in for the user's cred agent on this thread.
pub fn use_agent(agent: Arc<dyn CredAgentApi>) -> Scope {
    let scope = scope();
    AGENT.with(|a| *a.borrow_mut() = Some(agent));
    scope
}

/// A fresh temp profile for this thread, kept until both are dropped.
pub fn temp() -> (tempfile::TempDir, Scope) {
    let dir = tempfile::Builder::new()
        .prefix("atem-profile")
        .tempdir()
        .expect("a temp profile");
    let scope = use_dir(dir.path());
    (dir, scope)
}

/// The injected profile dir; panics without one.
pub fn dir() -> PathBuf {
    DIR.with(|d| d.borrow().clone())
        .unwrap_or_else(|| panic!("{REAL_PROFILE}"))
}

/// The injected cred agent; panics without one.
pub fn agent() -> Arc<dyn CredAgentApi> {
    AGENT
        .with(|a| a.borrow().clone())
        .unwrap_or_else(|| panic!("{REAL_AGENT}"))
}

/// This thread's injections, for another thread.
#[derive(Clone)]
pub struct Carried {
    dir: Option<PathBuf>,
    agent: Option<Arc<dyn CredAgentApi>>,
}

pub fn carry() -> Carried {
    Carried {
        dir: DIR.with(|d| d.borrow().clone()),
        agent: AGENT.with(|a| a.borrow().clone()),
    }
}

impl Carried {
    pub fn enter(self) -> Scope {
        let scope = scope();
        DIR.with(|d| *d.borrow_mut() = self.dir);
        AGENT.with(|a| *a.borrow_mut() = self.agent);
        scope
    }
}

/// The injected agent behind the `Box` `default_agent` returns.
pub struct Injected(pub Arc<dyn CredAgentApi>);

impl CredAgentApi for Injected {
    fn call(
        &self,
        request: crate::memory::cred_agent::Request,
    ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
        self.0.call(request)
    }

    fn lock_and_stop(&self) -> anyhow::Result<bool> {
        self.0.lock_and_stop()
    }
}

/// Starts `/usr/bin/python3 -I` once per process, with the modules the fake
/// agents and CLIs import, and waits for it (bounded: 300 s). A test whose
/// own timer includes a first start of Python calls this before its clock
/// starts. Under Rosetta (the x86_64-apple-darwin tests on an arm64 Mac,
/// where children of this process run as x86_64 too) every binary and
/// library is translated on its first use, which takes about a minute while
/// the tests that need it all start at once; that one-time cost then counts
/// against no wait for what a test checks.
pub fn python_ready() {
    static READY: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    READY.get_or_init(|| {
        let mut child = std::process::Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-c",
                "import json, os, select, signal, subprocess, sys, time, tty, uuid, urllib.request",
            ])
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("the fake agents need /usr/bin/python3");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        loop {
            match child.try_wait().unwrap() {
                Some(status) => {
                    assert!(status.success(), "python3 failed: {status}");
                    break;
                }
                None if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50))
                }
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("python3 did not start within 300 s");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_profile_and_agent_are_out_of_reach() {
        let profile = std::panic::catch_unwind(crate::config::AtemConfig::config_dir);
        assert!(
            profile.is_err(),
            "config_dir resolved without an injected profile"
        );
        assert!(std::panic::catch_unwind(crate::paths::ProfilePaths::default_paths).is_err());
        assert!(std::panic::catch_unwind(crate::profile::Sources::current).is_err());
        assert!(std::panic::catch_unwind(crate::paths::CredPaths::default_paths).is_err());
        assert!(std::panic::catch_unwind(crate::rtc_test_server::servers_dir).is_err());
        assert!(std::panic::catch_unwind(crate::memory::cred_agent::default_agent).is_err());
        assert!(std::panic::catch_unwind(crate::memory::cred_agent::running_agent).is_err());
        assert!(std::panic::catch_unwind(crate::memory::agent_socket::agent_socket_path).is_err());
        assert!(std::panic::catch_unwind(crate::chat::claude::hooks::session_dir_root).is_err());
        // Injected: the temp profile.
        let temp = tempfile::tempdir().unwrap();
        let _scope = use_dir(temp.path());
        assert_eq!(crate::config::AtemConfig::config_dir(), temp.path());
        assert_eq!(
            crate::paths::ProfilePaths::default_paths().config,
            crate::paths::ProfilePaths::in_dir(temp.path()).config
        );
    }

    #[test]
    fn blocking_work_keeps_the_injection() {
        let temp = tempfile::tempdir().unwrap();
        let _scope = use_dir(temp.path());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = runtime
            .block_on(crate::memory::cred_agent::blocking(|| {
                Ok(crate::config::AtemConfig::config_dir())
            }))
            .unwrap();
        assert_eq!(dir, temp.path());
    }
}
