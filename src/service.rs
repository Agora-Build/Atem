//! `atem runtime` started with the machine: one per-user service for the
//! user's default profile (a systemd user unit on Linux, a LaunchAgent on
//! macOS), installed by `atem pair` and removed by `atem unpair`. Commands
//! are data run through a [`Runner`], which tests replace with a recorder.
//!
//! `ATEM_SERVICE=off` installs, removes and calls nothing. A process whose
//! `HOME` isn't its account's home runs another profile, which the service
//! doesn't serve: nothing happens there either.
use std::ffi::OsString;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::pty_open::{Account, account};

pub const UNIT: &str = "atem-runtime.service";
pub const LABEL: &str = "build.agora.atem.runtime";
const LINGER_DIR: &str = "/var/lib/systemd/linger";
/// How long a [`Cmd::until_fails`] is run again. launchd kills a job that
/// hasn't exited 20 s after it was told to.
const GONE_WAIT: Duration = Duration::from_secs(25);

/// One command: a program and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: &'static str,
    pub args: Vec<String>,
    /// A failure doesn't stop the action.
    pub may_fail: bool,
    /// Run again while it succeeds, for up to [`GONE_WAIT`].
    pub until_fails: bool,
    /// Run when this one fails: the action goes on when either succeeds.
    pub or_else: Option<Box<Cmd>>,
}

impl Cmd {
    fn new(program: &'static str, args: &[&str]) -> Self {
        Self {
            program,
            args: args.iter().map(|arg| arg.to_string()).collect(),
            may_fail: false,
            until_fails: false,
            or_else: None,
        }
    }

    fn may_fail(mut self) -> Self {
        self.may_fail = true;
        self
    }

    fn until_fails(mut self) -> Self {
        self.until_fails = true;
        self.may_fail()
    }

    fn or_else(mut self, other: Cmd) -> Self {
        self.or_else = Some(Box::new(other));
        self
    }

    fn text(&self) -> String {
        format!("{} {}", self.program, self.args.join(" "))
    }
}

pub trait Runner {
    /// Runs `cmd`; the error is one line.
    fn run(&self, cmd: &Cmd) -> Result<(), String>;
}

/// Really runs commands.
pub struct System;

impl Runner for System {
    fn run(&self, cmd: &Cmd) -> Result<(), String> {
        let until = Instant::now() + GONE_WAIT;
        loop {
            let result = Self::once(cmd);
            if !cmd.until_fails || result.is_err() || Instant::now() >= until {
                return result;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl System {
    fn once(cmd: &Cmd) -> Result<(), String> {
        let output = std::process::Command::new(cmd.program)
            .args(&cmd.args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| format!("`{}`: {error}", cmd.text()))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let why = stderr.lines().find(|line| !line.trim().is_empty());
        Err(match why {
            Some(why) => format!("`{}`: {}", cmd.text(), why.trim()),
            None => format!("`{}`: {}", cmd.text(), output.status),
        })
    }
}

fn run_all(runner: &impl Runner, commands: &[Cmd]) -> Result<(), String> {
    for cmd in commands {
        let result = match (runner.run(cmd), &cmd.or_else) {
            (Err(error), Some(other)) => runner
                .run(other)
                .map_err(|other| format!("{error}; {other}")),
            (result, _) => result,
        };
        if let Err(error) = result
            && !cmd.may_fail
        {
            return Err(error);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Macos,
}

/// The service of this user's default profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    platform: Platform,
    /// The unit or plist.
    file: PathBuf,
    /// This build's executable.
    exe: PathBuf,
    home: PathBuf,
    path_env: String,
    user: String,
    uid: u32,
    linger_dir: PathBuf,
}

/// What this process may do about the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// `ATEM_SERVICE=off`.
    Off,
    Here(Service),
}

/// This process's [`Lookup`]; `None` where there is no service (another
/// profile).
pub fn find() -> Option<Lookup> {
    // Unit tests never reach the real service.
    if cfg!(test) {
        return None;
    }
    let platform = if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    };
    let exe = std::env::current_exe().ok()?;
    let account = account(unsafe { libc::getuid() });
    locate(platform, |name| std::env::var_os(name), account, exe)
}

fn locate(
    platform: Platform,
    var: impl Fn(&str) -> Option<OsString>,
    account: Option<Account>,
    exe: PathBuf,
) -> Option<Lookup> {
    if var("ATEM_SERVICE").is_some_and(|value| value == "off") {
        return Some(Lookup::Off);
    }
    let account = account?;
    let home = PathBuf::from(var("HOME")?);
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !home.is_absolute() || real(&home) != real(&account.home) {
        return None;
    }
    let file = match platform {
        Platform::Linux => var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| home.join(".config"))
            .join("systemd/user")
            .join(UNIT),
        Platform::Macos => home
            .join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist")),
    };
    // Linux names a replaced executable "<path> (deleted)".
    let exe = match exe.to_str().and_then(|exe| exe.strip_suffix(" (deleted)")) {
        Some(path) => PathBuf::from(path),
        None => exe,
    };
    Some(Lookup::Here(Service {
        platform,
        file,
        exe,
        home,
        path_env: var("PATH")
            .and_then(|path| path.into_string().ok())
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
        user: account.name,
        uid: account.uid,
        linger_dir: PathBuf::from(LINGER_DIR),
    }))
}

/// `atem pair`: installs the service; the line to print, `None` when there
/// is none to install.
pub fn after_pair(lookup: Option<&Lookup>, runner: &impl Runner) -> Option<String> {
    match lookup? {
        Lookup::Off => None,
        Lookup::Here(service) => Some(service.install(runner)),
    }
}

/// `atem pair` on an already paired host: installs a missing service.
pub fn install_if_missing(lookup: Option<&Lookup>, runner: &impl Runner) -> Option<String> {
    match lookup? {
        Lookup::Here(service) if !service.usable() => Some(service.install(runner)),
        _ => None,
    }
}

/// `atem unpair`: removes the service; the line to print, `None` when none
/// was installed.
pub fn after_unpair(lookup: Option<&Lookup>, runner: &impl Runner) -> Option<String> {
    match lookup? {
        Lookup::Off => None,
        Lookup::Here(service) => service.uninstall(runner),
    }
}

/// How the runtime is started through its service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The service as installed: its file isn't rewritten and nothing
    /// running is restarted. A frontend's way back after a restart: the
    /// client that asked for the restart starts the next runtime, and a
    /// frontend of an older build must never move the unit back to its own
    /// build and restart that runtime.
    Installed,
    /// The unit moved to this build first.
    ThisBuild,
    /// As `ThisBuild`, after a runtime was stopped to be replaced.
    Restart,
}

/// Starts the runtime through a usable service, as `how` says. `None`: no
/// service, so the caller starts the runtime itself.
pub fn start(
    lookup: Option<&Lookup>,
    runner: &impl Runner,
    how: Start,
) -> Option<Result<(), String>> {
    match lookup? {
        Lookup::Here(service) if service.usable() => Some(service.start(runner, how)),
        _ => None,
    }
}

/// `atem runtime restart` with no runtime running: moves a usable service to
/// this build without a start through it. `true`: the service manager
/// started the runtime as it read the new file (launchd runs the job when
/// `bootstrap` loads it; systemd's `daemon-reload` starts nothing).
pub fn follow(lookup: Option<&Lookup>, runner: &impl Runner) -> Result<bool, String> {
    match lookup {
        Some(Lookup::Here(service)) if service.usable() && service.follow_this_build()? => {
            run_all(runner, &service.reload_commands())?;
            Ok(service.platform == Platform::Macos)
        }
        _ => Ok(false),
    }
}

/// `atem status`'s `Service:` value, from files alone.
pub fn status_line(lookup: Option<&Lookup>) -> Option<String> {
    let service = match lookup? {
        Lookup::Off => return Some("off (ATEM_SERVICE=off)".into()),
        Lookup::Here(service) => service,
    };
    let linux = service.platform == Platform::Linux;
    Some(if !service.installed() {
        "not installed: run atem pair again".into()
    } else if linux && !service.enabled() {
        "not installed: run atem pair again (the unit isn't enabled)".into()
    } else if service.program_missing() {
        "installed, but its program is missing: run atem runtime restart".into()
    } else if linux && !service.lingering() {
        // Enabled, so the user's systemd manager starts it, but that
        // manager runs only while the user is logged in.
        "installed (starts only at login: lingering is off; run atem pair again)".into()
    } else if linux {
        "installed (starts at boot)".into()
    } else {
        "installed (starts at login)".into()
    })
}

impl Service {
    fn installed(&self) -> bool {
        self.file.symlink_metadata().is_ok()
    }

    fn lingering(&self) -> bool {
        self.linger_dir.join(&self.user).exists()
    }

    /// The link `systemctl enable` makes (Linux).
    fn enable_link(&self) -> PathBuf {
        self.file.with_file_name("default.target.wants").join(UNIT)
    }

    fn enabled(&self) -> bool {
        self.enable_link().symlink_metadata().is_ok()
    }

    /// Whether the runtime may be started through it. On Linux only with
    /// lingering: without it, the user's systemd manager ends at the last
    /// logout, and the runtime and its agents with it.
    fn usable(&self) -> bool {
        self.installed() && (self.platform == Platform::Macos || self.enabled() && self.lingering())
    }

    fn program_missing(&self) -> bool {
        std::fs::read_to_string(&self.file)
            .ok()
            .and_then(|content| program_of(self.platform, &content))
            .is_some_and(|program| !program.exists())
    }

    /// `<home>/.config/atem/runtime.log`, where a detached runtime logs too.
    fn log(&self) -> PathBuf {
        self.home.join(".config/atem/runtime.log")
    }

    /// The unit or plist that runs `self.exe`.
    fn definition(&self) -> Result<String, String> {
        let text = |value: &Path| -> Result<String, String> {
            value
                .to_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{} isn't UTF-8", value.display()))
        };
        let (exe, home, log) = (text(&self.exe)?, text(&self.home)?, text(&self.log())?);
        if [&exe, &home, &log, &self.path_env]
            .iter()
            .any(|value| value.chars().any(char::is_control))
        {
            return Err("a path or PATH holds a control character".into());
        }
        // systemd runs no program whose path holds one of these, however
        // it is escaped ("Executable name contains special characters").
        if self.platform == Platform::Linux && exe.contains(['"', '\'', '\\']) {
            return Err(format!(
                "systemd runs no program whose path holds a quote or a backslash: {exe}"
            ));
        }
        Ok(match self.platform {
            Platform::Linux => unit(&exe, &home, &self.path_env, &log),
            Platform::Macos => plist(&exe, &home, &self.path_env, &log),
        })
    }

    pub fn install_commands(&self) -> Vec<Cmd> {
        match self.platform {
            Platform::Linux => vec![systemctl(&["daemon-reload"]), systemctl(&["enable", UNIT])],
            Platform::Macos => self.load_again(),
        }
    }

    /// Linux only: makes the user's services start at boot.
    pub fn linger_command(&self) -> Cmd {
        Cmd::new(
            "loginctl",
            &["--no-ask-password", "enable-linger", &self.user],
        )
    }

    /// Run before the file is removed.
    pub fn uninstall_commands(&self) -> Vec<Cmd> {
        match self.platform {
            Platform::Linux => vec![systemctl(&["disable", "--now", UNIT])],
            Platform::Macos => vec![self.bootout()],
        }
    }

    pub fn start_commands(&self) -> Vec<Cmd> {
        match self.platform {
            Platform::Linux => vec![systemctl(&["start", UNIT])],
            Platform::Macos => vec![self.kickstart(false)],
        }
    }

    /// Makes the service manager read a rewritten file.
    pub fn reload_commands(&self) -> Vec<Cmd> {
        match self.platform {
            Platform::Linux => vec![systemctl(&["daemon-reload"])],
            Platform::Macos => self.load_again(),
        }
    }

    /// `rewritten`: the file changed, so the service manager reads it again.
    pub fn restart_commands(&self, rewritten: bool) -> Vec<Cmd> {
        match self.platform {
            Platform::Linux => {
                let mut commands = Vec::new();
                if rewritten {
                    commands.push(systemctl(&["daemon-reload"]));
                }
                // Also right while systemd still counts the old one active.
                commands.push(systemctl(&["restart", UNIT]));
                commands
            }
            Platform::Macos if rewritten => {
                let mut commands = self.load_again();
                commands.push(self.kickstart(false));
                commands
            }
            Platform::Macos => vec![self.kickstart(true)],
        }
    }

    /// Makes launchd read the file, whether or not it holds the job (the
    /// `bootout` fails when it doesn't). `bootout` returns while the runtime
    /// it stops still exits, and a `bootstrap` before that end fails and
    /// leaves nothing loaded: wait until launchd no longer holds the job.
    /// Another atem command that needs the runtime may load the new file
    /// first: this `bootstrap` then fails, and the job is there.
    fn load_again(&self) -> Vec<Cmd> {
        vec![
            self.bootout().may_fail(),
            self.loaded().until_fails(),
            self.bootstrap().or_else(self.loaded()),
        ]
    }

    /// Succeeds while launchd holds the job.
    fn loaded(&self) -> Cmd {
        Cmd::new("launchctl", &["print", &self.target()])
    }

    /// `launchctl kickstart` (`kill`: of a job that may still run). It
    /// fails when launchd holds no such job: `bootstrap` then loads the
    /// file, which starts it (`RunAtLoad`).
    fn kickstart(&self, kill: bool) -> Cmd {
        let target = self.target();
        let args: &[&str] = if kill {
            &["kickstart", "-k", &target]
        } else {
            &["kickstart", &target]
        };
        Cmd::new("launchctl", args).or_else(self.bootstrap())
    }

    fn target(&self) -> String {
        format!("gui/{}/{LABEL}", self.uid)
    }

    fn bootout(&self) -> Cmd {
        Cmd::new("launchctl", &["bootout", &self.target()])
    }

    fn bootstrap(&self) -> Cmd {
        let domain = format!("gui/{}", self.uid);
        Cmd::new(
            "launchctl",
            &["bootstrap", &domain, &self.file.display().to_string()],
        )
    }

    fn write(&self, content: &str) -> io::Result<()> {
        if let Some(dir) = self.file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::daemon::write_private(&self.file, content.as_bytes())
    }

    /// The service manager would create the log readable by others.
    fn create_log(&self) {
        let log = self.log();
        if let Some(dir) = log.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(log);
    }

    fn install(&self, runner: &impl Runner) -> String {
        // An install over a service that works: its file stays unless the
        // new one is in place.
        let old = std::fs::read(&self.file).ok();
        let installed = self.definition().and_then(|content| {
            // Nothing to do, and loading it again would stop the runtime.
            if self.platform == Platform::Macos
                && old.as_deref() == Some(content.as_bytes())
                && runner.run(&self.loaded()).is_ok()
            {
                return Ok(());
            }
            self.create_log();
            self.write(&content)
                .map_err(|error| format!("{}: {error}", self.file.display()))?;
            run_all(runner, &self.install_commands()).inspect_err(|_| {
                // Nothing half installed: `atem status` goes by the file.
                let _ = match &old {
                    Some(old) => crate::daemon::write_private(&self.file, old),
                    None => std::fs::remove_file(&self.file),
                };
                if self.platform == Platform::Linux {
                    let _ = runner.run(&systemctl(&["daemon-reload"]));
                }
            })
        });
        if let Err(error) = installed {
            return format!(
                "Warning: couldn't install the Atem service ({error}); the runtime is started when a command needs it, as before."
            );
        }
        let mut line = match self.platform {
            Platform::Macos => {
                "Installed the Atem service: the runtime starts when you log in.".to_string()
            }
            Platform::Linux => {
                // Its own answer isn't enough: the file says.
                let _ = runner.run(&self.linger_command());
                if !self.lingering() {
                    let _ = run_all(runner, &[systemctl(&["disable", UNIT]).may_fail()]);
                    let _ = std::fs::remove_file(&self.file);
                    let _ = runner.run(&systemctl(&["daemon-reload"]));
                    return format!(
                        "Atem service not installed (lingering is off): run `sudo loginctl enable-linger {}`, then `atem pair` again; until then the runtime is started when a command needs it.",
                        self.user
                    );
                }
                "Installed the Atem service: the runtime starts when this machine boots."
                    .to_string()
            }
        };
        if self.profiles_name_variables() {
            line.push_str("\nNote: runtime.toml profiles list env_names, which a runtime the service starts doesn't get (they won't be set after a reboot): put them in the profile's env_file.");
        }
        line
    }

    fn profiles_name_variables(&self) -> bool {
        crate::runtime::host_work::Config::load(&self.home.join(".config/atem"))
            .config
            .profiles
            .iter()
            .any(|p| !p.env_names.is_empty())
    }

    fn uninstall(&self, runner: &impl Runner) -> Option<String> {
        if !self.installed() {
            return None;
        }
        let stopped = run_all(runner, &self.uninstall_commands());
        if let Err(error) = std::fs::remove_file(&self.file) {
            return Some(format!(
                "Warning: couldn't remove the Atem service ({}: {error}).",
                self.file.display()
            ));
        }
        if self.platform == Platform::Linux {
            let _ = runner.run(&systemctl(&["daemon-reload"]));
        }
        Some(match stopped {
            Ok(()) => "Removed the Atem service.".into(),
            Err(error) => format!("Removed the Atem service's file, but {error}."),
        })
    }

    /// Rewrites the unit when the program it names isn't this build's, on
    /// every start and restart through the service but a frontend's
    /// reconnect ([`Start::Installed`]); whether it did.
    fn follow_this_build(&self) -> Result<bool, String> {
        let current = std::fs::read_to_string(&self.file)
            .map_err(|error| format!("{}: {error}", self.file.display()))?;
        if program_of(self.platform, &current).is_none_or(|program| program == self.exe) {
            return Ok(false);
        }
        // Only the program changes: PATH and HOME stay as installed.
        let content = with_program(self.platform, &current, &self.definition()?);
        self.write(&content)
            .map_err(|error| format!("{}: {error}", self.file.display()))?;
        Ok(true)
    }

    fn start(&self, runner: &impl Runner, how: Start) -> Result<(), String> {
        self.create_log();
        let rewritten = how != Start::Installed && self.follow_this_build()?;
        let commands = if how == Start::Restart || rewritten {
            self.restart_commands(rewritten)
        } else {
            self.start_commands()
        };
        run_all(runner, &commands)
    }
}

fn systemctl(args: &[&str]) -> Cmd {
    let mut cmd = Cmd::new("systemctl", &["--user"]);
    cmd.args.extend(args.iter().map(|arg| arg.to_string()));
    cmd
}

/// A value inside systemd's double quotes; `%` starts a specifier. (The
/// program's path never holds a quote or a backslash: `definition`.)
fn quoted(value: &str) -> String {
    let value = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{value}\"")
}

/// The systemd user unit. `KillMode=process`: stopping the runtime leaves
/// the agents' workers and the cred agent running.
fn unit(exe: &str, home: &str, path: &str, log: &str) -> String {
    // `:` keeps systemd from reading `$` in the path as a variable.
    let verbatim = if exe.contains('$') { ":" } else { "" };
    let exe = quoted(exe);
    let home = quoted(&format!("HOME={home}"));
    let path = quoted(&format!("PATH={path}"));
    let log = log.replace('%', "%%");
    format!(
        "# Written by `atem pair`; `atem unpair` removes it.\n\
         [Unit]\n\
         Description=Atem runtime\n\
         \n\
         [Service]\n\
         ExecStart={verbatim}{exe} runtime\n\
         Environment={home}\n\
         Environment={path}\n\
         StandardOutput=append:{log}\n\
         StandardError=append:{log}\n\
         Restart=on-failure\n\
         KillMode=process\n\
         OOMPolicy=continue\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The LaunchAgent. `AbandonProcessGroup`: as `KillMode=process`.
fn plist(exe: &str, home: &str, path: &str, log: &str) -> String {
    let (exe, home, path, log) = (xml(exe), xml(home), xml(path), xml(log));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>runtime</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>{home}</string>
        <key>PATH</key>
        <string>{path}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// The index of the line naming the program.
fn program_line(platform: Platform, lines: &[&str]) -> Option<usize> {
    match platform {
        Platform::Linux => lines.iter().position(|line| line.starts_with("ExecStart=")),
        Platform::Macos => lines
            .iter()
            .position(|line| line.trim() == "<array>")
            .map(|at| at + 1)
            .filter(|at| *at < lines.len()),
    }
}

/// The program a unit or plist of ours runs.
fn program_of(platform: Platform, content: &str) -> Option<PathBuf> {
    let lines: Vec<&str> = content.lines().collect();
    let line = lines[program_line(platform, &lines)?];
    match platform {
        Platform::Linux => {
            let quoted = line
                .strip_prefix("ExecStart=")?
                .trim_start_matches(':')
                .strip_prefix('"')?
                .strip_suffix("\" runtime")?;
            Some(quoted.replace("%%", "%").into())
        }
        Platform::Macos => {
            let value = line
                .trim()
                .strip_prefix("<string>")?
                .strip_suffix("</string>")?;
            Some(
                value
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&amp;", "&")
                    .into(),
            )
        }
    }
}

/// `current` with the program line of `fresh`.
fn with_program(platform: Platform, current: &str, fresh: &str) -> String {
    let mut lines: Vec<&str> = current.lines().collect();
    let new: Vec<&str> = fresh.lines().collect();
    if let (Some(at), Some(from)) = (program_line(platform, &lines), program_line(platform, &new)) {
        lines[at] = new[from];
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
#[path = "service_tests.rs"]
pub(crate) mod tests;
