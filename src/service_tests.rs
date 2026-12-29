//! Against a recorder and temp directories: no real service is ever touched.
use super::*;
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;

#[derive(Default)]
pub(crate) struct Recorder {
    ran: RefCell<Vec<String>>,
    /// A command whose text contains one of these fails.
    failing: Vec<&'static str>,
    /// What a successful `enable` and `enable-linger` leave behind.
    enable_link: Option<PathBuf>,
    linger_file: Option<PathBuf>,
}

impl Recorder {
    fn failing(part: &'static str) -> Self {
        Self {
            failing: vec![part],
            ..Self::default()
        }
    }

    /// Leaves the files `service`'s commands would.
    pub(crate) fn of(mut self, service: &Service) -> Self {
        self.enable_link = Some(service.enable_link());
        self.linger_file = Some(service.linger_dir.join(&service.user));
        self
    }

    pub(crate) fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.ran.borrow_mut())
    }
}

impl Runner for Recorder {
    fn run(&self, cmd: &Cmd) -> Result<(), String> {
        self.ran.borrow_mut().push(cmd.text());
        if self.failing.iter().any(|part| cmd.text().contains(part)) {
            return Err(format!("`{}`: refused", cmd.text()));
        }
        let touch = |file: &Option<PathBuf>| {
            if let Some(file) = file {
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "").unwrap();
            }
        };
        if cmd.text().contains(" enable atem") {
            touch(&self.enable_link);
        }
        if cmd.text().contains("enable-linger") {
            touch(&self.linger_file);
        }
        if cmd.text().contains(" disable ")
            && let Some(link) = &self.enable_link
        {
            let _ = std::fs::remove_file(link);
        }
        Ok(())
    }
}

pub(crate) fn service(platform: Platform, dir: &Path) -> Service {
    let exe = dir.join("bin/atem");
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::write(&exe, "").unwrap();
    Service {
        platform,
        file: match platform {
            Platform::Linux => dir.join("systemd/user").join(UNIT),
            Platform::Macos => dir.join("LaunchAgents/build.agora.atem.runtime.plist"),
        },
        exe,
        home: dir.join("home"),
        path_env: "/opt/bin:/usr/bin".into(),
        user: "ada".into(),
        uid: 501,
        linger_dir: dir.join("linger"),
    }
}

#[test]
fn the_unit_text() {
    assert_eq!(
        unit(
            "/opt/a b/atem",
            "/home/a da",
            "/a b:/usr/bin",
            "/home/a da/.config/atem/runtime.log"
        ),
        "# Written by `atem pair`; `atem unpair` removes it.\n\
         [Unit]\n\
         Description=Atem runtime\n\
         \n\
         [Service]\n\
         ExecStart=\"/opt/a b/atem\" runtime\n\
         Environment=\"HOME=/home/a da\"\n\
         Environment=\"PATH=/a b:/usr/bin\"\n\
         StandardOutput=append:/home/a da/.config/atem/runtime.log\n\
         StandardError=append:/home/a da/.config/atem/runtime.log\n\
         Restart=on-failure\n\
         KillMode=process\n\
         OOMPolicy=continue\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    );
    // What systemd takes in a program's path: spaces, `%` (doubled) and
    // `$` (behind `:`).
    let odd = "/o/q 100% b $x/atem";
    let text = unit(odd, "/h \"q\" \\b", "/p", "/l%");
    assert!(
        text.contains("ExecStart=:\"/o/q 100%% b $x/atem\" runtime\n"),
        "{text}"
    );
    assert!(
        text.contains("Environment=\"HOME=/h \\\"q\\\" \\\\b\"\n"),
        "{text}"
    );
    assert!(text.contains("StandardError=append:/l%%\n"), "{text}");
    assert_eq!(program_of(Platform::Linux, &text), Some(odd.into()));
}

/// M1: systemd runs no program whose path holds `"`, `'` or `\`, however
/// it is escaped, so no unit is written for one; a LaunchAgent takes them.
#[test]
fn a_program_path_systemd_refuses_is_never_written() {
    for odd in ["at\"em", "at'em", "at\\em"] {
        let dir = tempfile::tempdir().unwrap();
        let mut mac = service(Platform::Macos, dir.path());
        let mut service = service(Platform::Linux, dir.path());
        service.exe = dir.path().join("bin").join(odd);
        let error = service.definition().unwrap_err();
        assert_eq!(
            error,
            format!(
                "systemd runs no program whose path holds a quote or a backslash: {}",
                service.exe.display()
            )
        );
        let runner = Recorder::default().of(&service);
        let line = after_pair(Some(&Lookup::Here(service.clone())), &runner).unwrap();
        assert_eq!(
            line,
            format!(
                "Warning: couldn't install the Atem service ({error}); the runtime is started when a command needs it, as before."
            )
        );
        assert!(runner.take().is_empty(), "{odd}");
        assert!(!service.installed(), "{odd}");
        // A unit of another build is never moved to such a program either.
        let mut installed = service.clone();
        installed.exe = dir.path().join("bin/atem");
        after_pair(Some(&Lookup::Here(installed.clone())), &runner);
        runner.take();
        let before = std::fs::read_to_string(&service.file).unwrap();
        let lookup = Lookup::Here(service.clone());
        assert_eq!(
            start(Some(&lookup), &runner, Start::ThisBuild),
            Some(Err(error.clone()))
        );
        assert_eq!(follow(Some(&lookup), &runner), Err(error));
        assert!(runner.take().is_empty(), "{odd}");
        assert_eq!(std::fs::read_to_string(&service.file).unwrap(), before);

        mac.exe = dir.path().join("bin").join(odd);
        let text = mac.definition().unwrap();
        assert_eq!(program_of(Platform::Macos, &text), Some(mac.exe.clone()));
    }
}

#[test]
fn the_plist_text() {
    let text = plist("/A B/<a&b>/atem", "/Users/a", "/x:/y", "/Users/a/l");
    assert_eq!(
        text,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>build.agora.atem.runtime</string>
    <key>ProgramArguments</key>
    <array>
        <string>/A B/&lt;a&amp;b&gt;/atem</string>
        <string>runtime</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>/Users/a</string>
        <key>PATH</key>
        <string>/x:/y</string>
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
    <string>/Users/a/l</string>
    <key>StandardErrorPath</key>
    <string>/Users/a/l</string>
</dict>
</plist>
"#
    );
    assert_eq!(
        program_of(Platform::Macos, &text),
        Some("/A B/<a&b>/atem".into())
    );
}

#[test]
fn install_and_uninstall_on_linux() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let lookup = Lookup::Here(service.clone());
    let runner = Recorder::default().of(&service);
    let status = || status_line(Some(&lookup)).unwrap();
    assert_eq!(status(), "not installed: run atem pair again");
    assert_eq!(after_unpair(Some(&lookup), &runner), None);
    assert!(runner.take().is_empty());

    assert_eq!(
        after_pair(Some(&lookup), &runner).unwrap(),
        "Installed the Atem service: the runtime starts when this machine boots."
    );
    assert_eq!(
        runner.take(),
        [
            "systemctl --user daemon-reload",
            "systemctl --user enable atem-runtime.service",
            "loginctl --no-ask-password enable-linger ada",
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        service.definition().unwrap()
    );
    for file in [&service.file, &service.log()] {
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", file.display());
    }
    assert_eq!(install_if_missing(Some(&lookup), &runner), None);
    assert!(runner.take().is_empty());
    assert_eq!(status(), "installed (starts at boot)");

    // The status goes by the files. Lingering turned off after the
    // install: the unit is still enabled, so it starts, but only at login.
    std::fs::remove_file(service.linger_dir.join("ada")).unwrap();
    assert_eq!(
        status(),
        "installed (starts only at login: lingering is off; run atem pair again)"
    );
    // Not used to start the runtime (it would end at the last logout).
    for how in [Start::Installed, Start::ThisBuild, Start::Restart] {
        assert_eq!(start(Some(&lookup), &runner, how), None);
    }
    assert!(runner.take().is_empty());
    std::fs::remove_file(&service.exe).unwrap();
    assert_eq!(
        status(),
        "installed, but its program is missing: run atem runtime restart"
    );
    std::fs::remove_file(service.enable_link()).unwrap();
    assert_eq!(
        status(),
        "not installed: run atem pair again (the unit isn't enabled)"
    );
    // Not used to start the runtime, and `atem pair` repairs it.
    assert_eq!(start(Some(&lookup), &runner, Start::ThisBuild), None);
    assert!(runner.take().is_empty());
    std::fs::write(&service.exe, "").unwrap();
    assert_eq!(
        install_if_missing(Some(&lookup), &runner).unwrap(),
        "Installed the Atem service: the runtime starts when this machine boots."
    );
    assert_eq!(status(), "installed (starts at boot)");
    runner.take();

    assert_eq!(
        after_unpair(Some(&lookup), &runner).unwrap(),
        "Removed the Atem service."
    );
    assert_eq!(
        runner.take(),
        [
            "systemctl --user disable --now atem-runtime.service",
            "systemctl --user daemon-reload",
        ]
    );
    assert!(!service.file.exists());
}

#[test]
fn without_lingering_there_is_no_service() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let lookup = Lookup::Here(service.clone());
    // Refused, and answered without doing it.
    for mut runner in [
        Recorder::failing("enable-linger").of(&service),
        Recorder::default().of(&service),
    ] {
        runner.linger_file = None;
        assert_eq!(
            after_pair(Some(&lookup), &runner).unwrap(),
            "Atem service not installed (lingering is off): run `sudo loginctl enable-linger ada`, then `atem pair` again; until then the runtime is started when a command needs it."
        );
        assert_eq!(
            runner.take()[3..],
            [
                "systemctl --user disable atem-runtime.service",
                "systemctl --user daemon-reload",
            ]
        );
        assert!(!service.installed() && !service.enabled());
        assert_eq!(start(Some(&lookup), &runner, Start::ThisBuild), None);
    }
}

#[test]
fn install_says_when_profiles_name_variables() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let config = service.home.join(".config/atem");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("runtime.toml");
    crate::daemon::write_private(
        &file,
        format!(
            "folders = [{:?}]\n[[profiles]]\nid = \"p\"\nrevision = 1\nprovider = \"claude\"\nlabel = \"P\"\nenv_names = [\"ANTHROPIC_API_KEY\"]\n",
            std::fs::canonicalize(dir.path()).unwrap()
        )
        .as_bytes(),
    )
    .unwrap();
    let loaded = crate::runtime::host_work::Config::load(&config);
    assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
    let lines = after_pair(
        Some(&Lookup::Here(service.clone())),
        &Recorder::default().of(&service),
    )
    .unwrap();
    assert!(
        lines.contains("\nNote: runtime.toml profiles list env_names"),
        "{lines}"
    );
}

#[test]
fn a_failed_install_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let runner = Recorder::failing(" enable ");
    let line = after_pair(Some(&Lookup::Here(service.clone())), &runner).unwrap();
    assert!(line.starts_with("Warning: couldn't install"), "{line}");
    assert_eq!(line.lines().count(), 1);
    assert!(!service.installed());
    assert_eq!(
        runner.take().last().unwrap(),
        "systemctl --user daemon-reload"
    );
}

/// M3: an install over a service that works keeps its file when the new
/// one doesn't get in place.
#[test]
fn a_failed_install_over_a_working_service_keeps_its_file() {
    for platform in [Platform::Linux, Platform::Macos] {
        let dir = tempfile::tempdir().unwrap();
        let mut service = service(platform, dir.path());
        let working = Recorder::default().of(&service);
        after_pair(Some(&Lookup::Here(service.clone())), &working);
        let old = std::fs::read_to_string(&service.file).unwrap();
        // Another build pairs again, and the service manager refuses.
        service.exe = dir.path().join("bin/atem-new");
        assert_ne!(service.definition().unwrap(), old);
        let refusing = Recorder {
            failing: vec![" enable ", "bootstrap", "print"],
            ..Recorder::default()
        }
        .of(&service);
        let line = after_pair(Some(&Lookup::Here(service.clone())), &refusing).unwrap();
        assert!(line.starts_with("Warning: couldn't install"), "{line}");
        assert_eq!(std::fs::read_to_string(&service.file).unwrap(), old);
        let mode = std::fs::metadata(&service.file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        if platform == Platform::Linux {
            assert_eq!(
                status_line(Some(&Lookup::Here(service.clone()))).unwrap(),
                "installed (starts at boot)"
            );
            assert_eq!(
                refusing.take().last().unwrap(),
                "systemctl --user daemon-reload"
            );
        }
        // The next install that goes through replaces it.
        after_pair(Some(&Lookup::Here(service.clone())), &working);
        assert_eq!(
            std::fs::read_to_string(&service.file).unwrap(),
            service.definition().unwrap()
        );
    }
}

#[test]
fn a_failed_stop_still_removes_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let lookup = Lookup::Here(service.clone());
    after_pair(Some(&lookup), &Recorder::default().of(&service));
    let line = after_unpair(Some(&lookup), &Recorder::failing("disable")).unwrap();
    assert!(line.contains("but `systemctl --user disable"), "{line}");
    assert!(!service.installed());
}

#[test]
fn start_and_restart_on_linux() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = service(Platform::Linux, dir.path());
    let runner = Recorder::default().of(&service);
    let here = |service: &Service| Lookup::Here(service.clone());
    // Not installed: the caller starts it itself.
    for how in [Start::Installed, Start::ThisBuild, Start::Restart] {
        assert_eq!(start(Some(&here(&service)), &runner, how), None);
    }
    assert!(runner.take().is_empty());
    after_pair(Some(&here(&service)), &runner);
    runner.take();

    for how in [Start::Installed, Start::ThisBuild] {
        assert_eq!(start(Some(&here(&service)), &runner, how), Some(Ok(())));
        assert_eq!(
            runner.take(),
            ["systemctl --user start atem-runtime.service"]
        );
    }
    assert_eq!(
        start(Some(&here(&service)), &runner, Start::Restart),
        Some(Ok(()))
    );
    assert_eq!(
        runner.take(),
        ["systemctl --user restart atem-runtime.service"]
    );
    assert_eq!(follow(Some(&here(&service)), &runner), Ok(false));
    assert!(runner.take().is_empty());

    // Another build: a plain start, a restart and `follow` all move the unit
    // to it, keeping the installed PATH.
    let old = service.definition().unwrap();
    let new = old.replace("bin/atem\"", "bin/atem-new\"");
    service.exe = dir.path().join("bin/atem-new");
    service.path_env = "/another".into();
    for how in [Start::ThisBuild, Start::Restart] {
        std::fs::write(&service.file, &old).unwrap();
        start(Some(&here(&service)), &runner, how);
        assert_eq!(
            runner.take(),
            [
                "systemctl --user daemon-reload",
                "systemctl --user restart atem-runtime.service",
            ]
        );
        assert_eq!(std::fs::read_to_string(&service.file).unwrap(), new);
    }
    std::fs::write(&service.file, &old).unwrap();
    // systemd starts nothing as it reads the new file.
    assert_eq!(follow(Some(&here(&service)), &runner), Ok(false));
    assert_eq!(runner.take(), ["systemctl --user daemon-reload"]);
    assert_eq!(std::fs::read_to_string(&service.file).unwrap(), new);

    assert!(matches!(
        start(
            Some(&here(&service)),
            &Recorder::failing("start"),
            Start::ThisBuild
        ),
        Some(Err(_))
    ));
}

/// A frontend's reconnect after a restart starts the service as installed:
/// another build's unit is neither rewritten nor restarted, so a frontend
/// of an older build never stops the runtime a newer client just started.
#[test]
fn a_reconnect_starts_the_service_as_installed() {
    for platform in [Platform::Linux, Platform::Macos] {
        let dir = tempfile::tempdir().unwrap();
        let mut service = service(platform, dir.path());
        let runner = Recorder::default().of(&service);
        after_pair(Some(&Lookup::Here(service.clone())), &runner);
        runner.take();
        let installed = std::fs::read_to_string(&service.file).unwrap();
        // This process is another build than the unit's.
        service.exe = dir.path().join("bin/atem-older");
        std::fs::write(&service.exe, "").unwrap();
        let lookup = Lookup::Here(service.clone());
        assert_eq!(
            start(Some(&lookup), &runner, Start::Installed),
            Some(Ok(()))
        );
        assert_eq!(
            runner.take(),
            [match platform {
                Platform::Linux => "systemctl --user start atem-runtime.service",
                Platform::Macos => "launchctl kickstart gui/501/build.agora.atem.runtime",
            }]
        );
        assert_eq!(std::fs::read_to_string(&service.file).unwrap(), installed);
    }
}

/// Loading the service stops the runtime, so pairing again does it only
/// when the file changed or launchd doesn't hold the job.
#[test]
fn pairing_again_on_macos_leaves_a_loaded_service_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = service(Platform::Macos, dir.path());
    let pair = |service: &Service, runner: &Recorder| {
        let line = after_pair(Some(&Lookup::Here(service.clone())), runner).unwrap();
        assert!(line.starts_with("Installed the Atem service"), "{line}");
        runner.take()
    };
    let print = "launchctl print gui/501/build.agora.atem.runtime";
    let loads = |ran: &[String]| ran.iter().any(|cmd| cmd.contains(" bootstrap "));
    let runner = Recorder::default();
    assert!(loads(&pair(&service, &runner)));
    assert_eq!(pair(&service, &runner), [print]);
    // The same file, but launchd doesn't hold the job.
    assert!(loads(&pair(&service, &Recorder::failing("print"))));
    // Another build.
    service.exe = dir.path().join("bin/atem-new");
    assert!(loads(&pair(&service, &runner)));
    assert_eq!(pair(&service, &runner), [print]);
    // Another command loaded the new file first, so `bootstrap` fails.
    service.exe = dir.path().join("bin/atem-newer");
    let ran = pair(&service, &Recorder::failing("bootstrap"));
    assert_eq!(ran.last().unwrap(), print);
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        service.definition().unwrap()
    );
}

/// The wait for launchd to let go of a stopped job.
#[test]
fn a_command_runs_again_until_it_fails() {
    let dir = tempfile::tempdir().unwrap();
    let runs = dir.path().join("runs");
    // Succeeds twice, then fails.
    let script = format!(
        "echo run >> '{0}'; [ $(wc -l < '{0}') -lt 3 ]",
        runs.display()
    );
    let cmd = Cmd::new("sh", &["-c", &script]);
    let count = || std::fs::read_to_string(&runs).unwrap().lines().count();
    assert_eq!(System.run(&cmd), Ok(()));
    assert_eq!(count(), 1);
    std::fs::remove_file(&runs).unwrap();
    assert_eq!(run_all(&System, &[cmd.until_fails()]), Ok(()));
    assert_eq!(count(), 3);
}

#[test]
fn every_action_on_macos() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = service(Platform::Macos, dir.path());
    let lookup = Lookup::Here(service.clone());
    let plist = service.file.display().to_string();
    let target = "gui/501/build.agora.atem.runtime";
    // The bootout before a first bootstrap fails: that's fine.
    let runner = Recorder::failing("bootout");
    assert_eq!(
        after_pair(Some(&lookup), &runner).unwrap(),
        "Installed the Atem service: the runtime starts when you log in."
    );
    assert_eq!(
        runner.take(),
        [
            format!("launchctl bootout {target}"),
            format!("launchctl print {target}"),
            format!("launchctl bootstrap gui/501 {plist}"),
        ]
    );
    assert_eq!(
        status_line(Some(&lookup)).unwrap(),
        "installed (starts at login)"
    );
    let runner = Recorder::default();
    start(Some(&lookup), &runner, Start::ThisBuild);
    assert_eq!(runner.take(), [format!("launchctl kickstart {target}")]);
    start(Some(&lookup), &runner, Start::Restart);
    assert_eq!(runner.take(), [format!("launchctl kickstart -k {target}")]);
    assert_eq!(follow(Some(&lookup), &runner), Ok(false));
    assert!(runner.take().is_empty());
    // M2: launchd holds no such job, so `kickstart` fails: `bootstrap`,
    // which starts it.
    let unloaded = Recorder::failing("kickstart");
    for (how, kick) in [
        (Start::Installed, "kickstart"),
        (Start::ThisBuild, "kickstart"),
        (Start::Restart, "kickstart -k"),
    ] {
        assert_eq!(start(Some(&lookup), &unloaded, how), Some(Ok(())));
        assert_eq!(
            unloaded.take(),
            [
                format!("launchctl {kick} {target}"),
                format!("launchctl bootstrap gui/501 {plist}"),
            ]
        );
    }
    // Neither works: the error names both.
    let refusing = Recorder {
        failing: vec!["kickstart", "bootstrap"],
        ..Recorder::default()
    };
    assert_eq!(
        start(Some(&lookup), &refusing, Start::ThisBuild),
        Some(Err(format!(
            "`launchctl kickstart {target}`: refused; `launchctl bootstrap gui/501 {plist}`: refused"
        )))
    );
    service.exe = dir.path().join("bin/atem-new");
    start(
        Some(&Lookup::Here(service.clone())),
        &runner,
        Start::Restart,
    );
    assert_eq!(
        runner.take(),
        [
            format!("launchctl bootout {target}"),
            format!("launchctl print {target}"),
            format!("launchctl bootstrap gui/501 {plist}"),
            format!("launchctl kickstart {target}"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        service.definition().unwrap()
    );
    // `atem runtime restart` with no runtime running: the plist moves to
    // this build, and launchd starts the runtime as `bootstrap` loads it,
    // which the command then says.
    service.exe = dir.path().join("bin/atem-newer");
    assert_eq!(
        follow(Some(&Lookup::Here(service.clone())), &runner),
        Ok(true)
    );
    assert_eq!(
        runner.take(),
        [
            format!("launchctl bootout {target}"),
            format!("launchctl print {target}"),
            format!("launchctl bootstrap gui/501 {plist}"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        service.definition().unwrap()
    );
    // A `bootstrap` that fails started nothing.
    service.exe = dir.path().join("bin/atem-newest");
    assert!(
        follow(
            Some(&Lookup::Here(service.clone())),
            &Recorder {
                failing: vec!["bootstrap", "print"],
                ..Recorder::default()
            }
        )
        .is_err()
    );
    after_unpair(Some(&Lookup::Here(service.clone())), &runner);
    assert_eq!(runner.take(), [format!("launchctl bootout {target}")]);
    assert!(!service.installed());
}

#[test]
fn the_off_switch_and_other_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let account = || {
        Some(Account {
            name: "ada".into(),
            home: dir.path().to_path_buf(),
            shell: "/bin/sh".into(),
            uid: 501,
            gid: 20,
        })
    };
    let find = |vars: &[(&str, &str)]| {
        locate(
            Platform::Linux,
            |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            },
            account(),
            "/opt/atem (deleted)".into(),
        )
    };
    let home = dir.path().to_str().unwrap();

    let off = find(&[("HOME", home), ("ATEM_SERVICE", "off")]);
    assert_eq!(off, Some(Lookup::Off));
    let runner = Recorder::default();
    assert_eq!(after_pair(off.as_ref(), &runner), None);
    assert_eq!(install_if_missing(off.as_ref(), &runner), None);
    assert_eq!(after_unpair(off.as_ref(), &runner), None);
    for how in [Start::Installed, Start::ThisBuild, Start::Restart] {
        assert_eq!(start(off.as_ref(), &runner, how), None);
    }
    assert_eq!(follow(off.as_ref(), &runner), Ok(false));
    assert!(runner.take().is_empty());
    assert_eq!(status_line(off.as_ref()).unwrap(), "off (ATEM_SERVICE=off)");

    assert_eq!(find(&[("HOME", "/somewhere/else")]), None);
    let Some(Lookup::Here(service)) = find(&[("HOME", home), ("PATH", "/p")]) else {
        panic!("the default profile")
    };
    assert_eq!(
        service.file,
        dir.path().join(".config/systemd/user").join(UNIT)
    );
    assert_eq!(service.exe, PathBuf::from("/opt/atem"));
    assert_eq!(service.path_env, "/p");
    let Some(Lookup::Here(service)) = find(&[("HOME", home), ("XDG_CONFIG_HOME", "/xdg")]) else {
        panic!("the default profile")
    };
    assert_eq!(service.file, Path::new("/xdg/systemd/user").join(UNIT));
    // Unit tests never reach the real one.
    assert_eq!(super::find(), None);
}
