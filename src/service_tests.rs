//! Against a recorder and temp directories: no real service is ever touched.
use super::*;
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;

#[derive(Default)]
struct Recorder {
    ran: RefCell<Vec<String>>,
    /// A command whose text contains one of these fails.
    failing: Vec<&'static str>,
}

impl Recorder {
    fn failing(part: &'static str) -> Self {
        Self {
            failing: vec![part],
            ..Self::default()
        }
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.ran.borrow_mut())
    }
}

impl Runner for Recorder {
    fn run(&self, cmd: &Cmd) -> Result<(), String> {
        self.ran.borrow_mut().push(cmd.text());
        if self.failing.iter().any(|part| cmd.text().contains(part)) {
            return Err(format!("`{}`: refused", cmd.text()));
        }
        Ok(())
    }
}

fn service(platform: Platform, dir: &Path) -> Service {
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
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    );
    let odd = "/o/\"q\" 100% \\b $x/atem";
    let text = unit(odd, "/h", "/p", "/l%");
    assert!(
        text.contains("ExecStart=:\"/o/\\\"q\\\" 100%% \\\\b $x/atem\" runtime\n"),
        "{text}"
    );
    assert!(text.contains("StandardError=append:/l%%\n"), "{text}");
    assert_eq!(program_of(Platform::Linux, &text), Some(odd.into()));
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
    let runner = Recorder::default();
    assert_eq!(
        status_line(Some(&lookup)).unwrap(),
        "not installed: run atem pair again"
    );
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
    assert_eq!(
        status_line(Some(&lookup)).unwrap(),
        "installed (starts at login)"
    );
    std::fs::create_dir_all(&service.linger_dir).unwrap();
    std::fs::write(service.linger_dir.join("ada"), "").unwrap();
    assert_eq!(
        status_line(Some(&lookup)).unwrap(),
        "installed (starts at boot)"
    );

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
fn a_lingering_failure_still_installs() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let line = after_pair(
        Some(&Lookup::Here(service.clone())),
        &Recorder::failing("enable-linger"),
    )
    .unwrap();
    assert_eq!(
        line,
        "Installed the Atem service: the runtime starts when you log in. To start it at boot, run `sudo loginctl enable-linger ada`."
    );
    assert!(service.installed());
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

#[test]
fn a_failed_stop_still_removes_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let service = service(Platform::Linux, dir.path());
    let lookup = Lookup::Here(service.clone());
    after_pair(Some(&lookup), &Recorder::default());
    let line = after_unpair(Some(&lookup), &Recorder::failing("disable")).unwrap();
    assert!(line.contains("but `systemctl --user disable"), "{line}");
    assert!(!service.installed());
}

#[test]
fn start_and_restart_on_linux() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = service(Platform::Linux, dir.path());
    let runner = Recorder::default();
    let here = |service: &Service| Lookup::Here(service.clone());
    // Not installed: the caller starts it itself.
    assert_eq!(start(Some(&here(&service)), &runner, false), None);
    assert!(runner.take().is_empty());
    after_pair(Some(&here(&service)), &runner);
    runner.take();

    assert_eq!(start(Some(&here(&service)), &runner, false), Some(Ok(())));
    assert_eq!(
        runner.take(),
        ["systemctl --user start atem-runtime.service"]
    );
    assert_eq!(start(Some(&here(&service)), &runner, true), Some(Ok(())));
    assert_eq!(
        runner.take(),
        ["systemctl --user restart atem-runtime.service"]
    );

    // Another build: a start leaves the unit, a restart moves it, keeping
    // the installed PATH.
    let old = service.definition().unwrap();
    service.exe = dir.path().join("bin/atem-new");
    service.path_env = "/another".into();
    start(Some(&here(&service)), &runner, false);
    assert_eq!(std::fs::read_to_string(&service.file).unwrap(), old);
    runner.take();
    start(Some(&here(&service)), &runner, true);
    assert_eq!(
        runner.take(),
        [
            "systemctl --user daemon-reload",
            "systemctl --user restart atem-runtime.service",
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        old.replace("bin/atem\"", "bin/atem-new\"")
    );

    // A program that is gone is replaced by a start too.
    service.exe = dir.path().join("bin/atem");
    start(Some(&here(&service)), &runner, false);
    assert_eq!(std::fs::read_to_string(&service.file).unwrap(), old);

    assert!(matches!(
        start(Some(&here(&service)), &Recorder::failing("start"), false),
        Some(Err(_))
    ));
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
            format!("launchctl bootstrap gui/501 {plist}"),
        ]
    );
    assert_eq!(
        status_line(Some(&lookup)).unwrap(),
        "installed (starts at login)"
    );
    let runner = Recorder::default();
    start(Some(&lookup), &runner, false);
    assert_eq!(runner.take(), [format!("launchctl kickstart {target}")]);
    start(Some(&lookup), &runner, true);
    assert_eq!(runner.take(), [format!("launchctl kickstart -k {target}")]);
    service.exe = dir.path().join("bin/atem-new");
    start(Some(&Lookup::Here(service.clone())), &runner, true);
    assert_eq!(
        runner.take(),
        [
            format!("launchctl bootout {target}"),
            format!("launchctl bootstrap gui/501 {plist}"),
            format!("launchctl kickstart {target}"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&service.file).unwrap(),
        service.definition().unwrap()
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
            uid: 501,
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
    assert_eq!(start(off.as_ref(), &runner, false), None);
    assert_eq!(start(off.as_ref(), &runner, true), None);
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
