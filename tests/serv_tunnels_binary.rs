//! Real HTTPS servers with fake tunnel executables: no public endpoints or
//! real credentials. Exercise startup output, background handoff and cleanup.
mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use support::{Sandbox, atem_bin, within};

struct Fixture {
    sandbox: Sandbox,
}

impl Fixture {
    fn new(providers: &[&str]) -> Self {
        let sandbox = Sandbox::new();
        let bin = sandbox.dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for provider in providers {
            let announcement = match *provider {
                "ngrok" => {
                    r#"printf '%s\n' '{"msg":"started tunnel","url":"https://fixture.ngrok-free.app"}'"#
                }
                "cloudflared" => "printf '%s\\n' 'INF | https://fixture.trycloudflare.com |' >&2",
                _ => unreachable!(),
            };
            let script = format!(
                r#"#!/bin/sh
printf '%s\n' "$@" > "$ATEM_TUNNEL_FIXTURE/{provider}.args"
printf '%s' "$$" > "$ATEM_TUNNEL_FIXTURE/{provider}.pid"
if [ "$ATEM_TUNNEL_FAIL" = "{provider}" ]; then
  printf '%s\n' "$ATEM_TUNNEL_ERROR" >&2
  exit 1
fi
if [ "$ATEM_TUNNEL_SILENT" != 1 ]; then
  {announcement}
fi
exec /bin/sleep 60
"#
            );
            let path = bin.join(provider);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { sandbox }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(atem_bin());
        command
            .env_clear()
            .envs(self.sandbox.env())
            .env("PATH", self.sandbox.dir.path().join("bin"))
            .env("ATEM_TUNNEL_FIXTURE", self.sandbox.dir.path())
            .stdin(Stdio::null());
        command
    }

    fn file(&self) -> std::path::PathBuf {
        let path = self.sandbox.dir.path().join("spec with spaces.md");
        std::fs::write(&path, "# Tunnel fixture\n").unwrap();
        path
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join(name)).unwrap_or_default()
    }

    fn pid(&self, provider: &str) -> u32 {
        self.read(&format!("{provider}.pid")).parse().unwrap()
    }

    fn assert_stopped(&self, providers: &[&str]) {
        for provider in providers {
            let pid = self.pid(provider);
            within("tunnel process reaped", || unsafe {
                libc::kill(pid as i32, 0) != 0
            });
        }
    }

    fn start(&self, command: &mut Command) -> Running {
        let log = self.sandbox.dir.path().join("output");
        let output = std::fs::File::create(log).unwrap();
        Running(
            command
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .spawn()
                .unwrap(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Failure cleanup is confined to the PIDs recorded by this fixture.
        if let Ok(entries) = std::fs::read_dir(self.sandbox.config().join("servers")) {
            for path in entries.flatten().map(|entry| entry.path()) {
                if path.extension().is_some_and(|ext| ext == "json") {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(
                        &std::fs::read_to_string(path).unwrap_or_default(),
                    ) {
                        if let Some(pid) = value["pid"].as_u64() {
                            unsafe {
                                libc::kill(pid as i32, libc::SIGTERM);
                            }
                        }
                    }
                }
            }
        }
        for provider in ["ngrok", "cloudflared"] {
            if let Ok(pid) = self.read(&format!("{provider}.pid")).parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
}

struct Running(Child);

impl Running {
    fn stop(&mut self, signal: i32) {
        unsafe {
            libc::kill(self.0.id() as i32, signal);
        }
        within("server shutdown", || self.0.try_wait().unwrap().is_some());
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn link<'a>(output: &'a str, label: &str) -> &'a str {
    let value = output
        .lines()
        .find_map(|line| line.trim().strip_prefix(label).map(str::trim))
        .unwrap_or_else(|| panic!("missing {label}: {output}"));
    // This machine's own link says so.
    if label == "Local:" {
        let link = value.strip_suffix("  (only on this machine)");
        return link.unwrap_or_else(|| panic!("no mark: {output}"));
    }
    value
}

/// The command for agents, on the line after the link `label`.
fn for_agents<'a>(output: &'a str, label: &str) -> &'a str {
    let at = output.find(&format!("  {label}")).unwrap();
    let next = output[at..].lines().nth(1).unwrap_or_default().trim();
    let command = next.strip_prefix("For agents:");
    command
        .unwrap_or_else(|| panic!("no command: {output}"))
        .trim()
}

/// After each link, the command that reads its page.
fn check_commands(output: &str, target: &str) {
    for label in ["LAN:", "Cloudflared:", "Ngrok:", "Custom:", "Local:"] {
        if label == "Custom:" && !output.contains(label) {
            continue;
        }
        let command = for_agents(output, label);
        assert!(command.starts_with("curl ") && command.contains(target));
        let link = format!(" '{}&raw=1'", link(output, label));
        assert!(command.ends_with(&link), "{command}");
        // A tunnel's certificate is checked as any other.
        let tunnel = matches!(label, "Cloudflared:" | "Ngrok:");
        assert_eq!(command.contains("--pinnedpubkey"), !tunnel, "{command}");
    }
}

fn check_links(output: &str, target: &str) {
    let is_link = |line: &&str| !line.trim_start().starts_with("For agents:");
    let lines: Vec<_> = output.lines().filter(is_link).collect();
    let first = lines
        .iter()
        .position(|line| line.trim_start().starts_with("LAN:"))
        .unwrap();
    let mut labels = vec!["LAN:", "Cloudflared:", "Ngrok:"];
    if output.contains("Custom:") {
        labels.push("Custom:");
    }
    // The one that opens on no other device comes last.
    labels.push("Local:");
    for (offset, label) in labels.iter().enumerate() {
        let line = lines[first + offset];
        assert!(line.trim_start().starts_with(label), "{output}");
        let value = line.split_once(':').unwrap().1.trim();
        assert_eq!(line.find(value), Some(16), "{line}");
    }
    if let Some(dir) = lines
        .get(first.wrapping_sub(1))
        .filter(|line| line.trim_start().starts_with("DIR:"))
    {
        assert_eq!(dir.find(dir.split_once(':').unwrap().1.trim()), Some(16));
    }
    assert!(!output.contains("Network:"));
    let local = reqwest::Url::parse(link(output, "Local:")).unwrap();
    for label in ["Ngrok:", "Cloudflared:"] {
        let public = reqwest::Url::parse(link(output, label)).unwrap();
        assert_eq!(public.scheme(), "https");
        assert_eq!(public.path(), target);
        assert_eq!(public.query(), local.query());
        assert!(public.query().unwrap().starts_with("t="));
    }
}

#[test]
fn foreground_links_preserve_path_and_code_and_ctrl_c_reaps_tunnels() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let mut command = fixture.command();
    command
        .env("ATEM_EXTRA_HOSTNAMES", "fixture.example.org")
        .args(["serv", "files"])
        .arg(fixture.file())
        .arg("--no-browser");
    let mut server = fixture.start(&mut command);
    within("its links", || {
        fixture.read("output").contains("Press Ctrl+C")
    });
    let output = fixture.read("output");
    check_links(&output, "/spec%20with%20spaces.md");
    check_commands(&output, "/spec%20with%20spaces.md");
    assert!(
        output
            .lines()
            .any(|line| line.trim_start().starts_with("Custom:"))
    );
    assert!(output.find("Custom:").unwrap() < output.find("Press Ctrl+C").unwrap());
    let local = reqwest::Url::parse(link(&output, "Local:")).unwrap();
    let origin = format!("https://127.0.0.1:{}", local.port().unwrap());
    assert!(fixture.read("ngrok.args").contains(&origin));
    assert!(
        fixture
            .read("ngrok.args")
            .contains("--upstream-tls-verify=false")
    );
    assert!(fixture.read("cloudflared.args").contains(&origin));
    assert!(fixture.read("cloudflared.args").contains("--no-tls-verify"));
    for provider in ["ngrok", "cloudflared"] {
        assert!(!fixture.read(&format!("{provider}.args")).contains("?t="));
    }
    server.stop(libc::SIGINT);
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
}

#[test]
fn background_parent_prints_daemon_links_and_kill_reaps_tunnels() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let output = fixture
        .command()
        .args(["serv", "files"])
        .arg(fixture.file())
        .args(["--background", "--no-browser"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    check_links(&output, "/spec%20with%20spaces.md");
    check_commands(&output, "/spec%20with%20spaces.md");
    // The pin is that of the key the daemon made.
    match Command::new("curl").arg("--version").output() {
        Ok(_) => {
            let mut sh = Command::new("sh");
            let command = for_agents(&output, "Local:");
            let home = fixture.sandbox.dir.path();
            let read = sh.args(["-c", command]).env("HOME", home).output();
            let read = read.unwrap();
            assert_eq!(read.stdout, b"# Tunnel fixture\n");
        }
        Err(_) => eprintln!("not checked: no curl here"),
    }
    let id = link(&output, "ID:");
    let killed = fixture
        .command()
        .args(["serv", "kill", id])
        .output()
        .unwrap();
    assert!(killed.status.success());
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
    within("server unregistered", || {
        !fixture
            .sandbox
            .config()
            .join("servers")
            .join(format!("{id}.json"))
            .exists()
    });
}

#[test]
fn list_shows_one_server_and_kill_all_stops_every_one() {
    let fixture = Fixture::new(&[]);
    let serv = |args: &[&str]| {
        let mut command = fixture.command();
        let output = command.arg("serv").args(args).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        (text, output.status.success())
    };
    let file = fixture.file();
    let file = file.to_str().unwrap();
    let ids: Vec<String> = (0..2)
        .map(|_| {
            let (out, ok) = serv(&["files", file, "--background", "--no-browser"]);
            assert!(ok, "{out}");
            link(&out, "ID:").to_owned()
        })
        .collect();
    assert_ne!(ids[0], ids[1]);
    let (all, ok) = serv(&["list"]);
    assert!(
        ok && all.contains(&ids[0]) && all.contains(&ids[1]),
        "{all}"
    );
    // One server, by its id: its own entry only.
    let (one, ok) = serv(&["list", &ids[1]]);
    assert!(ok, "{one}");
    assert_eq!(link(&one, "ID:"), ids[1]);
    assert!(
        one.contains("Kind:") && one.contains("?t=") && !one.contains(&ids[0]),
        "{one}"
    );
    let (none, ok) = serv(&["list", "no-such-server"]);
    assert!(!ok, "{none}");

    // Each server's pid as `serv list ID` prints it (the registry's place
    // differs by platform).
    let pids: Vec<i32> = ids
        .iter()
        .map(|id| {
            let (one, ok) = serv(&["list", id]);
            assert!(ok, "{one}");
            link(&one, "PID:").parse().unwrap()
        })
        .collect();
    let runs = |pid: i32| unsafe { libc::kill(pid, 0) == 0 };
    assert!(pids.iter().all(|pid| runs(*pid)));
    let (out, ok) = serv(&["kill", "--all"]);
    assert!(ok, "{out}");
    let (left, ok) = serv(&["list"]);
    assert!(
        ok && ids.iter().all(|id| !left.contains(id.as_str())),
        "{left}"
    );
    within("every server stopped", || {
        pids.iter().all(|pid| !runs(*pid))
    });
}

#[test]
fn unavailable_provider_keeps_other_links_and_local_server_working() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let mut command = fixture.command();
    command
        .env("ATEM_TUNNEL_FAIL", "ngrok")
        .args(["serv", "files"])
        .arg(fixture.file())
        .arg("--no-browser");
    let mut server = fixture.start(&mut command);
    within("failed provider diagnostic", || {
        fixture.read("output").contains("Ngrok link unavailable")
            && fixture.read("output").contains("Cloudflared:")
    });
    let output = fixture.read("output");
    assert_eq!(link(&output, "Ngrok:"), "(unavailable)");
    assert!(output.find("Cloudflared:").unwrap() < output.find("Ngrok:").unwrap());
    assert!(output.find("Ngrok:").unwrap() < output.find("warning:").unwrap());
    let local = link(&output, "Local:");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        assert_eq!(client.get(local).send().await.unwrap().status(), 302);
        let mut no_code = reqwest::Url::parse(local).unwrap();
        no_code.set_query(None);
        assert_eq!(client.get(no_code).send().await.unwrap().status(), 404);
    });
    server.stop(libc::SIGTERM);
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
}

/// Runs the script of the page on stdin as a browser at the address `argv[1]`
/// does when Copy for agent is clicked, with `argv[2]` as the server's answer,
/// and prints what it copies.
const COPY_FOR_AGENT: &str = r#"
const page = require('fs').readFileSync(0, 'utf8');
const script = page.split('<script>').map(s => s.split('</script>')[0]).find(s => s.includes('forAgent'));
const [href, answer] = process.argv.slice(1);
const given = {
  window: { isSecureContext: true },
  navigator: { clipboard: { writeText: async text => process.stdout.write(text) } },
  document: { addEventListener: (_, listener) => { given.click = listener; } },
  location: { href },
  fetch: async () => ({ ok: true, json: async () => JSON.parse(answer) }),
  setTimeout: () => {},
};
new Function(...Object.keys(given), script)(...Object.values(given));
const button = { textContent: '', matches: selector => selector === '[data-atem-copy-agent]' };
given.click({ target: { closest: () => button }, preventDefault: () => {} });
"#;

/// What a page's Copy for agent button copies, run by a shell with the
/// system's `curl`: the file as it is, whatever its name, and a file it links
/// to with only the path changed; another server's key is refused. Needs
/// `node` (for the page's script) and `curl`; without them there is nothing to
/// check.
#[test]
fn the_command_for_an_agent_reads_a_page_and_the_files_it_links_to() {
    for tool in ["node", "curl"] {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("not checked: no {tool} here");
            return;
        }
    }
    let fixture = Fixture::new(&[]);
    let docs = fixture.sandbox.dir.path().join("docs");
    std::fs::create_dir_all(docs.join("more")).unwrap();
    let page = "# Start\n\n[next](next.md), [notes](more/my%20notes.md)\n";
    for (name, text) in [
        ("README.md", page),
        ("more/my notes.md", "# Notes\n"),
        ("1.md", "# One\n"),
        ("[1-3].md", "# Brackets <b>\n"),
        ("it's $(echo x).md", "# Quote\n"),
    ] {
        std::fs::write(docs.join(name), text).unwrap();
    }
    let mut command = fixture.command();
    command
        .args(["serv", "files"])
        .arg(&docs)
        .arg("--no-browser");
    let mut server = fixture.start(&mut command);
    within("the server's links", || {
        fixture.read("output").contains("Press Ctrl+C")
    });
    let output = fixture.read("output");
    let local = reqwest::Url::parse(link(&output, "Local:")).unwrap();
    let origin = format!("https://localhost:{}", local.port().unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    // The page, and what its script asks for, both with the cookie.
    let (html, answer) = runtime.block_on(async {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let entered = client.get(local).send().await.unwrap();
        let cookie = entered.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let get = async |path: &str| {
            let asked = client.get(format!("{origin}{path}"));
            let answer = asked.header("Cookie", &cookie).send().await.unwrap();
            answer.text().await.unwrap()
        };
        (get("/README.md").await, get("/__atem/link").await)
    });
    let sandboxed = |program: &str| {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", fixture.sandbox.dir.path());
        command
    };
    let copied = |href: &str| {
        let mut node = sandboxed("node")
            .args(["-e", COPY_FOR_AGENT, href, &answer])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = node.stdin.take().unwrap();
        std::io::Write::write_all(&mut stdin, html.as_bytes()).unwrap();
        drop(stdin);
        let text = String::from_utf8(node.wait_with_output().unwrap().stdout).unwrap();
        let (sentence, command) = text.split_once('\n').expect("a sentence and a command");
        assert!(sentence.ends_with("change only the path in the URL."));
        command.to_owned()
    };
    let run = |command: &str| {
        let output = sandboxed("sh").args(["-c", command]).output().unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    for (path, text) in [
        ("/README.md", page),
        ("/README.md?raw=0#start", page),
        ("//README.md", page),
        ("/[1-3].md", "# Brackets <b>\n"),
        ("/it's%20$(echo%20x).md", "# Quote\n"),
    ] {
        let command = copied(&format!("{origin}{path}"));
        assert_eq!(run(&command), (Some(0), text.into()), "{path}");
    }
    // The server prints what the page copies.
    let page = output.replace("/?t=", "/README.md?t=");
    assert_eq!(copied(link(&page, "Local:")), for_agents(&page, "Local:"));
    let command = copied(&format!("{origin}/README.md"));
    let linked = command.replace("/README.md?", "/more/my%20notes.md?");
    assert_eq!(run(&linked), (Some(0), "# Notes\n".into()));
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let another = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let command = command.replace(answer["pin"].as_str().unwrap(), another);
    // CURLE_SSL_PINNEDPUBKEYNOTMATCH.
    assert_eq!(run(&command), (Some(90), String::new()));
    // A tunnel's certificate is checked as any other.
    let command = copied("https://name.example/README.md");
    assert!(command.starts_with("curl -gsSL -b '' 'https://name.example/README.md?"));
    server.stop(libc::SIGTERM);
}

#[test]
fn ngrok_endpoint_collision_reports_reason_without_raw_log_secrets() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let mut command = fixture.command();
    command
        .env("ATEM_TUNNEL_FAIL", "ngrok")
        .env(
            "ATEM_TUNNEL_ERROR",
            r#"{"msg":"command failed","err":"private diagnostic-secret-canary ERR_NGROK_334"}"#,
        )
        .args(["serv", "files"])
        .arg(fixture.file())
        .arg("--no-browser");
    let mut server = fixture.start(&mut command);
    within("ngrok failure reason", || {
        fixture.read("output").contains("ERR_NGROK_334")
            && fixture.read("output").contains("Cloudflared:")
    });
    let output = fixture.read("output");
    assert!(
        output.contains("configured ngrok endpoint is already online"),
        "{output}"
    );
    assert!(!output.contains("diagnostic-secret-canary"), "{output}");
    assert!(!output.contains("Check ngrok configuration"), "{output}");
    server.stop(libc::SIGTERM);
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
}

#[test]
fn absent_tools_do_not_add_links_or_block_startup() {
    let fixture = Fixture::new(&[]);
    let output = fixture
        .command()
        .args(["serv", "files"])
        .arg(fixture.file())
        .args(["--background", "--no-browser"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("Local:"));
    assert!(!output.contains("Ngrok:"));
    assert!(!output.contains("Cloudflared:"));
    assert!(
        fixture
            .command()
            .args(["serv", "kill", link(&output, "ID:")])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn shutdown_during_tunnel_startup_does_not_leave_processes() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let mut command = fixture.command();
    command
        .env("ATEM_TUNNEL_SILENT", "1")
        .args(["serv", "files"])
        .arg(fixture.file())
        .arg("--no-browser");
    let mut server = fixture.start(&mut command);
    within("tunnel startup", || {
        !fixture.read("ngrok.pid").is_empty() && !fixture.read("cloudflared.pid").is_empty()
    });
    server.stop(libc::SIGINT);
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
}

#[test]
fn background_rtc_releases_parent_listener_before_waiting_for_tunnels() {
    let fixture = Fixture::new(&["ngrok", "cloudflared"]);
    let output = fixture
        .command()
        .env("AGORA_APP_ID", "a".repeat(32))
        .env("AGORA_APP_CERTIFICATE", "b".repeat(32))
        .args([
            "serv",
            "rtc",
            "--channel",
            "tunnel-fixture",
            "--port",
            "0",
            "--background",
            "--no-browser",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    check_links(&output, "/");
    assert!(!output.contains("For agents:"), "{output}");
    assert!(
        fixture
            .command()
            .args(["serv", "kill", link(&output, "ID:")])
            .status()
            .unwrap()
            .success()
    );
    fixture.assert_stopped(&["ngrok", "cloudflared"]);
}
