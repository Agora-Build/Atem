//! Atem Memory through the real CLI, runtime and workers. A paired and
//! verified host syncs by itself with a fake Station; an agent starts with
//! what its host holds; an unpaired host gets no file. The commands, without
//! the network: on a paired, unverified temp profile, `memory rm --purge` and
//! `skill rm --purge` ask first, naming the id and scope only; `atem sync`
//! applies the local store even when it refuses to sync, and reports
//! credentials in the agents' files; `atem status` shows the store and writes
//! nothing. On a host in a group: the scope of what is added, in a terminal
//! and in an agent's session, and of what Claude saved by itself, and what
//! applies where.
#![cfg(target_os = "linux")]

mod support;

use atem_client::account_key::KeyMode;
use atem_client::rows::{fact, scope::RowScope};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use support::Sandbox;
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::{CHECKOUT, group_host, run};
use support::custodian::{Channel, grant, key_get, key_put, state};
use support::custody::{Rig, Setup, Via};
use support::r9::Router;
use support::r9log::MAC;
use support::station::{Online, Pump};

const FACT: &str = "the relay tests need port 56379";
const KID: &str = "7a3c9e10";
const KEY: [u8; 32] = [0x41; 32];
const NO_GROUP: &str =
    "This host isn't in a group. Add it to one in Astation › Agents, or use --scope host.";

#[test]
fn purge_asks_first_and_status_shows_the_store() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), "astation-1", 1);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    // In no group, and the home is no checkout.
    for (flag, value, why) in [
        ("--scope", "group", NO_GROUP),
        (
            "--scope",
            "repo",
            "This folder has no Git remote, so it has no repo scope.",
        ),
        ("--group", "demo", "This host is in no group demo."),
    ] {
        let (out, err, ok) = sandbox.atem(&["memory", "add", FACT, flag, value]);
        assert!(!ok && err.contains(why), "{flag} {value}: {out}{err}");
    }
    let (out, err, ok) = sandbox.atem(&["memory", "add", FACT, "--scope", "global"]);
    assert!(ok, "{out}{err}");
    let id = out.split_whitespace().nth(1).unwrap().to_owned();
    assert!(id.starts_with("mem_"), "{out}");

    // An unverified device syncs nothing, but the store is still applied.
    let block = sandbox.home.join(".claude/CLAUDE.md");
    std::fs::remove_file(&block).unwrap();
    let skill = sandbox.home.join(".claude/skills/leak");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(skill.join("SKILL.md"), "key sk-abcdefghijklmnopqrstuvwx").unwrap();
    let (out, err, ok) = sandbox.atem(&["sync"]);
    let findings = "Credentials found in the agents' files (never uploaded; keep them in Astation instead):\n";
    assert!(out.contains(findings) && out.contains("sk-…uvwx"), "{out}");
    assert!(!out.contains("abcdefghijklmnop"), "{out}");
    assert!(!ok && err.contains("isn't verified"), "{out}{err}");
    assert!(std::fs::read_to_string(&block).unwrap().contains(FACT));

    // So it is with a trust store that doesn't read, which the error names.
    let trust = sandbox.config().join("cred/state.json");
    std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
    let kept = std::fs::read(&trust).ok();
    std::fs::write(&trust, "not json").unwrap();
    std::fs::remove_file(&block).unwrap();
    let (out, err, ok) = sandbox.atem(&["sync"]);
    assert!(!ok && err.contains("state.json"), "{out}{err}");
    assert!(std::fs::read_to_string(&block).unwrap().contains(FACT));
    match kept {
        Some(bytes) => std::fs::write(&trust, bytes).unwrap(),
        None => std::fs::remove_file(&trust).unwrap(),
    }

    let db = sandbox.config().join("knowledge.db");
    let before = std::fs::read(&db).unwrap();
    let (out, err, ok) = sandbox.atem(&["status"]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("\nMemory:         1 valid, 0 outdated (kept as history); 0 skill(s); 1 change(s) waiting to sync; never synced\n"),
        "{out}"
    );
    // The credential check is the sync's: status reads the store only.
    assert!(!out.contains("redential findings"), "{out}");
    assert_eq!(std::fs::read(&db).unwrap(), before);

    // Without a terminal, --yes is needed.
    let (out, err, ok) = sandbox.atem(&["memory", "rm", &id, "--purge"]);
    assert!(!ok && err.contains("pass --yes"), "{out}{err}");
    let (out, err, ok) = sandbox.atem(&["skill", "rm", "demo", "--purge", "--all-versions"]);
    assert!(!ok && err.contains("pass --yes"), "{out}{err}");

    // The question names the id and scope, never the content; "n" keeps it.
    let mut asked = sandbox.spawn(&["memory", "rm", &id, "--purge"], &sandbox.home, &[]);
    let question = format!("Purge memory {id} (global) from the relay and every machine?");
    support::within("the purge question", || asked.written().contains(&question));
    asked.send(b"n\r");
    support::within("the answer", || {
        asked.written().contains("Cancelled; nothing was purged.")
    });
    assert!(!asked.written().contains(FACT), "{}", asked.written());
    assert!(asked.exits());
    let (out, _, _) = sandbox.atem(&["memory", "list"]);
    assert!(out.contains(FACT), "{out}");

    let (out, err, ok) = sandbox.atem(&["memory", "rm", &id, "--purge", "--yes"]);
    assert!(ok && out.contains(&format!("Purged {id}.")), "{out}{err}");
    assert!(!std::fs::read_to_string(&block).unwrap().contains(FACT));

    // With no scope named, it is this host's.
    let (out, err, ok) = sandbox.atem(&["memory", "add", FACT]);
    assert!(
        ok && out.lines().next().unwrap().ends_with(" (host)"),
        "{out}{err}"
    );
    assert!(
        std::fs::read_to_string(&block)
            .unwrap()
            .contains(&format!("(host) {FACT}"))
    );
}

/// The Station's memory rows: what the hosts pushed, and what another host
/// added ([`MemoryStation::adds`]). It has no skills.
struct MemoryStation {
    http: FakeHttp,
    rows: Arc<Mutex<Vec<Value>>>,
}

impl MemoryStation {
    fn start() -> Self {
        let rows: Arc<Mutex<Vec<Value>>> = Default::default();
        let kept = rows.clone();
        let http = FakeHttp::start(move |asked| {
            let mut rows = kept.lock().unwrap();
            let answer = match (asked.method.as_str(), asked.path.as_str()) {
                ("GET", "/api/memory") => {
                    let mut query = asked.query.split('&');
                    let since = query.find_map(|part| part.strip_prefix("since="));
                    let since: usize = since.unwrap().parse().unwrap();
                    json!({"memories": rows[since.min(rows.len())..]})
                }
                ("GET", "/api/skills") => json!({"skills": []}),
                ("POST", "/api/memory/batch") => {
                    let body: Value = serde_json::from_slice(&asked.body).unwrap();
                    let ops = body["ops"].as_array().unwrap().iter();
                    let results = ops.map(|op| {
                        assert_eq!(op["op"], "add", "{op}");
                        let seq = add(&mut rows, op["memory"].clone());
                        json!({"ok": true, "id": op["memory"]["id"], "seq": seq})
                    });
                    json!({"results": results.collect::<Vec<_>>()})
                }
                _ => return Some(Answer::new(404, "")),
            };
            Some(Answer::json(200, answer.to_string()))
        });
        Self { http, rows }
    }

    /// Another host adds the global fact `text` as `id`.
    fn adds(&self, id: &str, text: &str) {
        let sealed = fact::seal(KID, &KEY, id, &RowScope::global(), text).unwrap();
        let mut row = serde_json::to_value(&sealed.scope).unwrap();
        let rest = json!({
            "id": id, "content": sealed.content, "content_hash": sealed.content_hash,
            "confidence": "high", "source_agent": "cli", "source_machine": "genie",
            "created_at": 1, "deleted_at": null, "valid_at": null, "invalid_at": null,
            "superseded_by": null,
        });
        row.as_object_mut()
            .unwrap()
            .extend(rest.as_object().unwrap().clone());
        add(&mut self.rows.lock().unwrap(), row);
    }

    /// The text of each row it has.
    fn texts(&self) -> Vec<String> {
        let rows = self.rows.lock().unwrap();
        let opened = rows.iter().map(|row| {
            let (id, content) = (row["id"].as_str(), row["content"].as_str());
            fact::open(|_| Some(&KEY), id.unwrap(), content.unwrap()).unwrap()
        });
        opened.map(|text| text.to_string()).collect()
    }
}

/// Appends `row`; its `seq`.
fn add(rows: &mut Vec<Value>, mut row: Value) -> usize {
    row["seq"] = json!(rows.len() + 1);
    rows.push(row);
    rows.len()
}

/// Claude's own memory folder for its sessions in `folder`.
fn notes_dir(sandbox: &Sandbox, folder: &Path) -> PathBuf {
    let encoded = std::fs::canonicalize(folder).unwrap();
    let encoded = encoded.to_str().unwrap();
    let encoded = encoded.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    let projects = sandbox.home.join(".claude/projects");
    projects.join(encoded).join("memory")
}

/// With no `atem` command: what another host added is in this host's store
/// and in the agents' files once its link to the Station is up; and, when a
/// session begins, what Claude saved in its checkout is at the Station, and
/// what came meanwhile is here. A checkout no fact is for gets no file.
#[test]
fn a_host_syncs_by_itself() {
    let station = MemoryStation::start();
    let mut rig = Rig::start(Setup::custody(Via::Astation));
    rig.astation.forward_api(&station.http.base);
    std::fs::create_dir_all(rig.sandbox.home.join(".claude")).unwrap();
    rig.log.k_backup(&[KID]);
    rig.station().set_log(&rig.log);
    rig.station().silence_heads(false);
    let _online = Pump::start(rig.station.clone());
    let mut router = Router::on(&rig.astation, rig.link);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let info = key_get(&mut router, &mut mac);
    let on = state(&rig, MAC, KeyMode::On, KID);
    let granted = grant(&rig, MAC, &info, KID, &KEY);
    key_put(&mut router, &mut mac, Some(&on), &[granted]);
    Online::checked(&rig.sandbox);

    station.adds("mem_one", FACT);
    rig.restart_runtime();
    let user = rig.sandbox.home.join(".claude/CLAUDE.md");
    let applied = |fact: &str| std::fs::read_to_string(&user).is_ok_and(|text| text.contains(fact));
    support::within("the other host's fact", || applied(FACT));
    let store = support::open_store(&rig.sandbox.config().join("knowledge.db")).unwrap();
    let count = "SELECT count(*) FROM memories WHERE id = 'mem_one'";
    let kept: i64 = store.query_row(count, [], |row| row.get(0)).unwrap();
    assert_eq!(kept, 1);

    let checkout = rig.sandbox.home.join("site");
    support::group_repos::checkout(&checkout, "site");
    let notes = notes_dir(&rig.sandbox, &checkout);
    std::fs::create_dir_all(&notes).unwrap();
    let note = "The site is built with Hugo";
    let text = format!("---\ntype: project\n---\n{note}\n");
    std::fs::write(notes.join("build.md"), text).unwrap();
    station.adds("mem_two", "The fan is loud");
    let waits = "while IFS= read -r line; do :; done";
    let script = rig.sandbox.script("agent", waits);
    let agent = [("CLAUDE_CLI_BIN", script.to_str().unwrap())];
    let mut frontend = (rig.sandbox).spawn(&["agent", "launch", "claude"], &checkout, &agent);
    support::within("the session's sync", || {
        station.texts().iter().any(|text| text == note) && applied("The fan is loud")
    });
    assert!(!checkout.join("CLAUDE.local.md").exists());
    let log = rig.runtime_log();
    assert!(!log.contains(FACT) && !log.contains(note), "{log}");
    frontend.send(b"\x1dx");
    rig.sandbox.track();
}

/// An agent on an unpaired host: no store, and none of the agents' files.
#[test]
fn an_unpaired_host_gets_no_file() {
    let sandbox = Sandbox::new();
    let claude = sandbox.home.join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    let checkout = sandbox.home.join("site");
    support::group_repos::checkout(&checkout, "site");
    let started = sandbox.dir.path().join("started");
    let script = sandbox.script(
        "agent",
        "touch \"$MEMORY_STARTED\"\nwhile IFS= read -r line; do :; done",
    );
    let agent = [
        ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
        ("MEMORY_STARTED", started.to_str().unwrap()),
    ];
    let mut frontend = sandbox.spawn(&["agent", "launch", "claude"], &checkout, &agent);
    support::within("the agent", || started.exists());
    for file in [
        claude.join("CLAUDE.md"),
        checkout.join("CLAUDE.local.md"),
        sandbox.config().join("knowledge.db"),
    ] {
        assert!(!file.exists(), "{}", file.display());
    }
    frontend.send(b"\x1dx");
    sandbox.track();
}

/// What is added with no scope named goes to the group of the checkout it
/// is added in, else to this host; in an agent's session, to the session's
/// group, whatever folder it is in. `--scope group` where no group
/// matches names those to pick from. What Claude saved by itself in a folder
/// goes where that folder is, whatever session syncs it, and the sync says
/// once what it can't save. A list and the agents' files have what applies
/// where it runs, each with its scope; an agent starts with them.
#[test]
fn what_is_added_in_a_group_goes_to_it() {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    let folders = support::folders_toml(&sandbox.home);
    support::delegated::private(&config.join("runtime.toml"), &folders);
    // The host the list knows.
    let toml = std::fs::read_to_string(config.join("config.toml")).unwrap();
    let toml = format!("atem_id = \"dev-1\"\n{toml}");
    std::fs::write(config.join("config.toml"), toml).unwrap();
    let (_host, _books) = group_host(&sandbox, true);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    let checkout = sandbox.home.join(CHECKOUT);
    let add = |cwd: &Path, args: &[&str]| {
        let ran = run(&sandbox, &[&["memory", "add"], args].concat(), cwd, None).0;
        assert_eq!(ran.code, 0, "{args:?}: {ran:?}");
        let (_, scope) = ran.stdout.lines().next().unwrap().split_once(" (").unwrap();
        scope.trim_end_matches(')').to_owned()
    };
    assert_eq!(add(&checkout, &["Release on Tuesdays"]), "group dialf");
    let repo = add(&checkout, &["The tests need Valkey", "--scope", "repo"]);
    assert_eq!(repo, "repo dialf");
    assert_eq!(add(&sandbox.home, &["The fan is loud"]), "host");
    let elsewhere = ["Ask before a release", "--group", "dialf"];
    assert_eq!(add(&sandbox.home, &elsewhere), "group dialf");
    let args = ["memory", "add", "x", "--scope", "group"];
    let ran = run(&sandbox, &args, &sandbox.home, None).0;
    let why = "Error: No single group matches here. Pick one with --group: dialf.\n";
    assert_eq!((ran.code, ran.stderr.as_str()), (1, why), "{ran:?}");

    // An agent of the checkout's session, in another folder; and then in a
    // repo with no remote, where Claude saved notes.
    let bare = sandbox.home.join("bare");
    std::fs::create_dir(&bare).unwrap();
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&bare)
        .status();
    assert!(git.unwrap().success());
    let notes = notes_dir(&sandbox, &bare);
    std::fs::create_dir_all(&notes).unwrap();
    for (kind, text) in [
        ("user", "Prefers ripgrep"),
        ("project", "The build needs clang"),
        ("reference", "The board is on the wiki"),
    ] {
        let note = format!("---\ntype: {kind}\n---\n{text}\n");
        std::fs::write(notes.join(format!("{kind}.md")), note).unwrap();
    }
    let done = sandbox.dir.path().join("done");
    std::fs::remove_file(checkout.join("CLAUDE.local.md")).unwrap();
    let script = sandbox.script(
        "agent",
        "cp CLAUDE.local.md \"$MEMORY_DONE.block\"
cd /
\"$MEMORY_ATEM\" memory add 'Page the ops channel' > \"$MEMORY_DONE.out\" 2>&1 < /dev/null
cd \"$MEMORY_BARE\"
\"$MEMORY_ATEM\" sync > \"$MEMORY_DONE.sync\" 2>&1 < /dev/null
touch \"$MEMORY_DONE\"
while IFS= read -r line; do :; done",
    );
    let mut frontend = sandbox.spawn(
        &["agent", "launch", "claude"],
        &checkout,
        &[
            ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
            ("MEMORY_ATEM", support::atem_bin().to_str().unwrap()),
            ("MEMORY_DONE", done.to_str().unwrap()),
            ("MEMORY_BARE", bare.to_str().unwrap()),
        ],
    );
    support::within("the agent's `atem` commands", || done.exists());
    let block = std::fs::read_to_string(sandbox.dir.path().join("done.block")).unwrap();
    assert!(
        block.contains("(group dialf) Release on Tuesdays"),
        "{block}"
    );
    let said = std::fs::read_to_string(sandbox.dir.path().join("done.out")).unwrap();
    assert!(
        said.lines().next().unwrap().ends_with(" (group dialf)"),
        "{said}"
    );
    let synced = std::fs::read_to_string(sandbox.dir.path().join("done.sync")).unwrap();
    let not_saved = "Claude's project and reference notes in this folder aren't saved, because it has no Git remote.";
    assert!(
        synced.contains("Harvested from Claude: 1 new, 0 outdated")
            && synced.matches(not_saved).count() == 1,
        "{synced}"
    );
    frontend.send(b"\x1dx");
    sandbox.track();

    let (here, everywhere) = (
        [
            "(group dialf) Release on Tuesdays",
            "(group dialf) Ask before a release",
            "(group dialf) Page the ops channel",
            "(repo dialf) The tests need Valkey",
        ],
        ["(host) The fan is loud", "(host) Prefers ripgrep"],
    );
    let sync = run(&sandbox, &["sync"], &checkout, None).0;
    let read = |path: std::path::PathBuf| std::fs::read_to_string(path).unwrap();
    let group = read(checkout.join("CLAUDE.local.md"));
    let user = read(sandbox.home.join(".claude/CLAUDE.md"));
    for fact in here {
        assert!(
            group.contains(fact) && !user.contains(fact),
            "{fact}: {sync:?} {group}"
        );
    }
    for fact in everywhere {
        assert!(
            user.contains(fact) && !group.contains(fact),
            "{fact}: {sync:?} {user}"
        );
    }
    let list = |cwd: &Path, args: &[&str]| {
        run(&sandbox, &[&["memory", "list"], args].concat(), cwd, None)
            .0
            .stdout
    };
    let facts = |list: &str| {
        let all = here.iter().chain(&everywhere);
        all.filter(|fact| list.contains(fact.split_once(") ").unwrap().1))
            .count()
    };
    assert_eq!(facts(&list(&checkout, &[])), 6);
    assert_eq!(facts(&list(&sandbox.home, &[])), 2);
    assert_eq!(facts(&list(&sandbox.home, &["--all"])), 6);
    assert_eq!(facts(&list(&checkout, &["--scope", "repo"])), 1);
}
