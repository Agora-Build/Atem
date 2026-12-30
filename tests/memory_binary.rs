//! Atem Memory through the real CLI, runtime and workers. A paired and
//! verified host syncs by itself with a fake Station, leaves out a folder
//! where Git hangs, and writes no fact where a commit takes it in; an agent
//! starts with what its host holds, or without it when that takes long; Git is
//! asked once for all of a checkout's files, and once when it hangs; an
//! unpaired host gets no file. The agent tools a manager sets are in the
//! agents' files by themselves, and an agent's start waits for them for a
//! short time only. The commands, without the network: on a paired, unverified temp profile, `memory rm
//! --purge` and `skill rm --purge` ask first, naming the id and scope only;
//! `atem sync` applies the local store even when it refuses to sync, and
//! reports credentials in the agents' files; `atem status` shows the store and
//! writes nothing. On a host in a group: the scope of what is added, in a
//! terminal and in an agent's session, and of what Claude saved by itself, and
//! what applies where.
#![cfg(target_os = "linux")]

mod support;

use atem_client::account_key::KeyMode;
use atem_client::credentials::tools::{AgentTools, ToolsEntry};
use atem_client::credentials::{Change, Scope};
use atem_client::rows::{fact, scope::RowScope};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use support::Sandbox;
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::scenario::{Books, put_names};
use support::cred_station::{CHECKOUT, group_host, run, serve_doc, station_with_rows};
use support::custodian::{Channel, grant, key_get, key_put, state};
use support::custody::{HOST, Rig, Setup, Via};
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
/// added ([`MemoryStation::adds`]); and its credentials, as `cred_station`
/// serves them: none at first. It has no skills.
struct MemoryStation {
    http: FakeHttp,
    /// While it is locked, no host gets the rows; and whether one waits.
    gate: Arc<Mutex<()>>,
    waits: Arc<AtomicBool>,
    rows: Arc<Mutex<Vec<Value>>>,
    creds: Arc<Mutex<Value>>,
}

impl MemoryStation {
    fn start() -> Self {
        let rows: Arc<Mutex<Vec<Value>>> = Default::default();
        let creds = json!({"device": [{"v": 1, "directory": null, "grants": []}]});
        let creds = Arc::new(Mutex::new(creds));
        let (kept, held) = (rows.clone(), creds.clone());
        let (gate, waits): (Arc<Mutex<()>>, Arc<AtomicBool>) = Default::default();
        let (closed, waiting) = (gate.clone(), waits.clone());
        let http = FakeHttp::start(move |asked| {
            if asked.path.starts_with("/api/cred/") {
                let creds = held.lock().unwrap();
                return Some(serve_doc(&creds, &Default::default(), asked));
            }
            if asked.method == "GET" && asked.path == "/api/memory" {
                waiting.store(true, SeqCst);
                drop(closed.lock().unwrap());
            }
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
        Self { http, gate, waits, rows, creds }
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

    /// Waits for the end of the pass: it asks no more then.
    fn asks_no_more(&self) {
        let asked = || self.http.asked().len();
        support::within("the pass's end", || {
            let before = asked();
            std::thread::sleep(std::time::Duration::from_secs(1));
            asked() == before
        });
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

/// A verified host with both agents whose link to a Station with memory is up
/// and whose keys are open; its agents may start in the home's folders.
fn synced_host(station: &MemoryStation) -> (Rig, Pump) {
    let mut rig = Rig::start(Setup::custody(Via::Astation));
    rig.astation.forward_api(&station.http.base);
    for agent in [".claude", ".codex"] {
        std::fs::create_dir_all(rig.sandbox.home.join(agent)).unwrap();
    }
    let folders = support::folders_toml(&rig.sandbox.home);
    support::delegated::private(&rig.sandbox.config().join("runtime.toml"), &folders);
    rig.log.k_backup(&[KID]);
    rig.station().set_log(&rig.log);
    rig.station().silence_heads(false);
    let online = Pump::start(rig.station.clone());
    let mut router = Router::on(&rig.astation, rig.link);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let info = key_get(&mut router, &mut mac);
    let on = state(&rig, MAC, KeyMode::On, KID);
    let granted = grant(&rig, MAC, &info, KID, &KEY);
    key_put(&mut router, &mut mac, Some(&on), &[granted]);
    Online::checked(&rig.sandbox);
    (rig, online)
}

/// Claude saves the note `text` of type `kind` in `folder`.
fn save_note(sandbox: &Sandbox, folder: &Path, kind: &str, text: &str) {
    let notes = notes_dir(sandbox, folder);
    std::fs::create_dir_all(&notes).unwrap();
    let name = text.replace(' ', "-");
    let note = format!("---\ntype: {kind}\n---\n{text}\n");
    std::fs::write(notes.join(format!("{name}.md")), note).unwrap();
}

/// An agent's session in `folder`, which goes on until it is ended.
fn session(sandbox: &Sandbox, folder: &Path) -> support::Frontend {
    let script = sandbox.script("agent", "while IFS= read -r line; do :; done");
    let agent = [("CLAUDE_CLI_BIN", script.to_str().unwrap())];
    sandbox.spawn(&["agent", "launch", "claude"], folder, &agent)
}

/// With no `atem` command: what another host added is in this host's store
/// and in the agents' files once its link to the Station is up; when a
/// session begins, what Claude saved in its checkout is at the Station, and
/// what came meanwhile is here; and when one ends, what was saved in it until
/// then, also when the Station doesn't answer just then. No fact is in a file
/// of a checkout that a commit takes in. A locked host syncs nothing.
#[test]
fn a_host_syncs_by_itself() {
    let station = MemoryStation::start();
    let (mut rig, _online) = synced_host(&station);
    station.adds("mem_one", FACT);
    rig.restart_runtime();
    let user = rig.sandbox.home.join(".claude/CLAUDE.md");
    let applied = |fact: &str| std::fs::read_to_string(&user).is_ok_and(|text| text.contains(fact));
    support::within("the other host's fact", || applied(FACT));
    let store = support::open_store(&rig.sandbox.config().join("knowledge.db")).unwrap();
    let kept = |text: &str| {
        let count = "SELECT count(*) FROM memories WHERE content = ?1";
        let count: rusqlite::Result<i64> = store.query_row(count, [text], |row| row.get(0));
        count.unwrap() == 1
    };
    assert!(kept(FACT));

    let [site, blog] = ["site", "blog"].map(|name| {
        let checkout = rig.sandbox.home.join(name);
        support::group_repos::checkout(&checkout, name);
        checkout
    });
    let arrives = |what: &str, text: &str| {
        support::within(what, || station.texts().iter().any(|have| have == text));
    };
    save_note(&rig.sandbox, &site, "user", "Prefers ripgrep");
    station.adds("mem_two", "The fan is loud");
    let mut first = session(&rig.sandbox, &site);
    arrives("the first session's note", "Prefers ripgrep");
    support::within("what came meanwhile", || applied("The fan is loud"));

    // Its agent writes a file for the team, and saves a fact of the repo,
    // which Codex's block there would hold.
    std::fs::write(site.join("AGENTS.md"), "team file\n").unwrap();
    save_note(&rig.sandbox, &site, "project", "The site uses Hugo");
    let mut second = session(&rig.sandbox, &blog);
    arrives("the note of the open session", "The site uses Hugo");
    let late = "The site has a feed";
    save_note(&rig.sandbox, &site, "project", late);
    rig.astation.forward_api("http://127.0.0.1:1");
    first.send(b"\x1dx");
    support::within("the note of the ended session", || kept(late));
    rig.astation.forward_api(&station.http.base);
    second.send(b"\x1dx");
    arrives("it at the Station", late);

    // One pass runs at a time, so those before this one have written the
    // agents' files.
    station.asks_no_more();
    let asked = || station.http.asked().len();
    let git = |args: &[&str]| {
        let git = std::process::Command::new("git")
            .arg("-C")
            .arg(&site)
            .args(args)
            .output()
            .unwrap();
        assert!(git.status.success(), "{args:?}");
        String::from_utf8(git.stdout).unwrap()
    };
    git(&["add", "-A"]);
    assert_eq!(git(&["diff", "--cached", "--name-only"]), "AGENTS.md\n");
    assert_eq!(git(&["show", ":AGENTS.md"]), "team file\n");
    // What Claude saved here itself isn't written for it again.
    assert!(!site.join("CLAUDE.local.md").exists());

    let (_, _, locked) = rig.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let before = asked();
    let mut third = session(&rig.sandbox, &blog);
    third.send(b"\x1dx");
    third.shows("Exited");
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(asked(), before);
    let log = rig.runtime_log();
    for (text, times) in [
        ("memory: not all of it synced", 1),
        ("the Station can't be reached", 1),
        ("memory: synced again", 1),
        (FACT, 0),
        ("Hugo", 0),
    ] {
        assert_eq!(log.matches(text).count(), times, "{text}: {log}");
    }
    rig.sandbox.track();
}

/// A manager writes the agent tools: one rule of its own, `text`, and a
/// tool whose command no host has, beside the built-in ones.
fn set_rule(books: &mut Books, text: &str) {
    let rule = ToolsEntry {
        id: "my-rule".into(),
        on: true,
        scopes: vec![Scope::Global],
        name: Some("A rule".into()),
        command: None,
        text: Some(text.into()),
    };
    let tool = ToolsEntry { id: "my-tool".into(), command: Some("no-such-program-here".into()), ..rule.clone() };
    let tools = AgentTools::new(vec![tool], vec![rule]).unwrap();
    books.commit(vec![Change::Tools(tools)]);
}

/// With no `atem` command: what a manager set in the agent tools is in the
/// agents' files once the link is up, and what it changed since is what the
/// next agent starts with, as `atem memory list` shows. While the host is
/// locked, an agent starts with the last ones.
#[test]
fn the_agent_tools_come_by_themselves() {
    let station = MemoryStation::start();
    let (mut rig, _online) = synced_host(&station);
    let mut books = rig.books();
    let mut set = |text: &str| {
        set_rule(&mut books, text);
        *station.creds.lock().unwrap() = books.doc();
    };
    let [claude, codex] = [".claude/CLAUDE.md", ".codex/AGENTS.md"].map(|file| rig.sandbox.home.join(file));
    set("One agent merges.");
    rig.stop_runtime();
    is_host(&rig.sandbox, HOST);
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut app = Channel::open(&mut router, &rig, MAC);
    // The app is told which row the host uses, and which commands it hasn't.
    let mut told = |version: u64| {
        let cred = app.cred_when(&mut router, |cred| cred.tools.as_ref().is_some_and(|tools| tools.version == version));
        assert!(cred.tools.unwrap().missing.contains(&"my-tool".into()));
    };
    let has = |file: &Path, text: &str| std::fs::read_to_string(file).is_ok_and(|all| all.contains(text));
    support::within("the rule", || has(&claude, "\n- One agent merges.\n"));
    support::within("Codex's", || has(&codex, "\n- One agent merges.\n"));
    assert!(has(&codex, "- To save a durable fact") && has(&claude, "- For longer notes"));
    told(1);

    // What an agent reads as it starts.
    let script = rig.sandbox.script("reads", "cp \"$HOME/.claude/CLAUDE.md\" \"$READ.part\"\nmv \"$READ.part\" \"$READ\"\nread -r line");
    let read = |name: &str| {
        let read = rig.sandbox.dir.path().join(name);
        let agent = [("CLAUDE_CLI_BIN", script.to_str().unwrap()), ("READ", read.to_str().unwrap())];
        let mut frontend = rig.sandbox.spawn(&["agent", "launch", "claude"], &rig.sandbox.home, &agent);
        support::within(name, || read.exists());
        frontend.send(b"\r");
        std::fs::read_to_string(read).unwrap()
    };
    set("Two agents merge.");
    let first = read("the first agent's file");
    assert!(first.contains("- Two agents merge.") && !first.contains("One agent"), "{first}");
    told(2);
    let (listed, _, ok) = rig.sandbox.atem(&["memory", "list"]);
    let (rules, facts) = listed.split_once("\n\n").unwrap();
    assert!(ok && rules.starts_with("Rules from Astation (set there, in Agent Tools):\n- For work that needs a review"), "{listed}");
    assert!(rules.ends_with("\n- Two agents merge.") && facts == "(no memories)\n", "{listed}");

    let (_, _, locked) = rig.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    set("Nobody merges.");
    assert!(read("an agent's file while locked").contains("- Two agents merge."));
    // Unpaired, the host shows none of them.
    let (told, warned, unpaired) = rig.sandbox.atem(&["unpair", "--yes"]);
    let left = std::fs::read_to_string(&claude).unwrap();
    assert!(unpaired && !left.contains("merge"), "{told}{warned}{left}");
    assert!(left.contains("Credentials are never stored"), "{left}");
    rig.sandbox.track();
}

/// A pass that is under way when the host is unpaired doesn't write the agent
/// tools it began with back.
#[test]
fn a_pass_under_way_brings_no_agent_tools_back() {
    let station = MemoryStation::start();
    let (mut rig, _online) = synced_host(&station);
    rig.stop_runtime();
    is_host(&rig.sandbox, HOST);
    let mut books = rig.books();
    set_rule(&mut books, "One agent merges.");
    *station.creds.lock().unwrap() = books.doc();
    let gate = station.gate.lock().unwrap();
    station.waits.store(false, SeqCst);
    rig.start_runtime();
    support::within("the pass", || station.waits.load(SeqCst));
    let (listed, _, _) = rig.sandbox.atem(&["memory", "list"]);
    assert!(listed.contains("- One agent merges."), "it has them: {listed}");
    let (told, warned, unpaired) = rig.sandbox.atem(&["unpair", "--yes"]);
    assert!(unpaired, "{told}{warned}");
    drop(gate);
    support::within("the skills", || station.http.asked().last().unwrap().path == "/api/skills");
    station.asks_no_more();
    let left = std::fs::read_to_string(rig.sandbox.home.join(".claude/CLAUDE.md")).unwrap();
    assert!(left.contains("Credentials are never stored"), "{left}");
    assert!(!left.contains("merges") && !left.contains("atem serv files"), "{left}");
    rig.sandbox.track();
}

/// An agent's start waits 2 seconds for a Station that doesn't answer, and
/// that is within the 5 it waits for the agents' files. The MCP servers were
/// waited for before, 5 seconds too; the terminal waits for all of it.
#[test]
fn an_agents_start_waits_shortly_for_the_agent_tools() {
    let sandbox = Sandbox::new();
    let ([agent, runtime], mut books) = listed_host(&sandbox);
    drop(runtime);
    set_rule(&mut books, "One agent merges.");
    books.commit(vec![put_names(Vec::new(), &[])]);
    let station = station_with_rows(books.doc(), 0);
    std::fs::remove_file(sandbox.config().join("runtime.socket")).unwrap();
    let base = Path::new(&station.base);
    let _runtime = support::cred_station::start_runtime_with(&sandbox, &[("ASTATION_RELAY_URL", base)]);
    let script = sandbox.script("agent", "touch \"$MEMORY_STARTED\"\necho AGENT_READY\nread -r line");
    let waits = |name: &str| {
        let started = sandbox.dir.path().join(name);
        let agent = [("CLAUDE_CLI_BIN", script.to_str().unwrap()), ("MEMORY_STARTED", started.to_str().unwrap())];
        let before = station.asked().len();
        let mut frontend = sandbox.spawn(&["agent", "launch", "claude"], &sandbox.home, &agent);
        support::within("the read", || station.asked().len() > before);
        let asked = std::time::Instant::now();
        support::within(name, || started.exists());
        let lasted = asked.elapsed().as_secs_f32();
        frontend.shows("AGENT_READY");
        frontend.send(b"\r");
        lasted - 5.0
    };
    let shortly = waits("started");
    assert!((1.0..4.0).contains(&shortly), "{shortly}");
    let user = std::fs::read_to_string(sandbox.home.join(".claude/CLAUDE.md")).unwrap();
    assert!(user.contains("atem serv files") && !user.contains("merges"), "{user}");
    let store = support::open_store(&sandbox.config().join("knowledge.db")).unwrap();
    store.execute_batch("BEGIN IMMEDIATE").unwrap();
    let both = waits("started with the store locked");
    assert!((4.0..6.5).contains(&both), "{both}");
    drop((store, agent));
}

/// A folder where Git hangs is left out of a pass, which the log says once,
/// and the others are synced.
#[test]
fn a_folder_where_git_hangs_holds_up_no_other() {
    let station = MemoryStation::start();
    let (rig, _online) = synced_host(&station);
    let [site, stuck] = ["site", "stuck"].map(|name| {
        let checkout = rig.sandbox.home.join(name);
        support::group_repos::checkout(&checkout, name);
        checkout
    });
    let arrives = |text: &str| {
        support::within(text, || station.texts().iter().any(|have| have == text));
    };
    save_note(&rig.sandbox, &stuck, "project", "Before");
    let mut first = session(&rig.sandbox, &stuck);
    arrives("Before");
    // Git waits for the other end of a pipe its configuration names.
    pipe(&stuck.join(".git/pipe"));
    std::fs::write(stuck.join(".git/config"), "[include]\n\tpath = pipe\n").unwrap();
    save_note(&rig.sandbox, &site, "project", "One");
    let mut second = session(&rig.sandbox, &site);
    arrives("One");
    save_note(&rig.sandbox, &site, "project", "Two");
    second.send(b"\x1dx");
    arrives("Two");
    let log = rig.runtime_log();
    let stuck = std::fs::canonicalize(&stuck).unwrap();
    // A pass at work when Git began to hang says it of the files it leaves.
    let said = format!("by itself: Git doesn't answer in {}", stuck.display());
    assert_eq!(log.matches(&said).count(), 1, "{log}");
    first.send(b"\x1dx");
    rig.sandbox.track();
}

/// A pipe at `path`: who reads it waits for its other end.
fn pipe(path: &Path) {
    let path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: a valid path; the mode is this test's own.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

/// Where memory can't be written in time (another process has the store, a
/// file's read never ends), the agent starts all the same, and its worker
/// ends with it.
#[test]
fn an_agent_starts_and_ends_without_the_files_that_cannot_be_written() {
    let sandbox = Sandbox::new();
    let _host = group_host(&sandbox, true);
    let file = sandbox.home.join(".claude/CLAUDE.md");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let ran = run(&sandbox, &["memory", "add", FACT], &sandbox.home, None).0;
    assert_eq!(ran.code, 0, "{ran:?}");
    let script = sandbox.script("agent", "touch \"$MEMORY_STARTED\"\nread -r line");
    let starts = |name: &str| {
        let started = sandbox.dir.path().join(name);
        let agent = [
            ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
            ("MEMORY_STARTED", started.to_str().unwrap()),
        ];
        let mut frontend = sandbox.spawn(&["agent", "launch", "claude"], &sandbox.home, &agent);
        // Its worker records it just after its start.
        support::within(name, || started.exists() && !sandbox.records().is_empty());
        sandbox.track();
        let worker = sandbox.records()[0]["worker_pid"].as_u64().unwrap() as u32;
        frontend.send(b"\r");
        support::within("the worker's end", || support::start_time(worker).is_none());
    };
    let store = support::open_store(&sandbox.config().join("knowledge.db")).unwrap();
    store.execute_batch("BEGIN IMMEDIATE").unwrap();
    starts("with the store locked");
    drop(store);
    std::fs::remove_file(&file).unwrap();
    pipe(&file);
    starts("with a file that never ends");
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

/// [`group_host`] as the list knows it, with the home among its folders, and
/// Claude.
fn listed_host(sandbox: &Sandbox) -> ([support::cred_station::Process; 2], Books) {
    let folders = support::folders_toml(&sandbox.home);
    support::delegated::private(&sandbox.config().join("runtime.toml"), &folders);
    is_host(sandbox, "dev-1");
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    group_host(sandbox, true)
}

/// The sandbox's host is `host_id` of its device list.
fn is_host(sandbox: &Sandbox, host_id: &str) {
    let config = sandbox.config().join("config.toml");
    let toml = std::fs::read_to_string(&config).unwrap();
    let rest = toml.lines().filter(|line| !line.starts_with("atem_id ="));
    let rest: Vec<&str> = rest.collect();
    let toml = format!("atem_id = \"{host_id}\"\n{}\n", rest.join("\n"));
    std::fs::write(config, toml).unwrap();
}

/// Git is asked once which files of a checkout it ignores, however many
/// skills go there.
#[test]
fn git_is_asked_once_for_all_skills() {
    let sandbox = Sandbox::new();
    let _host = listed_host(&sandbox);
    let checkout = sandbox.home.join(CHECKOUT);
    let names = ["build", "deploy", "pager"];
    for name in names {
        let skill = sandbox.home.join(name);
        std::fs::create_dir(&skill).unwrap();
        std::fs::write(skill.join("SKILL.md"), format!("# {name}")).unwrap();
        let add = ["skill", "add", skill.to_str().unwrap()];
        let ran = run(&sandbox, &add, &checkout, None).0;
        assert_eq!(ran.code, 0, "{ran:?}");
    }
    let skills = checkout.join(".claude/skills");
    std::fs::remove_dir_all(&skills).unwrap();
    // Git says there what it runs.
    let trace = sandbox.home.join("trace");
    let config = format!("[trace2]\n\tnormalTarget = {}\n", trace.display());
    std::fs::write(sandbox.home.join(".gitconfig"), config).unwrap();
    let ran = run(&sandbox, &["sync"], &checkout, None).0;
    let trace = std::fs::read_to_string(trace).unwrap();
    let asked = trace.matches("cmd_name check-ignore").count();
    assert_eq!(asked, 1, "{ran:?} {trace}");
    for name in names {
        assert!(skills.join(name).join("SKILL.md").exists(), "{ran:?}");
    }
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
    let _host = listed_host(&sandbox);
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

/// A command and an agent's start each ask a Git that hangs once: a second
/// question takes ten seconds more.
#[test]
fn a_git_that_hangs_is_asked_once() {
    let sandbox = Sandbox::new();
    let _host = group_host(&sandbox, true);
    let checkout = sandbox.home.join(CHECKOUT);
    let users = sandbox.home.join(".claude/CLAUDE.md");
    std::fs::create_dir_all(users.parent().unwrap()).unwrap();
    let added = run(&sandbox, &["memory", "add", FACT], &sandbox.home, None).0;
    assert_eq!(added.code, 0, "{added:?}");
    std::fs::remove_file(&users).unwrap();
    pipe(&checkout.join(".git/pipe"));
    std::fs::write(checkout.join(".git/config"), "[include]\n\tpath = pipe\n").unwrap();
    let twice = std::time::Duration::from_secs(20);

    let began = std::time::Instant::now();
    let get = ["cred", "get", "OPENAI_API_KEY"];
    let got = run(&sandbox, &get, &checkout, None).0;
    assert!(got.stderr.contains("Git doesn't answer in "), "{got:?}");
    assert!(began.elapsed() < twice, "{:?}", began.elapsed());

    // The agent starts with the user's own files.
    let started = sandbox.dir.path().join("started");
    let script = sandbox.script("agent", "touch \"$MEMORY_STARTED\"\nread -r line");
    let agent = [
        ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
        ("MEMORY_STARTED", started.to_str().unwrap()),
    ];
    let began = std::time::Instant::now();
    let mut frontend = sandbox.spawn(&["agent", "launch", "claude"], &checkout, &agent);
    support::within("the agent's start", || started.exists());
    assert!(began.elapsed() < twice, "{:?}", began.elapsed());
    support::within("its record", || !sandbox.records().is_empty());
    assert!(std::fs::read_to_string(&users).unwrap().contains(FACT));
    assert!(!checkout.join("CLAUDE.local.md").exists());
    sandbox.track();
    frontend.send(b"\r");
}
