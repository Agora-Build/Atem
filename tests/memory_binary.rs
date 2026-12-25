//! Atem Memory's commands through the real CLI (no network). On a paired,
//! unverified temp profile: `memory rm --purge` and `skill rm --purge` ask
//! first, naming the id and scope only; `atem sync` applies the local store
//! even when it refuses to sync, and reports credentials in the agents'
//! files; `atem status` shows the store and writes nothing. On a host in a
//! project: the scope of what is added, in a terminal and in an agent's
//! session, and of what Claude saved by itself, and what applies where.
#![cfg(target_os = "linux")]

mod support;

use std::path::Path;
use support::Sandbox;
use support::cred_station::{CHECKOUT, project_host, run};

const FACT: &str = "the relay tests need port 56379";
const NO_PROJECT: &str =
    "This host isn't in a project. Add it in Astation › Settings › Projects, or use --scope host.";

#[test]
fn purge_asks_first_and_status_shows_the_store() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), "astation-1", 1);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    // In no project, and the home is no checkout.
    for (flag, value, why) in [
        ("--scope", "project", NO_PROJECT),
        (
            "--scope",
            "repo",
            "This folder has no Git remote, so it has no repo scope.",
        ),
        ("--project", "demo", "This host is in no project demo."),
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
    let findings = "Credential findings (never uploaded — move them to the vault):\n";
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

/// What is added with no scope named goes to the project of the checkout it
/// is added in, else to this host; in an agent's session, to the session's
/// project, whatever folder it is in. `--scope project` where no project
/// matches names those to pick from. What Claude saved by itself in a folder
/// goes where that folder is, whatever session syncs it, and the sync says
/// once what it can't save. A list and the agents' files have what applies
/// where it runs, each with its scope.
#[test]
fn what_is_added_in_a_project_goes_to_it() {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    let folders = support::folders_toml(&sandbox.home);
    support::delegated::private(&config.join("runtime.toml"), &folders);
    // The host the list knows.
    let toml = std::fs::read_to_string(config.join("config.toml")).unwrap();
    let toml = format!("atem_id = \"dev-1\"\n{toml}");
    std::fs::write(config.join("config.toml"), toml).unwrap();
    let (_host, _books) = project_host(&sandbox, true);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    let checkout = sandbox.home.join(CHECKOUT);
    let add = |cwd: &Path, args: &[&str]| {
        let ran = run(&sandbox, &[&["memory", "add"], args].concat(), cwd, None).0;
        assert_eq!(ran.code, 0, "{args:?}: {ran:?}");
        let (_, scope) = ran.stdout.lines().next().unwrap().split_once(" (").unwrap();
        scope.trim_end_matches(')').to_owned()
    };
    assert_eq!(add(&checkout, &["Release on Tuesdays"]), "project dialf");
    let repo = add(&checkout, &["The tests need Valkey", "--scope", "repo"]);
    assert_eq!(repo, "repo dialf");
    assert_eq!(add(&sandbox.home, &["The fan is loud"]), "host");
    let elsewhere = ["Ask before a release", "--project", "dialf"];
    assert_eq!(add(&sandbox.home, &elsewhere), "project dialf");
    let args = ["memory", "add", "x", "--scope", "project"];
    let ran = run(&sandbox, &args, &sandbox.home, None).0;
    let why = "Error: No single project matches here. Pick one with --project: dialf.\n";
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
    let encoded = std::fs::canonicalize(&bare).unwrap();
    let encoded = encoded.to_str().unwrap();
    let encoded = encoded.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    let notes = sandbox.home.join(".claude/projects").join(encoded);
    let notes = notes.join("memory");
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
    let go = sandbox.dir.path().join("go");
    let script = sandbox.script(
        "agent",
        "echo AGENT_READY
until [ -e \"$MEMORY_GO\" ]; do sleep 0.05; done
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
            ("MEMORY_GO", go.to_str().unwrap()),
            ("MEMORY_BARE", bare.to_str().unwrap()),
        ],
    );
    // Shown on the session's terminal: the runtime knows the session.
    frontend.shows("AGENT_READY");
    std::fs::write(&go, "").unwrap();
    support::within("the agent's `atem` commands", || done.exists());
    let said = std::fs::read_to_string(sandbox.dir.path().join("done.out")).unwrap();
    assert!(
        said.lines().next().unwrap().ends_with(" (project dialf)"),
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
            "(project dialf) Release on Tuesdays",
            "(project dialf) Ask before a release",
            "(project dialf) Page the ops channel",
            "(repo dialf) The tests need Valkey",
        ],
        ["(host) The fan is loud", "(host) Prefers ripgrep"],
    );
    let sync = run(&sandbox, &["sync"], &checkout, None).0;
    let read = |path: std::path::PathBuf| std::fs::read_to_string(path).unwrap();
    let project = read(checkout.join("CLAUDE.local.md"));
    let user = read(sandbox.home.join(".claude/CLAUDE.md"));
    for fact in here {
        assert!(
            project.contains(fact) && !user.contains(fact),
            "{fact}: {sync:?} {project}"
        );
    }
    for fact in everywhere {
        assert!(
            user.contains(fact) && !project.contains(fact),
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
