//! Atem Memory's commands through the real CLI on a paired, unverified temp
//! profile (no network): `memory rm --purge` and `skill rm --purge` ask
//! first, naming the id and scope only; `atem sync` applies the local store
//! even when it refuses to sync, and reports credentials in the agents'
//! files; `atem status` shows the store and writes
//! nothing.
#![cfg(target_os = "linux")]

mod support;

use support::Sandbox;

const FACT: &str = "the relay tests need port 56379";
const NO_PROJECT: &str = "This host isn't in a project. Add it in Astation › Settings › Projects, or use --scope host.";

#[test]
fn purge_asks_first_and_status_shows_the_store() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), "astation-1", 1);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    // In no project, and the home is no checkout.
    for (flag, value, why) in [
        ("--scope", "project", NO_PROJECT),
        ("--scope", "repo", "This folder has no Git remote, so it has no repo scope."),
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
    assert!(ok && out.lines().next().unwrap().ends_with(" (host)"), "{out}{err}");
    assert!(std::fs::read_to_string(&block).unwrap().contains(&format!("(host) {FACT}")));
}
