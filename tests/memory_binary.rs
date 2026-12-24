//! Atem Memory's commands through the real CLI on a paired, unverified temp
//! profile (no network): `memory rm --purge` and `skill rm --purge` ask
//! first, naming the id and scope only; `atem sync` applies the local store
//! even when it refuses to sync; `atem status` shows the store and writes
//! nothing.
#![cfg(target_os = "linux")]

mod support;

use support::Sandbox;

const FACT: &str = "the relay tests need port 56379";

#[test]
fn purge_asks_first_and_status_shows_the_store() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), "astation-1", 1);
    std::fs::create_dir_all(sandbox.home.join(".claude")).unwrap();
    let (out, err, ok) = sandbox.atem(&["memory", "add", FACT, "--scope", "global"]);
    assert!(ok, "{out}{err}");
    let id = out.split_whitespace().nth(1).unwrap().to_owned();
    assert!(id.starts_with("mem_"), "{out}");

    // An unverified device syncs nothing, but the store is still applied.
    let block = sandbox.home.join(".claude/CLAUDE.md");
    std::fs::remove_file(&block).unwrap();
    let (out, err, ok) = sandbox.atem(&["sync"]);
    assert!(!ok && err.contains("isn't verified"), "{out}{err}");
    assert!(std::fs::read_to_string(&block).unwrap().contains(FACT));

    let db = sandbox.config().join("knowledge.db");
    let before = std::fs::read(&db).unwrap();
    let (out, err, ok) = sandbox.atem(&["status"]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("\nMemory:         1 valid, 0 outdated (kept as history); 0 skill(s); 1 change(s) waiting to sync; never synced\n"),
        "{out}"
    );
    assert!(
        out.contains("agents: claude found, codex not installed"),
        "{out}"
    );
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
}
