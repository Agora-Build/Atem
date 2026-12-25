//! This host's identity through the real CLI and runtime
//! (designs/atem-identity.md; owner decision 2026-12-16): `atem config set
//! display_name` (any script, refused naming why), `atem status`'s `Host:`
//! and `atem --version`'s `host` lines, and a non-ASCII `atem_id` an older
//! build made, replaced by a fresh ASCII one at the runtime's start with
//! one runtime.log line (no migration); a hand-edited display_name that
//! fails the rule, ignored with one runtime.log line. Temp profile only.
#![cfg(target_os = "linux")]

mod support;

use std::io::{BufRead, BufReader, Write};
use support::{Sandbox, within};

const OLD_ID: &str = "私のパソコン端末-e29b-550e8400";

fn config_text(sandbox: &Sandbox) -> String {
    std::fs::read_to_string(sandbox.config().join("config.toml")).unwrap_or_default()
}

fn stored_atem_id(sandbox: &Sandbox) -> Option<String> {
    let value: toml::Value = toml::from_str(&config_text(sandbox)).unwrap();
    value
        .get("atem_id")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// Tells the sandbox's runtime to read its settings again, as a command
/// that changed them does; back once it did.
fn reload(sandbox: &Sandbox) {
    let path = std::fs::read_to_string(sandbox.config().join("runtime.socket")).unwrap();
    let mut socket = std::os::unix::net::UnixStream::connect(path).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    socket
        .write_all(b"{\"v\":1,\"op\":\"hello\",\"protocol\":1,\"build\":\"test\"}\n{\"v\":1,\"op\":\"reload\"}\n")
        .unwrap();
    let reloaded = BufReader::new(socket)
        .lines()
        .any(|line| line.unwrap().contains("\"Reloaded\""));
    assert!(reloaded, "the runtime closed the connection");
}

#[test]
fn the_host_is_named_in_any_script_and_a_non_ascii_id_is_replaced() {
    let sandbox = Sandbox::new();
    let path = sandbox.config().join("config.toml");
    std::fs::create_dir_all(sandbox.config()).unwrap();
    // Top-level keys first: anything the sandbox wrote may open a table.
    std::fs::write(
        &path,
        format!(
            "instance_id = \"550e8400-e29b-41d4-a716-446655440000\"\natem_id = \"{OLD_ID}\"\n{}",
            config_text(&sandbox)
        ),
    )
    .unwrap();

    // Any script, normalized (trimmed); refused naming why.
    let (out, err, ok) = sandbox.atem(&["config", "set", "display_name", "  私のパソコン 🚀 "]);
    assert!(ok, "{out}{err}");
    assert_eq!(out, "display_name = 私のパソコン 🚀\n");
    assert!(config_text(&sandbox).contains("display_name = \"私のパソコン 🚀\""));
    let (out, err, ok) = sandbox.atem(&["config", "set", "display-name", "evil\u{202e}gpj"]);
    assert!(!ok, "{out}");
    assert!(
        err.contains("isn't a display name: it has an invisible format character (U+202E)"),
        "{err}"
    );
    let (_, err, ok) = sandbox.atem(&["config", "set", "display_name", "   "]);
    assert!(!ok);
    assert!(
        err.contains("it is empty or shows nothing (only white space or invisible characters)"),
        "{err}"
    );

    // Read only: the old id reads as none, nothing is written.
    let (out, err, ok) = sandbox.atem(&["status"]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains(
            "Host:           私のパソコン 🚀 (no atem_id yet: made when Atem's runtime starts)"
        ),
        "{out}"
    );
    assert_eq!(stored_atem_id(&sandbox).as_deref(), Some(OLD_ID));

    // The runtime's start replaces it: a fresh ASCII id, one log line.
    let (out, err, ok) = sandbox.atem(&["agent", "list"]);
    assert!(ok, "{out}{err}");
    sandbox.track();
    let log = sandbox.config().join("runtime.log");
    within("the id replaced", || {
        stored_atem_id(&sandbox).is_some_and(|id| id != OLD_ID)
    });
    let id = stored_atem_id(&sandbox).unwrap();
    assert!(atem_client::identity::atem_id_ok(&id), "{id}");
    assert!(id.ends_with("-550e8400"), "{id}");
    within("the log line", || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("replaced by")
    });
    let logged = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        logged.matches(&format!("atem: this host's atem_id \"{OLD_ID}\" isn't ASCII letters, digits and - only; replaced by \"{id}\". Its relay room changed: pair again (atem unpair, then atem pair)")).count(),
        1,
        "{logged}"
    );
    assert!(
        !config_text(&sandbox).contains(OLD_ID),
        "nothing of it kept"
    );

    // Status and --version name the host and the new id.
    let (out, _, ok) = sandbox.atem(&["status"]);
    assert!(ok);
    assert!(
        out.contains(&format!("Host:           私のパソコン 🚀 (atem_id {id})")),
        "{out}"
    );
    let (out, _, ok) = sandbox.atem(&["--version"]);
    assert!(ok);
    assert_eq!(
        out.lines().nth(1),
        Some(format!("host       私のパソコン 🚀 (atem_id {id})").as_str()),
        "{out}"
    );

    // Unset: back to the hostname, the runtime told (it keeps running).
    let (out, err, ok) = sandbox.atem(&["config", "unset", "display_name"]);
    assert!(ok, "{out}{err}");
    assert!(out.starts_with("display_name unset: "), "{out}");
    assert!(!config_text(&sandbox).contains("display_name"));
    let (out, _, _) = sandbox.atem(&["status"]);
    assert!(
        out.contains(&format!("(the hostname; atem_id {id})"))
            || out.contains(&format!("(from the atem_id; atem_id {id})")),
        "{out}"
    );
    assert_eq!(
        stored_atem_id(&sandbox).as_deref(),
        Some(id.as_str()),
        "the id stays frozen"
    );

    // A hand-edited value that fails the rule is ignored, never sent: one
    // runtime.log line for it, not again at a reload with the same value.
    std::fs::write(
        &path,
        format!(
            "display_name = \"evil\\u202Egpj\"\n{}",
            config_text(&sandbox)
        ),
    )
    .unwrap();
    for _ in 0..2 {
        reload(&sandbox);
    }
    let ignored = "atem runtime: display_name in config.toml ignored (\"evil\\u{202e}gpj\": it has an invisible format character (U+202E)";
    within("the ignored line", || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains(ignored)
    });
    let logged = std::fs::read_to_string(&log).unwrap();
    assert_eq!(logged.matches(ignored).count(), 1, "{logged}");
    let (out, _, _) = sandbox.atem(&["status"]);
    assert!(
        out.contains(
            "(display_name in config.toml ignored: it has an invisible format character (U+202E)"
        ),
        "{out}"
    );
}
