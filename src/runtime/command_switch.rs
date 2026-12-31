//! Whether the owner's devices may run commands on this host
//! (`pairing/commands.json`; designs/agent-hosting.md "Commands"). A device
//! turns it on; without the file, with one that doesn't read and in another
//! pairing it is off.
use crate::memory::crypto::write_private;
use crate::paths::PairingPaths;
use crate::session_protocol::membership::HostPin;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;

/// Commands are on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct On {
    /// The device that turned it on.
    pub by: String,
    /// When, in ms on the host's clock.
    pub at: u64,
    /// The pairing it was turned on in.
    account_id: String,
    host_id: String,
    host_trust_gen: u64,
}

impl On {
    pub fn new(by: &str, at: u64, account_id: &str, pin: &HostPin) -> Self {
        Self {
            by: by.into(),
            at,
            account_id: account_id.into(),
            host_id: pin.host_id.clone(),
            host_trust_gen: pin.host_trust_gen,
        }
    }
}

/// The switch in the pairing of `account_id` and `pin`; `None`: off.
pub fn load(paths: &PairingPaths, account_id: &str, pin: &HostPin) -> Option<On> {
    let on: On = serde_json::from_slice(&std::fs::read(&paths.commands).ok()?).ok()?;
    (on == On::new(&on.by, on.at, account_id, pin)).then_some(on)
}

/// [`load`] in the pairing this host has.
pub fn load_pinned(paths: &PairingPaths) -> Option<On> {
    let (account_id, pin) = crate::session_protocol::membership::peek_pin(paths)?;
    load(paths, &account_id, &pin)
}

pub fn turn_on(paths: &PairingPaths, on: &On) -> Result<()> {
    write_private(&paths.commands, &serde_json::to_vec_pretty(on)?)
}

pub fn turn_off(paths: &PairingPaths) -> Result<()> {
    match std::fs::remove_file(&paths.commands) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Commands, ConfigCommands, handle_cli_command};
    use crate::paths::write_test_file;
    use crate::profile::Sources;
    use crate::test_profile::{Scope, temp};

    /// A paired profile with commands turned on.
    fn on() -> (Sources, (tempfile::TempDir, Scope)) {
        let held = temp();
        let src = Sources::current().unwrap();
        let pin = pin("host", 3);
        pin_to(&src.paths.pairing, "acct-1", &pin);
        turn_on(&src.paths.pairing, &On::new("phone", 7, "acct-1", &pin)).unwrap();
        (src, held)
    }

    fn pin_to(paths: &PairingPaths, account: &str, pin: &HostPin) {
        let list = serde_json::json!({
            "account_id": account,
            "genesis_hash": "00",
            "host": {"host_id": pin.host_id, "host_trust_gen": pin.host_trust_gen},
        });
        write_test_file(&paths.membership, list.to_string());
    }

    fn pin(host_id: &str, host_trust_gen: u64) -> HostPin {
        HostPin {
            host_id: host_id.into(),
            host_trust_gen,
        }
    }

    #[test]
    fn it_is_on_only_in_the_pairing_it_was_turned_on_in() {
        let (src, _held) = on();
        let paths = &src.paths.pairing;
        let on = load_pinned(paths).unwrap();
        assert_eq!((&*on.by, on.at), ("phone", 7));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&paths.commands).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        for (account, pin) in [
            ("acct-1", pin("host", 4)),
            ("acct-1", pin("host", 2)),
            ("acct-1", pin("other", 3)),
            ("acct-2", pin("host", 3)),
        ] {
            assert_eq!(load(paths, account, &pin), None);
            pin_to(paths, account, &pin);
            assert_eq!(load_pinned(paths), None);
        }
        // Not paired.
        std::fs::remove_file(&paths.membership).unwrap();
        assert_eq!(load_pinned(paths), None);
    }

    #[test]
    fn it_is_off_without_a_file_that_reads() {
        let (src, _held) = on();
        let paths = &src.paths.pairing;
        let text = std::fs::read_to_string(&paths.commands).unwrap();
        for damaged in [
            String::new(),
            text[..text.len() - 2].into(),
            text.replacen('{', "{\"more\": 1,", 1),
            text.replace("\"by\"", "\"off_by\""),
        ] {
            write_test_file(&paths.commands, damaged);
            assert_eq!(load_pinned(paths), None);
        }
        write_test_file(&paths.commands, &text);
        assert!(load_pinned(paths).is_some());
        turn_off(paths).unwrap();
        assert!(!paths.commands.exists());
        assert_eq!(load_pinned(paths), None);
        turn_off(paths).unwrap();
    }

    #[test]
    fn unpairing_turns_it_off() {
        let (src, _held) = on();
        crate::pairing::unpair(&src).unwrap();
        assert!(!src.paths.pairing.commands.exists());
    }

    #[tokio::test]
    async fn the_command_line_shows_it_and_only_turns_it_off() {
        let (src, _held) = on();
        let set = |value: &str| {
            handle_cli_command(Commands::Config {
                config_command: ConfigCommands::Set {
                    key: "commands".into(),
                    value: value.into(),
                },
            })
        };
        let shown = || src.config.display("none");
        assert!(shown().contains("\ncommands from Astation: on"));
        for value in ["on", "yes"] {
            let refused = set(value).await.unwrap_err().to_string();
            assert_eq!(
                refused == "turn it on in Astation, on the host's page",
                value == "on",
                "{refused}"
            );
        }
        assert!(load_pinned(&src.paths.pairing).is_some());
        // Also with settings that don't read.
        write_test_file(&src.paths.config, "not toml [");
        set("off").await.unwrap();
        assert!(shown().contains("\ncommands from Astation: off"));
        set("on").await.unwrap_err();
        assert!(shown().contains("\ncommands from Astation: off"));
    }
}
