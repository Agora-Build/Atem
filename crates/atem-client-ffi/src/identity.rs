//! A host's identity (designs/atem-identity.md; owner decision 2026-12-16)
//! over `atem_client::identity`: the one `atem_id` rule (ASCII only) and the
//! one `display_name` rule (any script; NFC, trimmed, 1-64 scalar values, no
//! control, format, separator or private-use character, but the joiners
//! emoji sequences, subdivision flags and Persian need), so an app shows
//! and checks a host's name exactly as the host does. A welcome's
//! `display_name` is read by the core (`WelcomeInfo::display_name`); these
//! are for an app that checks one itself. Vectors:
//! `designs/protocol/fixtures/session/identity-v1.json`.
use atem_client::identity::{DisplayName, DisplayNameRefusal};

record! {
    /// A text checked as a display name: `display_name`, its canonical
    /// form (NFC, trimmed), or `refused` (its code: `blank`, `control`,
    /// `format`, `separator`, `private_use` or `too_long`) with `reason`, a
    /// sentence an app may show, and `at`, the refused character as
    /// `U+XXXX` when one decided.
    pub struct DisplayNameCheck {
        pub display_name: Option<String>,
        pub refused: Option<String>,
        pub at: Option<String>,
        pub reason: Option<String>,
    }
}

/// Whether `id` is an `atem_id`: 1 to 128 bytes of `[A-Za-z0-9-]` (the
/// device list's id rule in the relay room's charset; ASCII only).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn atem_id_ok(id: String) -> bool {
    atem_client::identity::atem_id_ok(&id)
}

/// `input` checked as a display name (the core's rule). A name travels in
/// its canonical form: `input` does exactly when `display_name` is
/// `input` itself.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn display_name_check(input: String) -> DisplayNameCheck {
    match DisplayName::new(&input) {
        Ok(name) => DisplayNameCheck {
            display_name: Some(name.into_string()),
            refused: None,
            at: None,
            reason: None,
        },
        Err(refusal) => {
            let at = match refusal {
                DisplayNameRefusal::Control(c)
                | DisplayNameRefusal::Format(c)
                | DisplayNameRefusal::Separator(c)
                | DisplayNameRefusal::PrivateUse(c) => Some(format!("U+{:04X}", u32::from(c))),
                DisplayNameRefusal::Blank | DisplayNameRefusal::TooLong => None,
            };
            DisplayNameCheck {
                display_name: None,
                refused: Some(refusal.code().to_owned()),
                at,
                reason: Some(refusal.to_string()),
            }
        }
    }
}
