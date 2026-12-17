//! This host's identity (designs/atem-identity.md; owner decision
//! 2026-12-16): its `atem_id`, ASCII only, and its `display_name`, any
//! script. The rules are the shared core's (`atem_client::identity`), so
//! the host and every app read them alike.
//!
//! - **`atem_id`**: `<host>[-<filler>]-<suffix:8>`, built once from the
//!   hostname's ASCII letters, digits and `-` (everything else dropped,
//!   never transliterated) and the instance id, then frozen in
//!   `config.toml`. A stored id that isn't one (a non-ASCII id an older
//!   build made) is replaced at its next load by a fresh one, with one
//!   runtime.log line: its relay room changed, so the host pairs again. No
//!   migration: nothing of the old id is kept.
//! - **`display_name`**: `config.toml`'s, set with `atem config set
//!   display_name`; unset, the machine's hostname as the OS gives it, else
//!   the `atem_id`'s host part. It travels in the pairing `auth`, the relay
//!   link's `hello` and the r9 welcome (Atem's proposal, for Astation's
//!   agreement).
use atem_client::identity::{DisplayName, DisplayNameRefusal};

use crate::config::AtemConfig;

/// Length of the host segment of an `atem_id` (with its filler).
pub(crate) const ATEM_ID_HOST_LEN: usize = 12;
/// Length of the instance-id suffix of an `atem_id`.
const ATEM_ID_SUFFIX_LEN: usize = 8;

/// Build the relay `atem_id`: `<host>[-<filler>]-<instance suffix:8>`.
///
/// The host segment is the hostname's ASCII letters, digits and `-` (every
/// other character dropped: dots, underscores, any non-ASCII letter),
/// truncated to [`ATEM_ID_HOST_LEN`]; a shorter one is followed by a `-` and
/// filler so host + filler is [`ATEM_ID_HOST_LEN`] (`Genie` →
/// `Genie-dc1649f-956631ec`; nothing left: filler only). Filler and suffix
/// are drawn from the instance id's hex (the suffix is the first UUID
/// block), so the id is unique per install and stable across restarts.
/// Every id it builds is an `atem_id` (`atem_client::identity::atem_id_ok`).
pub fn build_atem_id(hostname: &str, instance_id: &str) -> String {
    // Pool of stable chars from the instance id (UUID → 32 hex chars).
    let pool: Vec<char> = instance_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let mut host: Vec<char> = hostname
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(ATEM_ID_HOST_LEN)
        .collect();
    // Without an instance id there's nothing unique to add: the bare
    // (truncated) host.
    if pool.is_empty() {
        return if host.is_empty() {
            "atem".to_string()
        } else {
            host.into_iter().collect()
        };
    }
    let suffix: String = pool.iter().take(ATEM_ID_SUFFIX_LEN).collect();
    // Filler from the pool after the suffix's chars; a `-` separates the
    // real hostname from it (not when the host is empty or ends in `-`).
    let pad: Vec<char> = pool.iter().skip(ATEM_ID_SUFFIX_LEN).copied().collect();
    let fill = ATEM_ID_HOST_LEN.saturating_sub(host.len());
    if fill > 0 && host.last().is_some_and(|&c| c != '-') {
        host.push('-');
    }
    for i in 0..fill {
        host.push(if pad.is_empty() {
            pool[i % pool.len()]
        } else {
            pad[i % pad.len()]
        });
    }
    let host: String = host.into_iter().collect();
    format!("{host}-{suffix}")
}

/// This host's `atem_id`: `config.toml`'s when it is one, else built from
/// `hostname` and the instance id and stored (best-effort: a fresh one is
/// still returned when the file can't be written). A stored value that
/// isn't an `atem_id` is replaced, with one runtime.log line.
pub fn atem_id(hostname: &str) -> String {
    if let Some(id) = AtemConfig::stored_atem_id() {
        return id;
    }
    let built = build_atem_id(hostname, &AtemConfig::ensure_instance_id());
    let (id, replaced) = AtemConfig::store_atem_id_unless_valid(&built);
    if let Some(old) = replaced {
        note_replaced(&old, &id);
    }
    id
}

/// The runtime.log line for a replaced id (appended by whichever process
/// replaced it; the runtime's own output goes to the same file).
fn note_replaced(old: &str, new: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let line = replaced_line(old, new, sealed_under(old));
    let log = crate::runtime::client::Locator::default_paths().log;
    let written = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&log)
        .and_then(|mut file| file.write_all(line.as_bytes()));
    if written.is_err() {
        eprint!("{line}");
    }
}

/// Whether this host's device keys are sealed under a (replaced) id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealedKeys {
    /// A sealed key file names that id: pairing again needs the device-key
    /// reset first (the unlock asks under the old id, which no reader takes).
    Under,
    /// No sealed key file names it.
    None,
    /// A sealed key file couldn't be read.
    Unknown,
}

/// Whether a sealed key file (`device_keys.sealed`, its `.next` or `.prev`)
/// names `device_id` (its header's plain `device_id`).
pub(crate) fn sealed_under(device_id: &str) -> SealedKeys {
    let paths = crate::paths::CredPaths::default_paths();
    let mut unknown = false;
    for path in [
        &paths.device_keys_sealed,
        &paths.device_keys_next,
        &paths.device_keys_prev,
    ] {
        match crate::memory::storage_key::SealedDeviceKeys::load_from(path) {
            Ok(Some(file)) if file.device_id == device_id => return SealedKeys::Under,
            Ok(_) => {}
            Err(_) => unknown = true,
        }
    }
    if unknown {
        SealedKeys::Unknown
    } else {
        SealedKeys::None
    }
}

/// The line itself. Pairing again needs the device-key reset first when
/// the host's keys are sealed under the old id (`cred_agent::RESET`'s
/// steps): `atem unpair` keeps them, and their unlock asks under the old id.
pub(crate) fn replaced_line(old: &str, new: &str, keys: SealedKeys) -> String {
    let way_out = match keys {
        SealedKeys::Under => {
            "Its relay room changed, and its device keys are sealed under the old id, so pairing again needs the device-key reset: move ~/.config/atem/cred into a backup folder (don't delete it), then atem unpair, then atem pair"
        }
        SealedKeys::None => "Its relay room changed: pair again (atem unpair, then atem pair)",
        SealedKeys::Unknown => {
            "Its relay room changed: pair again (atem unpair, then atem pair); if its device keys are sealed under the old id, move ~/.config/atem/cred into a backup folder (don't delete it) first"
        }
    };
    format!(
        "atem: this host's atem_id \"{}\" isn't ASCII letters, digits and - only; replaced by \"{new}\". {way_out}\n",
        old.escape_debug()
    )
}

/// Where this host's display name came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameSource {
    /// `config.toml`'s `display_name`.
    Configured,
    /// The machine's hostname (none configured).
    Hostname,
    /// The `atem_id`'s host part (none configured, and the hostname isn't a
    /// display name).
    AtemId,
}

/// This host's display name, where it came from and, when `config.toml`'s
/// value isn't one, that value and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName {
    pub name: DisplayName,
    pub source: NameSource,
    pub ignored: Option<(String, DisplayNameRefusal)>,
}

/// This host's display name from `config` (its `display_name` and
/// `atem_id`) and the machine's hostname. Read only.
pub fn display_name(config: &AtemConfig) -> HostName {
    let hostname = hostname::get()
        .ok()
        .map(|h| h.to_string_lossy().into_owned());
    display_name_from(config, hostname.as_deref())
}

/// [`display_name`] with the hostname given.
pub(crate) fn display_name_from(config: &AtemConfig, hostname: Option<&str>) -> HostName {
    let mut ignored = None;
    if let Some(value) = config.display_name.as_deref() {
        match DisplayName::new(value) {
            Ok(name) => {
                return HostName {
                    name,
                    source: NameSource::Configured,
                    ignored: None,
                };
            }
            Err(why) => ignored = Some((value.to_owned(), why)),
        }
    }
    let (name, source) = default_display_name(hostname, config.atem_id.as_deref());
    HostName {
        name,
        source,
        ignored,
    }
}

/// The display name of a host with none configured: its hostname as the
/// OS gives it when that is a display name, else its `atem_id` without the
/// suffix (`<host>[-<filler>]`), else `atem`.
pub(crate) fn default_display_name(
    hostname: Option<&str>,
    atem_id: Option<&str>,
) -> (DisplayName, NameSource) {
    if let Some(name) = hostname.and_then(|h| DisplayName::new(h).ok()) {
        return (name, NameSource::Hostname);
    }
    let host_part = atem_id
        .filter(|id| atem_client::identity::atem_id_ok(id))
        .map(|id| match id.rsplit_once('-') {
            Some((host, suffix)) if !host.is_empty() && suffix.len() == ATEM_ID_SUFFIX_LEN => host,
            _ => id,
        })
        .map(|part| {
            part.chars()
                .take(atem_client::identity::MAX_DISPLAY_NAME_CHARS)
                .collect::<String>()
        })
        .and_then(|part| DisplayName::new(&part).ok());
    match host_part {
        Some(name) => (name, NameSource::AtemId),
        None => (
            DisplayName::new("atem").expect("a display name"),
            NameSource::AtemId,
        ),
    }
}

/// The runtime.log line for a `config.toml` `display_name` that isn't one
/// (edited by hand): ignored, and the name the host goes by instead (never
/// an invalid one on the wire).
pub(crate) fn ignored_line(value: &str, why: &DisplayNameRefusal, name: &DisplayName) -> String {
    format!(
        "atem runtime: display_name in config.toml ignored (\"{}\": {why}); this host goes by \"{name}\" (atem config set display_name to name it)",
        value.escape_debug()
    )
}

/// `atem status`'s `Host:` line and `atem --version`'s `host` line: the
/// display name, where it came from when not configured, a configured
/// value that was ignored and why, and the `atem_id` (read only: none is
/// made here).
pub fn host_line(config: &AtemConfig) -> String {
    let atem_id = config
        .atem_id
        .as_deref()
        .filter(|id| atem_client::identity::atem_id_ok(id));
    host_line_of(&display_name(config), atem_id)
}

pub(crate) fn host_line_of(host: &HostName, atem_id: Option<&str>) -> String {
    let mut notes = Vec::new();
    if let Some((_, why)) = &host.ignored {
        notes.push(format!("display_name in config.toml ignored: {why}"));
    }
    match host.source {
        NameSource::Configured => {}
        NameSource::Hostname => notes.push("the hostname".into()),
        NameSource::AtemId => notes.push("from the atem_id".into()),
    }
    notes.push(match atem_id {
        Some(id) => format!("atem_id {id}"),
        None => "no atem_id yet: made when Atem's runtime starts".into(),
    });
    format!("{} ({})", host.name, notes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::identity::atem_id_ok;

    // Instance id 550e8400-e29b-41d4-a716-446655440000 → suffix "550e8400",
    // filler drawn from "e29b41d4a716446655440000".
    const UUID_A: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn built(hostname: &str, instance: &str) -> String {
        let id = build_atem_id(hostname, instance);
        assert!(atem_id_ok(&id), "{id}");
        id
    }

    #[test]
    fn atem_id_drops_dots_keeps_digits_and_fills_to_12() {
        // Dot dropped: "host-01.lan" → "host-01lan" (10) → "-" + 2 filler chars.
        assert_eq!(built("host-01.lan", UUID_A), "host-01lan-e2-550e8400");
    }

    #[test]
    fn atem_id_separates_hostname_from_filler() {
        assert_eq!(
            built("Genie", "956631ec-dc16-49f2-b546-86ca45ce7926"),
            "Genie-dc1649f-956631ec"
        );
    }

    #[test]
    fn atem_id_has_no_filler_or_extra_dash_at_exactly_12() {
        assert_eq!(built("MacBookPro20", UUID_A), "MacBookPro20-550e8400");
    }

    #[test]
    fn atem_id_does_not_double_a_trailing_dash() {
        assert_eq!(built("web-", UUID_A), "web-e29b41d4-550e8400");
    }

    #[test]
    fn atem_id_is_filler_only_for_an_empty_hostname() {
        // "..." sanitizes to nothing: no leading dash.
        assert_eq!(built("...", UUID_A), "e29b41d4a716-550e8400");
        assert_eq!(built("", UUID_A), "e29b41d4a716-550e8400");
    }

    #[test]
    fn atem_id_truncates_long_ascii_to_12() {
        let id = built("MacBookPro2024Dev", UUID_A);
        let (host, _suffix) = id.rsplit_once('-').unwrap();
        assert_eq!(host, "MacBookPro20");
        assert_eq!(host.len(), ATEM_ID_HOST_LEN);
    }

    #[test]
    fn atem_id_fills_short_hostname_to_12() {
        assert_eq!(built("mbp", UUID_A), "mbp-e29b41d4a-550e8400");
    }

    /// ASCII only (owner decision 2026-12-16): every non-ASCII character is
    /// dropped, never transliterated; nothing left, filler only.
    #[test]
    fn atem_id_drops_every_non_ascii_character() {
        assert_eq!(built("私のパソコン端末", UUID_A), "e29b41d4a716-550e8400");
        assert_eq!(built("내컴퓨터", UUID_A), "e29b41d4a716-550e8400");
        assert_eq!(
            built("我的电脑", "abcdef12-3456-7890-abcd-ef1234567890"),
            "34567890abcd-abcdef12"
        );
        // Mixed: the ASCII letters and digits stay.
        assert_eq!(built("서버01.dev", UUID_A), "01dev-e29b41d-550e8400");
        assert_eq!(built("café-mac", UUID_A), "caf-mac-e29b4-550e8400");
        assert_eq!(built("Ωmega😀1", UUID_A), "mega1-e29b41d-550e8400");
    }

    #[test]
    fn atem_id_is_stable_and_unique_per_instance() {
        let a = built("mbp", "11111111-aaaa-bbbb-cccc-dddddddddddd");
        assert_eq!(a, built("mbp", "11111111-aaaa-bbbb-cccc-dddddddddddd"));
        let b = built("mbp", "22222222-aaaa-bbbb-cccc-dddddddddddd");
        assert_ne!(a, b);
        assert!(a.starts_with("mbp") && b.starts_with("mbp"));
    }

    #[test]
    fn atem_id_is_hostname_only_when_instance_id_empty() {
        assert_eq!(built("host", ""), "host");
        assert_eq!(built("私", ""), "atem");
    }

    fn config_text() -> String {
        std::fs::read_to_string(AtemConfig::config_path()).unwrap_or_default()
    }

    /// A stored id that is one is kept as it is; none is built and stored.
    #[test]
    fn a_stored_id_is_kept_and_a_missing_one_is_made() {
        let (_dir, _scope) = crate::test_profile::temp();
        crate::paths::write_test_file(
            &AtemConfig::config_path(),
            "instance_id = \"550e8400-e29b-41d4-a716-446655440000\"\n",
        );
        assert_eq!(atem_id("Genie"), "Genie-e29b41d-550e8400");
        assert!(config_text().contains("atem_id = \"Genie-e29b41d-550e8400\""));
        // Frozen: another hostname later keeps it.
        assert_eq!(atem_id("Other"), "Genie-e29b41d-550e8400");
        let log = crate::runtime::client::Locator::default_paths().log;
        assert!(!log.exists(), "no line for a new id");
    }

    /// A stored id that isn't ASCII is replaced at its next load by a fresh
    /// one, with one runtime.log line; nothing of it is kept (no
    /// migration, owner's update of 2026-12-16).
    #[test]
    fn a_non_ascii_stored_id_is_replaced_with_one_log_line() {
        let (_dir, _scope) = crate::test_profile::temp();
        crate::paths::write_test_file(
            &AtemConfig::config_path(),
            "instance_id = \"550e8400-e29b-41d4-a716-446655440000\"\n\
             atem_id = \"私のパソコン端末-e29b-550e8400\"\n\
             astation_ws = \"ws://127.0.0.1:8080/ws\"\n",
        );
        assert_eq!(
            AtemConfig::stored_atem_id(),
            None,
            "an invalid id reads as none"
        );
        assert_eq!(AtemConfig::load().unwrap().atem_id, None);
        let id = atem_id("私のパソコン端末");
        assert_eq!(id, "e29b41d4a716-550e8400");
        let text = config_text();
        assert!(
            text.contains("atem_id = \"e29b41d4a716-550e8400\""),
            "{text}"
        );
        assert!(!text.contains("私"), "nothing of the old id kept: {text}");
        assert!(
            !text.contains("display_name"),
            "no display name made: {text}"
        );
        assert!(text.contains("astation_ws"), "other keys kept: {text}");
        let log = crate::runtime::client::Locator::default_paths().log;
        let logged = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            logged,
            "atem: this host's atem_id \"私のパソコン端末-e29b-550e8400\" isn't ASCII letters, digits and - only; replaced by \"e29b41d4a716-550e8400\". Its relay room changed: pair again (atem unpair, then atem pair)\n"
        );
        // Once: the next load finds a valid id.
        assert_eq!(atem_id("私のパソコン端末"), id);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), logged);
    }

    /// Any stored value outside the rule is replaced the same way: a dot,
    /// an underscore or a colon names another relay room.
    #[test]
    fn a_stored_id_outside_the_relay_charset_is_replaced() {
        for old in ["host.lan-550e8400", "host_1-550e8400", "a:b"] {
            let (_dir, _scope) = crate::test_profile::temp();
            crate::paths::write_test_file(
                &AtemConfig::config_path(),
                format!(
                    "instance_id = \"550e8400-e29b-41d4-a716-446655440000\"\natem_id = \"{old}\"\n"
                ),
            );
            assert_eq!(atem_id("mbp"), "mbp-e29b41d4a-550e8400", "{old}");
            let log = crate::runtime::client::Locator::default_paths().log;
            assert!(std::fs::read_to_string(&log).unwrap().contains(old));
        }
    }

    /// A host whose device keys are sealed under the old id can't just
    /// pair again (`atem unpair` keeps the keys, whose unlock asks under
    /// the old id): its line names the device-key reset.
    #[test]
    fn a_host_with_keys_sealed_under_the_old_id_is_told_the_reset() {
        let (_dir, _scope) = crate::test_profile::temp();
        crate::paths::write_test_file(
            &AtemConfig::config_path(),
            "instance_id = \"550e8400-e29b-41d4-a716-446655440000\"\n\
             atem_id = \"私のパソコン端末-e29b-550e8400\"\n",
        );
        let paths = crate::paths::CredPaths::default_paths();
        let keys = crate::memory::device_keys::DeviceKeys::generate();
        crate::memory::storage_key::SealedDeviceKeys::seal(
            &keys,
            "私のパソコン端末-e29b-550e8400",
            "0a1b2c3d",
            &[7; 32],
        )
        .unwrap()
        .save_to(&paths.device_keys_sealed)
        .unwrap();
        assert_eq!(
            sealed_under("私のパソコン端末-e29b-550e8400"),
            SealedKeys::Under
        );
        assert_eq!(sealed_under("e29b41d4a716-550e8400"), SealedKeys::None);
        atem_id("私のパソコン端末");
        let log = crate::runtime::client::Locator::default_paths().log;
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "atem: this host's atem_id \"私のパソコン端末-e29b-550e8400\" isn't ASCII letters, digits and - only; replaced by \"e29b41d4a716-550e8400\". Its relay room changed, and its device keys are sealed under the old id, so pairing again needs the device-key reset: move ~/.config/atem/cred into a backup folder (don't delete it), then atem unpair, then atem pair\n"
        );
        // A key file that doesn't read: the reset named as a condition.
        std::fs::write(&paths.device_keys_sealed, "{").unwrap();
        assert_eq!(
            sealed_under("私のパソコン端末-e29b-550e8400"),
            SealedKeys::Unknown
        );
        assert!(
            replaced_line("o", "n", SealedKeys::Unknown).ends_with("if its device keys are sealed under the old id, move ~/.config/atem/cred into a backup folder (don't delete it) first\n")
        );
    }

    #[test]
    fn the_line_escapes_what_a_terminal_would_run() {
        assert_eq!(
            replaced_line("a\u{1b}[31m\nb", "x", SealedKeys::None),
            "atem: this host's atem_id \"a\\u{1b}[31m\\nb\" isn't ASCII letters, digits and - only; replaced by \"x\". Its relay room changed: pair again (atem unpair, then atem pair)\n"
        );
    }

    fn config(display_name: Option<&str>, atem_id: Option<&str>) -> AtemConfig {
        AtemConfig {
            display_name: display_name.map(str::to_owned),
            atem_id: atem_id.map(str::to_owned),
            ..Default::default()
        }
    }

    /// Configured, any script, normalized; unset, the hostname exactly as
    /// the OS gives it; else the atem_id's host part.
    #[test]
    fn the_display_name_is_configured_else_the_hostname_else_the_atem_id() {
        let id = Some("Genie-dc1649f-956631ec");
        let host = display_name_from(&config(Some("私のパソコン 🚀"), id), Some("genie"));
        assert_eq!(host.name.as_str(), "私のパソコン 🚀");
        assert_eq!(host.source, NameSource::Configured);
        let host = display_name_from(&config(Some("  e\u{301}cole "), id), Some("genie"));
        assert_eq!(host.name.as_str(), "\u{e9}cole");
        let host = display_name_from(&config(None, id), Some("私のパソコン端末"));
        assert_eq!(
            (host.name.as_str(), host.source),
            ("私のパソコン端末", NameSource::Hostname)
        );
        let host = display_name_from(&config(None, id), Some("Brents-MacBook-Pro.local"));
        assert_eq!(host.name.as_str(), "Brents-MacBook-Pro.local");
        // A hostname that isn't a display name: the atem_id's host part.
        for hostname in [None, Some(""), Some(&*"h".repeat(65)), Some("a\u{7}b")] {
            let host = display_name_from(&config(None, id), hostname);
            assert_eq!(
                (host.name.as_str(), host.source),
                ("Genie-dc1649f", NameSource::AtemId),
                "{hostname:?}"
            );
        }
        assert_eq!(
            default_display_name(None, Some("mbp")).0.as_str(),
            "mbp",
            "no suffix: the id"
        );
        assert_eq!(default_display_name(None, None).0.as_str(), "atem");
        assert_eq!(
            default_display_name(None, Some("私-550e8400")).0.as_str(),
            "atem",
            "an invalid id isn't used"
        );
    }

    /// A configured value that isn't a display name is ignored, with why.
    #[test]
    fn an_invalid_configured_name_falls_back_and_says_why() {
        let host = display_name_from(
            &config(Some("evil\u{202e}gpj"), Some("Genie-dc1649f-956631ec")),
            Some("genie"),
        );
        assert_eq!(host.name.as_str(), "genie");
        assert_eq!(host.source, NameSource::Hostname);
        assert_eq!(
            host.ignored,
            Some((
                "evil\u{202e}gpj".to_owned(),
                DisplayNameRefusal::Format('\u{202e}')
            ))
        );
        assert_eq!(
            host_line_of(&host, Some("Genie-dc1649f-956631ec")),
            "genie (display_name in config.toml ignored: it has an invisible format character (U+202E), such as a bidi control or a zero-width space; the hostname; atem_id Genie-dc1649f-956631ec)"
        );
    }

    /// The host's own name never fails the rule: a hostname that does
    /// (too long, a control or format character) falls back to the
    /// atem_id's host part, and so does a configured value that does,
    /// whose runtime.log line names it, escaped.
    #[test]
    fn the_host_never_goes_by_an_invalid_name() {
        let id = Some("Genie-dc1649f-956631ec");
        for hostname in [
            "h".repeat(65),
            "a\u{1b}[31mb".into(),
            "evil\u{202e}gpj".into(),
            "a\u{2028}b".into(),
            "\u{200d}".into(),
        ] {
            for configured in [None, Some("bad\u{7}name"), Some(&*"名".repeat(65))] {
                let host = display_name_from(&config(configured, id), Some(&hostname));
                assert_eq!(
                    host.name.as_str(),
                    "Genie-dc1649f",
                    "{hostname:?} {configured:?}"
                );
                assert_eq!(
                    DisplayName::read(host.name.as_str()),
                    Some(host.name.clone())
                );
                assert_eq!(host.ignored.is_some(), configured.is_some());
            }
        }
        let host = display_name_from(&config(Some("bad\u{7}name"), id), Some("genie"));
        let (value, why) = host.ignored.as_ref().unwrap();
        assert_eq!(
            ignored_line(value, why, &host.name),
            "atem runtime: display_name in config.toml ignored (\"bad\\u{7}name\": it has a control character (U+0007)); this host goes by \"genie\" (atem config set display_name to name it)"
        );
    }

    #[test]
    fn the_host_line_names_the_name_its_source_and_the_id() {
        let id = Some("Genie-dc1649f-956631ec");
        let configured = display_name_from(&config(Some("我的电脑"), id), Some("genie"));
        assert_eq!(
            host_line_of(&configured, id),
            "我的电脑 (atem_id Genie-dc1649f-956631ec)"
        );
        let hostname = display_name_from(&config(None, id), Some("genie"));
        assert_eq!(
            host_line_of(&hostname, id),
            "genie (the hostname; atem_id Genie-dc1649f-956631ec)"
        );
        let from_id = display_name_from(&config(None, id), None);
        assert_eq!(
            host_line_of(&from_id, id),
            "Genie-dc1649f (from the atem_id; atem_id Genie-dc1649f-956631ec)"
        );
        assert_eq!(
            host_line_of(&configured, None),
            "我的电脑 (no atem_id yet: made when Atem's runtime starts)"
        );
    }
}
