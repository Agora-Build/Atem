use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Main Atem configuration loaded from ~/.config/atem/config.toml + env vars
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AtemConfig {
    pub rtm_channel: Option<String>,
    pub rtm_account: Option<String>,
    pub astation_ws: Option<String>,
    pub astation_relay_url: Option<String>,

    /// Stable per-install identifier (UUID v4), generated once by
    /// `ensure_instance_id()` and persisted here. The canonical unique identity;
    /// the relay `atem_id` is derived from it and it serves as the vault client id.
    #[serde(default)]
    pub instance_id: Option<String>,

    /// The relay `atem_id`, generated once from hostname + `instance_id` and
    /// frozen here so it survives hostname changes: 1-128 bytes of
    /// `[A-Za-z0-9-]`, ASCII only (`atem_client::identity::atem_id_ok`;
    /// designs/atem-identity.md). [`AtemConfig::load`] reads a stored value
    /// outside that rule as none; `identity::atem_id` replaces it.
    #[serde(default)]
    pub atem_id: Option<String>,

    /// What a person calls this host, any script (designs/atem-identity.md):
    /// `atem config set display_name`. Unset, the hostname
    /// (`identity::display_name`).
    #[serde(default)]
    pub display_name: Option<String>,

    /// Extra hostnames the machine is reachable on, beyond loopback + LAN IP.
    /// Each entry is baked into the self-signed cert's SAN list so browsers
    /// that hit any of these names get a valid TLS handshake, and the URL
    /// is printed alongside Local/Network when a server starts.
    ///
    /// Typical examples:
    ///   extra_hostnames = ["genie.netbird.cloud", "dev.mytailnet.ts.net"]
    ///
    /// Env var override: `ATEM_EXTRA_HOSTNAMES` (comma-separated).
    #[serde(default)]
    pub extra_hostnames: Option<Vec<String>>,

    /// Prefix key of the shared agent terminal (`atem agent launch`), e.g.
    /// `terminal_prefix = "Ctrl-a"`. Accepts Ctrl+], Ctrl+\ or Ctrl+<letter>
    /// (not i or m); unset means Ctrl+].
    ///
    /// Env var override: `ATEM_TERMINAL_PREFIX`.
    #[serde(default)]
    pub terminal_prefix: Option<String>,
}

impl AtemConfig {
    /// Load config from file + env var overrides.
    ///
    /// Env var resolution order (lowest → highest priority):
    ///   config.toml → env vars
    pub fn load() -> Result<Self> {
        let config_path = Self::config_path();

        let mut config = if config_path.exists() {
            let content = fs::read_to_string(&config_path)
                .with_context(|| format!("Failed to read config file: {}", config_path.display()))?;
            toml::from_str::<AtemConfig>(&content)
                .with_context(|| format!("Failed to parse config file: {}", config_path.display()))?
        } else {
            AtemConfig::default()
        };

        // An `atem_id` outside the rule is no id (a non-ASCII one an older
        // build made): `identity::atem_id` replaces it at its next load.
        if config
            .atem_id
            .as_deref()
            .is_some_and(|id| !atem_client::identity::atem_id_ok(id))
        {
            config.atem_id = None;
        }

        if let Ok(val) = std::env::var("ATEM_RTM_CHANNEL") {
            config.rtm_channel = Some(val);
        }
        if let Ok(val) = std::env::var("ATEM_RTM_ACCOUNT") {
            config.rtm_account = Some(val);
        }
        if let Ok(val) = std::env::var("ASTATION_WS") {
            config.astation_ws = Some(val);
        }
        if let Ok(val) = std::env::var("ASTATION_RELAY_URL") {
            config.astation_relay_url = Some(val);
        }
        if let Ok(val) = std::env::var("ATEM_TERMINAL_PREFIX") {
            config.terminal_prefix = Some(val);
        }
        if let Ok(val) = std::env::var("ATEM_EXTRA_HOSTNAMES") {
            let hosts: Vec<String> = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !hosts.is_empty() {
                config.extra_hostnames = Some(hosts);
            }
        }

        Ok(config)
    }

    /// Resolved extra hostnames — always a Vec (possibly empty).
    pub fn extra_hostnames(&self) -> Vec<String> {
        self.extra_hostnames.clone().unwrap_or_default()
    }

    /// Read a top-level string key straight from `config.toml`, without applying
    /// env overrides. Empty values are treated as absent.
    fn read_config_string(key: &str) -> Option<String> {
        let content = fs::read_to_string(Self::config_path()).ok()?;
        let val = toml::from_str::<toml::Value>(&content).ok()?;
        val.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    }

    /// Merge a single top-level key into `config.toml`, preserving other keys.
    /// Best-effort: silently no-ops on IO/parse failure.
    fn write_config_value(key: &str, value: toml::Value) {
        Self::write_config_value_at(&Self::config_path(), key, value);
    }

    /// `write_config_value` for the `config.toml` at `path`.
    fn write_config_value_at(path: &std::path::Path, key: &str, value: toml::Value) {
        let _ = edit_config_file(path, |text| {
            let mut existing = toml::from_str::<toml::Value>(text)?;
            let table = existing
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("not a TOML table"))?;
            table.insert(key.into(), value);
            Ok(toml::to_string_pretty(&existing)?)
        });
    }

    /// Merge a single top-level string key into `config.toml`.
    fn write_config_string(key: &str, value: &str) {
        Self::write_config_value(key, toml::Value::String(value.to_string()));
    }

    /// Stable per-install identifier (UUID v4), generated once and persisted to
    /// `config.toml`. The canonical unique identity; also the source the relay
    /// `atem_id` is derived from and the vault client id.
    ///
    /// Best-effort: if the file can't be written, a fresh id is still returned so
    /// connecting isn't blocked (it just won't be stable until a write succeeds).
    pub fn ensure_instance_id() -> String {
        if let Some(id) = Self::read_config_string("instance_id") {
            return id;
        }
        let id = uuid::Uuid::new_v4().to_string();
        Self::write_config_string("instance_id", &id);
        id
    }

    /// The relay `atem_id` if one has already been generated and stored, and
    /// it is one (`atem_client::identity::atem_id_ok`); a stored value
    /// outside the rule reads as none.
    pub fn stored_atem_id() -> Option<String> {
        Self::read_config_string("atem_id").filter(|id| atem_client::identity::atem_id_ok(id))
    }

    /// Persist `built` as the relay `atem_id` (generated once, then frozen)
    /// unless `config.toml` holds a valid one by now (another process
    /// stored it), under the config lock. Returns the id in force and the
    /// stored value it replaced, if one was there and wasn't an `atem_id`.
    /// Best-effort: when the file can't be written, `built` and nothing
    /// replaced.
    pub fn store_atem_id_unless_valid(built: &str) -> (String, Option<String>) {
        let mut outcome = (built.to_owned(), None);
        let written = edit_config_file(&Self::config_path(), |text| {
            let mut value = toml::from_str::<toml::Value>(text)?;
            let table = value
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("not a TOML table"))?;
            match table.get("atem_id").and_then(toml::Value::as_str) {
                Some(id) if atem_client::identity::atem_id_ok(id) => {
                    outcome = (id.to_owned(), None);
                    return Ok(text.to_owned());
                }
                Some(old) if !old.is_empty() => outcome.1 = Some(old.to_owned()),
                _ => {}
            }
            table.insert("atem_id".into(), toml::Value::String(built.to_owned()));
            Ok(toml::to_string_pretty(&value)?)
        });
        if written.is_err() {
            return (built.to_owned(), None);
        }
        outcome
    }

    /// Set (`Some`) or remove (`None`) `config.toml`'s `display_name`,
    /// keeping every other key. The caller checked the name.
    pub fn store_display_name(name: Option<&str>) -> Result<()> {
        let path = Self::config_path();
        edit_config_file(&path, |text| {
            let mut value = toml::from_str::<toml::Value>(text)?;
            let table = value
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("not a TOML table"))?;
            match name {
                Some(name) => {
                    table.insert("display_name".into(), toml::Value::String(name.to_owned()));
                }
                None => {
                    table.remove("display_name");
                }
            }
            Ok(toml::to_string_pretty(&value)?)
        })
        .with_context(|| format!("Failed to write config file: {}", path.display()))
    }

    /// The port `atem serv files` bound last time, if recorded. Reused as the
    /// preferred port on the next run.
    pub fn stored_files_port() -> Option<u16> {
        let content = fs::read_to_string(Self::config_path()).ok()?;
        let val = toml::from_str::<toml::Value>(&content).ok()?;
        val.get("files_last_port")
            .and_then(|v| v.as_integer())
            .and_then(|n| u16::try_from(n).ok())
    }

    /// Remember the port `atem serv files` bound, so the next run reuses it.
    pub fn store_files_port(port: u16) {
        Self::write_config_value("files_last_port", toml::Value::Integer(port as i64));
    }


    /// Persist the config to disk.
    ///
    /// Non-sensitive settings → `~/.config/atem/config.toml` (plaintext)
    pub fn save_to_disk(&self) -> Result<()> {
        let path = Self::config_path();
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create config dir: {}", dir.display()))?;

        // Load existing config.toml so we don't clobber other keys
        edit_config_file(&path, |content| {
            let mut existing = toml::from_str::<toml::Value>(content)
                .unwrap_or(toml::Value::Table(Default::default()));

            let table = existing.as_table_mut().expect("config is a TOML table");

            // Write non-sensitive settings
            if let Some(ch) = &self.rtm_channel {
                table.insert("rtm_channel".into(), toml::Value::String(ch.clone()));
            }
            if let Some(acc) = &self.rtm_account {
                table.insert("rtm_account".into(), toml::Value::String(acc.clone()));
            }
            if let Some(ws) = &self.astation_ws {
                table.insert("astation_ws".into(), toml::Value::String(ws.clone()));
            }
            if let Some(relay) = &self.astation_relay_url {
                table.insert("astation_relay_url".into(), toml::Value::String(relay.clone()));
            }
            if let Some(id) = &self.instance_id {
                table.insert("instance_id".into(), toml::Value::String(id.clone()));
            }
            if let Some(id) = &self.atem_id {
                table.insert("atem_id".into(), toml::Value::String(id.clone()));
            }

            toml::to_string_pretty(&existing).with_context(|| "Failed to serialize config")
        })
        .with_context(|| format!("Failed to write config file: {}", path.display()))?;
        Ok(())
    }

    /// Get the config directory path: ~/.config/atem/ (same on all platforms)
    pub fn config_dir() -> PathBuf {
        // Tests never reach the real profile (src/test_profile.rs).
        #[cfg(test)]
        return crate::test_profile::dir();
        #[cfg(not(test))]
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("atem")
    }

    /// Get the config file path: ~/.config/atem/config.toml
    pub fn config_path() -> PathBuf {
        crate::paths::ProfilePaths::default_paths().config
    }

    /// What `atem config show` prints; `agora`: the default Agora connection
    /// (`creds::cmd::default_agora`).
    pub fn display(&self, agora: &str) -> String {
        let mut lines = Vec::new();
        lines.push(format!("Config file: {}", Self::config_path().display()));
        lines.push(format!(
            "rtm_channel: {}",
            self.rtm_channel.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "rtm_account: {}",
            self.rtm_account.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "astation_ws: {}",
            self.astation_ws.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "astation_relay_url: {}",
            self.astation_relay_url.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "instance_id: {}",
            self.instance_id.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "atem_id: {}",
            self.atem_id.as_deref().unwrap_or("(not set)")
        ));
        lines.push(format!(
            "display_name: {}",
            crate::identity::host_line(self)
        ));

        let paths = crate::paths::ProfilePaths::default_paths();
        lines.push(format!("Agora:    {agora}"));
        match crate::records::PairingRecord::load(&paths.pairing) {
            Ok(Some(record)) => {
                lines.push(format!("Paired:   {}", record.astation_id));
                let trust = crate::memory::trust::TrustStore::load_from(&paths.cred.trust)
                    .unwrap_or_default();
                lines.push(format!("          {}", trust.verification_line(&record.astation_id)));
            }
            Ok(None) => lines.push("Paired:   none".to_string()),
            Err(error) => lines.push(format!("Paired:   unknown ({error:#})")),
        }

        // Show env var overrides if set
        let env_app_id = std::env::var("AGORA_APP_ID").ok().filter(|s| !s.is_empty());
        let env_cert = std::env::var("AGORA_APP_CERTIFICATE").ok().filter(|s| !s.is_empty());
        if env_app_id.is_some() || env_cert.is_some() {
            lines.push(String::new());
            lines.push("Env var overrides:".to_string());
            if let Some(id) = &env_app_id {
                lines.push(format!("  AGORA_APP_ID={}", id));
            }
            if env_cert.is_some() {
                lines.push("  AGORA_APP_CERTIFICATE is set".to_string());
            }
        }

        lines.join("\n")
    }

    /// Get RTM channel with fallback default
    #[allow(dead_code, reason = "RTM is kept but unused for now")]
    pub fn rtm_channel(&self) -> &str {
        self.rtm_channel.as_deref().unwrap_or("atem_channel")
    }

    /// Get RTM account with fallback default
    #[allow(dead_code, reason = "RTM is kept but unused for now")]
    pub fn rtm_account(&self) -> &str {
        self.rtm_account.as_deref().unwrap_or("atem01")
    }

    /// Get Astation URL with fallback default
    pub fn astation_ws(&self) -> &str {
        self.astation_ws
            .as_deref()
            .unwrap_or("ws://127.0.0.1:8080/ws")
    }

    /// Get Station relay URL with fallback default
    pub fn astation_relay_url(&self) -> &str {
        self.astation_relay_url
            .as_deref()
            .unwrap_or("https://station.agora.build")
    }
}

/// Format a Unix timestamp (seconds) as "YYYY-MM-DD HH:MM UTC".
pub fn format_unix_timestamp_hhmm(secs: u64) -> String {
    let is_leap_year = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_since_epoch = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;

    let mut remaining_days = days_since_epoch as i64;
    let mut year = 1970i64;
    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if remaining_days < days_in_year {
            break;
        }
        remaining_days -= days_in_year;
        year += 1;
    }
    let days_in_months: [i64; 12] = if is_leap_year(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut month = 0;
    for (i, &dim) in days_in_months.iter().enumerate() {
        if remaining_days < dim {
            month = i + 1;
            break;
        }
        remaining_days -= dim;
    }
    let day = remaining_days + 1;
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", year, month, day, hours, minutes)
}

/// Read-modify-write of the `config.toml` at `path`: `edit` gets the
/// current text (empty when there is none) and returns the new one. Under
/// an exclusive `flock` on `config.toml.lock`, so concurrent writers (the
/// runtime storing its identity, `atem agent launch` recording a consent)
/// never lose each other's keys. A symlinked config.toml keeps its link:
/// the target is replaced. The file keeps its mode (a new one gets 0600)
/// and is replaced atomically (`write_keeping`), so a concurrent reader sees
/// the old file or the new one, never a half-written one.
pub fn edit_config_file(
    path: &Path,
    edit: impl FnOnce(&str) -> Result<String>,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    // SAFETY: flock on a descriptor this function owns; released on close.
    while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(anyhow::anyhow!(error).context(format!("locking {}", lock_path.display())));
        }
    }
    // A symlink (e.g. into a dotfiles repo) is followed, never replaced; a
    // dangling one is an error.
    let target = if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::canonicalize(path).with_context(|| format!("resolving {}", path.display()))?
    } else {
        path.to_path_buf()
    };
    let (text, mode) = match fs::read_to_string(&target) {
        Ok(text) => {
            let mode = fs::metadata(&target)?.permissions().mode() & 0o7777;
            (text, mode)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (String::new(), 0o600),
        Err(e) => return Err(e).with_context(|| format!("reading {}", target.display())),
    };
    let new = edit(&text)?;
    write_keeping(&target, new.as_bytes(), mode)
        .with_context(|| format!("writing {}", target.display()))?;
    drop(lock);
    Ok(())
}

/// Replaces `path` with `bytes` (permission bits `mode`) through a temp
/// file in the same directory (unpredictable name, never through a
/// symlink): the file is fsynced, renamed over `path`, then the directory
/// is fsynced.
pub fn write_keeping(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    let tmp = dir.join(format!(
        ".{}.atem-tmp-{}",
        name.to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(if dir.as_os_str().is_empty() { Path::new(".") } else { dir })?
            .sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader never sees a half-written `config.toml` while a key is
    /// merged in (the runtime read its identity while its own Astation
    /// connect stored `instance_id`/`atem_id`, and fell back to unpaired).
    #[test]
    fn a_merged_key_is_never_seen_half_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let filler = "x".repeat(64 * 1024);
        AtemConfig::write_config_value_at(&path, "filler", toml::Value::String(filler));
        let writer = {
            let path = path.clone();
            std::thread::spawn(move || {
                for i in 0..300 {
                    AtemConfig::write_config_value_at(
                        &path,
                        "atem_id",
                        toml::Value::String(format!("host-{i}")),
                    );
                }
            })
        };
        let mut reads = 0;
        while !writer.is_finished() {
            let text = fs::read_to_string(&path).unwrap();
            let parsed: toml::Value = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("read {reads}: a half-written file: {e}"));
            assert!(parsed.get("filler").is_some(), "read {reads}: a truncated file");
            reads += 1;
        }
        writer.join().unwrap();
        assert!(reads > 0);
    }

    /// A symlinked config.toml keeps its link; the target is replaced and
    /// keeps its mode. A new file is 0600.
    #[test]
    fn writes_follow_a_symlink_and_keep_the_mode() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("new").join("config.toml");
        AtemConfig::write_config_value_at(&fresh, "a", toml::Value::Integer(1));
        assert_eq!(mode(&fresh), 0o600);
        let target = dir.path().join("dotfiles").join("atem.toml");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "# mine\nkept = true\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        AtemConfig::write_config_value_at(&link, "atem_id", toml::Value::String("h-1".into()));
        crate::chat::codex::write_consent(&link, true).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        let text = fs::read_to_string(&target).unwrap();
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(parsed["kept"].as_bool(), Some(true));
        assert_eq!(parsed["atem_id"].as_str(), Some("h-1"));
        assert_eq!(parsed["codex"]["hooks"].as_bool(), Some(true));
        assert_eq!(mode(&target), 0o640);
        // Malformed TOML is left as it is.
        fs::write(&target, "not = = toml").unwrap();
        AtemConfig::write_config_value_at(&link, "a", toml::Value::Integer(1));
        assert_eq!(fs::read_to_string(&target).unwrap(), "not = = toml");
    }

    /// Concurrent writers (each a read-modify-write) never lose a key.
    #[test]
    fn concurrent_writers_all_land() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let writers: Vec<_> = (0..4)
            .map(|w| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        AtemConfig::write_config_value_at(
                            &path,
                            &format!("k{w}_{i}"),
                            toml::Value::Integer(i),
                        );
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let parsed: toml::Value = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.as_table().unwrap().len(), 100);
    }

    #[test]
    fn terminal_prefix_is_read_from_config_toml() {
        let config: AtemConfig = toml::from_str("terminal_prefix = \"Ctrl-a\"\n").unwrap();
        assert_eq!(config.terminal_prefix.as_deref(), Some("Ctrl-a"));
        let config: AtemConfig = toml::from_str("").unwrap();
        assert_eq!(config.terminal_prefix, None);
    }

    #[test]
    fn default_config_has_none_fields() {
        let config = AtemConfig::default();
        assert!(config.rtm_channel.is_none());
        assert!(config.rtm_account.is_none());
        assert!(config.astation_ws.is_none());
        assert!(config.astation_relay_url.is_none());
    }

    #[test]
    fn config_defaults() {
        let config = AtemConfig::default();
        assert_eq!(config.rtm_channel(), "atem_channel");
        assert_eq!(config.rtm_account(), "atem01");
        assert_eq!(config.astation_ws(), "ws://127.0.0.1:8080/ws");
        assert_eq!(config.astation_relay_url(), "https://station.agora.build");
    }

    #[test]
    fn display_shows_the_default_agora_connection_and_the_pairing() {
        let _profile = crate::test_profile::temp();
        let config = AtemConfig {
            rtm_channel: Some("test_channel".to_string()),
            ..Default::default()
        };
        let display = config.display("Agora:dev (set for this host)");
        assert!(display.contains("test_channel"), "{display}");
        assert!(display.contains("astation_relay_url"), "{display}");
        assert!(
            display.contains("Agora:    Agora:dev (set for this host)\nPaired:   none"),
            "{display}"
        );
    }

    #[test]
    fn test_astation_relay_url_default() {
        let config = AtemConfig::default();
        assert_eq!(config.astation_relay_url(), "https://station.agora.build");
    }

    #[test]
    fn test_astation_relay_url_custom() {
        let config = AtemConfig {
            astation_relay_url: Some("https://custom.station.example.com".to_string()),
            ..Default::default()
        };
        assert_eq!(config.astation_relay_url(), "https://custom.station.example.com");
    }

    #[test]
    fn format_unix_timestamp_hhmm_known_date() {
        // 1743497400 = 2025-04-01 08:50:00 UTC
        let ts = 1743497400u64;
        let result = format_unix_timestamp_hhmm(ts);
        assert!(result.contains("UTC"), "should contain UTC");
        assert!(result.contains("08:50"), "should contain HH:MM");
        assert!(result.contains("2025-04-01"), "should contain date");
    }
}
