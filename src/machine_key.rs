//! Machine-bound encryption: AES-256-GCM under a key derived from this
//! machine's id, so a copied file can't be opened on another machine. Used by
//! `login.enc`, `pairing/pairing.enc` and `project_cache.enc`.
//!
//! The id reads no environment variable and runs no program found through
//! `PATH`, so every process of a user on one machine derives the same key
//! whatever its environment (#120: a runtime's `pairing.enc` that `atem
//! status` from a shell couldn't open, its `ioreg` not found and its
//! `HOSTNAME`/`USER` other than the runtime's). A process derives it once.
//!
//! Dependency-light (aes-gcm, hmac, sha2, rand, libc), so binary tests
//! include this file (`#[path]`) to write fixtures the binary can read.
use std::sync::OnceLock;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The key, derived from this machine's id once per process: a process
/// never sees two keys, however its environment changes.
fn key() -> [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| derive_key(&machine_id()))
}

fn derive_key(id: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"atem-credentials-v1").expect("hmac");
    mac.update(id.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    key
}

/// This machine's id:
/// - Linux: `/etc/machine-id`, trimmed, else `/var/lib/dbus/machine-id`;
///   an empty or `uninitialized` one is no id;
/// - macOS: the platform UUID, from `/usr/sbin/ioreg` (by its absolute
///   path), else from `gethostuuid` (a process that can't run `ioreg`), both
///   written uppercase with hyphens: one id on one Mac whichever reads;
/// - else, or when those don't read, [`fallback_id`] from the system's
///   hostname and the real uid.
fn machine_id() -> String {
    #[cfg(target_os = "linux")]
    {
        // An empty or `uninitialized` machine-id (systemd before first boot
        // completes) is no id: every such machine would share one key.
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                let id = s.trim();
                if !id.is_empty() && id != "uninitialized" {
                    return id.to_string();
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(id) = ioreg_id().or_else(host_uuid) {
            return id;
        }
    }
    // SAFETY: `getuid` has no preconditions and never fails.
    fallback_id(system_hostname().as_deref(), unsafe { libc::getuid() })
}

/// `ioreg`, by its absolute path: never another program found through `PATH`,
/// and found when `PATH` lacks `/usr/sbin`.
#[cfg(target_os = "macos")]
const IOREG: &str = "/usr/sbin/ioreg";

/// The platform UUID `ioreg -rd1 -c IOPlatformExpertDevice` prints.
#[cfg(target_os = "macos")]
fn ioreg_id() -> Option<String> {
    let out = std::process::Command::new(IOREG)
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    ioreg_uuid(&String::from_utf8_lossy(&out.stdout))
}

/// The value of the `"IOPlatformUUID" = "<uuid>"` line in `ioreg`'s output,
/// uppercase; none when there is no such line or its value isn't a UUID.
#[cfg(any(target_os = "macos", test))]
fn ioreg_uuid(out: &str) -> Option<String> {
    let value = out.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "\"IOPlatformUUID\"").then_some(value)
    })?;
    let uuid = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    is_uuid(uuid).then(|| uuid.to_ascii_uppercase())
}

/// 36 characters: hex digits in groups of 8, 4, 4, 4 and 12, joined by
/// hyphens.
#[cfg(any(target_os = "macos", test))]
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The platform UUID from `gethostuuid`, which reads the same UUID `ioreg`
/// prints, for a process that can't run `ioreg`.
#[cfg(target_os = "macos")]
fn host_uuid() -> Option<String> {
    let mut uuid = [0u8; 16];
    // At most 2 s (a zero timespec would wait indefinitely).
    let wait = libc::timespec {
        tv_sec: 2,
        tv_nsec: 0,
    };
    // SAFETY: `uuid` is the 16-byte `uuid_t` the call fills; `wait` is a
    // valid timespec.
    let rc = unsafe { libc::gethostuuid(uuid.as_mut_ptr(), &wait) };
    (rc == 0).then(|| uuid_upper(&uuid))
}

/// A UUID's 16 bytes as `ioreg` prints one: uppercase, with hyphens.
#[cfg(any(target_os = "macos", test))]
fn uuid_upper(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The system's hostname (`gethostname`, never `HOSTNAME`), if it has one.
fn system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    // Not NUL-terminated when it was cut short.
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]);
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// The id of a machine whose own id doesn't read: its hostname (`unknown`
/// without one) and the user's real uid, both from the system, so the same
/// for every process of that user on that machine.
fn fallback_id(host: Option<&str>, uid: libc::uid_t) -> String {
    format!("host:{}/uid:{uid}", host.unwrap_or("unknown"))
}

/// The purpose of each machine-bound file, bound into its ciphertext as
/// associated data: one file can't be swapped for another.
pub const LOGIN: &str = "atem-login-v1";
pub const PAIRING: &str = "atem-pairing-v1";
pub const PROJECT_CACHE: &str = "atem-project-cache-v1";

/// `plain` encrypted for `purpose`: a 12-byte nonce, then the ciphertext.
pub fn encrypt(purpose: &str, plain: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    use rand::RngCore;
    let key = key();
    let cipher = Aes256Gcm::new((&key).into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plain,
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|e| anyhow!("encrypt: {e}"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// What `encrypt` made on this machine for `purpose` (an error for
/// anything else).
pub fn decrypt(purpose: &str, raw: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    if raw.len() < 12 {
        bail!("ciphertext too short");
    }
    let (nonce_bytes, ct) = raw.split_at(12);
    let key = key();
    let cipher = Aes256Gcm::new((&key).into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: purpose.as_bytes(),
            },
        )
        .map_err(|e| anyhow!("decrypt: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn a_file_opens_only_for_its_own_purpose() {
        let sealed = encrypt(LOGIN, b"secret").unwrap();
        assert_eq!(decrypt(LOGIN, &sealed).unwrap(), b"secret");
        assert!(decrypt(PAIRING, &sealed).is_err());
        assert!(decrypt(LOGIN, b"short").is_err());
    }

    /// The id the child must derive, as a digest: never the id itself in a
    /// test's output, since it keys the credentials.
    const EXPECTED: &str = "ATEM_TEST_MACHINE_ID_DIGEST";

    fn digest(id: &str) -> String {
        Sha256::digest([b"atem-machine-key-test\0".as_slice(), id.as_bytes()].concat())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The child of `the_id_reads_no_environment`; passes when not one.
    #[test]
    fn child_derives_the_expected_id() {
        if let Some(expected) = std::env::var_os(EXPECTED) {
            assert_eq!(digest(&machine_id()), expected.to_string_lossy());
        }
    }

    /// The same id in a process with `PATH`, `HOSTNAME`, `USER` and `HOME`
    /// changed, and in one with no environment at all.
    #[test]
    fn the_id_reads_no_environment() {
        let expected = digest(&machine_id());
        // This module's path in this test binary, its crate left out (`atem`,
        // or a binary test's crate, which includes this file).
        let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let child = format!("{module}::child_derives_the_expected_id");
        let changed = [
            ("PATH", "/nonexistent"),
            ("HOSTNAME", "elsewhere"),
            ("USER", "someone-else"),
            ("HOME", "/nonexistent"),
        ];
        for env in [&changed[..], &[]] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &child, "--nocapture", "--test-threads=1"])
                .env_clear()
                .envs(env.iter().copied())
                .env(EXPECTED, &expected)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains(" 1 passed"),
                "child with {env:?}: {stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// Unchanged for every Linux machine that has one: `/etc/machine-id`,
    /// trimmed (compared, never printed).
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reads_etc_machine_id_first() {
        if let Ok(s) = std::fs::read_to_string("/etc/machine-id") {
            assert!(machine_id() == s.trim(), "not /etc/machine-id");
        }
    }

    #[test]
    fn the_fallback_is_the_hostname_and_the_uid() {
        assert_eq!(fallback_id(Some("genie"), 1000), "host:genie/uid:1000");
        assert_eq!(fallback_id(None, 501), "host:unknown/uid:501");
        assert_ne!(
            fallback_id(Some("genie"), 1000),
            fallback_id(Some("genie"), 1001)
        );
        assert_ne!(
            fallback_id(Some("genie"), 1000),
            fallback_id(Some("truck"), 1000)
        );
        assert!(system_hostname().is_some_and(|h| !h.is_empty() && !h.contains('\0')));
    }

    /// `ioreg -rd1 -c IOPlatformExpertDevice`'s output on a Mac, its UUID
    /// line given.
    fn ioreg_output(uuid_line: &str) -> String {
        format!(
            "+-o MacBookPro18,3  <class IOPlatformExpertDevice, id 0x100000214, registered, matched, active, busy 0 (12 ms), retain 39>\n\
             {{\n\
             \x20 \"IOPolledInterface\" = \"AppleARMWatchdogTimerHibernateHandler is not serializable\"\n\
             \x20 \"#address-cells\" = <02000000>\n\
             \x20 \"IOPlatformSerialNumber\" = \"C02XL0GHJG5J\"\n\
             {uuid_line}\n\
             \x20 \"IOPlatformSystemSleepPolicy\" = <534c505402000a00>\n\
             }}\n"
        )
    }

    #[test]
    fn ioreg_gives_the_platform_uuid() {
        let uuid = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
        let line = format!("    \"IOPlatformUUID\" = \"{uuid}\"");
        assert_eq!(ioreg_uuid(&ioreg_output(&line)).as_deref(), Some(uuid));
        // Written as `ioreg` writes it, whatever case it came in.
        let lower = format!("    \"IOPlatformUUID\" = \"{}\"", uuid.to_lowercase());
        assert_eq!(ioreg_uuid(&ioreg_output(&lower)).as_deref(), Some(uuid));
        // No UUID line, no value, not a UUID: `ioreg` gave none.
        assert_eq!(ioreg_uuid(&ioreg_output("")), None);
        assert_eq!(ioreg_uuid(""), None);
        for line in [
            "    \"IOPlatformUUID\" = ",
            "    \"IOPlatformUUID\" = \"\"",
            "    \"IOPlatformUUID\"",
            "    \"IOPlatformUUID\" = <0a1b2c3d4e5f60718293a4b5c6d7e8f9>",
            "    \"IOPlatformUUID\" = \"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F\"",
            "    \"IOPlatformUUID\" = \"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8FG\"",
            "    \"IOPlatformUUID\" = \"0A1B2C3D4E5F-6071-8293-A4B5C6D7E8F9-\"",
            "    \"IOPlatformUUID\" = \"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9\" junk",
            // The id this file took before: the text between the name's
            // closing quote and the value's opening one.
            "    \"IOPlatformUUID\" = \" = \"",
        ] {
            assert_eq!(ioreg_uuid(&ioreg_output(line)), None, "{line}");
        }
        // Another key that names it isn't the UUID line.
        let other = format!("    \"IOPlatformUUIDHint\" = \"{uuid}\"");
        assert_eq!(ioreg_uuid(&ioreg_output(&other)), None);
    }

    #[test]
    fn a_host_uuid_reads_as_ioreg_prints_it() {
        let uuid = [
            0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7,
            0xe8, 0xf9,
        ];
        let id = uuid_upper(&uuid);
        assert_eq!(id, "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
        assert!(is_uuid(&id));
        let line = format!("    \"IOPlatformUUID\" = \"{id}\"");
        assert_eq!(ioreg_uuid(&ioreg_output(&line)), Some(id));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ioreg_is_run_by_its_absolute_path() {
        assert_eq!(IOREG, "/usr/sbin/ioreg");
        assert!(std::path::Path::new(IOREG).is_absolute());
    }

    /// On a Mac the id is the platform UUID, and `ioreg` and `gethostuuid`
    /// give the same one (compared, never printed).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_s_id_is_its_platform_uuid() {
        let id = machine_id();
        assert!(is_uuid(&id), "the id isn't a UUID");
        assert!(ioreg_id().as_ref() == Some(&id), "not ioreg's UUID");
        assert!(host_uuid().as_ref() == Some(&id), "not gethostuuid's UUID");
    }
}
