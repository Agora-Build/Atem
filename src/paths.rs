//! Every file of the profile (`~/.config/atem`): the one definition of its
//! layout. Code and tests take paths from here; std only, so binary tests
//! include this file (`#[path]`). This user's profile is
//! `profile::default_paths`. The runtime's own files are `runtime::files`
//! and `runtime::state_dir`.
//!
//! ```text
//! ~/.config/atem.lock     held while an older Atem's profile is set aside
//! ~/.config/atem/
//!   layout           the mark: this layout's number
//!   pairing/         0700: the one pairing
//!     pairing.enc    the pairing record, machine-bound
//!     trust_gen      the host trust generation (+ trust_gen.lock)
//!   cred/            0700: this device's keys, trust state, cred agent
//!     trust_gen_floor  a floor copy of the host trust generation
//!     custody_floor    unlock custody's floor: its highest order, latest rotation, alarm
//! ```
use std::path::{Path, PathBuf};

/// This layout's number, the content of its mark ([`ProfilePaths::mark`]).
/// A change that can't read this layout's files raises it.
pub const LAYOUT: u32 = 1;

/// The profile's layout.
#[derive(Debug, Clone)]
pub struct ProfilePaths {
    /// `layout`: the mark, with [`LAYOUT`] in it. A profile without it is an
    /// older Atem's: never read, set aside whole (`profile::ready`).
    pub mark: PathBuf,
    /// `config.toml`.
    pub config: PathBuf,
    pub pairing: PairingPaths,
    pub cred: CredPaths,
    /// `knowledge.db`: this host's memory and skills (`memory::store`).
    pub knowledge: PathBuf,
    /// `servers/`: the `atem serv` servers that run, and their logs.
    pub servers: PathBuf,
}

impl ProfilePaths {
    /// The layout under the profile directory `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            mark: dir.join("layout"),
            config: dir.join("config.toml"),
            pairing: PairingPaths::in_dir(dir),
            cred: CredPaths::in_dir(dir),
            knowledge: dir.join("knowledge.db"),
            servers: dir.join("servers"),
        }
    }
}

/// `<profile>/pairing/` (0700, created by the first write): the one
/// pairing.
#[derive(Debug, Clone)]
pub struct PairingPaths {
    /// `pairing.enc`: the pairing record (`pairing::PairingRecord`).
    pub record: PathBuf,
    /// `trust_gen`: the host trust generation; its lock (`trust_gen.lock`)
    /// guards every pairing change and every bound apply.
    pub trust_gen: PathBuf,
    /// r9 device list (§R9.3; `session_protocol::membership`):
    /// `membership.json` (the verified log, head, recovery, evidence, freeze).
    pub membership: PathBuf,
    /// `membership.carriage`: a carriage, durable before it is evaluated.
    pub carriage: PathBuf,
    /// `membership.intent`: the head about to be written.
    pub intent: PathBuf,
    /// `membership.freeze`: both conflicting entries of a freeze.
    pub freeze: PathBuf,
    /// `membership.fault`: a device-list write fault was observed.
    pub fault: PathBuf,
    /// `frozen_genesis`: genesis hashes this host was frozen on (kept by
    /// `atem unpair`; ≤ 16).
    pub frozen_genesis: PathBuf,
    /// `revoked_floor`: a copy of the revoked browser grants' bound
    /// (`runtime/journal/revoked_quarantine`), outside the journal directory
    /// (kept by `atem unpair`; only ever raised).
    pub revoked_floor: PathBuf,
    /// `host_channel_key`: the host's atem-ch1 key (deleted by `atem unpair`).
    pub host_channel_key: PathBuf,
    /// `host_enc_key`: the host encryption key, X25519, of the current trust
    /// generation (delegated host work II.4.1; made in the verification
    /// ceremony, and at a start that finds none; deleted by `atem unpair` and
    /// at a new pin).
    pub host_enc_key: PathBuf,
    /// `host_enc_generated`: the `enc_kid` of every host encryption key made
    /// at the current trust generation, durable before a key is handed out
    /// (deleted with `host_enc_key`).
    pub host_enc_generated: PathBuf,
    /// `enclave_key`: on a Mac with a Secure Enclave, the blob of the key
    /// this host's machine proof is signed with (`machine_proof`; made in the
    /// verification ceremony, kept with the pin and deleted with it).
    pub enclave_key: PathBuf,
    /// Authenticated selected-Station routing metadata (not credentials).
    pub station_route: PathBuf,
}

impl PairingPaths {
    fn in_dir(profile: &Path) -> Self {
        let dir = profile.join("pairing");
        Self {
            record: dir.join("pairing.enc"),
            trust_gen: dir.join("trust_gen"),
            membership: dir.join("membership.json"),
            carriage: dir.join("membership.carriage"),
            intent: dir.join("membership.intent"),
            freeze: dir.join("membership.freeze"),
            fault: dir.join("membership.fault"),
            frozen_genesis: dir.join("frozen_genesis"),
            revoked_floor: dir.join("revoked_floor"),
            host_channel_key: dir.join("host_channel_key"),
            host_enc_key: dir.join("host_enc_key"),
            enclave_key: dir.join("enclave_key"),
            host_enc_generated: dir.join("host_enc_generated"),
            station_route: dir.join("station_route.json"),
        }
    }

    /// `<profile>/pairing`.
    pub fn dir(&self) -> &Path {
        self.trust_gen
            .parent()
            .expect("trust_gen is in the pairing dir")
    }
}

/// The cred directory's layout: every file of this device's keys, its trust
/// state and the cred agent, under `<profile>/cred/` (0700, files 0600).
/// The only place these names are written down; tests use it too.
#[derive(Debug, Clone)]
pub struct CredPaths {
    /// `<profile>/cred`.
    pub dir: PathBuf,
    /// `repo_names.json`: `h1.` repo hash → readable repo key
    /// (its lock: `repo_names.lock`).
    pub repo_names: PathBuf,
    /// `state.json`: pinned Astations, the signed account state (its lock:
    /// `state.lock`).
    pub trust: PathBuf,
    /// `cred_floors.json`: account Credentials' floor per data account
    /// (`creds::floors`), under `state.lock`; a file of its own, so no
    /// rewrite of `state.json` can drop it.
    pub cred_floors: PathBuf,
    /// `cred_names.json`: the last verified list of credentials' names, in
    /// the clear (`creds::names`), under `state.lock`; removed by `atem
    /// unpair`.
    pub cred_names: PathBuf,
    /// `cred_defaults.json`: the defaults set with `atem cred default`
    /// (`creds::names`), under `state.lock`; removed by `atem unpair`.
    pub cred_defaults: PathBuf,
    /// `host_lock.json`: the newest lock statement this host applied and a
    /// lock by command (`memory::host_lock`), under `state.lock`; removed by
    /// `atem unpair` and by a new pairing.
    pub host_lock: PathBuf,
    /// The plain file (a fresh pairing's until its first custody rotation);
    /// the cred agent seals it into `device_keys_sealed` at each start, and
    /// it is deleted once a custodian holds the storage key.
    pub device_keys: PathBuf,
    pub device_keys_sealed: PathBuf,
    /// Written in rotation phase 1, renamed over `device_keys_sealed` in phase 3.
    pub device_keys_next: PathBuf,
    /// The sealed file a rotation replaced, kept until an unlock proves
    /// Astation holds the new storage key.
    pub device_keys_prev: PathBuf,
    /// The current file's exact bytes while unlock custody swaps it with
    /// `.prev` on a filesystem without an atomic exchange
    /// (`memory::custody_grant`); the cred agent's start finishes or undoes
    /// a swap a crash cut short.
    pub device_keys_swap: PathBuf,
    pub unlock_auth_key: PathBuf,
    /// Held (flock, with its pid) by the one cred agent serving these
    /// files, for its life.
    pub agent_lock: PathBuf,
    /// The socket path that agent listens on, for clients whose runtime
    /// dir differs from the agent's.
    pub agent_socket: PathBuf,
    /// Output of the detached cred agent.
    pub agent_log: PathBuf,
    /// `trust_gen_floor`: a copy of the host trust generation beside the
    /// device id Astation keys its floor by, so losing `pairing/` never
    /// lowers it (`pairing::load`).
    pub trust_gen_floor: PathBuf,
    /// `custody_floor`: unlock custody's floor (`memory::custody`): the
    /// highest order the host wrote, its latest rotation and an alarm, only
    /// ever raised, written before the custody state in `state.json`, so a
    /// rewrite of that file by a build that drops the state never pulls an
    /// epoch back.
    pub custody_floor: PathBuf,
    /// `retired_kids.json`: the account keys an applied `on` retired, per
    /// data account (K rotation v2, `memory::retired_kids`), only ever
    /// grown, under `state.lock`, written before the key book in
    /// `state.json`, so a book rolled back, lost or replaced never opens a
    /// retired kid again.
    pub retired_kids: PathBuf,
}

impl CredPaths {
    /// The layout under the profile directory `profile`.
    pub fn in_dir(profile: &Path) -> Self {
        let dir = profile.join("cred");
        Self {
            repo_names: dir.join("repo_names.json"),
            trust: dir.join("state.json"),
            cred_floors: dir.join("cred_floors.json"),
            cred_names: dir.join("cred_names.json"),
            cred_defaults: dir.join("cred_defaults.json"),
            host_lock: dir.join("host_lock.json"),
            device_keys: dir.join("device_keys"),
            device_keys_sealed: dir.join("device_keys.sealed"),
            device_keys_next: dir.join("device_keys.sealed.next"),
            device_keys_prev: dir.join("device_keys.sealed.prev"),
            device_keys_swap: dir.join("device_keys.sealed.swap"),
            unlock_auth_key: dir.join("unlock_auth_key"),
            agent_lock: dir.join("agent.lock"),
            agent_socket: dir.join("agent.socket"),
            agent_log: dir.join("agent.log"),
            trust_gen_floor: dir.join("trust_gen_floor"),
            custody_floor: dir.join("custody_floor"),
            retired_kids: dir.join("retired_kids.json"),
            dir,
        }
    }

    /// The profile directory this cred directory is in (`<profile>`), so
    /// the cred agent finds the pinned device list beside its key files
    /// (`ProfilePaths::in_dir(…).pairing`).
    pub fn profile_dir(&self) -> &Path {
        self.dir.parent().unwrap_or(Path::new("/"))
    }

    /// The agent's socket: `<runtime_dir>/atem/cred-agent.sock` when
    /// `runtime_dir` is set (the caller checked it is safe), else
    /// `cred/agent.sock`.
    pub fn agent_sock(&self, runtime_dir: Option<&Path>) -> PathBuf {
        match runtime_dir {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join("atem").join("cred-agent.sock"),
            _ => self.dir.join("agent.sock"),
        }
    }
}

/// `<path><suffix>`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The lock beside an agent socket: `<socket>.lock`.
pub fn socket_lock(socket: &Path) -> PathBuf {
    beside(socket, ".lock")
}

/// The lock beside the profile `dir`, not in it: `<dir>.lock`, held by the
/// command that sets an older Atem's profile aside (`profile::ready`).
pub fn profile_lock(dir: &Path) -> PathBuf {
    beside(dir, ".lock")
}

/// Where an older Atem's profile at `dir` goes: `<dir>.before-0.20`, and
/// from `n` = 2 on, for when that is taken, `<dir>.before-0.20-<n>`.
pub fn older_profile(dir: &Path, n: u32) -> PathBuf {
    match n {
        0 | 1 => beside(dir, ".before-0.20"),
        n => beside(dir, &format!(".before-0.20-{n}")),
    }
}

/// Tests: writes `bytes` to `path`, creating its directory (the cred dir).
#[cfg(test)]
pub(crate) fn write_test_file(path: &Path, bytes: impl AsRef<[u8]>) {
    create_private_dir(path.parent().expect("a file in a directory")).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// Creates `dir` (and missing parents) private to this user (0700).
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_layout() {
        let profile = ProfilePaths::in_dir(Path::new("/home/u/.config/atem"));
        let dir = Path::new("/home/u/.config/atem");
        assert_eq!(profile.mark, dir.join("layout"));
        assert_eq!(profile.config, dir.join("config.toml"));
        assert_eq!(profile.servers, dir.join("servers"));
        assert_eq!(profile.pairing.record, dir.join("pairing/pairing.enc"));
        assert_eq!(profile.pairing.trust_gen, dir.join("pairing/trust_gen"));
        assert_eq!(profile.cred.dir, dir.join("cred"));
        assert_eq!(profile_lock(dir), Path::new("/home/u/.config/atem.lock"));
        for (n, name) in [(1, "atem.before-0.20"), (2, "atem.before-0.20-2")] {
            assert_eq!(older_profile(dir, n), dir.with_file_name(name));
        }
    }

    #[test]
    fn the_cred_layout_lives_under_cred() {
        let paths = CredPaths::in_dir(Path::new("/home/u/.config/atem"));
        let cred = Path::new("/home/u/.config/atem/cred");
        assert_eq!(paths.dir, cred);
        assert_eq!(paths.profile_dir(), Path::new("/home/u/.config/atem"));
        for (path, name) in [
            (&paths.trust, "state.json"),
            (&paths.cred_floors, "cred_floors.json"),
            (&paths.cred_names, "cred_names.json"),
            (&paths.cred_defaults, "cred_defaults.json"),
            (&paths.repo_names, "repo_names.json"),
            (&paths.device_keys, "device_keys"),
            (&paths.device_keys_sealed, "device_keys.sealed"),
            (&paths.device_keys_next, "device_keys.sealed.next"),
            (&paths.device_keys_prev, "device_keys.sealed.prev"),
            (&paths.device_keys_swap, "device_keys.sealed.swap"),
            (&paths.unlock_auth_key, "unlock_auth_key"),
            (&paths.agent_lock, "agent.lock"),
            (&paths.agent_socket, "agent.socket"),
            (&paths.agent_log, "agent.log"),
            (&paths.trust_gen_floor, "trust_gen_floor"),
            (&paths.custody_floor, "custody_floor"),
        ] {
            assert_eq!(path, &cred.join(name));
        }
        assert_eq!(
            paths.agent_sock(Some(Path::new("/run/user/1000"))),
            Path::new("/run/user/1000/atem/cred-agent.sock")
        );
        assert_eq!(paths.agent_sock(None), cred.join("agent.sock"));
        assert_eq!(
            paths.agent_sock(Some(Path::new(""))),
            cred.join("agent.sock")
        );
        assert_eq!(
            socket_lock(&cred.join("agent.sock")),
            cred.join("agent.sock.lock")
        );
    }
}
