//! The cred agent's unlock custody (custody.rs; e2e-encryption.md "Unlock
//! custody (#234)", plan row 8), in process, over the custody vectors'
//! device list (`designs/protocol/fixtures/custody/custody-v1.json`: host-a
//! at heads 6 to 9, its custodians dev-mac and dev-phone, dev-phone demoted
//! at 8, host-a's newer `add_host` at 9 and its removal at 10; host-b at 12 and 13,
//! where dev-newmac joins), pinned in a temp profile as a host commits it.
//! The runtime's half (signing each body with `host_channel_key`) is done
//! here with the vectors' host keys, the Station's with the shared core's
//! reference store, and each custodian reads its copy with the core's reader
//! and the vectors' `enc_key` secrets.
use std::collections::BTreeMap;
use std::sync::Mutex;

use atem_client::custody::{
    Code, CustodyObject, Opened, Outcome, PutAnswer, ReferenceStore, Rotation, SealedCopy, Slot,
    custodian, read_copy, seal_copy,
};
use atem_client::encoding::Hash32;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::{KeyId, SoftwareKeys};
use serde_json::{Value, json};

use crate::memory::cred_agent::{CredAgent, CredAgentApi, test_agent};
use crate::memory::cred_keys::Coded;
use crate::memory::custody::{self, Copies, CopyWire, Phase, Reason};
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey};
use crate::memory::fake_astation::{ASTATION_ID, pin_device};
use crate::memory::statements::FakeAstation;
use crate::memory::storage_key::SealedDeviceKeys;
use crate::paths::{CredPaths, PairingPaths, ProfilePaths};

pub(super) const ACCOUNT: &str = "acct-test-1";
/// The verifier's clock for the chain: after every entry's `signed_at`.
const LIST_NOW: u64 = 1_793_264_500_000;
/// The sealed file a host starts with (its pairing's).
pub(super) const OLD_KID: &str = "0a1b2c3d";
pub(super) const OLD_KEY: [u8; 32] = [0x23; 32];
/// `D` when a test begins a rotation.
pub(super) const T: u64 = 1_793_264_400_000;

pub(super) fn vectors() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("designs/protocol/fixtures/custody/custody-v1.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub(super) fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

pub(super) fn unhex32(text: &str) -> [u8; 32] {
    (0..32)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

/// The vectors' chain verified at every head.
fn lists(v: &Value) -> BTreeMap<u64, Membership> {
    let entries: Vec<Entry> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| Entry::parse_bytes(item["entry"].to_string().as_bytes()).unwrap())
        .collect();
    let genesis = Hash32::from_hex(s(&v["inputs"]["genesis_hash"])).unwrap();
    let now = HostNow {
        wall_ms: LIST_NOW,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    (1..=entries.len())
        .map(|head| {
            let verified =
                Membership::verify_chain(ACCOUNT, &genesis, &entries[..head], &now).unwrap();
            (head as u64, verified.membership)
        })
        .collect()
}

/// A refusal's code (`cred_keys::Coded`).
pub(super) fn code<T>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error
            .downcast_ref::<Coded>()
            .map(|coded| coded.code.clone())
            .unwrap_or_else(|| format!("uncoded: {error:#}")),
    }
}

/// Writes `text` 0600 in a 0700 directory, as the pin writes the list.
pub(super) fn private(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A host: a temp profile with the vectors' list pinned at a head, its
/// keys pinned with a home Astation, its sealed file under `OLD_KID`, and
/// an in-process agent unlocked with that file's key.
pub(super) struct Host {
    _dir: tempfile::TempDir,
    lists: BTreeMap<u64, Membership>,
    pub(super) cred: CredPaths,
    pub(super) pairing: PairingPaths,
    pub(super) host_id: String,
    pub(super) keys: DeviceKeys,
    pub(super) astation: FakeAstation,
    pub(super) agent: Mutex<CredAgent>,
    head: u64,
    /// The vectors' host keys (the runtime's `host_channel_key`s) and the
    /// custodians' `enc_key` secrets.
    soft: SoftwareKeys,
}

impl Host {
    pub(super) fn new(host_id: &str, head: u64) -> Host {
        Host::with_current(host_id, head, OLD_KID, OLD_KEY)
    }

    /// A host whose current sealed file is under `kid`, `key`.
    pub(super) fn with_current(host_id: &str, head: u64, kid: &str, key: [u8; 32]) -> Host {
        let v = vectors();
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("atem");
        let cred = CredPaths::in_dir(&profile);
        let pairing = ProfilePaths::in_dir(&profile).pairing;
        let seed = match host_id {
            "host-b" => &v["inputs"]["keys"]["host_b_unlock_auth"]["seed"],
            _ => &v["inputs"]["keys"]["unlock_auth"]["seed"],
        };
        let keys = DeviceKeys::from_secrets([0x11; 32], [0x12; 32], unhex32(s(seed)));
        let astation = FakeAstation::new();
        pin_device(&cred, ASTATION_ID, &astation, &keys, true, ACCOUNT, host_id);
        SealedDeviceKeys::seal(&keys, host_id, kid, &key)
            .unwrap()
            .save_to(&cred.device_keys_sealed)
            .unwrap();
        keys.unlock_auth_key()
            .save_to(&cred.unlock_auth_key)
            .unwrap();
        let mut soft = SoftwareKeys::new();
        for (name, k) in v["inputs"]["keys"].as_object().unwrap() {
            if let Some(secret) = k.get("enc_secret") {
                soft.insert_x25519(KeyId::new(format!("{name}/enc")), &unhex32(s(secret)));
            }
            if let Some(secret) = k.get("host_secret") {
                soft.insert_ed25519(KeyId::new(name.as_str()), &unhex32(s(secret)));
            }
        }
        let lists = lists(&v);
        let host = Host {
            agent: test_agent(&cred),
            _dir: dir,
            lists,
            cred,
            pairing,
            host_id: host_id.into(),
            keys,
            astation,
            head,
            soft,
        };
        host.set_head(head);
        host.agent
            .load_unlocked(&host.host_id, &host.keys, kid, &key)
            .unwrap();
        host
    }

    pub(super) fn list(&self, head: u64) -> &Membership {
        &self.lists[&head]
    }

    /// The host commits the list at `head` (`membership.json` as the pin
    /// writes it).
    fn set_head(&self, head: u64) {
        let list = self.list(head);
        let mut state = list.to_stored();
        state["v"] = json!(1);
        let generation = list.host(&self.host_id).map_or(1, |h| h.host_trust_gen);
        state["host"] = json!({"host_id": self.host_id, "host_trust_gen": generation});
        private(&self.pairing.membership, &state.to_string());
    }

    pub(super) fn at(&mut self, head: u64) {
        self.head = head;
        self.set_head(head);
    }

    /// The process dies and a new agent starts over the same files
    /// (locked, unless a plain file is there).
    pub(super) fn restart(&mut self) {
        self.agent = test_agent(&self.cred);
    }

    /// Unlocks a restarted agent with the current file's key (it opens it).
    fn unlock(&self, kid: &str, key: &[u8; 32]) {
        let sealed = SealedDeviceKeys::load_from(&self.cred.device_keys_sealed)
            .unwrap()
            .unwrap();
        assert_eq!(sealed.storage_kid, kid);
        let unlock_auth = UnlockAuthKey::load_from(&self.cred.unlock_auth_key)
            .unwrap()
            .unwrap();
        let opened = sealed.open(key, unlock_auth).unwrap();
        assert_eq!(opened.device_pub(), self.keys.device_pub());
        self.agent
            .load_unlocked(&self.host_id, &self.keys, kid, key)
            .unwrap();
    }

    /// The runtime's half: the copy signed with this host's
    /// `host_channel_key` of the copy's generation.
    pub(super) fn sign(&self, copy: &CopyWire) -> Vec<u8> {
        let sealed = copy.sealed().unwrap();
        let key = match (self.host_id.as_str(), sealed.body().rotation.host_trust_gen) {
            ("host-a", 2) => "host-a-gen-2",
            (host, _) => host,
        };
        sealed
            .sign(&self.soft, &KeyId::new(key))
            .unwrap()
            .to_bytes()
    }

    /// A custodian's read of `object` at `head`, with its own key.
    pub(super) fn read(&self, object: &[u8], device: &str, head: u64) -> Opened {
        read_copy(
            object,
            self.list(head),
            device,
            None,
            T + 60_000,
            &self.soft,
            &KeyId::new(format!("{device}/enc")),
        )
        .unwrap_or_else(|refusal| panic!("{device} refused its copy: {refusal}"))
    }

    /// The put of `copy` on `store` at the Station's head `head`, and the
    /// agent's reading of its answer.
    fn put(
        &self,
        store: &mut ReferenceStore,
        copies: &Copies,
        copy: &CopyWire,
        head: u64,
    ) -> (PutAnswer, anyhow::Result<custody::Answered>) {
        let object = self.sign(copy);
        let answer = store.put(&object, &self.host_id, self.list(head));
        let read = self.answer(copies, &copy.device_id, &answer);
        (answer, read)
    }

    fn answer(
        &self,
        copies: &Copies,
        device: &str,
        answer: &PutAnswer,
    ) -> anyhow::Result<custody::Answered> {
        let stored = answer
            .stored
            .as_ref()
            .map(|bytes| String::from_utf8(bytes.clone()).unwrap());
        self.agent.custody_answer(
            device,
            copies.epoch,
            &copies.storage_kid,
            answer.outcome.as_str(),
            stored.as_deref(),
        )
    }

    /// A whole rotation at `head` (the Station's head too): every copy put
    /// and done, then completed. The new key, from a custodian's read.
    pub(super) fn rotate(&self, store: &mut ReferenceStore, head: u64) -> (Copies, [u8; 32]) {
        let copies = self.agent.custody_begin(T, Reason::Unlock).unwrap();
        for copy in &copies.copies {
            let (_, read) = self.put(store, &copies, copy, head);
            assert_eq!(read.unwrap().action, "done");
        }
        self.agent.custody_complete(vec![]).unwrap();
        (copies.clone(), self.key_of(&copies, head))
    }

    /// The key a rotation sealed, as its first custodian opens it.
    pub(super) fn key_of(&self, copies: &Copies, head: u64) -> [u8; 32] {
        let copy = &copies.copies[0];
        *self
            .read(&self.sign(copy), &copy.device_id, head)
            .storage_key
    }

    fn kid(&self, path: &std::path::Path) -> Option<String> {
        SealedDeviceKeys::load_from(path)
            .unwrap()
            .map(|s| s.storage_kid)
    }

    pub(super) fn files(&self) -> (Option<String>, Option<String>, Option<String>) {
        (
            self.kid(&self.cred.device_keys_sealed),
            self.kid(&self.cred.device_keys_next),
            self.kid(&self.cred.device_keys_prev),
        )
    }

    pub(super) fn state(&self) -> custody::CustodyState {
        custody::state_of(&self.cred)
    }

    /// cred/state.json rewritten by a build released before it kept the
    /// fields it doesn't know: the custody state is gone.
    fn drop_custody_state(&self) {
        let mut raw: Value =
            serde_json::from_slice(&std::fs::read(&self.cred.trust).unwrap()).unwrap();
        assert!(raw.as_object_mut().unwrap().remove("custody").is_some());
        private(&self.cred.trust, &raw.to_string());
    }
}

// ------------------------------------------------------------- the reader

/// The committed head is read whatever the list's state; `committed_list`
/// still refuses a frozen or held one.
#[test]
fn the_committed_head_names_a_frozen_or_held_list() {
    use crate::session_protocol::membership::{committed_head, committed_list};
    let host = Host::new("host-a", 7);
    let (list, why) = committed_head(&host.pairing).unwrap();
    assert_eq!((list.head().seq, why), (7, None));
    private(&host.pairing.freeze, "{}");
    let (list, why) = committed_head(&host.pairing).unwrap();
    assert_eq!((list.head().seq, why.unwrap().state), (7, "frozen"));
    assert_eq!(committed_list(&host.pairing).unwrap_err().state, "frozen");
    std::fs::remove_file(&host.pairing.freeze).unwrap();
    private(&host.pairing.fault, "{}");
    let (_, why) = committed_head(&host.pairing).unwrap();
    assert_eq!(why.unwrap().state, "held");
    assert_eq!(committed_list(&host.pairing).unwrap_err().state, "held");
    std::fs::remove_file(&host.pairing.fault).unwrap();
    // A carriage or an intent is never read.
    private(&host.pairing.carriage, "{}");
    private(&host.pairing.intent, "{}");
    assert_eq!(committed_head(&host.pairing).unwrap().1, None);
    std::fs::remove_file(&host.pairing.membership).unwrap();
    assert_eq!(
        committed_head(&host.pairing).unwrap_err().state,
        "not_pinned"
    );
}

// --------------------------------------------------------------- the gate

/// This build serves custody and says so (`"custody": 1`); a locked agent
/// refuses every request but `custody_status`, which reads the list.
#[test]
fn a_locked_agent_refuses_custody_but_its_status() {
    let mut host = Host::new("host-a", 7);
    assert!(custody::served());
    assert!(host.agent.status().unwrap().custody);
    host.restart();
    assert!(!host.agent.status().unwrap().unlocked);
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        "cred_locked"
    );
    assert_eq!(code(host.agent.custody_seal_for("dev-mac")), "cred_locked");
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-mac", 1, "4e5f6a7b", "stored", None)
        ),
        "cred_locked"
    );
    assert_eq!(code(host.agent.custody_complete(vec![])), "cred_locked");
    let status = host.agent.custody_status().unwrap();
    assert!(!status.unlocked);
    assert_eq!(status.list.state, "open");
    assert_eq!(status.list.head_seq, Some(7));
    assert_eq!(status.list.host_trust_gen, Some(1));
    assert_eq!(status.list.custodians, ["dev-mac", "dev-phone"]);
    assert!(status.rotation.is_none() && status.alarm.is_none());
    // Nothing was written.
    assert!(host.state().rotation.is_none());
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
}

// ------------------------------------------------------------- a rotation

/// A rotation draws a new key and epoch, writes them and every copy's
/// write-log entry before `.next`, and seals one copy per custodian at its
/// committed head; each custodian reads its copy (the runtime signed it)
/// and opens the key that opens `.next`.
#[test]
fn a_rotation_seals_each_custodian_a_copy_logged_before_its_put() {
    let host = Host::new("host-a", 7);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    assert_eq!(
        (copies.host_trust_gen, copies.epoch, copies.created_at),
        (1, 1, T)
    );
    assert_ne!(copies.storage_kid, OLD_KID);
    let devices: Vec<&str> = copies.copies.iter().map(|c| c.device_id.as_str()).collect();
    assert_eq!(devices, ["dev-mac", "dev-phone"]);
    // Durable before the reply: the rotation and every copy's entry.
    let state = host.state();
    let record = state.rotation.clone().unwrap();
    assert_eq!(
        (
            record.host_trust_gen,
            record.epoch,
            record.storage_kid.as_str()
        ),
        (1, 1, copies.storage_kid.as_str())
    );
    assert_eq!(
        (record.created_at, record.reason.clone(), record.phase),
        (T, Reason::Unlock, Phase::Running)
    );
    assert_eq!(custody::head_of(&record), host.list(7).head());
    assert_eq!(state.highest.unwrap().epoch, 1);
    assert_eq!(state.log.len(), 2);
    let mut keys = vec![];
    for copy in &copies.copies {
        let sealed = copy.sealed().unwrap();
        let body = sealed.body();
        assert!(state.log.iter().any(|w| w.device_id == copy.device_id
            && w.sealed_hash == body.sealed_hash.to_hex()
            && w.storage_kid == copies.storage_kid
            && (w.host_trust_gen, w.epoch) == (1, 1)));
        let r = &body.rotation;
        assert_eq!(
            (r.account_id.as_str(), r.host_id.as_str()),
            (ACCOUNT, "host-a")
        );
        assert_eq!(r.genesis_hash, host.list(7).genesis_hash());
        assert_eq!(r.unlock_auth_pub, host.keys.unlock_auth_pub());
        // A fresh pairing's key was never held outside: no prev.
        assert_eq!(r.prev_storage_kid, None);
        assert_eq!(r.signed_at_head, host.list(7).head());
        let opened = host.read(&host.sign(copy), &copy.device_id, 7);
        assert_eq!(
            opened.body.rotation.key_check(&*opened.storage_key),
            body.key_check
        );
        keys.push(*opened.storage_key);
    }
    assert_eq!(keys[0], keys[1]);
    // `.next` is under that key, with the device keys.
    let next = SealedDeviceKeys::load_from(&host.cred.device_keys_next)
        .unwrap()
        .unwrap();
    assert_eq!(
        (next.device_id.as_str(), next.storage_kid.as_str()),
        ("host-a", copies.storage_kid.as_str())
    );
    let unlock_auth = UnlockAuthKey::load_from(&host.cred.unlock_auth_key)
        .unwrap()
        .unwrap();
    assert_eq!(
        next.open(&keys[0], unlock_auth).unwrap().device_pub(),
        host.keys.device_pub()
    );
    assert_eq!(host.files().0.as_deref(), Some(OLD_KID));
    // The status names it, live.
    let status = host.agent.custody_status().unwrap();
    let rotation = status.rotation.unwrap();
    assert!(rotation.live);
    assert_eq!(rotation.sealed, ["dev-mac", "dev-phone"]);
}

/// Every custodian done, the rotation completes: `.next` becomes
/// `device_keys.sealed`, the old file `.prev`, a plain `device_keys` goes;
/// the agent holds the new key, and the next rotation is epoch 2 naming it.
#[test]
fn a_rotation_completes_once_every_custodian_is_done() {
    let host = Host::new("host-a", 7);
    // A fresh host's plain file stays until its first rotation completes.
    private(&host.cred.device_keys, "{}");
    // Custody pending (Astation's item 7): no custodian holds this key yet.
    assert!(host.agent.custody_status().unwrap().pending);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Pairing).unwrap();
    assert!(host.agent.custody_status().unwrap().pending);
    let (answer, read) = host.put(&mut store, &copies, &copies.copies[0], 7);
    assert_eq!(answer.outcome, Outcome::Stored);
    let read = read.unwrap();
    assert_eq!((read.action.as_str(), read.complete), ("done", false));
    assert_eq!(code(host.agent.custody_complete(vec![])), custody::NOT_DONE);
    let (_, read) = host.put(&mut store, &copies, &copies.copies[1], 7);
    assert!(read.unwrap().complete);
    // A retry of a stored put is unchanged, and still done.
    let (answer, read) = host.put(&mut store, &copies, &copies.copies[1], 7);
    assert_eq!(answer.outcome, Outcome::Unchanged);
    assert_eq!(read.unwrap().action, "done");
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(
        (completed.epoch, completed.storage_kid.as_str()),
        (1, copies.storage_kid.as_str())
    );
    assert!(!completed.follow_up && completed.left.is_empty() && completed.excused.is_empty());
    assert!(completed.plain_deleted && !completed.prev_deleted);
    assert_eq!(
        host.files(),
        (Some(copies.storage_kid.clone()), None, Some(OLD_KID.into()))
    );
    assert!(!host.cred.device_keys.exists());
    assert!(!host.agent.custody_status().unwrap().pending);
    let status = host.agent.status().unwrap();
    assert!(status.unlocked && status.escrowed);
    assert_eq!(
        status.storage_kid.as_deref(),
        Some(copies.storage_kid.as_str())
    );
    let state = host.state();
    assert!(state.rotation.is_none());
    let last = state.last_complete.clone().unwrap();
    assert_eq!(
        (last.epoch, last.storage_kid.as_str()),
        (1, copies.storage_kid.as_str())
    );
    assert_eq!(last.custodians, ["dev-mac", "dev-phone"]);
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::NO_ROTATION
    );
    // The next rotation: epoch 2, from the key it now holds.
    let key = host.key_of(&copies, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    assert_eq!(second.epoch, 2);
    assert!(![OLD_KID, copies.storage_kid.as_str()].contains(&second.storage_kid.as_str()));
    let body = second.copies[0].sealed().unwrap();
    assert_eq!(
        body.body().rotation.prev_storage_kid.as_deref(),
        Some(copies.storage_kid.as_str())
    );
    // The log keeps the last complete rotation's entries and this one's.
    let epochs: Vec<u64> = host.state().log.iter().map(|w| w.epoch).collect();
    assert_eq!(epochs, [1, 1, 2, 2]);
    // The new current file opens with the key the custodians hold.
    let unlock_auth = UnlockAuthKey::load_from(&host.cred.unlock_auth_key)
        .unwrap()
        .unwrap();
    SealedDeviceKeys::load_from(&host.cred.device_keys_sealed)
        .unwrap()
        .unwrap()
        .open(&key, unlock_auth)
        .unwrap();
}

/// What a rotation needs: refused, nothing written.
#[test]
fn a_rotation_is_refused_unless_it_may_write() {
    let host = Host::new("host-a", 7);
    let unchanged = |host: &Host| {
        assert!(host.state().rotation.is_none());
        assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
    };
    assert_eq!(
        code(host.agent.custody_begin(1 << 53, Reason::Unlock)),
        custody::BAD_REQUEST
    );
    // A `D` reading more than 30 days past this host's clock (a unit error).
    let ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + custody::MAX_AHEAD_MS
        + 60_000;
    assert_eq!(
        code(host.agent.custody_begin(ahead, Reason::Unlock)),
        custody::BAD_REQUEST
    );
    // An unfinished device-list write waits for the runtime's replay.
    for pending in [&host.pairing.carriage, &host.pairing.intent] {
        private(pending, "{}");
        assert_eq!(
            code(host.agent.custody_begin(T, Reason::Unlock)),
            custody::LIST_NOT_RECONCILED
        );
        assert_eq!(host.agent.custody_status().unwrap().list.state, "replay");
        std::fs::remove_file(pending).unwrap();
    }
    private(&host.pairing.freeze, "{}");
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::LIST_NOT_RECONCILED
    );
    assert_eq!(host.agent.custody_status().unwrap().list.state, "frozen");
    std::fs::remove_file(&host.pairing.freeze).unwrap();
    private(&host.pairing.fault, "{}");
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::LIST_NOT_RECONCILED
    );
    assert_eq!(host.agent.custody_status().unwrap().list.state, "held");
    std::fs::remove_file(&host.pairing.fault).unwrap();
    // Removed at head 10: this host is current nowhere.
    host.set_head(10);
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::HOST_NOT_CURRENT
    );
    private(&host.pairing.membership, "{\"v\":1}");
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        "list_unavailable"
    );
    assert_eq!(host.agent.custody_status().unwrap().list.state, "failed");
    std::fs::remove_file(&host.pairing.membership).unwrap();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        "list_unavailable"
    );
    assert_eq!(
        host.agent.custody_status().unwrap().list.state,
        "not_pinned"
    );
    unchanged(&host);
    host.set_head(7);
    // A `.next` no custody rotation wrote.
    let stray = SealedDeviceKeys::seal(&host.keys, "host-a", "99999999", &[7; 32]).unwrap();
    stray.save_to(&host.cred.device_keys_next).unwrap();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::NEXT_IN_THE_WAY
    );
    assert_eq!(
        host.kid(&host.cred.device_keys_next).as_deref(),
        Some("99999999")
    );
    std::fs::remove_file(&host.cred.device_keys_next).unwrap();
    // The home flow's storage-key rotation pending in this agent.
    host.agent.begin_rotation(ASTATION_ID).unwrap();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::NEXT_IN_THE_WAY
    );
    unchanged(&host);
}

/// The list must be this device's verified account's, and the keys not
/// opened from `.prev`; one rotation at a time.
#[test]
fn a_rotation_needs_this_accounts_list_the_current_file_and_no_other_running() {
    // This device verified in another account than its list's.
    let other = Host::new("host-a", 7);
    std::fs::remove_file(&other.cred.trust).unwrap();
    pin_device(
        &other.cred,
        ASTATION_ID,
        &FakeAstation::new(),
        &other.keys,
        true,
        "acct-other",
        "host-a",
    );
    assert_eq!(
        code(other.agent.custody_begin(T, Reason::Unlock)),
        custody::NOT_VERIFIED
    );
    assert_eq!(
        other.agent.custody_status().unwrap().list.state,
        "not_verified"
    );
    let host = Host::new("host-a", 7);
    // The current file isn't the one this agent holds the key for.
    SealedDeviceKeys::seal(&host.keys, "host-a", "77777777", &[7; 32])
        .unwrap()
        .save_to(&host.cred.device_keys_sealed)
        .unwrap();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::FILES_CHANGED
    );
    SealedDeviceKeys::seal(&host.keys, "host-a", OLD_KID, &OLD_KEY)
        .unwrap()
        .save_to(&host.cred.device_keys_sealed)
        .unwrap();
    host.agent.lock().unwrap().set_via_prev();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::VIA_PREV
    );
    let host = Host::new("host-a", 7);
    host.agent.custody_begin(T, Reason::Unlock).unwrap();
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::ROTATION_RUNNING
    );
}

/// No custodian at the committed head (an Ed25519 manager is none): an
/// unlocked host writes nothing.
#[test]
fn a_list_with_no_custodian_gets_no_copy() {
    use crate::session_protocol::membership::r9log::{TestLog, auth, enc, secret};
    use atem_client::membership::entry::{Action, Member, MemberKind, Role};
    use atem_client::{Alg, KeyProvider};
    let host = Host::new("host-a", 7);
    let mut log = TestLog::genesis(ACCOUNT, &secret("mac"));
    // An Ed25519 native manager, which then removes the only P-256 one.
    log.keys.insert_ed25519(auth("dev-ed"), &secret("dev-ed"));
    log.keys.insert_x25519(enc("dev-ed"), &secret("dev-ed enc"));
    let member = Member {
        device_id: "dev-ed".into(),
        auth_key: log.keys.public_key(&auth("dev-ed")).unwrap(),
        kind: MemberKind::Native {
            enc_key: log.keys.public_key(&enc("dev-ed")).unwrap(),
            roles: [Role::Control, Role::Manage, Role::View].into(),
        },
    };
    assert_eq!(member.auth_key.alg(), Alg::Ed25519);
    log.append("dev-mac", Action::Add { member });
    log.add_host_pub("host-a", 1, &[9; 32]);
    log.append(
        "dev-ed",
        Action::Remove {
            device_id: "dev-mac".into(),
        },
    );
    // The account's genesis is this log's: pin it so.
    let mut state = log.log.to_stored();
    state["v"] = json!(1);
    state["host"] = json!({"host_id": "host-a", "host_trust_gen": 1});
    private(&host.pairing.membership, &state.to_string());
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::NO_CUSTODIAN
    );
    assert!(
        host.agent
            .custody_status()
            .unwrap()
            .list
            .custodians
            .is_empty()
    );
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
}

// ------------------------------------------------------------ the answers

/// The vectors' `host_answers`, each read by the agent: the vector's write
/// log in cred/state.json, its held keys the current file's and the running
/// rotation's (the put's): the action, epoch and why; an alarm recorded
/// durably (no more copies in its generation), a next epoch kept for the
/// next rotation, and either one abandoning the rotation.
#[test]
fn the_vectors_host_answers_through_the_agent() {
    let v = vectors();
    let objects: BTreeMap<String, Value> = v["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (s(&o["name"]).to_owned(), o["object"].clone()))
        .collect();
    let answers = v["host_answers"].as_array().unwrap();
    assert_eq!(answers.len(), 13);
    for case in answers {
        let name = s(&case["name"]);
        let head = case["head"].as_u64().unwrap();
        let put = &objects[s(&case["put"])];
        let put_kid = s(&put["body"]["storage_kid"]);
        let held: BTreeMap<String, [u8; 32]> = case["held_keys"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(kid, key)| (kid.clone(), unhex32(s(key))))
            .collect();
        let (current_kid, current_key) = held
            .iter()
            .find(|(kid, _)| kid.as_str() != put_kid)
            .map_or((OLD_KID.to_string(), OLD_KEY), |(kid, key)| {
                (kid.clone(), *key)
            });
        let host = Host::with_current("host-a", head, &current_kid, current_key);
        let object = CustodyObject::parse(&serde_json::to_vec(put).unwrap()).unwrap();
        let sealed =
            SealedCopy::from_parts(object.jcs().as_bytes(), object.enc(), object.ct()).unwrap();
        let log = case["write_log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| custody::LogEntry {
                host_trust_gen: w["host_trust_gen"].as_u64().unwrap(),
                epoch: w["epoch"].as_u64().unwrap(),
                storage_kid: s(&w["storage_kid"]).into(),
                sealed_hash: s(&w["sealed_hash"]).into(),
                device_id: s(&objects[s(&w["object"])]["body"]["custodian"]["device_id"]).into(),
            })
            .collect();
        let base = sealed.body().rotation.clone();
        let device = sealed.body().custodian.device_id.clone();
        let live = custody::test_live(&host.cred, base.clone(), held[put_kid], sealed, log);
        host.agent.lock().unwrap().set_custody_live(live);
        let before = host.state();
        let stored = case["answer"]
            .get("stored")
            .and_then(Value::as_str)
            .map(|o| serde_json::to_string(&objects[o]).unwrap());
        let answered = host
            .agent
            .custody_answer(
                &device,
                base.epoch,
                put_kid,
                s(&case["answer"]["outcome"]),
                stored.as_deref(),
            )
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));
        let expect = &case["expect"];
        assert_eq!(answered.action, s(&expect["action"]), "{name}");
        assert_eq!(answered.epoch, expect["epoch"].as_u64(), "{name}");
        if let Some(why) = expect.get("why") {
            assert_eq!(answered.why, s(why), "{name}");
        }
        let after = host.state();
        let live = host.agent.custody_status().unwrap().rotation.unwrap().live;
        match answered.action.as_str() {
            "alarm" => {
                let alarm = after.alarm.unwrap();
                assert_eq!(
                    Some(alarm.code.as_str()),
                    answered.alarm.as_deref(),
                    "{name}"
                );
                assert_eq!(alarm.host_trust_gen, base.host_trust_gen, "{name}");
                assert!(!live, "{name}");
                assert_eq!(
                    code(host.agent.custody_begin(T, Reason::Unlock)),
                    custody::CUSTODY_ALARM,
                    "{name}"
                );
            }
            "next_epoch" => {
                let next = answered.epoch.unwrap();
                assert_eq!(after.highest.unwrap().epoch, next - 1, "{name}");
                assert!(after.alarm.is_none() && !live, "{name}");
            }
            "done" => {
                assert_eq!(after, before, "{name}");
                assert!(live, "{name}");
                let done = host.agent.custody_status().unwrap().rotation.unwrap().done;
                assert_eq!(done, [device.as_str()], "{name}");
            }
            _ => {
                assert_eq!(after, before, "{name}");
                assert!(live, "{name}");
            }
        }
    }
}

/// An answer must name the running rotation, a copy it sealed and an
/// outcome the Station gives.
#[test]
fn an_answer_names_the_running_rotations_put() {
    let host = Host::new("host-a", 7);
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-mac", 1, "4e5f6a7b", "stored", None)
        ),
        custody::NO_ROTATION
    );
    assert_eq!(
        code(host.agent.custody_seal_for("dev-mac")),
        custody::NO_ROTATION
    );
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::NO_ROTATION
    );
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let kid = copies.storage_kid.as_str();
    assert_eq!(
        code(host.agent.custody_answer("dev-mac", 2, kid, "stored", None)),
        custody::NOT_THIS_ROTATION
    );
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-mac", 1, OLD_KID, "stored", None)
        ),
        custody::NOT_THIS_ROTATION
    );
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-desk", 1, kid, "stored", None)
        ),
        custody::NOT_PUT
    );
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-mac", 1, kid, "accepted", None)
        ),
        custody::BAD_REQUEST
    );
    // An answer without a copy it can check moves nothing.
    let read = host
        .agent
        .custody_answer("dev-mac", 1, kid, "stored", None)
        .unwrap();
    assert_eq!((read.action.as_str(), read.complete), ("retry", false));
    let read = host
        .agent
        .custody_answer("dev-mac", 1, kid, "head_unknown", None)
        .unwrap();
    assert_eq!(read.action, "retry");
    assert_eq!(
        host.agent
            .custody_status()
            .unwrap()
            .rotation
            .unwrap()
            .refused["dev-mac"],
        "head_unknown"
    );
}

/// A Station answer carrying a copy of the host's own past the put (its
/// cred/state.json came back from a backup): the rotation is abandoned, its
/// `.next` kept as `.prev` at the next one, which begins past that epoch.
#[test]
fn a_next_epoch_abandons_the_rotation_and_the_next_begins_past_it() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, key1) = host.rotate(&mut store, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    assert_eq!(second.epoch, 2);
    let list = host.list(7);
    let own = Rotation {
        account_id: ACCOUNT.into(),
        genesis_hash: list.genesis_hash(),
        host_id: "host-a".into(),
        host_trust_gen: 1,
        unlock_auth_pub: host.keys.unlock_auth_pub(),
        epoch: 5,
        storage_kid: first.storage_kid.clone(),
        prev_storage_kid: None,
        created_at: T,
        signed_at_head: list.head(),
    };
    let own = seal_copy(
        &host.soft,
        &KeyId::new("host-a"),
        &own,
        &custodian(list, "dev-mac").unwrap(),
        &key1,
    )
    .unwrap();
    store.restore(
        Slot {
            host_id: "host-a".into(),
            device_id: "dev-mac".into(),
        },
        own.to_bytes(),
    );
    let (answer, read) = host.put(&mut store, &second, &second.copies[0], 7);
    assert_eq!(answer.outcome, Outcome::CustodySuperseded);
    let read = read.unwrap();
    assert_eq!((read.action.as_str(), read.epoch), ("next_epoch", Some(6)));
    assert_eq!(host.state().highest.unwrap().epoch, 5);
    assert!(!host.agent.custody_status().unwrap().rotation.unwrap().live);
    assert_eq!(
        code(host.agent.custody_seal_for("dev-mac")),
        custody::NO_ROTATION
    );
    let third = host.agent.custody_begin(T + 2, Reason::NextEpoch).unwrap();
    assert_eq!(third.epoch, 6);
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid),
            Some(third.storage_kid),
            Some(second.storage_kid)
        )
    );
}

/// A copy the host never wrote, under its own key (an image's
/// `host_channel_key`): the alarm, durably, across a restart; no copies in
/// that generation until the host is paired again (a newer `add_host`),
/// whose first rotation
/// drops the old generation's alarm.
#[test]
fn an_alarm_stops_copies_until_the_host_is_paired_again() {
    let mut host = Host::new("host-a", 8);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let list = host.list(8);
    let forged = Rotation {
        account_id: ACCOUNT.into(),
        genesis_hash: list.genesis_hash(),
        host_id: "host-a".into(),
        host_trust_gen: 1,
        unlock_auth_pub: host.keys.unlock_auth_pub(),
        epoch: 9,
        storage_kid: "deadbeef".into(),
        prev_storage_kid: None,
        created_at: T,
        signed_at_head: list.head(),
    };
    let forged = seal_copy(
        &host.soft,
        &KeyId::new("host-a"),
        &forged,
        &custodian(list, "dev-mac").unwrap(),
        &[0x66; 32],
    )
    .unwrap();
    store.restore(
        Slot {
            host_id: "host-a".into(),
            device_id: "dev-mac".into(),
        },
        forged.to_bytes(),
    );
    let (_, read) = host.put(&mut store, &copies, &copies.copies[0], 8);
    let read = read.unwrap();
    assert_eq!(
        (read.action.as_str(), read.alarm.as_deref()),
        ("alarm", Some("never_written"))
    );
    let alarm = host.state().alarm.unwrap();
    assert_eq!(
        (alarm.code.as_str(), alarm.host_trust_gen),
        ("never_written", 1)
    );
    assert_eq!(
        code(host.agent.custody_begin(T + 1, Reason::Unlock)),
        custody::CUSTODY_ALARM
    );
    assert_eq!(
        host.agent.custody_status().unwrap().alarm.unwrap().code,
        "never_written"
    );
    host.restart();
    host.unlock(OLD_KID, &OLD_KEY);
    assert_eq!(
        code(host.agent.custody_begin(T + 1, Reason::Unlock)),
        custody::CUSTODY_ALARM
    );
    // A build that drops the custody state rewrites cred/state.json: the
    // floor keeps the alarm.
    host.drop_custody_state();
    assert!(host.agent.custody_status().unwrap().log_lost);
    assert_eq!(
        code(host.agent.custody_begin(T + 1, Reason::Unlock)),
        custody::CUSTODY_ALARM
    );
    // Paired again (`atem unpair`, `atem pair`): generation 2 at head 9.
    host.at(9);
    let again = host.agent.custody_begin(T + 2, Reason::AddHost).unwrap();
    assert_eq!((again.host_trust_gen, again.epoch), (2, 1));
    assert!(host.state().alarm.is_none());
    host.read(&host.sign(&again.copies[0]), "dev-mac", 9);
    // The alarmed rotation's `.next` is kept as `.prev`.
    assert_eq!(host.files().2, Some(copies.storage_kid));
}

/// A custodian that joins during a rotation gets this epoch, at the head it
/// was judged a custodian at, logged first; asking again gives the same
/// bytes; a member that isn't a custodian gets none; the rotation completes
/// only once the joiner is done too.
#[test]
fn a_custodian_who_joins_gets_this_epoch() {
    let mut host = Host::new("host-b", 12);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let devices: Vec<&str> = copies.copies.iter().map(|c| c.device_id.as_str()).collect();
    assert_eq!(devices, ["dev-mac", "dev-phone"]);
    for copy in &copies.copies {
        assert_eq!(
            host.put(&mut store, &copies, copy, 12).1.unwrap().action,
            "done"
        );
    }
    host.at(13);
    assert_eq!(
        host.agent.custody_seal_for("dev-mac").unwrap().copies,
        [copies.copies[0].clone()]
    );
    assert_eq!(
        code(host.agent.custody_seal_for("dev-desk")),
        custody::NOT_A_CUSTODIAN
    );
    assert_eq!(code(host.agent.custody_complete(vec![])), custody::NOT_DONE);
    let joined = host.agent.custody_seal_for("dev-newmac").unwrap();
    assert_eq!(
        (joined.epoch, &joined.storage_kid),
        (copies.epoch, &copies.storage_kid)
    );
    let body = joined.copies[0].sealed().unwrap().body().clone();
    assert_eq!(body.rotation.signed_at_head, host.list(13).head());
    assert!(
        host.state()
            .log
            .iter()
            .any(|w| w.device_id == "dev-newmac" && w.sealed_hash == body.sealed_hash.to_hex())
    );
    assert_eq!(
        host.agent.custody_seal_for("dev-newmac").unwrap().copies,
        joined.copies
    );
    let opened = host.read(&host.sign(&joined.copies[0]), "dev-newmac", 13);
    assert_eq!(*opened.storage_key, host.key_of(&copies, 12));
    let (_, read) = host.put(&mut store, &joined, &joined.copies[0], 13);
    assert!(read.unwrap().complete);
    host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(
        host.state().last_complete.unwrap().custodians,
        ["dev-mac", "dev-newmac", "dev-phone"]
    );
}

/// A custodian demoted during a rotation: it completes without it, and a
/// follow-up is due; the follow-up seals it nothing and, once complete,
/// deletes `.prev`, under a key the demoted manager may hold.
#[test]
fn a_custodian_who_leaves_gets_no_more_and_its_key_file_goes() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, _) = host.rotate(&mut store, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    assert!(!host.state().rotation.unwrap().drop_prev);
    assert_eq!(
        host.put(&mut store, &second, &second.copies[0], 7)
            .1
            .unwrap()
            .action,
        "done"
    );
    host.at(8);
    // No more puts for it, even of the copy it was sealed.
    assert_eq!(
        code(host.agent.custody_seal_for("dev-phone")),
        custody::NOT_A_CUSTODIAN
    );
    assert_eq!(
        host.agent.custody_seal_for("dev-mac").unwrap().copies,
        [second.copies[0].clone()]
    );
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert!(completed.follow_up && !completed.prev_deleted);
    // The current file it replaced is kept as `.prev`, with who holds it.
    let kept = host.state().kept_prev.unwrap();
    assert_eq!(kept.storage_kid, first.storage_kid);
    assert_eq!(kept.custodians, ["dev-mac", "dev-phone"]);
    assert_eq!(completed.left, ["dev-phone"]);
    assert_eq!(
        host.files(),
        (
            Some(second.storage_kid.clone()),
            None,
            Some(first.storage_kid)
        )
    );
    let third = host.agent.custody_begin(T + 2, Reason::FollowUp).unwrap();
    let devices: Vec<&str> = third.copies.iter().map(|c| c.device_id.as_str()).collect();
    assert_eq!(devices, ["dev-mac"]);
    assert!(host.state().rotation.unwrap().drop_prev);
    assert_eq!(
        host.put(&mut store, &third, &third.copies[0], 8)
            .1
            .unwrap()
            .action,
        "done"
    );
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert!(completed.prev_deleted && !completed.follow_up);
    assert_eq!(host.files(), (Some(third.storage_kid), None, None));
    assert!(host.state().kept_prev.is_none());
}

/// A custodian the Station refuses `not_a_custodian` (its head or clock
/// ahead of the host's) holds the rotation back until the runtime, after a
/// fresh fetch, names it excused; only that refusal excuses, and never so
/// that nobody holds the key.
#[test]
fn a_custodian_the_station_refuses_is_excused_only_when_named() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    assert_eq!(
        host.put(&mut store, &copies, &copies.copies[0], 7)
            .1
            .unwrap()
            .action,
        "done"
    );
    // Named, but refused for another reason: no excuse.
    let read = host
        .agent
        .custody_answer("dev-phone", 1, &copies.storage_kid, "head_unknown", None)
        .unwrap();
    assert_eq!(read.action, "retry");
    assert_eq!(
        code(host.agent.custody_complete(vec!["dev-phone".into()])),
        custody::NOT_DONE
    );
    // The Station's head is 8: dev-phone is no custodian there.
    let (answer, read) = host.put(&mut store, &copies, &copies.copies[1], 8);
    assert_eq!(answer.outcome, Outcome::Refused(Code::NotACustodian));
    assert_eq!(read.unwrap().action, "retry");
    assert_eq!(
        host.agent
            .custody_status()
            .unwrap()
            .rotation
            .unwrap()
            .refused["dev-phone"],
        "not_a_custodian"
    );
    // Refused so, but not named: not excused.
    assert_eq!(code(host.agent.custody_complete(vec![])), custody::NOT_DONE);
    let completed = host
        .agent
        .custody_complete(vec!["dev-phone".into()])
        .unwrap();
    assert_eq!(completed.excused, ["dev-phone"]);
    assert!(!completed.follow_up);
    // Every custodian refused so and named: never a key nobody holds.
    let host = Host::new("host-a", 7);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    for device in ["dev-mac", "dev-phone"] {
        host.agent
            .custody_answer(device, 1, &copies.storage_kid, "not_a_custodian", None)
            .unwrap();
    }
    assert_eq!(
        code(
            host.agent
                .custody_complete(vec!["dev-mac".into(), "dev-phone".into()])
        ),
        custody::NOT_DONE
    );
    assert_eq!(
        host.files(),
        (Some(OLD_KID.into()), Some(copies.storage_kid), None)
    );
}

/// A `K` installed during a rotation reaches `.next` too, so the promotion
/// carries it.
#[test]
fn a_key_installed_during_a_rotation_reaches_next() {
    use crate::memory::crypto::EncryptionMode;
    let host = Host::new("host-a", 7);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let state = crate::memory::statements::AccountState {
        account: ACCOUNT.into(),
        sign_gen: 1,
        mode: EncryptionMode::On,
        kid: Some("0123abcd".into()),
        epoch: 2,
    };
    let signed = host.astation.sign(&state.encode());
    crate::memory::trust::TrustStore::update(&host.cred.trust, |trust| {
        trust.accept_account_state(ASTATION_ID, &signed)?;
        Ok(())
    })
    .unwrap();
    let grant = crate::memory::grant::seal_k_grant(
        &host.astation,
        ACCOUNT,
        "host-a",
        host.keys.device_pub(),
        "0123abcd",
        [42; 32],
    );
    assert_eq!(
        host.agent.install_grant(ASTATION_ID, &grant).unwrap(),
        "0123abcd"
    );
    let key = host.key_of(&copies, 7);
    let unlock_auth = UnlockAuthKey::load_from(&host.cred.unlock_auth_key)
        .unwrap()
        .unwrap();
    let (_, accounts) = SealedDeviceKeys::load_from(&host.cred.device_keys_next)
        .unwrap()
        .unwrap()
        .open_with_accounts(&key, unlock_auth)
        .unwrap();
    assert_eq!(accounts.current_kid(ACCOUNT), Some("0123abcd"));
}

/// The home flow's abandon never names a kid custody wrote: its file stays.
#[test]
fn the_home_flows_abandon_never_names_a_custody_kid() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, _) = host.rotate(&mut store, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    for kid in [&first.storage_kid, &second.storage_kid] {
        let error =
            crate::memory::cred_agent::error_of(host.agent.abandon_pending(ASTATION_ID, kid));
        assert!(error.contains("custody"), "{error}");
    }
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid),
            Some(second.storage_kid),
            Some(OLD_KID.into())
        )
    );
}

// -------------------------------------------------------- across a crash

/// Each step is a write the next start reads correctly: stopped at every
/// crash point as a crash would stop it, then a new agent over the same
/// files reads them (locked, its status), and custody goes on from there;
/// a completion is also finished by asking again in the same agent.
#[test]
fn every_crash_point_leaves_files_the_next_start_reads() {
    for point in custody::CRASH_POINTS {
        crash_and_restart(point);
        if point.starts_with("complete_") {
            crash_and_retry(point);
        }
    }
}

/// Runs `point`'s request with the crash there; its error says so.
fn crashing<T>(point: &'static str, request: impl FnOnce() -> anyhow::Result<T>) {
    let _crash = custody::crash_at(point);
    let error = crate::memory::cred_agent::error_of(request());
    assert!(
        error.contains(&format!("crashed at {point}")),
        "{point}: {error}"
    );
}

/// A restarted agent: locked, its status naming the current file's kid and
/// custody's state readable.
fn reads_after_restart(host: &Host, current: &str) -> custody::Status {
    let status = host.agent.status().unwrap();
    assert!(!status.unlocked);
    assert_eq!(status.storage_kid.as_deref(), Some(current));
    host.agent.custody_status().unwrap()
}

fn crash_and_restart(point: &'static str) {
    let joiner = point == "seal_for_after_log";
    let mut host = if joiner {
        Host::new("host-b", 12)
    } else {
        Host::new("host-a", 7)
    };
    let mut store = ReferenceStore::default();
    match point {
        "begin_after_move" => {
            let first = host.agent.custody_begin(T, Reason::Unlock).unwrap();
            host.restart();
            host.unlock(OLD_KID, &OLD_KEY);
            crashing(point, || host.agent.custody_begin(T + 1, Reason::Unlock));
            assert_eq!(
                host.files(),
                (Some(OLD_KID.into()), None, Some(first.storage_kid.clone())),
                "{point}"
            );
            host.restart();
            let status = reads_after_restart(&host, OLD_KID);
            assert!(!status.rotation.unwrap().live, "{point}");
            host.unlock(OLD_KID, &OLD_KEY);
            let next = host.agent.custody_begin(T + 2, Reason::Unlock).unwrap();
            assert_eq!(next.epoch, 2, "{point}");
            assert_eq!(
                host.files(),
                (
                    Some(OLD_KID.into()),
                    Some(next.storage_kid),
                    Some(first.storage_kid)
                ),
                "{point}"
            );
        }
        "begin_after_state" | "begin_after_next" => {
            crashing(point, || host.agent.custody_begin(T, Reason::Unlock));
            let record = host.state().rotation.unwrap();
            assert_eq!((record.epoch, record.phase), (1, Phase::Running), "{point}");
            assert_eq!(host.state().log.len(), 2, "{point}");
            let next_file = (point == "begin_after_next").then(|| record.storage_kid.clone());
            assert_eq!(
                host.files(),
                (Some(OLD_KID.into()), next_file.clone(), None),
                "{point}"
            );
            host.restart();
            let status = reads_after_restart(&host, OLD_KID);
            assert!(!status.rotation.unwrap().live, "{point}");
            host.unlock(OLD_KID, &OLD_KEY);
            let next = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
            assert_eq!(next.epoch, 2, "{point}");
            assert_ne!(next.storage_kid, record.storage_kid, "{point}");
            assert_eq!(
                host.files(),
                (Some(OLD_KID.into()), Some(next.storage_kid), next_file),
                "{point}"
            );
        }
        "seal_for_after_log" => {
            let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
            host.at(13);
            crashing(point, || host.agent.custody_seal_for("dev-newmac"));
            assert!(
                host.state().log.iter().any(|w| w.device_id == "dev-newmac"),
                "{point}"
            );
            host.restart();
            reads_after_restart(&host, OLD_KID);
            host.unlock(OLD_KID, &OLD_KEY);
            let next = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
            assert_eq!((next.epoch, next.copies.len()), (2, 3), "{point}");
            assert_eq!(host.files().2, Some(copies.storage_kid), "{point}");
        }
        _ => {
            // A fresh host: its plain file goes at the first completion.
            host.keys.save_to(&host.cred.device_keys).unwrap();
            let copies = host.agent.custody_begin(T, Reason::Pairing).unwrap();
            for copy in &copies.copies {
                assert_eq!(
                    host.put(&mut store, &copies, copy, 7).1.unwrap().action,
                    "done"
                );
            }
            crashing(point, || host.agent.custody_complete(vec![]));
            assert_eq!(
                host.state().rotation.unwrap().phase,
                Phase::Completing,
                "{point}"
            );
            // The next start rolls it forward before anything reads the files.
            host.restart();
            let kid = copies.storage_kid.clone();
            assert_eq!(
                host.files(),
                (Some(kid.clone()), None, Some(OLD_KID.into())),
                "{point}"
            );
            assert!(!host.cred.device_keys.exists(), "{point}");
            let status = reads_after_restart(&host, &kid);
            assert!(status.rotation.is_none() && !status.plain_keys, "{point}");
            assert_eq!(status.last_complete.unwrap().storage_kid, kid, "{point}");
            let key = host.key_of(&copies, 7);
            host.unlock(&kid, &key);
            let next = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
            assert_eq!(next.epoch, 2, "{point}");
            let prev = next.copies[0]
                .sealed()
                .unwrap()
                .body()
                .rotation
                .prev_storage_kid
                .clone();
            assert_eq!(prev.as_deref(), Some(kid.as_str()), "{point}");
        }
    }
}

/// A completion stopped at `point` in a live agent: asking again finishes
/// it, and the agent holds the new key.
fn crash_and_retry(point: &'static str) {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    for copy in &copies.copies {
        host.put(&mut store, &copies, copy, 7).1.unwrap();
    }
    crashing(point, || host.agent.custody_complete(vec![]));
    assert_eq!(
        code(host.agent.custody_begin(T + 1, Reason::Unlock)),
        custody::ROTATION_RUNNING,
        "{point}"
    );
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(completed.storage_kid, copies.storage_kid, "{point}");
    assert_eq!(
        host.files(),
        (Some(copies.storage_kid.clone()), None, Some(OLD_KID.into())),
        "{point}"
    );
    assert_eq!(
        host.agent.status().unwrap().storage_kid,
        Some(copies.storage_kid),
        "{point}"
    );
    assert!(host.state().rotation.is_none(), "{point}");
}

/// A completion an earlier agent decided, and the files already promoted:
/// a later begin (the agent locked and unlocked meanwhile, no restart)
/// finishes what is left, which needs no key; before the promotion it is
/// refused, the agent's next start finishing it; with no file carrying its
/// key any more (`.next` gone), it is abandoned and the begin goes on.
#[test]
fn an_unfinished_completion_is_settled_only_once_promoted() {
    for (point, gone, settles) in [
        ("complete_after_decision", false, false),
        ("complete_after_promote", false, true),
        ("complete_after_decision", true, true),
    ] {
        let host = Host::new("host-a", 7);
        let mut store = ReferenceStore::default();
        let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
        for copy in &copies.copies {
            host.put(&mut store, &copies, copy, 7).1.unwrap();
        }
        let key = host.key_of(&copies, 7);
        crashing(point, || host.agent.custody_complete(vec![]));
        host.agent.lock_keys().unwrap();
        if gone {
            std::fs::remove_file(&host.cred.device_keys_next).unwrap();
        }
        let current = host.files().0.unwrap();
        let held = if current == copies.storage_kid {
            key
        } else {
            OLD_KEY
        };
        host.unlock(&current, &held);
        let begun = host.agent.custody_begin(T + 1, Reason::Unlock);
        if settles && gone {
            assert_eq!(begun.unwrap().epoch, 2, "{point}");
            assert!(host.state().last_complete.is_none());
            assert_eq!(host.files().0.as_deref(), Some(OLD_KID));
        } else if settles {
            assert_eq!(begun.unwrap().epoch, 2, "{point}");
            assert_eq!(
                host.state().last_complete.unwrap().storage_kid,
                copies.storage_kid
            );
        } else {
            assert_eq!(code(begun), custody::ROTATION_RUNNING, "{point}");
            assert_eq!(host.state().rotation.unwrap().phase, Phase::Completing);
        }
    }
}

// ----------------------------------------------------------- on the wire

/// The requests and replies read back as the socket carries them, and
/// `custody_status` is resent on a dropped connection (it changes nothing).
#[test]
fn the_requests_and_replies_read_back_on_the_wire() {
    use crate::memory::agent_socket::{decode_request, decode_response, encode_request};
    use crate::memory::cred_agent::{Reply, Request};
    let requests = [
        Request::CustodyBegin {
            created_at: T,
            reason: Reason::KeepAlive,
            supersede: false,
        },
        Request::CustodySealFor {
            device_id: "dev-mac".into(),
        },
        Request::CustodyAnswer {
            device_id: "dev-mac".into(),
            epoch: 2,
            storage_kid: "5c6d7e8f".into(),
            outcome: "custody_conflict".into(),
            stored: Some("{\"body\":{}}".into()),
        },
        Request::CustodyComplete {
            excused: vec!["dev-phone".into()],
        },
        Request::CustodyStatus,
    ];
    for request in requests {
        let line = encode_request(&request).unwrap();
        let back = decode_request(&line).unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&request).unwrap()
        );
        assert_eq!(
            crate::memory::agent_socket::resendable(&request),
            matches!(request, Request::CustodyStatus)
        );
    }
    // Defaults: no `stored`, no `excused`.
    let line = r#"{"v":2,"op":"custody_complete"}"#;
    assert!(
        matches!(decode_request(line).unwrap(), Request::CustodyComplete { excused } if excused.is_empty())
    );
    // A reason a newer runtime sends is kept as it is (the agent decides
    // nothing by it); one outside its bound is refused at the begin.
    let line = r#"{"v":2,"op":"custody_begin","created_at":1,"reason":"rebalance"}"#;
    assert!(matches!(
        decode_request(line).unwrap(),
        Request::CustodyBegin { reason: Reason::Other(text), .. } if text == "rebalance"
    ));
    assert_eq!(
        serde_json::to_value(Reason::Other("rebalance".into())).unwrap(),
        "rebalance"
    );
    assert_eq!(
        serde_json::to_value(Reason::KeepAlive).unwrap(),
        "keep_alive"
    );
    let refused = Host::new("host-a", 7);
    for bad in ["", "Not OK", &"x".repeat(65)] {
        assert_eq!(
            code(refused.agent.custody_begin(T, Reason::Other(bad.into()))),
            custody::BAD_REQUEST
        );
    }
    let begun = refused
        .agent
        .custody_begin(T, Reason::Other("rebalance".into()))
        .unwrap();
    assert_eq!(begun.epoch, 1);
    assert_eq!(
        refused.state().rotation.unwrap().reason,
        Reason::Other("rebalance".into())
    );
    // A host's replies, through the wire.
    let host = Host::new("host-a", 7);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let status = host.agent.custody_status().unwrap();
    for reply in [
        Reply::CustodyCopies(copies.clone()),
        Reply::CustodyStatus(Box::new(status.clone())),
    ] {
        let line = serde_json::to_string(&json!({"v": 2, "ok": true, "reply": reply})).unwrap();
        let back = decode_response(&line).unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&reply).unwrap()
        );
    }
    // A refusal's code reaches the client.
    let line = format!(
        r#"{{"v":2,"ok":false,"error":"no","code":"{}"}}"#,
        custody::CUSTODY_ALARM
    );
    assert_eq!(code(decode_response(&line)), custody::CUSTODY_ALARM);
}

// ------------------------------------------- the review's reproductions

/// A custodian's copy and the current file: the vectors' dev-mac read of
/// copy 0, its key.
fn key_of_copies(host: &Host, copies: &Copies, head: u64) -> [u8; 32] {
    host.key_of(copies, head)
}

/// Every copy of `copies` put and done at the Station's head `head`.
pub(super) fn put_all(host: &Host, store: &mut ReferenceStore, copies: &Copies, head: u64) {
    for copy in &copies.copies {
        assert_eq!(
            host.put(store, copies, copy, head).1.unwrap().action,
            "done"
        );
    }
}

/// Review I1 (probe P4): an unlock promoted a rotation's `.next` its process
/// left (the file table's row "`.next` becomes current"). The next begin
/// takes that rotation's record for the current file's: its copies name it
/// as `prev_storage_kid`, and a custodian demoted since is one that may hold
/// its key, so the rotation that follows deletes that file.
#[test]
fn an_unlock_that_promotes_a_custody_next_keeps_who_holds_its_key() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let first = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &first, 7);
    let key = key_of_copies(&host, &first, 7);
    host.restart();
    // The unlock (row 10) promotes `.next`: the current file goes `.prev`.
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    std::fs::rename(&host.cred.device_keys_next, &host.cred.device_keys_sealed).unwrap();
    host.unlock(&first.storage_kid, &key);
    host.at(8);
    let second = host.agent.custody_begin(T + 1, Reason::Custodians).unwrap();
    let body = second.copies[0].sealed().unwrap().body().clone();
    assert_eq!(
        body.rotation.prev_storage_kid.as_deref(),
        Some(first.storage_kid.as_str())
    );
    let state = host.state();
    assert!(state.rotation.unwrap().drop_prev);
    let current = state.last_complete.unwrap();
    assert_eq!(current.storage_kid, first.storage_kid);
    assert_eq!(current.custodians, ["dev-mac", "dev-phone"]);
    put_all(&host, &mut store, &second, 8);
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert!(completed.prev_deleted);
    assert_eq!(host.files(), (Some(second.storage_kid), None, None));
}

/// Review I5: after a second abandoned rotation the custodians' key is in
/// `.prev`, and the state says so (`kept_prev`, with who holds it). An unlock
/// that opens that custody-recorded `.prev` makes it current (row 10's
/// ruling): the next begin takes its record, names its kid, and keeps the
/// newer unfinished `.next` as `.prev` in turn.
#[test]
fn a_second_abandoned_rotation_keeps_who_holds_the_prev() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let first = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &first, 7);
    let key1 = key_of_copies(&host, &first, 7);
    // Locked before the completion; an unlock opens the current file.
    host.agent.lock_keys().unwrap();
    host.unlock(OLD_KID, &OLD_KEY);
    let second = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    let kept = host.state().kept_prev.unwrap();
    assert_eq!(kept.storage_kid, first.storage_kid);
    assert_eq!(kept.custodians, ["dev-mac", "dev-phone"]);
    assert_eq!(
        host.files(),
        (
            Some(OLD_KID.into()),
            Some(second.storage_kid.clone()),
            Some(first.storage_kid.clone())
        )
    );
    // Locked again before any put; the custodians hold the first key. The
    // unlock's retry opens `.prev`: it becomes current.
    host.agent.lock_keys().unwrap();
    let aside = host.cred.dir.join("aside");
    std::fs::rename(&host.cred.device_keys_sealed, &aside).unwrap();
    std::fs::rename(&host.cred.device_keys_prev, &host.cred.device_keys_sealed).unwrap();
    std::fs::rename(&aside, &host.cred.device_keys_prev).unwrap();
    host.unlock(&first.storage_kid, &key1);
    let third = host.agent.custody_begin(T + 2, Reason::Unlock).unwrap();
    let body = third.copies[0].sealed().unwrap().body().clone();
    assert_eq!(
        body.rotation.prev_storage_kid.as_deref(),
        Some(first.storage_kid.as_str())
    );
    let state = host.state();
    assert_eq!(state.last_complete.unwrap().storage_kid, first.storage_kid);
    let kept = state.kept_prev.unwrap();
    assert_eq!(kept.storage_kid, second.storage_kid);
    assert_eq!(kept.custodians, ["dev-mac", "dev-phone"]);
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid),
            Some(third.storage_kid),
            Some(second.storage_kid)
        )
    );
}

/// Review I2 (probe P1): every custodian done, then `.next` gone. The
/// completion is never decided: the rotation is abandoned, and the next one
/// begins (across restarts too), nothing wedged.
#[test]
fn a_completion_whose_next_is_gone_is_abandoned_not_decided() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &copies, 7);
    std::fs::remove_file(&host.cred.device_keys_next).unwrap();
    {
        // Refused before any decision: a crash right after one would
        // leave it recorded.
        let _crash = custody::crash_at("complete_after_decision");
        assert_eq!(
            code(host.agent.custody_complete(vec![])),
            custody::FILES_CHANGED
        );
    }
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Running);
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::NO_ROTATION
    );
    // A `.next` carrying another kid too.
    let again = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    assert_eq!(again.epoch, 2);
    put_all(&host, &mut store, &again, 7);
    SealedDeviceKeys::seal(&host.keys, "host-a", "99999999", &[7; 32])
        .unwrap()
        .save_to(&host.cred.device_keys_next)
        .unwrap();
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::FILES_CHANGED
    );
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Running);
    std::fs::remove_file(&host.cred.device_keys_next).unwrap();
    host.restart();
    host.restart();
    host.unlock(OLD_KID, &OLD_KEY);
    assert_eq!(
        host.agent
            .custody_begin(T + 2, Reason::Unlock)
            .unwrap()
            .epoch,
        3
    );
}

/// Review I2's path: a crash right after the completion was decided, then
/// `atem unpair` (the revoked keys set aside, `.next` with them) and a new
/// pairing, then two starts. The stale `completing` record is abandoned at
/// the first start (no file carries its key), and the new pairing rotates.
#[test]
fn a_completion_cut_short_by_an_unpair_never_wedges_a_new_pairing() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &copies, 7);
    crashing("complete_after_decision", || {
        host.agent.custody_complete(vec![])
    });
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Completing);
    // `atem unpair` before any agent starts: the revoked keys go aside.
    crate::memory::trust::TrustStore::update(&host.cred.trust, |trust| {
        trust.record_revoked(ASTATION_ID, 1);
        Ok(())
    })
    .unwrap();
    crate::memory::verification::set_aside_revoked_keys(&host.cred, None).unwrap();
    assert!(!host.cred.device_keys_next.exists() && !host.cred.device_keys_sealed.exists());
    // A new pairing: new keys pinned, a new sealed file, a newer add_host
    // for host-a (head 9, generation 2).
    let keys = DeviceKeys::from_secrets([0x41; 32], [0x42; 32], [0x43; 32]);
    pin_device(
        &host.cred,
        ASTATION_ID,
        &host.astation,
        &keys,
        true,
        ACCOUNT,
        "host-a",
    );
    SealedDeviceKeys::seal(&keys, "host-a", "1b2c3d4e", &[0x44; 32])
        .unwrap()
        .save_to(&host.cred.device_keys_sealed)
        .unwrap();
    keys.unlock_auth_key()
        .save_to(&host.cred.unlock_auth_key)
        .unwrap();
    host.keys = keys;
    host.at(9);
    host.restart();
    let record = host.state().rotation.unwrap();
    assert_eq!(record.phase, Phase::Running);
    assert!(!host.agent.custody_status().unwrap().rotation.unwrap().live);
    host.restart();
    host.unlock("1b2c3d4e", &[0x44; 32]);
    let next = host.agent.custody_begin(T + 1, Reason::Pairing).unwrap();
    assert_eq!((next.host_trust_gen, next.epoch), (2, 1));
}

/// Review I3 (probe P2): keys that aren't this device's pinned ones (a
/// same-user process's, or any key no verification pinned) are never
/// sealed: refused, naming which differ.
#[test]
fn a_rotation_seals_only_this_devices_pinned_keys() {
    let host = Host::new("host-a", 7);
    for (keys, differ) in [
        (
            DeviceKeys::from_secrets([0x55; 32], [0x56; 32], [0x77; 32]),
            "device_pub, device_sign_pub, unlock_auth_pub",
        ),
        (
            DeviceKeys::from_secrets([0x11; 32], [0x12; 32], [0x77; 32]),
            "unlock_auth_pub",
        ),
    ] {
        host.agent.lock_keys().unwrap();
        host.agent
            .load_unlocked("host-a", &keys, OLD_KID, &OLD_KEY)
            .unwrap();
        let refused = host.agent.custody_begin(T, Reason::Unlock);
        let text = crate::memory::cred_agent::error_of(host.agent.custody_begin(T, Reason::Unlock));
        assert_eq!(code(refused), custody::KEYS_NOT_PINNED);
        assert!(text.contains(&format!("({differ} differ)")), "{text}");
        assert!(host.state().rotation.is_none());
        assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
    }
    // A seal for a joiner checks them too.
    host.agent.lock_keys().unwrap();
    host.agent
        .load_unlocked("host-a", &host.keys, OLD_KID, &OLD_KEY)
        .unwrap();
    host.agent.custody_begin(T, Reason::Unlock).unwrap();
}

/// Review I4 (probe P5): a build that drops the custody state rewrites
/// cred/state.json while a rotation's copies are stored. The floor keeps
/// the order and names the running rotation: the next one begins past it
/// (not at epoch 1, which the Station's copy would supersede and the host
/// read as never written), keeps its `.next`, and its put is done.
#[test]
fn a_lost_custody_state_never_pulls_the_epoch_back() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, key1) = host.rotate(&mut store, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    put_all(&host, &mut store, &second, 7);
    let floor = custody::floor_of(&host.cred).unwrap();
    assert_eq!(floor.highest.unwrap().epoch, 2);
    assert_eq!(floor.rotation.unwrap().storage_kid, second.storage_kid);
    host.restart();
    host.unlock(&first.storage_kid, &key1);
    host.drop_custody_state();
    let status = host.agent.custody_status().unwrap();
    assert!(status.log_lost);
    assert_eq!(status.highest.unwrap().epoch, 2);
    let third = host.agent.custody_begin(T + 2, Reason::Unlock).unwrap();
    assert_eq!(third.epoch, 3);
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid),
            Some(third.storage_kid.clone()),
            Some(second.storage_kid.clone())
        )
    );
    let state = host.state();
    assert!(state.lost_at.is_some());
    assert_eq!(state.kept_prev.unwrap().storage_kid, second.storage_kid);
    let (answer, read) = host.put(&mut store, &third, &third.copies[0], 7);
    assert_eq!(answer.outcome, Outcome::Stored);
    assert_eq!(read.unwrap().action, "done");
    // The floor only rises, and is written before the state it guards.
    assert_eq!(
        custody::floor_of(&host.cred)
            .unwrap()
            .highest
            .unwrap()
            .epoch,
        3
    );
    // The report lasts until the next complete rotation.
    assert!(host.agent.custody_status().unwrap().log_lost);
    let (_, read) = host.put(&mut store, &third, &third.copies[1], 7);
    assert_eq!(read.unwrap().action, "done");
    host.agent.custody_complete(vec![]).unwrap();
    let status = host.agent.custody_status().unwrap();
    assert!(!status.log_lost && status.lost_at.is_none());
}

/// Review M1: a build that doesn't serve custody (a release build until the
/// cutover) refuses every custody request `custody_off`, and its status
/// says no `"custody"`.
#[test]
fn a_build_that_doesnt_serve_custody_refuses_it() {
    let host = Host::new("host-a", 7);
    let _off = custody::serve_off();
    assert!(!custody::served());
    assert!(!host.agent.status().unwrap().custody);
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        custody::CUSTODY_OFF
    );
    assert_eq!(
        code(host.agent.custody_seal_for("dev-mac")),
        custody::CUSTODY_OFF
    );
    assert_eq!(
        code(
            host.agent
                .custody_answer("dev-mac", 1, OLD_KID, "stored", None)
        ),
        custody::CUSTODY_OFF
    );
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::CUSTODY_OFF
    );
    assert_eq!(code(host.agent.custody_status()), custody::CUSTODY_OFF);
    assert!(host.state().rotation.is_none());
}

/// Review M3: every field of the custody state is read within its bound;
/// anything else stops custody (`custody_state`), and the status says why.
#[test]
fn the_custody_state_is_read_within_its_bounds() {
    let host = Host::new("host-a", 7);
    host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let good = serde_json::to_value(host.state()).unwrap();
    let max = 9_007_199_254_740_992u64;
    for (field, bad) in [
        ("/rotation/epoch", json!(0)),
        ("/rotation/host_trust_gen", json!(max)),
        ("/rotation/head_seq", json!(0)),
        ("/rotation/reason", json!("Not OK")),
        ("/highest/epoch", json!(max)),
        ("/highest/host_trust_gen", json!(0)),
    ] {
        let mut value = good.clone();
        *value.pointer_mut(field).unwrap() = bad;
        crate::memory::trust::TrustStore::update(&host.cred.trust, |trust| {
            trust.set_custody(value);
            Ok(())
        })
        .unwrap();
        assert!(
            host.agent.custody_status().unwrap().state_error.is_some(),
            "{field}"
        );
        assert_eq!(
            code(host.agent.custody_complete(vec![])),
            custody::CUSTODY_STATE,
            "{field}"
        );
    }
    for (field, bad) in [
        (
            "alarm",
            json!({"code": "bogus", "host_trust_gen": 1, "raised_at": 1}),
        ),
        (
            "alarm",
            json!({"code": "never_written", "host_trust_gen": 0, "raised_at": 1}),
        ),
        (
            "last_complete",
            json!({"host_trust_gen": 1, "epoch": max, "storage_kid": "0a1b2c3d", "created_at": 1, "custodians": []}),
        ),
        (
            "kept_prev",
            json!({"host_trust_gen": 1, "epoch": 1, "storage_kid": "0a1b2c3d", "created_at": max, "custodians": []}),
        ),
    ] {
        let mut value = good.clone();
        value[field] = bad;
        crate::memory::trust::TrustStore::update(&host.cred.trust, |trust| {
            trust.set_custody(value);
            Ok(())
        })
        .unwrap();
        assert!(
            host.agent.custody_status().unwrap().state_error.is_some(),
            "{field}"
        );
    }
}

/// Review M5: `complete` is never said with no custodian at the head to
/// complete with.
#[test]
fn complete_is_never_said_with_no_custodian_at_the_head() {
    use crate::session_protocol::membership::r9log::{TestLog, auth, enc, secret};
    use atem_client::KeyProvider;
    use atem_client::membership::entry::{Action, Member, MemberKind, Role};
    let host = Host::new("host-a", 7);
    let mut log = TestLog::genesis(ACCOUNT, &secret("mac"));
    log.keys.insert_ed25519(auth("dev-ed"), &secret("dev-ed"));
    log.keys.insert_x25519(enc("dev-ed"), &secret("dev-ed enc"));
    let member = Member {
        device_id: "dev-ed".into(),
        auth_key: log.keys.public_key(&auth("dev-ed")).unwrap(),
        kind: MemberKind::Native {
            enc_key: log.keys.public_key(&enc("dev-ed")).unwrap(),
            roles: [Role::Control, Role::Manage, Role::View].into(),
        },
    };
    log.append("dev-mac", Action::Add { member });
    log.add_host("host-a", 1, &[9; 32]);
    let pin = |list: &Membership| {
        let mut state = list.to_stored();
        state["v"] = json!(1);
        state["host"] = json!({"host_id": "host-a", "host_trust_gen": 1});
        private(&host.pairing.membership, &state.to_string());
    };
    pin(&log.log);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let mut soft = SoftwareKeys::new();
    soft.insert_ed25519(KeyId::new("host-a"), &[9; 32]);
    let object = copies.copies[0]
        .sealed()
        .unwrap()
        .sign(&soft, &KeyId::new("host-a"))
        .unwrap()
        .to_bytes();
    // The only custodian removed: none at the head.
    log.append(
        "dev-ed",
        Action::Remove {
            device_id: "dev-mac".into(),
        },
    );
    pin(&log.log);
    let read = host
        .agent
        .custody_answer(
            "dev-mac",
            1,
            &copies.storage_kid,
            "stored",
            Some(std::str::from_utf8(&object).unwrap()),
        )
        .unwrap();
    assert_eq!((read.action.as_str(), read.complete), ("done", false));
}

/// Review M8: a joiner's copy is sealed only on the running rotation's own
/// list (its account and genesis).
#[test]
fn a_joiners_copy_needs_the_rotations_own_list() {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    let host = Host::new("host-a", 7);
    host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let mut log = TestLog::genesis(ACCOUNT, &secret("mac"));
    log.add_host("host-a", 1, &[9; 32]);
    let mut state = log.log.to_stored();
    state["v"] = json!(1);
    state["host"] = json!({"host_id": "host-a", "host_trust_gen": 1});
    private(&host.pairing.membership, &state.to_string());
    assert_eq!(
        code(host.agent.custody_seal_for("dev-mac")),
        custody::LIST_CHANGED
    );
}

/// Review M12: a completion the agent's start can't roll forward (here its
/// rename fails) keeps the plain-file migration away, which would re-seal
/// `device_keys.sealed` over the custodians' file; the next start that can
/// finishes it.
#[test]
fn an_unfinished_completion_keeps_the_plain_file_migration_away() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    host.keys.save_to(&host.cred.device_keys).unwrap();
    let copies = host.agent.custody_begin(T, Reason::Pairing).unwrap();
    put_all(&host, &mut store, &copies, 7);
    crashing("complete_after_decision", || {
        host.agent.custody_complete(vec![])
    });
    // `.prev` can't be replaced: the start's roll-forward fails.
    std::fs::create_dir_all(host.cred.device_keys_prev.join("in-the-way")).unwrap();
    host.restart();
    let status = host.agent.status().unwrap();
    assert!(!status.unlocked, "the migration didn't run");
    assert_eq!(status.storage_kid.as_deref(), Some(OLD_KID));
    assert!(host.cred.device_keys.exists());
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Completing);
    std::fs::remove_dir_all(&host.cred.device_keys_prev).unwrap();
    host.restart();
    assert_eq!(
        host.files(),
        (Some(copies.storage_kid.clone()), None, Some(OLD_KID.into()))
    );
    assert!(!host.cred.device_keys.exists());
    assert!(host.state().rotation.is_none());
}

/// Re-review N2: a `.next` that doesn't read (an I/O error) is never taken
/// for an absent one. A completion every custodian holds is refused while
/// it doesn't read (the rotation kept, in a live agent) and never abandoned
/// at a start (the decision kept); once it reads, it finishes.
#[test]
fn an_unreadable_next_waits_and_never_undoes_a_completion() {
    let unreadable = |host: &Host| {
        std::fs::rename(&host.cred.device_keys_next, host.cred.dir.join("next.real")).unwrap();
        std::fs::create_dir(&host.cred.device_keys_next).unwrap();
    };
    let readable = |host: &Host| {
        std::fs::remove_dir(&host.cred.device_keys_next).unwrap();
        std::fs::rename(host.cred.dir.join("next.real"), &host.cred.device_keys_next).unwrap();
    };
    // In a live agent, before the decision.
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &copies, 7);
    unreadable(&host);
    assert_eq!(
        code(host.agent.custody_complete(vec![])),
        custody::FILES_UNREADABLE
    );
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Running);
    assert!(host.agent.custody_status().unwrap().rotation.unwrap().live);
    readable(&host);
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(completed.storage_kid, copies.storage_kid);
    // At a start, after the decision.
    let mut host = Host::new("host-a", 7);
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    let mut store = ReferenceStore::default();
    put_all(&host, &mut store, &copies, 7);
    crashing("complete_after_decision", || {
        host.agent.custody_complete(vec![])
    });
    unreadable(&host);
    host.restart();
    host.restart();
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Completing);
    assert_eq!(
        host.kid(&host.cred.device_keys_sealed).as_deref(),
        Some(OLD_KID)
    );
    readable(&host);
    host.restart();
    assert!(host.state().rotation.is_none());
    assert_eq!(
        host.files(),
        (Some(copies.storage_kid), None, Some(OLD_KID.into()))
    );
}

/// Re-review N1: the design's reset (cred/state.json and the key files
/// moved aside, the floor left behind) and a new pairing in a newer
/// generation: no loss is reported, the old floor raises nothing, and the
/// fresh pairing rotates from epoch 1.
#[test]
fn a_reset_that_leaves_the_floor_behind_reports_no_loss() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    host.rotate(&mut store, 7);
    let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    assert_eq!(second.epoch, 2);
    assert!(host.cred.custody_floor.exists());
    // The reset: everything but the floor moved aside.
    let aside = host.cred.dir.join("backup");
    std::fs::create_dir(&aside).unwrap();
    for path in [
        &host.cred.trust,
        &host.cred.device_keys_sealed,
        &host.cred.device_keys_next,
        &host.cred.device_keys_prev,
        &host.cred.unlock_auth_key,
    ] {
        if path.exists() {
            std::fs::rename(path, aside.join(path.file_name().unwrap())).unwrap();
        }
    }
    // The new pairing: new keys pinned, a new sealed file, a newer add_host.
    let keys = DeviceKeys::from_secrets([0x41; 32], [0x42; 32], [0x43; 32]);
    pin_device(
        &host.cred,
        ASTATION_ID,
        &host.astation,
        &keys,
        true,
        ACCOUNT,
        "host-a",
    );
    SealedDeviceKeys::seal(&keys, "host-a", "1b2c3d4e", &[0x44; 32])
        .unwrap()
        .save_to(&host.cred.device_keys_sealed)
        .unwrap();
    keys.unlock_auth_key()
        .save_to(&host.cred.unlock_auth_key)
        .unwrap();
    host.keys = keys;
    host.at(9);
    host.restart();
    host.unlock("1b2c3d4e", &[0x44; 32]);
    let status = host.agent.custody_status().unwrap();
    assert!(!status.log_lost);
    assert_eq!(status.highest, None);
    assert!(status.pending);
    let first = host.agent.custody_begin(T + 2, Reason::Pairing).unwrap();
    assert_eq!((first.host_trust_gen, first.epoch), (2, 1));
    assert!(host.state().lost_at.is_none());
    put_all(&host, &mut store, &first, 9);
    host.agent.custody_complete(vec![]).unwrap();
    let status = host.agent.custody_status().unwrap();
    assert!(!status.log_lost && !status.pending);
    assert_eq!(
        status.highest.unwrap(),
        custody::OrderWire {
            host_trust_gen: 2,
            epoch: 1
        }
    );
}

/// Re-review N3: the custody state lost while the latest rotation begun
/// was abandoned: the floor names the current file's rotation too, so
/// custody isn't reported pending while custodians hold the current key.
#[test]
fn a_lost_state_after_an_abandoned_rotation_isnt_pending() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, key1) = host.rotate(&mut store, 7);
    assert!(!host.agent.custody_status().unwrap().pending);
    host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
    host.restart();
    host.unlock(&first.storage_kid, &key1);
    assert!(!host.agent.custody_status().unwrap().pending);
    host.drop_custody_state();
    let status = host.agent.custody_status().unwrap();
    assert!(status.log_lost);
    assert!(!status.pending);
    assert_eq!(
        custody::floor_of(&host.cred)
            .unwrap()
            .current
            .unwrap()
            .storage_kid,
        first.storage_kid
    );
}

/// Plan row 9's review (R48): the agent itself knows whether a rotation
/// followed its latest unlock. `custody_status.unlock_owed` is set by every
/// unlock (`load_unlocked` here, as a verification's or an unlock's key
/// arrives) and by a start that unlocked it (a plain file's keys), stays
/// set across any number of reads, and is cleared by a completion and by a
/// lock; a rotation begun and abandoned leaves it set.
#[test]
fn an_unlock_owes_a_rotation_until_one_completes() {
    let mut host = Host::new("host-a", 7);
    assert!(host.agent.custody_status().unwrap().unlock_owed, "unlocked");
    assert!(
        host.agent.custody_status().unwrap().unlock_owed,
        "a read keeps it"
    );
    let mut store = ReferenceStore::default();
    let (copies, key) = host.rotate(&mut store, 7);
    assert!(
        !host.agent.custody_status().unwrap().unlock_owed,
        "completed"
    );
    // A lock clears it; the next unlock sets it again.
    host.agent.lock_keys().unwrap();
    assert!(!host.agent.custody_status().unwrap().unlock_owed, "locked");
    host.unlock(&copies.storage_kid, &key);
    assert!(host.agent.custody_status().unwrap().unlock_owed);
    // Begun and abandoned (a next epoch): still owed.
    host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    assert!(host.agent.custody_status().unwrap().unlock_owed);
    // A new agent process, locked: none owed; unlocked: owed.
    host.restart();
    assert!(!host.agent.custody_status().unwrap().unlock_owed);
    host.unlock(&copies.storage_kid, &key);
    assert!(host.agent.custody_status().unwrap().unlock_owed);
}

/// Plan row 9's R53 ruling: `custody_begin` with `supersede` abandons this
/// generation's running rotation (one that can't complete) and begins the
/// next epoch past it; the abandoned rotation's `.next` is kept as `.prev`
/// (a custodian's newest copy may name its kid), its late answers refused.
/// Without `supersede` it is refused `rotation_running`, as before.
#[test]
fn a_superseding_begin_abandons_the_running_rotation() {
    use crate::memory::cred_agent::CredAgentApi as _;
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let first = host.agent.custody_begin(T, Reason::Pairing).unwrap();
    // The Mac done; the phone never.
    let (_, read) = host.put(&mut store, &first, &first.copies[0], 7);
    assert_eq!(read.unwrap().action, "done");
    assert_eq!(
        code(host.agent.custody_begin(T + 1, Reason::KeepAlive)),
        custody::ROTATION_RUNNING
    );
    let second = host
        .agent
        .custody_supersede(T + 1, Reason::KeepAlive)
        .unwrap();
    assert_eq!(second.epoch, first.epoch + 1);
    assert_ne!(second.storage_kid, first.storage_kid);
    let (current, next, prev) = host.files();
    assert_eq!(current.as_deref(), Some(OLD_KID));
    assert_eq!(next, Some(second.storage_kid.clone()));
    assert_eq!(
        prev,
        Some(first.storage_kid.clone()),
        "kept: the Mac holds it"
    );
    // The abandoned rotation's late answer moves nothing.
    let (_, read) = host.put(&mut store, &first, &first.copies[1], 7);
    assert_eq!(code(read), custody::NOT_THIS_ROTATION);
    for copy in &second.copies {
        let (_, read) = host.put(&mut store, &second, copy, 7);
        assert_eq!(read.unwrap().action, "done");
    }
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(completed.epoch, second.epoch);
}

/// Every key a custodian at `head` holds (its slot's copy at the Station)
/// is carried by one of the host's sealed files.
fn assert_held_keys_have_files(host: &Host, store: &ReferenceStore, head: u64) {
    let (current, next, prev) = host.files();
    let files = [current.clone(), next.clone(), prev.clone()];
    for device in custodian_ids(host.list(head)) {
        let slot = Slot {
            host_id: host.host_id.clone(),
            device_id: device.clone(),
        };
        let Some(bytes) = store.get(&slot) else {
            continue;
        };
        let copy = CustodyObject::parse(bytes).unwrap();
        let kid = copy.body().rotation.storage_kid.clone();
        assert!(
            files.iter().any(|f| f.as_deref() == Some(kid.as_str())),
            "no file carries {device}'s key {kid} (epoch {}): current {current:?}, next {next:?}, prev {prev:?}",
            copy.body().rotation.epoch
        );
    }
}

fn custodian_ids(list: &Membership) -> Vec<String> {
    atem_client::custody::custodians(list)
        .into_iter()
        .map(|c| c.device_id)
        .collect()
}

/// Row 9's re-review, N1: two supersessions in a row never delete the only
/// file whose key the custodians hold. Rotation 2's copies reach every
/// slot (read done, or their answers lost) and it never completes; the
/// first supersession keeps its `.next` as `.prev`; rotation 3's copies are
/// never stored, so a second supersession, which would drop that `.prev`,
/// is refused `prev_held` while a custodian it was sealed for, still at the
/// head, isn't done in the running rotation. Once every one is, it goes.
#[test]
fn two_supersessions_never_drop_the_only_file_custodians_hold() {
    for answers_lost in [false, true] {
        let host = Host::new("host-a", 7);
        let mut store = ReferenceStore::default();
        host.rotate(&mut store, 7);
        let second = host.agent.custody_begin(T + 1, Reason::KeepAlive).unwrap();
        for copy in &second.copies {
            if answers_lost {
                store.put(&host.sign(copy), &host.host_id, host.list(7));
            } else {
                let (_, read) = host.put(&mut store, &second, copy, 7);
                assert_eq!(read.unwrap().action, "done");
            }
        }
        assert_held_keys_have_files(&host, &store, 7);
        let third = host
            .agent
            .custody_supersede(T + 2, Reason::KeepAlive)
            .unwrap();
        assert_held_keys_have_files(&host, &store, 7);
        assert_eq!(
            code(host.agent.custody_supersede(T + 3, Reason::KeepAlive)),
            custody::PREV_HELD,
            "answers lost: {answers_lost}"
        );
        assert_held_keys_have_files(&host, &store, 7);
        assert_eq!(
            host.files().1,
            Some(third.storage_kid.clone()),
            "the running rotation kept"
        );
        // Every custodian done in the third: a supersession may go.
        for copy in &third.copies {
            let (_, read) = host.put(&mut store, &third, copy, 7);
            assert_eq!(read.unwrap().action, "done");
        }
        let fourth = host
            .agent
            .custody_supersede(T + 4, Reason::KeepAlive)
            .unwrap();
        assert_eq!(fourth.epoch, third.epoch + 1);
        assert_held_keys_have_files(&host, &store, 7);
    }
}

/// Row 9's re-review, N3: a rotation whose completion is decided (phase
/// `completing`, a step of it failed) is never superseded: refused
/// `rotation_running`, its live rotation kept, so `custody_complete` again
/// finishes it.
#[test]
fn a_decided_completion_is_never_superseded() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Pairing).unwrap();
    for copy in &copies.copies {
        let (_, read) = host.put(&mut store, &copies, copy, 7);
        assert_eq!(read.unwrap().action, "done");
    }
    {
        let _crash = custody::crash_at("complete_after_decision");
        assert!(host.agent.custody_complete(vec![]).is_err());
    }
    assert_eq!(host.state().rotation.unwrap().phase, Phase::Completing);
    assert_eq!(
        code(host.agent.custody_supersede(T + 1, Reason::KeepAlive)),
        custody::ROTATION_RUNNING
    );
    let completed = host.agent.custody_complete(vec![]).unwrap();
    assert_eq!(completed.epoch, copies.epoch);
}
