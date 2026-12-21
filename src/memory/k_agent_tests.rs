//! The cred agent holding `K` (K rotation v2, e2e-encryption.md "K rotation
//! v2 (#234)"): a manager's v2 states and grants judged at the committed
//! device list the agent reads itself, `K` kept sealed and used only through
//! `Crypt` under what counts (`KeyStatus`), the key book in cred/state.json,
//! the keys the newest `k_backup` retired dropped.
use base64::{Engine, engine::general_purpose::STANDARD};

use atem_client::account_key::{
    AccountStateV2, KGrantWire, KeyCode, KeyMode, KeyNeed, SignedStatement,
};
use atem_client::session::keys::ItemOutcome;

use crate::memory::account_keys::{CryptOp, MISSING_KEY, NO_KEY_YET, WAITING_FOR_STATE};
use crate::memory::cred_agent::{
    CredAgentApi, KEYS_UNREADABLE, KeyPutDone, error_of, holds_k, test_agent,
};
use crate::memory::cred_keys::Coded;
use crate::memory::crypto::{EncryptionMode, fail_writes_to};
use crate::memory::fake_astation::{
    ACCOUNT, ASTATION_ID, CUSTODIAN, DEVICE_ID, UnlockedDevice, commit_list, make_current,
    make_listed, manager_log, sealed_device, signed_grant, signed_state, unlock_with,
};
use crate::memory::trust::TrustStore;
use crate::session_protocol::membership::r9log::auth;

use crate::memory::project_names::ProjectNames;

const A: &str = "0123abcd";
const B: &str = "89abcdef";

#[test]
fn credential_projects_are_account_scoped_encrypted_and_require_current_unlocked_pins() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    crate::memory::project_names::remember(
        &device.paths.project_names,
        ACCOUNT,
        [("hash-a".into(), "github.com/org/known".into())],
    )
    .unwrap();
    crate::memory::project_names::remember(
        &device.paths.project_names,
        "other-account",
        [("hash-b".into(), "github.com/private/other".into())],
    )
    .unwrap();
    let report = device
        .agent
        .credential_projects(ASTATION_ID, Some("github.com/Org/Current".into()))
        .unwrap();
    let statement = STANDARD.decode(&report.signed.statement).unwrap();
    let fields = crate::memory::encoding::dec(&statement).unwrap();
    let info = crate::memory::encoding::enc(&[
        b"atem-credential-projects-info-v1",
        &fields[1],
        &fields[2],
        &fields[3],
        &fields[4],
    ]);
    let plain = crate::memory::grant::hpke_open(
        &device.server.astation.enc_secret_bytes(),
        &STANDARD.decode(&report.encapped_key).unwrap(),
        &STANDARD.decode(&report.ciphertext).unwrap(),
        &info,
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Vec<String>>(&plain).unwrap(),
        ["github.com/org/current", "github.com/org/known"]
    );
    let labels = report.labels.unwrap();
    let label_fields =
        crate::memory::encoding::dec(&STANDARD.decode(&labels.signed.statement).unwrap()).unwrap();
    let label_info = crate::memory::encoding::enc(&[
        b"atem-credential-project-labels-info-v1",
        &label_fields[1],
        &label_fields[2],
        &label_fields[3],
        &label_fields[4],
    ]);
    let label_plain = crate::memory::grant::hpke_open(
        &device.server.astation.enc_secret_bytes(),
        &STANDARD.decode(&labels.encapped_key).unwrap(),
        &STANDARD.decode(&labels.ciphertext).unwrap(),
        &label_info,
    )
    .unwrap();
    let entries: Vec<crate::memory::credential_projects::ProjectLabel> =
        serde_json::from_slice(&label_plain).unwrap();
    assert_eq!(entries[0].label, "github.com/Org/Current");
    assert_eq!(entries.len(), 2);
    assert_eq!(
        ProjectNames::load_from(&device.paths.project_names)
            .unwrap()
            .project_labels(ACCOUNT),
        ["github.com/Org/Current", "github.com/org/known"]
    );
    assert!(
        device
            .agent
            .credential_projects("unverified", None)
            .is_err()
    );
    let mut trust = TrustStore::load_from(&device.paths.trust).unwrap();
    trust.record_revoked(ASTATION_ID, 1);
    trust.save_to(&device.paths.trust).unwrap();
    assert!(device.agent.credential_projects(ASTATION_ID, None).is_err());
    device.agent.lock_keys().unwrap();
    assert!(device.agent.credential_projects(ASTATION_ID, None).is_err());
}

/// Locks the agent and unlocks it again through the fake Astation: what the
/// agent then holds came from the sealed file.
fn relock(device: &UnlockedDevice) {
    device.agent.lock_keys().unwrap();
    unlock_with(device.agent.as_ref(), &device.server, &device.paths).unwrap();
}

fn seal(device: &UnlockedDevice, plain: &[u8]) -> String {
    device
        .agent
        .crypt(ASTATION_ID, vec![CryptOp::seal("mem", "content", plain)])
        .unwrap()
        .remove(0)
        .into_text()
        .unwrap()
}

fn open(device: &UnlockedDevice, value: &str) -> anyhow::Result<Vec<u8>> {
    let out = device
        .agent
        .crypt(ASTATION_ID, vec![CryptOp::open("mem", "content", value)])?
        .remove(0);
    Ok(out.into_plain()?.to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One item's outcome and code, as `key_put_result` carries it.
type Judged = (ItemOutcome, Option<KeyCode>);

fn judged(done: &KeyPutDone) -> (Option<Judged>, Vec<Judged>) {
    (
        done.state.as_ref().map(|r| (r.outcome, r.code)),
        done.grants.iter().map(|r| (r.outcome, r.code)).collect(),
    )
}

fn put_state(device: &UnlockedDevice, state: &SignedStatement) -> Judged {
    judged(&device.agent.key_put(Some(state), &[]).unwrap())
        .0
        .unwrap()
}

fn put_grant(device: &UnlockedDevice, grant: &KGrantWire) -> Judged {
    judged(
        &device
            .agent
            .key_put(None, std::slice::from_ref(grant))
            .unwrap(),
    )
    .1[0]
}

const APPLIED: Judged = (ItemOutcome::Applied, None);
const DUPLICATE: Judged = (ItemOutcome::Duplicate, None);

fn pending(code: KeyCode) -> Judged {
    (ItemOutcome::Pending, Some(code))
}

fn refused(code: KeyCode) -> Judged {
    (ItemOutcome::Refused, Some(code))
}

/// A state `signer` signs as written (no builder's checks): the Mac's key
/// in the manager's list signs it, so a signer other than the Mac is a
/// forgery the judgement tells by its step.
fn forged_state(
    device: &UnlockedDevice,
    signer: &str,
    mode: KeyMode,
    kid: &str,
) -> SignedStatement {
    let log = manager_log(&device.paths, &device.server.astation);
    let state = AccountStateV2 {
        account: ACCOUNT.into(),
        signer: signer.into(),
        mode,
        kid: kid.into(),
    };
    SignedStatement {
        statement: state.encode(),
        signature: atem_client::provider::sign(&log.keys, &auth(CUSTODIAN), &state.signing_input())
            .unwrap(),
    }
}

#[test]
fn a_granted_k_is_kept_sealed_and_never_handed_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.state(EncryptionMode::On, Some(A));
    let done = device
        .agent
        .key_put(None, &[device.grant(A, [42; 32])])
        .unwrap();
    // The reply carries outcomes and what counts, never K.
    assert_eq!(judged(&done).1, [APPLIED]);
    assert_eq!(done.report.status.held, [A]);
    assert_eq!(done.report.status.need, None);
    assert_eq!(done.report.device_id, DEVICE_ID);
    assert_eq!(done.report.device_pub, device.keys.device_pub());
    let sealed = seal(&device, b"fact");
    assert!(sealed.starts_with(&format!("e1.{A}.")), "{sealed}");
    assert_eq!(open(&device, &sealed).unwrap(), b"fact");
    // On disk K is only inside the sealed payload.
    let raw = String::from_utf8(std::fs::read(&device.paths.device_keys_sealed).unwrap()).unwrap();
    assert!(!raw.contains(&STANDARD.encode([42u8; 32])));
    assert!(!raw.contains(&hex(&[42u8; 32])));
    let state = std::fs::read_to_string(&device.paths.trust).unwrap();
    assert!(!state.contains(&STANDARD.encode([42u8; 32])));
    // Locked, K is gone from memory; the sealed file still carries it.
    device.agent.lock_keys().unwrap();
    assert!(
        error_of(
            device
                .agent
                .crypt(ASTATION_ID, vec![CryptOp::keyed_hash(b"x")])
        )
        .contains("atem cred unlock")
    );
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [A]);
    // Unlocked again, it comes from the file.
    unlock_with(device.agent.as_ref(), &device.server, &device.paths).unwrap();
    assert_eq!(open(&device, &sealed).unwrap(), b"fact");
}

/// Every outcome of the judgement, through the agent (e2e-encryption.md
/// "The host's judgement of one item").
#[test]
fn every_outcome_through_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    let (paths, astation) = (device.paths.clone(), device.server.astation.clone());
    // A state of the current kid: applied, then a repeat duplicate; `on`
    // over `enabling`; `enabling` again a duplicate.
    let enabling = signed_state(&paths, &astation, KeyMode::Enabling, A);
    assert_eq!(put_state(&device, &enabling), APPLIED);
    assert_eq!(put_state(&device, &enabling), DUPLICATE);
    let on = signed_state(&paths, &astation, KeyMode::On, A);
    assert_eq!(put_state(&device, &on), APPLIED);
    assert_eq!(put_state(&device, &enabling), DUPLICATE);
    // A grant: applied, a repeat duplicate, other bytes under the kid a
    // conflict (the key held stays).
    assert_eq!(put_grant(&device, &device.grant(A, [1; 32])), APPLIED);
    assert_eq!(put_grant(&device, &device.grant(A, [1; 32])), DUPLICATE);
    assert_eq!(
        put_grant(&device, &device.grant(A, [2; 32])),
        refused(KeyCode::KeyConflict)
    );
    let sealed = seal(&device, b"fact");
    assert_eq!(open(&device, &sealed).unwrap(), b"fact");
    // A signer the list doesn't name (yet): pending.
    assert_eq!(
        put_state(&device, &forged_state(&device, "dev-later", KeyMode::On, A)),
        pending(KeyCode::SignerUnknown)
    );
    // The host's own id is no manager: refused.
    assert_eq!(
        put_state(&device, &forged_state(&device, DEVICE_ID, KeyMode::On, A)),
        refused(KeyCode::SignerNotManager)
    );
    // A forged signature.
    let mut forged = on.clone();
    forged.signature[5] ^= 1;
    assert_eq!(put_state(&device, &forged), refused(KeyCode::BadSignature));
    // A listed kid that isn't current: refused for good.
    make_current(&paths, &astation, B);
    assert_eq!(
        put_state(&device, &forged_state(&device, CUSTODIAN, KeyMode::On, A)),
        refused(KeyCode::NotCurrentKid)
    );
    // A kid the newest k_backup doesn't list: pending.
    let c = "fedcba98";
    let log = manager_log(&paths, &astation);
    let state_c = AccountStateV2 {
        account: ACCOUNT.into(),
        signer: CUSTODIAN.into(),
        mode: KeyMode::On,
        kid: c.into(),
    };
    let unlisted = SignedStatement {
        statement: state_c.encode(),
        signature: atem_client::provider::sign(
            &log.keys,
            &auth(CUSTODIAN),
            &state_c.signing_input(),
        )
        .unwrap(),
    };
    assert_eq!(
        put_state(&device, &unlisted),
        pending(KeyCode::KidNotListed)
    );
    // A grant for another host: a mismatch.
    let other = crate::memory::device_keys::DeviceKeys::generate();
    let grant = signed_grant(&paths, &astation, other.device_pub(), B, [3; 32]);
    assert_eq!(put_grant(&device, &grant), refused(KeyCode::Mismatch));
    // Malformed wires: refused, never an error of the whole put.
    let done = device
        .agent
        .key_put_json(
            Some(serde_json::json!({"statement": "x"})),
            vec![serde_json::json!({"grant": 1})],
        )
        .unwrap();
    assert_eq!(
        judged(&done),
        (
            Some(refused(KeyCode::Malformed)),
            vec![refused(KeyCode::Malformed)]
        )
    );
    // Two items kept pending, counted in the status.
    assert_eq!(done.report.status.pending, 2);
}

/// Atem's reading R-5: a grant put while the agent is locked waits
/// (`locked`) and is judged again, opened and installed at the unlock; a
/// state is applied while locked (it needs no key).
#[test]
fn a_grant_put_while_locked_installs_at_the_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    device.agent.lock_keys().unwrap();
    let state = signed_state(&device.paths, &device.server.astation, KeyMode::On, A);
    assert_eq!(put_state(&device, &state), APPLIED);
    let done = device
        .agent
        .key_put(None, &[device.grant(A, [42; 32])])
        .unwrap();
    assert_eq!(judged(&done).1, [pending(KeyCode::Locked)]);
    let status = done.report.status;
    assert!(status.locked && status.held.is_empty() && status.need.is_none());
    assert_eq!(status.pending, 1);
    unlock_with(device.agent.as_ref(), &device.server, &device.paths).unwrap();
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.held, [A]);
    assert_eq!(report.status.pending, 0);
    assert!(holds_k(device.agent.as_ref(), ASTATION_ID));
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [A]);
}

/// A pending item is judged again when the committed head moves (any
/// request finds it moved): a grant and a state of a kid the newest
/// `k_backup` didn't list yet apply once it does.
#[test]
fn pending_items_apply_when_the_list_moves() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    let (paths, astation) = (device.paths.clone(), device.server.astation.clone());
    // Signed against a manager's list ahead of the host's: the host's
    // committed list doesn't list A yet.
    let committed = manager_log(&paths, &astation);
    let state = signed_state(&paths, &astation, KeyMode::On, A);
    let grant = device.grant(A, [42; 32]);
    let ahead = manager_log(&paths, &astation);
    commit_list(&paths, &committed.log, DEVICE_ID);
    let done = device
        .agent
        .key_put(Some(&state), std::slice::from_ref(&grant))
        .unwrap();
    assert_eq!(
        judged(&done),
        (
            Some(pending(KeyCode::KidNotListed)),
            vec![pending(KeyCode::KidNotListed)]
        )
    );
    assert_eq!(done.report.status.current_kid, None, "no key yet");
    assert_eq!(done.report.status.pending, 2);
    assert!(
        error_of(
            device
                .agent
                .crypt(ASTATION_ID, vec![CryptOp::seal("m", "c", b"x")])
        )
        .contains(NO_KEY_YET)
    );
    // The host's list catches up: both apply at the next request.
    commit_list(&paths, &ahead.log, DEVICE_ID);
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.current_kid.as_deref(), Some(A));
    assert_eq!(report.status.held, [A]);
    assert_eq!(report.status.state, Some(KeyMode::On));
    assert_eq!(report.status.pending, 0);
    assert!(holds_k(device.agent.as_ref(), ASTATION_ID));
    // A repeat now is a duplicate (the K went into the sealed file first).
    assert_eq!(put_grant(&device, &grant), DUPLICATE);
    let _ = &mut device;
}

/// Sealing queues until the account has a key, this host holds it, and a
/// state counts; each gap has its refusal and its need.
#[test]
fn crypt_needs_an_unlocked_agent_a_current_key_and_a_counting_state() {
    let dir = tempfile::tempdir().unwrap();
    let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
    let agent = test_agent(&paths);
    let hash = || vec![CryptOp::keyed_hash(b"x")];
    assert!(error_of(agent.crypt(ASTATION_ID, hash())).contains("atem cred unlock"));
    unlock_with(&agent, &server, &paths).unwrap();
    assert!(error_of(agent.crypt(ASTATION_ID, hash())).contains(NO_KEY_YET));
    assert_eq!(agent.key_status().unwrap().status.need, None, "no key yet");
    make_current(&paths, &server.astation, A);
    assert!(error_of(agent.crypt(ASTATION_ID, hash())).contains(MISSING_KEY));
    assert_eq!(
        agent.key_status().unwrap().status.need,
        Some(KeyNeed::Grant)
    );
    let grant = signed_grant(&paths, &server.astation, keys.device_pub(), A, [1; 32]);
    agent.key_put(None, &[grant]).unwrap();
    assert!(error_of(agent.crypt(ASTATION_ID, hash())).contains(WAITING_FOR_STATE));
    assert_eq!(
        agent.key_status().unwrap().status.need,
        Some(KeyNeed::State)
    );
    let state = signed_state(&paths, &server.astation, KeyMode::Enabling, A);
    agent.key_put(Some(&state), &[]).unwrap();
    assert!(agent.crypt(ASTATION_ID, hash()).is_ok());
    assert!(error_of(agent.crypt("astation-2", hash())).contains("isn't verified"));
}

/// The `K` is written to the sealed file before anything says it is held:
/// a failed write installs nothing and fails the put (its state too), and
/// the resend applies.
#[test]
fn a_failed_seal_write_installs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let state = signed_state(&device.paths, &device.server.astation, KeyMode::Enabling, B);
    let grant = device.grant(B, [2; 32]);
    let before = std::fs::read(&device.paths.device_keys_sealed).unwrap();
    {
        let _failing = fail_writes_to(&device.paths.device_keys_sealed);
        assert!(
            device
                .agent
                .key_put(Some(&state), std::slice::from_ref(&grant))
                .is_err()
        );
    }
    assert_eq!(
        std::fs::read(&device.paths.device_keys_sealed).unwrap(),
        before
    );
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.held, [A], "B isn't held");
    assert_eq!(
        report.status.state, None,
        "the put's state wasn't kept either"
    );
    let done = device
        .agent
        .key_put(Some(&state), std::slice::from_ref(&grant))
        .unwrap();
    assert_eq!(judged(&done), (Some(APPLIED), vec![APPLIED]));
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B, A]);
}

/// A crash between the install and the book's write: the `K` is in the
/// sealed file first, so the grant sent again is a duplicate; the state not
/// written applies then.
#[test]
fn a_crash_between_the_install_and_the_book_leaves_k_held() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    let state = signed_state(&device.paths, &device.server.astation, KeyMode::On, A);
    let grant = device.grant(A, [7; 32]);
    {
        let _failing = fail_writes_to(&device.paths.trust);
        assert!(
            device
                .agent
                .key_put(Some(&state), std::slice::from_ref(&grant))
                .is_err()
        );
    }
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [A], "K came first");
    relock(&device);
    let done = device
        .agent
        .key_put(Some(&state), std::slice::from_ref(&grant))
        .unwrap();
    assert_eq!(judged(&done), (Some(APPLIED), vec![DUPLICATE]));
    assert!(holds_k(device.agent.as_ref(), ASTATION_ID));
}

/// The newest `k_backup` retires a kid it no longer lists: its key goes
/// from memory and from the sealed file at the next request.
#[test]
fn an_older_kid_is_wiped_when_the_k_backup_drops_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    // Migrating to B: A still listed, held and not retired.
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B, A]);
    let mut log = manager_log(&device.paths, &device.server.astation);
    log.k_backup(&[B]);
    commit_list(&device.paths, &log.log, DEVICE_ID);
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.listed, [B]);
    assert_eq!(report.status.held, [B]);
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B],
        "A is gone from the file"
    );
    assert!(format!("{:#}", open(&device, &old).err().unwrap()).contains("unavailable key id"));
    relock(&device);
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B]);
    assert!(holds_k(device.agent.as_ref(), ASTATION_ID));
}

/// Atem's reading R-9: a field under an older listed kid opens until the
/// current kid's state is `on`, and never after.
#[test]
fn opens_under_an_older_kid_are_refused_after_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    assert_eq!(
        open(&device, &old).unwrap(),
        b"old",
        "the migration still reads A"
    );
    assert!(seal(&device, b"new").starts_with(&format!("e1.{B}.")));
    device.state(EncryptionMode::On, Some(B));
    assert!(format!("{:#}", open(&device, &old).err().unwrap()).contains("unavailable key id"));
}

// ───── retired kids stay retired (PR A's re-review A-M1) ─────

/// The kids the floor outside the book keeps for `ACCOUNT`.
fn floor(device: &UnlockedDevice) -> Vec<String> {
    crate::memory::retired_kids::load(&device.paths.retired_kids)
        .unwrap()
        .get(ACCOUNT)
        .map(|kids| kids.iter().cloned().collect())
        .unwrap_or_default()
}

/// A keyed hash under `kid` (as a project scope asks it).
fn hash_under(device: &UnlockedDevice, kid: &str) -> anyhow::Result<String> {
    device
        .agent
        .crypt(
            ASTATION_ID,
            vec![CryptOp::keyed_hash_under(b"github.com/a/b", kid)],
        )?
        .remove(0)
        .into_text()
}

/// An `on` that retires A, applied while the agent is unlocked: A's `K` is
/// wiped from the sealed file at once and A is kept in the floor outside the
/// book. A key book rolled back to before the `on` (cred/state.json restored
/// from an older copy: B only `enabling`, nothing retired) never opens A
/// again: there is no `K` to open with, and the floor still retires it; a
/// project scope's hash under A is refused (`no retained key`: its cached
/// hashes go).
#[test]
fn a_book_rolled_back_to_before_an_on_never_reopens_the_retired_kid() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let before_on = std::fs::read(&device.paths.trust).unwrap();
    hash_under(&device, A).unwrap();
    device.state(EncryptionMode::On, Some(B));
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B], "A's K wiped");
    assert_eq!(floor(&device), [A]);
    std::fs::write(&device.paths.trust, &before_on).unwrap();
    let report = device.agent.key_status().unwrap();
    assert_eq!(
        report.status.state,
        Some(KeyMode::Enabling),
        "the book rolled back"
    );
    assert_eq!(report.status.retired, [A], "the floor still retires A");
    assert_eq!(report.status.held, [B]);
    assert!(!report.status.may_open(A));
    assert!(format!("{:#}", open(&device, &old).unwrap_err()).contains("unavailable key id"));
    assert!(
        format!("{:#}", hash_under(&device, A).unwrap_err())
            .contains(crate::memory::account_keys::NOT_RETAINED)
    );
    // Restarting changes nothing.
    relock(&device);
    assert!(open(&device, &old).is_err());
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B]);
}

/// The same `on` applied while the agent is locked: nothing can be wiped
/// then, but A goes into the floor before the book is saved. A book rolled
/// back to before it, then the unlock: the agent wipes A's `K` at its first
/// request and never opens A.
#[test]
fn a_book_rolled_back_while_locked_never_reopens_the_retired_kid() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let before_on = std::fs::read(&device.paths.trust).unwrap();
    device.agent.lock_keys().unwrap();
    device.state(EncryptionMode::On, Some(B));
    assert_eq!(floor(&device), [A], "kept before the book");
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B, A],
        "locked: not wiped yet"
    );
    std::fs::write(&device.paths.trust, &before_on).unwrap();
    unlock_with(device.agent.as_ref(), &device.server, &device.paths).unwrap();
    assert!(format!("{:#}", open(&device, &old).unwrap_err()).contains("unavailable key id"));
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B],
        "wiped at the unlock"
    );
    assert_eq!(device.agent.key_status().unwrap().status.retired, [A]);
    assert!(
        format!("{:#}", hash_under(&device, A).unwrap_err())
            .contains(crate::memory::account_keys::NOT_RETAINED)
    );
}

/// A book lost or replaced fresh (no state counts) opens only the current
/// kid: every other listed kid is treated as retired until a manager's state
/// counts again; an `enabling` one lets the migration read the older kid
/// again (nothing retired it for good).
#[test]
fn a_fresh_book_opens_only_the_current_kid_until_a_state_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let new = seal(&device, b"new");
    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&device.paths.trust).unwrap()).unwrap();
    store.as_object_mut().unwrap().remove("keys");
    std::fs::write(&device.paths.trust, serde_json::to_vec(&store).unwrap()).unwrap();
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.state, None);
    assert_eq!(report.status.retired, [A]);
    assert_eq!(report.status.need, Some(KeyNeed::State));
    assert!(open(&device, &old).is_err());
    assert_eq!(open(&device, &new).unwrap(), b"new");
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B, A],
        "nothing wiped"
    );
    assert!(
        hash_under(&device, A).is_err(),
        "no hash under a kid treated as retired (M4)"
    );
    assert!(floor(&device).is_empty());
    device.state(EncryptionMode::Enabling, Some(B));
    assert_eq!(
        open(&device, &old).unwrap(),
        b"old",
        "the migration reads A again"
    );
}

/// A floor that doesn't read is never taken for empty: rebuilt at the next
/// request failing closed (every listed kid but the current one retired, for
/// good), even during a migration that still needs them.
#[test]
fn a_damaged_floor_is_rebuilt_failing_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    std::fs::write(&device.paths.retired_kids, b"{ damaged").unwrap();
    assert!(open(&device, &old).is_err());
    assert_eq!(floor(&device), [A], "rebuilt, readable");
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B], "A's K wiped");
    assert_eq!(device.agent.key_status().unwrap().status.retired, [A]);
}

/// A floor that can't be read (an I/O error, here a directory in its place)
/// is never rebuilt and wipes nothing (review 1 of PR B, M1): the older kid
/// is refused while it lasts, and opens again once it reads.
#[test]
fn an_unread_floor_fails_closed_without_rebuilding_or_wiping() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    let old = seal(&device, b"old");
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    std::fs::create_dir(&device.paths.retired_kids).unwrap();
    assert!(
        open(&device, &old).is_err(),
        "refused while it doesn't read"
    );
    assert_eq!(device.agent.key_status().unwrap().status.retired, [A]);
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B, A],
        "nothing wiped"
    );
    assert!(device.paths.retired_kids.is_dir(), "never rebuilt");
    std::fs::remove_dir(&device.paths.retired_kids).unwrap();
    assert_eq!(open(&device, &old).unwrap(), b"old");
}

/// A damaged key book stops `K` (every key request and `Crypt`), nothing
/// else: the device keys and the agent's other requests still work.
#[test]
fn a_damaged_key_book_stops_k_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&device.paths.trust).unwrap()).unwrap();
    store["keys"]["applied"] = serde_json::json!("damaged");
    std::fs::write(&device.paths.trust, serde_json::to_vec(&store).unwrap()).unwrap();
    let code = |error: anyhow::Error| error.downcast_ref::<Coded>().map(|c| c.code.clone());
    assert_eq!(
        code(device.agent.key_status().unwrap_err()).as_deref(),
        Some(KEYS_UNREADABLE)
    );
    assert!(
        error_of(
            device
                .agent
                .crypt(ASTATION_ID, vec![CryptOp::seal("m", "c", b"x")])
        )
        .contains("key book")
    );
    assert_eq!(
        device.agent.public_keys().unwrap(),
        (device.keys.device_pub(), device.keys.device_sign_pub())
    );
    assert!(device.agent.status().unwrap().unlocked);
}

#[test]
fn an_unlock_of_a_lone_previous_file_keeps_k() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [42; 32]);
    device.agent.lock_keys().unwrap();
    std::fs::rename(
        &device.paths.device_keys_sealed,
        &device.paths.device_keys_prev,
    )
    .unwrap();
    unlock_with(device.agent.as_ref(), &device.server, &device.paths).unwrap();
    assert!(!device.paths.device_keys_prev.exists(), "promoted");
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [A]);
    assert!(holds_k(device.agent.as_ref(), ASTATION_ID));
}

/// A reconcile that can't write the sealed file is logged once while the
/// same error repeats, never fails `Crypt`, and is tried again until it
/// succeeds.
#[test]
fn a_failed_reconcile_is_logged_once_until_it_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let logged = |device: &UnlockedDevice| device.agent.lock().unwrap().prune_failures_logged;
    let mut log = manager_log(&device.paths, &device.server.astation);
    log.k_backup(&[B]);
    commit_list(&device.paths, &log.log, DEVICE_ID);
    {
        let _failing = fail_writes_to(&device.paths.device_keys_sealed);
        for _ in 0..3 {
            let sealed = seal(&device, b"fact");
            assert_eq!(open(&device, &sealed).unwrap(), b"fact");
        }
        assert_eq!(logged(&device), 1);
    }
    assert_eq!(
        device.sealed_accounts().kids(ACCOUNT),
        [B, A],
        "not written yet"
    );
    seal(&device, b"fact");
    assert_eq!(device.sealed_accounts().kids(ACCOUNT), [B]);
    assert_eq!(logged(&device), 1);
}

/// §R9.6 end to end on the real cred agent (review N5): an unlocked agent
/// holding `K` under a current kid (B) and a previous one (A); the runtime's
/// `ProjectScopes` asks it through `Crypt` and a scope entry under each kid
/// matches. The hash under the current kid equals memory sync's own keyed
/// project hash (`CryptOp::keyed_hash`, as `wire_projects` makes it), and
/// the one under A is HMAC-SHA256(K_A, project key).
#[test]
fn project_scopes_hash_under_each_retained_kid_on_the_real_agent() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    use crate::session_protocol::r9::ProjectScope;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let key = "github.com/agora-build/atem";
    let agent: std::sync::Arc<dyn CredAgentApi> = device.agent.clone();
    let mut scopes = ProjectScopes::new(std::sync::Arc::new(CredAgentHasher {
        agent: agent.clone(),
        astation_id: ASTATION_ID.into(),
    }));
    scopes.session("ses-aaaaaaaaaaaa", Some(key.into()));
    let kids: BTreeSet<String> = [A.to_string(), B.to_string()].into();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !scopes.idle(&kids) {
        assert!(Instant::now() < deadline, "never hashed");
        scopes.pass(&kids, Instant::now());
        std::thread::sleep(Duration::from_millis(5));
    }
    // Under B (current): memory sync's own hash.
    let memory_hash = agent
        .crypt(ASTATION_ID, vec![CryptOp::keyed_hash(key.as_bytes())])
        .unwrap()
        .remove(0)
        .into_text()
        .unwrap();
    assert!(
        memory_hash.starts_with(&format!("h1.{B}.")),
        "{memory_hash}"
    );
    assert_eq!(scopes.matches("ses-aaaaaaaaaaaa", &memory_hash), Some(true));
    // Under A (previous): HMAC-SHA256(K_A, key).
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&[1; 32]).unwrap();
    mac.update(key.as_bytes());
    let digest: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let under_a = format!("h1.{A}.{digest}");
    assert_eq!(scopes.matches("ses-aaaaaaaaaaaa", &under_a), Some(true));
    // Another project's hash under either kid doesn't match.
    let other = format!("h1.{A}.{}", "0".repeat(64));
    assert_eq!(scopes.matches("ses-aaaaaaaaaaaa", &other), Some(false));
}

/// §R9.6 on the real cred agent (Astation's case, PR #80 comment
/// 6296544817): three kids, the current one (B), a retained previous one
/// (A) and one the agent doesn't hold (C). A's and B's hashes are learned
/// and match; C stays pending (out of scope) without holding them back.
/// Once C is installed, the next try after `RETRY` learns it too. A later
/// lock revokes none of the learned matches ("until the first unlock").
#[test]
fn project_scopes_learn_a_kid_installed_later_and_keep_matches_after_a_lock() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes, RETRY};
    use crate::session_protocol::r9::ProjectScope;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};
    const C: &str = "fedcba98";
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    let key = "github.com/agora-build/atem";
    let agent: std::sync::Arc<dyn CredAgentApi> = device.agent.clone();
    let hash_under = |kid: &str| -> String {
        // What the agent makes under `kid` right now (the scope entry a
        // manager would sign).
        agent
            .crypt(
                ASTATION_ID,
                vec![CryptOp::keyed_hash_under(key.as_bytes(), kid)],
            )
            .unwrap()
            .remove(0)
            .into_text()
            .unwrap()
    };
    let (under_a, under_b) = (hash_under(A), hash_under(B));
    let mut scopes = ProjectScopes::new(std::sync::Arc::new(CredAgentHasher {
        agent: agent.clone(),
        astation_id: ASTATION_ID.into(),
    }));
    let sid = "ses-aaaaaaaaaaaa";
    scopes.session(sid, Some(key.into()));
    let kids: BTreeSet<String> = [A, B, C].iter().map(|k| k.to_string()).collect();
    let mut now = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(10);
    while scopes.matches(sid, &under_a).is_none()
        || scopes.matches(sid, &under_b).is_none()
        || scopes.failure_of(C).is_none()
    {
        assert!(Instant::now() < deadline, "A, B or C's failure never came");
        scopes.pass(&kids, now);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(scopes.matches(sid, &under_a), Some(true));
    assert_eq!(scopes.matches(sid, &under_b), Some(true));
    let c_entry = format!("h1.{C}.{}", "0".repeat(64));
    assert_eq!(
        scopes.matches(sid, &c_entry),
        None,
        "C: pending, out of scope"
    );
    assert!(
        scopes
            .failure_of(C)
            .unwrap()
            .contains(crate::memory::account_keys::NOT_RETAINED),
        "{:?}",
        scopes.failure_of(C)
    );

    // C is installed (a new grant: C current, A and B retained).
    device.set_key(EncryptionMode::Enabling, C, [3; 32]);
    let under_c = hash_under(C);
    // Not asked again before RETRY; then learned.
    scopes.pass(&kids, now);
    assert_eq!(scopes.matches(sid, &under_c), None);
    now += RETRY;
    let deadline = Instant::now() + Duration::from_secs(10);
    while scopes.matches(sid, &under_c).is_none() {
        assert!(Instant::now() < deadline, "C was never learned");
        scopes.pass(&kids, now);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(scopes.matches(sid, &under_c), Some(true));
    assert!(scopes.failure_of(C).is_none());

    // A later lock revokes none of them.
    device.agent.lock_keys().unwrap();
    assert!(
        agent
            .crypt(ASTATION_ID, vec![CryptOp::keyed_hash(key.as_bytes())])
            .is_err(),
        "the agent is locked"
    );
    now += RETRY * 2;
    scopes.pass(&kids, now);
    for entry in [&under_a, &under_b, &under_c] {
        assert_eq!(scopes.matches(sid, entry), Some(true), "{entry}");
    }
}

// ───── the agent's cached cred/state.json and committed list (F3) ─────

/// The agent trusts a cached cred/state.json (and committed list) only once
/// the file is `window` old (`CredAgent::trust_view`, `list_view`).
fn racy_window(device: &UnlockedDevice, window: std::time::Duration) {
    device.agent.lock().unwrap().set_racy_window(window);
}

fn trust_loads(device: &UnlockedDevice) -> usize {
    device.agent.lock().unwrap().trust_loads()
}

fn list_loads(device: &UnlockedDevice) -> usize {
    device.agent.lock().unwrap().list_loads()
}

fn try_seal(device: &UnlockedDevice) -> anyhow::Result<()> {
    device
        .agent
        .crypt(ASTATION_ID, vec![CryptOp::seal("mem", "content", b"fact")])
        .map(drop)
}

/// cred/state.json with its key book's applied states taken out (no state
/// counts), padded with trailing spaces to `size` bytes, which JSON allows.
fn without_states(device: &UnlockedDevice, size: usize) -> Vec<u8> {
    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&device.paths.trust).unwrap()).unwrap();
    store["keys"]["applied"] = serde_json::json!([]);
    let mut bytes = serde_json::to_vec(&store).unwrap();
    assert!(bytes.len() <= size, "{} bytes", bytes.len());
    bytes.resize(size, b' ');
    bytes
}

/// cred/state.json as it is, padded to `size` bytes.
fn padded(device: &UnlockedDevice, size: usize) -> Vec<u8> {
    let mut bytes = std::fs::read(&device.paths.trust).unwrap();
    assert!(bytes.len() <= size, "{} bytes", bytes.len());
    bytes.resize(size, b' ');
    bytes
}

/// Puts `bytes` in place of cred/state.json through a rename (a new file).
fn rename_into_place(device: &UnlockedDevice, bytes: &[u8]) {
    let staged = device.paths.trust.with_extension("staged");
    std::fs::write(&staged, bytes).unwrap();
    std::fs::rename(&staged, &device.paths.trust).unwrap();
}

#[test]
fn an_unchanged_state_file_and_list_are_read_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    racy_window(&device, std::time::Duration::ZERO);
    let (trust, list) = (trust_loads(&device), list_loads(&device));
    for _ in 0..10 {
        try_seal(&device).unwrap();
        assert_eq!(device.agent.key_status().unwrap().status.held, [A]);
    }
    assert_eq!(trust_loads(&device) - trust, 1);
    // At most once: a list read before (the same bytes) is kept.
    assert!(list_loads(&device) - list <= 1);
}

/// A commit rewrites membership.json: the next request reads the moved
/// head, never the cached one.
#[test]
fn a_stale_list_cache_never_serves_a_moved_head() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    racy_window(&device, std::time::Duration::ZERO);
    let head = device.agent.key_status().unwrap().status.head;
    let loads = list_loads(&device);
    make_listed(&device.paths, &device.server.astation, B);
    let moved = device.agent.key_status().unwrap().status;
    assert_eq!(moved.head.seq, head.seq + 1);
    assert_eq!(moved.listed, [A, B]);
    assert_eq!(list_loads(&device), loads + 1);
}

/// Within the racy window (a commit's first seconds) the list's files are
/// told apart by their bytes: unchanged, the verified list is kept; a
/// commit's moved head is read and verified again.
#[test]
fn the_list_is_verified_once_within_the_racy_window_until_its_bytes_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    racy_window(&device, std::time::Duration::from_secs(1 << 40));
    let head = device.agent.key_status().unwrap().status.head;
    let loads = list_loads(&device);
    for _ in 0..10 {
        try_seal(&device).unwrap();
        assert_eq!(device.agent.key_status().unwrap().status.head, head);
    }
    assert_eq!(list_loads(&device), loads, "the same bytes: verified once");
    make_listed(&device.paths, &device.server.astation, B);
    let moved = device.agent.key_status().unwrap().status;
    assert_eq!(moved.head.seq, head.seq + 1);
    assert_eq!(moved.listed, [A, B]);
    assert_eq!(list_loads(&device), loads + 1);
    device.agent.key_status().unwrap();
    assert_eq!(list_loads(&device), loads + 1);
}

#[test]
fn a_same_size_state_file_renamed_into_place_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    let size = 16384;
    rename_into_place(&device, &padded(&device, size));
    // Only the file's identity decides here (no racy window), and the old
    // file is kept, so the new one can't reuse its inode number.
    racy_window(&device, std::time::Duration::ZERO);
    try_seal(&device).unwrap();
    let keep = dir.path().join("state.keep");
    std::fs::hard_link(&device.paths.trust, &keep).unwrap();
    rename_into_place(&device, &without_states(&device, size));
    assert_eq!(
        std::fs::metadata(&device.paths.trust).unwrap().len(),
        size as u64
    );
    let error = error_of(try_seal(&device));
    assert!(error.contains(WAITING_FOR_STATE), "{error}");
}

#[test]
fn a_same_size_state_file_rewritten_in_place_with_its_old_time_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    let size = 16384;
    rename_into_place(&device, &padded(&device, size));
    racy_window(&device, std::time::Duration::from_millis(200));
    std::thread::sleep(std::time::Duration::from_millis(300));
    try_seal(&device).unwrap();
    let loads = trust_loads(&device);
    try_seal(&device).unwrap();
    assert_eq!(trust_loads(&device), loads, "cached");
    // The same file, the same size, its modification time put back.
    let modified = std::fs::metadata(&device.paths.trust)
        .unwrap()
        .modified()
        .unwrap();
    std::fs::write(&device.paths.trust, without_states(&device, size)).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&device.paths.trust)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    let error = error_of(try_seal(&device));
    assert!(error.contains(WAITING_FOR_STATE), "{error}");
    assert!(trust_loads(&device) > loads);
}

/// Makes `dir` unsearchable until dropped.
struct Blocked(std::path::PathBuf);

impl Drop for Blocked {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn a_state_file_that_cannot_be_looked_at_is_never_served_from_the_cache() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    racy_window(&device, std::time::Duration::ZERO);
    try_seal(&device).unwrap();
    {
        let _blocked = Blocked(device.paths.dir.clone());
        std::fs::set_permissions(&device.paths.dir, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let error = error_of(try_seal(&device));
        assert!(error.contains("ermission denied"), "{error}");
    }
    try_seal(&device).unwrap();
    std::fs::remove_file(&device.paths.trust).unwrap();
    let error = error_of(try_seal(&device));
    assert!(error.contains("isn't verified"), "{error}");
}

#[test]
fn a_lock_drops_the_cached_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::On, A, [1; 32]);
    racy_window(&device, std::time::Duration::ZERO);
    try_seal(&device).unwrap();
    assert!(device.agent.lock().unwrap().trust_cached());
    device.agent.lock_keys().unwrap();
    assert!(!device.agent.lock().unwrap().trust_cached());
}

/// What the host knows of the account's keys before its current one (C1
/// and the re-review of PR B, I-1): the first key's `enabling` reads plain
/// text; a rotation before any `on` gives no evidence (`Unknown`), one
/// after an `on` for the older kid does (`Encrypted`); a floor that can't
/// be read is evidence of neither (`Unread`), and reads again once it can.
#[test]
fn what_the_host_knows_of_the_keys_before_its_current_one() {
    use crate::memory::cred_agent::KeyHistory;
    let history = |device: &UnlockedDevice| device.agent.key_status().unwrap().history;
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    assert_eq!(history(&device), KeyHistory::FirstKey);
    assert!(device.agent.key_status().unwrap().plain_readable());
    let floor = device.paths.retired_kids.clone();
    let _ = std::fs::remove_file(&floor);
    std::fs::create_dir(&floor).unwrap();
    assert_eq!(history(&device), KeyHistory::Unread);
    assert!(!device.agent.key_status().unwrap().plain_readable());
    std::fs::remove_dir(&floor).unwrap();
    assert_eq!(history(&device), KeyHistory::FirstKey);
    // A rotation before any `on`: no evidence.
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    assert_eq!(history(&device), KeyHistory::Unknown);
    assert!(!device.agent.key_status().unwrap().plain_readable());

    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    device.state(EncryptionMode::On, Some(A));
    assert_eq!(
        history(&device),
        KeyHistory::FirstKey,
        "on: nothing plain is read anyway"
    );
    assert!(!device.agent.key_status().unwrap().plain_readable());
    // A rotation after `on A`: the account was encrypted before.
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    assert_eq!(history(&device), KeyHistory::Encrypted);
    let floor = device.paths.retired_kids.clone();
    let _ = std::fs::remove_file(&floor);
    std::fs::create_dir(&floor).unwrap();
    assert_eq!(history(&device), KeyHistory::Unread, "never evidence");
}

/// A floor damaged in its content is rebuilt failing closed (every listed
/// kid but the current one retired), but what the rebuild put there is no
/// evidence the account was encrypted (re-review 2 of PR B, M-1): under
/// `[B, A]` with no `on`, `A` is retired and the history stays `Unknown`;
/// an `on` this host applies is evidence again.
#[test]
fn a_rebuilt_floor_retires_but_is_no_evidence() {
    use crate::memory::cred_agent::KeyHistory;
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, A, [1; 32]);
    device.set_key(EncryptionMode::Enabling, B, [2; 32]);
    std::fs::write(&device.paths.retired_kids, b"{").unwrap();
    let report = device.agent.key_status().unwrap();
    assert_eq!(report.status.retired, [A], "rebuilt failing closed");
    assert_eq!(report.history, KeyHistory::Unknown, "no evidence");
    let floor = crate::memory::retired_kids::load(&device.paths.retired_kids).unwrap();
    assert_eq!(floor.rebuilt[ACCOUNT].iter().collect::<Vec<_>>(), [A]);
    assert!(!floor.retired_by_on(ACCOUNT));
    // An `on` for B (retiring A for good): evidence.
    device.state(EncryptionMode::On, Some(B));
    let report = device.agent.key_status().unwrap();
    assert_eq!(
        report.status.state,
        Some(atem_client::account_key::KeyMode::On)
    );
    let floor = crate::memory::retired_kids::load(&device.paths.retired_kids).unwrap();
    assert!(
        floor.retired_by_on(ACCOUNT),
        "the on's retirement isn't a rebuild's"
    );
    assert!(floor.rebuilt.is_empty());
}
