//! The host's acceptance of custodians' grants, through the cred agent
//! (custody_grant.rs; e2e-encryption.md "Unlock custody (#234)", "The grant
//! back: `atem-unlock-grant-v2`" and the file states; plan row 10), on the
//! custody vectors' device list (custody_tests.rs's host: host-a, its
//! custodians dev-mac and dev-phone at head 7). The custodians are
//! [`FakeCustodian`]s signing with the vectors' P-256 `auth_key`s, and once
//! the shared core's own custodian path (a read copy, `check_request`,
//! `UnlockGrantRequest`).
use atem_client::custody::ReferenceStore;
use atem_client::custody::unlock::{GrantWire, Mode, UnlockGrantRequest, check_request};

use super::custody_tests::{
    ACCOUNT, Host, OLD_KEY, OLD_KID, T, code, private, put_all, s, unhex32, vectors,
};
use crate::memory::cred_agent::{CredAgentApi, UnlockChallenge, build_unlock_request};
use crate::memory::custody::{self, Reason};
use crate::memory::custody_grant::{self, Unlocked};
use crate::memory::device_keys::UnlockAuthKey;
use crate::memory::fake_astation::{CustodianAnswer, FakeCustodian};
use crate::memory::statements::{FakeAstation, SignedWire};
use crate::memory::storage_key::{SealedDeviceKeys, UnlockGrantWire};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `device` of the vectors' list as a custodian (its P-256 `auth_key`),
/// checking the host's requests with its unlock-auth key.
fn custodian(host: &Host, device: &str) -> FakeCustodian {
    let v = vectors();
    let secret = unhex32(s(&v["inputs"]["keys"][device]["auth_secret"]));
    FakeCustodian::new(
        device,
        FakeAstation::from_secret(&secret),
        host.keys.unlock_auth_pub(),
    )
}

/// The request `atem cred unlock` builds for `challenge` at `time` (Unix
/// seconds).
fn request_at(host: &Host, challenge: &UnlockChallenge, time: u64) -> SignedWire {
    let unlock_auth = UnlockAuthKey::load_from(&host.cred.unlock_auth_key)
        .unwrap()
        .unwrap();
    build_unlock_request(challenge, "boot-1", time, &unlock_auth)
}

/// A new unlock: its challenge, the kids the files carry, its request.
fn ask(host: &Host) -> (UnlockChallenge, Vec<String>, SignedWire) {
    let (challenge, kids) = host.agent.custody_unlock_begin(None).unwrap();
    let request = request_at(host, &challenge, now_secs());
    (challenge, kids, request)
}

/// The unlock's one retry, for `kid`.
fn retry(host: &Host, kid: &str) -> (UnlockChallenge, SignedWire) {
    let (challenge, _) = host.agent.custody_unlock_begin(Some(kid)).unwrap();
    let request = request_at(host, &challenge, now_secs());
    (challenge, request)
}

fn finish(host: &Host, request: &SignedWire, grant: &UnlockGrantWire) -> anyhow::Result<Unlocked> {
    host.agent.custody_unlock_finish(&request.statement, grant)
}

/// A sealed file of the host's keys under `kid`, `key`, at `path`.
fn file(host: &Host, path: &std::path::Path, kid: &str, key: &[u8; 32]) {
    SealedDeviceKeys::seal(&host.keys, &host.host_id, kid, key)
        .unwrap()
        .save_to(path)
        .unwrap();
}

/// A host at head 7 whose agent was restarted: locked, its current file
/// under `OLD_KID`.
fn locked_host() -> Host {
    let mut host = Host::new("host-a", 7);
    host.restart();
    assert!(!host.agent.status().unwrap().unlocked);
    host
}

fn unlocked(storage_kid: &str, signer: &str, file: &str, via_prev: bool) -> Unlocked {
    Unlocked {
        storage_kid: storage_kid.into(),
        signer: signer.into(),
        file: file.into(),
        via_prev,
    }
}

// ------------------------------------------------------------ the grant

/// A custodian's v2 grant for the newest file's kid unlocks; nothing else
/// does: a v1 grant (the home Astation's step 2a statement), a signer the
/// list doesn't hold, an Ed25519 manager or a demoted one. The first grant
/// wins, and every `E` of the unlock goes with it.
#[test]
fn a_custodians_v2_grant_unlocks_and_nothing_else_does() {
    let host = locked_host();
    let (challenge, kids, request) = ask(&host);
    assert_eq!(
        (
            challenge.storage_kid.as_str(),
            challenge.account.as_str(),
            challenge.device_id.as_str()
        ),
        (OLD_KID, ACCOUNT, "host-a")
    );
    assert_eq!(kids, [OLD_KID]);
    let mac = custodian(&host, "dev-mac");
    let good = mac.grant(&request, OLD_KID, &OLD_KEY);
    // Today's v1 statement in the grant's place.
    let v1 = UnlockGrantWire {
        grant: SignedWire {
            statement: base64(
                &crate::memory::statements::UnlockGrant {
                    account: ACCOUNT.into(),
                    sign_gen: 1,
                    device_id: "host-a".into(),
                    storage_kid: OLD_KID.into(),
                    request_hash: [1; 32],
                    sealed_hash: [2; 32],
                }
                .encode(),
            ),
            ..good.grant.clone()
        },
        ..good.clone()
    };
    assert_eq!(code(finish(&host, &request, &v1)), "malformed");
    for (signer, expected) in [
        ("dev-evil", "signer_unknown"),
        ("dev-desk", "signer_not_p256"),
        ("dev-ipad", "signer_not_custodian"),
        ("host-a", "signer_not_custodian"),
    ] {
        let grant = mac.grant_edited(&request, OLD_KID, &OLD_KEY, |g| g.signer = signer.into());
        assert_eq!(code(finish(&host, &request, &grant)), expected, "{signer}");
    }
    // Signed by dev-mac, naming dev-phone: the signature is refused.
    let grant = mac.grant_edited(&request, OLD_KID, &OLD_KEY, |g| {
        g.signer = "dev-phone".into()
    });
    assert_eq!(code(finish(&host, &request, &grant)), "bad_signature");
    assert!(!host.agent.status().unwrap().unlocked);
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 1, "E kept");
    // dev-mac's own grant unlocks.
    assert_eq!(
        finish(&host, &request, &good).unwrap(),
        unlocked(OLD_KID, "dev-mac", "current", false)
    );
    let status = host.agent.status().unwrap();
    assert!(status.unlocked && status.escrowed);
    assert_eq!(status.storage_kid.as_deref(), Some(OLD_KID));
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 0, "E gone");
    // Later grants are ignored: the first won.
    let phone = custodian(&host, "dev-phone").grant(&request, OLD_KID, &OLD_KEY);
    assert_eq!(code(finish(&host, &request, &phone)), "already_unlocked");
    assert_eq!(
        code(host.agent.custody_unlock_begin(None)),
        "already_unlocked"
    );
    // No escrow field is written for a custodian's grant.
    let trust = crate::memory::trust::TrustStore::load_from(&host.cred.trust).unwrap();
    assert_eq!(trust.escrowed_kid(), None);
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Plan ruling O12 and row 3's review M5: `E` is used once, by the grant
/// whose key opens the sealed file. A seal `E` doesn't open, a plaintext
/// that isn't 32 bytes, and a key that opens `E`'s seal but not the file
/// are each `open_failed` and leave the unlock as it was; the next grant
/// still opens.
#[test]
fn e_is_kept_until_a_grants_key_opens_the_file() {
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    let elsewhere = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7u8; 32]));
    for grant in [
        mac.grant_sealed(&request, OLD_KID, &OLD_KEY, Some(elsewhere.to_bytes())),
        mac.grant_sealed(&request, OLD_KID, &OLD_KEY[..31], None),
        mac.grant(&request, OLD_KID, &[0x99; 32]),
    ] {
        assert_eq!(code(finish(&host, &request, &grant)), "open_failed");
        assert!(!host.agent.status().unwrap().unlocked);
        assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 1);
    }
    let error = finish(&host, &request, &mac.grant(&request, OLD_KID, &[0x99; 32]))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("doesn't open this host's current sealed file"),
        "{error}"
    );
    assert!(
        custody_grant::refuses_the_grant("open_failed")
            && custody_grant::refuses_the_grant("mismatch")
            && !custody_grant::refuses_the_grant("no_unlock")
            && !custody_grant::refuses_the_grant("files_unreadable")
    );
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert!(host.agent.status().unwrap().unlocked);
}

/// The custody vectors' `grant_checks` through the agent, with the vectors'
/// `E` (32 × aa) in flight for their request and host-a's sealed file under
/// epoch 2's kid: each outcome is the core's, and an accepted grant unlocks
/// with the vectors' key. The home's branch is gone (owner decision
/// 2026-12-16): with no list pinned, nothing unlocks (`list_unavailable`).
#[test]
fn the_vectors_grant_checks_through_the_agent() {
    let v = vectors();
    let e_secret = unhex32(s(&v["inputs"]["keys"]["E"]["secret"]));
    let request = v["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "for-epoch-2")
        .unwrap();
    let statement = hex(s(&request["statement"]));
    let parsed = atem_client::custody::unlock::UnlockRequest::parse(&statement).unwrap();
    let grants = v["grants"].as_array().unwrap();
    let cases = v["grant_checks"].as_array().unwrap();
    assert_eq!(cases.len(), 18);
    for case in cases {
        let name = s(&case["name"]);
        let head = case["host_head"].as_u64().unwrap_or(7);
        let mut host = Host::new("host-a", head);
        if case["host_head"].is_null() {
            std::fs::remove_file(&host.pairing.membership).unwrap();
        }
        file(
            &host,
            &host.cred.device_keys_sealed,
            &parsed.storage_kid,
            &[0xf2; 32],
        );
        host.restart();
        host.agent.lock().unwrap().set_custody_unlock(
            e_secret,
            parsed.nonce,
            &parsed.storage_kid,
            &parsed.account,
            &parsed.device_id,
        );
        let wire = &grants.iter().find(|g| g["name"] == case["grant"]).unwrap()["wire"];
        let grant: UnlockGrantWire = serde_json::from_value(wire.clone()).unwrap();
        let result = host
            .agent
            .custody_unlock_finish(&base64(&statement), &grant);
        let expected = match s(&case["expect"]["outcome"]) {
            _ if case["host_head"].is_null() => "list_unavailable",
            outcome => outcome,
        };
        if expected == "accepted" {
            let done = result.unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(done.storage_kid, parsed.storage_kid, "{name}");
            assert_eq!(
                unhex32(s(&case["expect"]["storage_key"])),
                [0xf2; 32],
                "{name}"
            );
            assert!(host.agent.status().unwrap().unlocked, "{name}");
        } else {
            assert_eq!(code(result), expected, "{name}");
            assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 1, "{name}");
        }
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The core's own custodian path: dev-mac reads its copy of a complete
/// rotation, checks the host's request (`check_request`), builds and signs
/// the grant (`UnlockGrantRequest`) and releases it; the host accepts it,
/// and its driver may rotate at once, naming the released kid as `prev`.
#[test]
fn the_cores_custodian_grant_is_what_the_host_accepts() {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (copies, key) = host.rotate(&mut store, 7);
    host.restart();
    let (challenge, kids) = host.agent.custody_unlock_begin(None).unwrap();
    assert_eq!(challenge.storage_kid, copies.storage_kid);
    assert_eq!(kids, [copies.storage_kid.clone(), OLD_KID.into()]);
    // The custodian's clock, and a request made by it.
    let now = T + 60_000;
    let request = request_at(&host, &challenge, now / 1000);
    let copy = copies
        .copies
        .iter()
        .find(|c| c.device_id == "dev-mac")
        .unwrap();
    let opened = host.read(&host.sign(copy), "dev-mac", 7);
    assert_eq!(*opened.storage_key, key);
    let statement = hex_of_b64(&request.statement);
    let checked = check_request(
        host.list(7),
        "dev-mac",
        Some(&opened.body),
        &statement,
        &hex_of_b64(&request.signature),
        now,
        Mode::Prompt,
    )
    .unwrap();
    let built = UnlockGrantRequest::new(host.list(7), &checked, &opened.storage_key, now).unwrap();
    let v = vectors();
    let signer =
        FakeAstation::from_secret(&unhex32(s(&v["inputs"]["keys"]["dev-mac"]["auth_secret"])));
    let signature = hex_of_b64(&signer.sign(built.bytes()).signature);
    let wire: GrantWire = built
        .finish(&signature, built.confirmations(), host.list(7), now)
        .unwrap();
    let grant: UnlockGrantWire = serde_json::from_value(wire.to_json()).unwrap();
    assert_eq!(
        finish(&host, &request, &grant).unwrap(),
        unlocked(&copies.storage_kid, "dev-mac", "current", false)
    );
    let next = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    let body = next.copies[0].sealed().unwrap().body().clone();
    assert_eq!(
        body.rotation.prev_storage_kid.as_deref(),
        Some(copies.storage_kid.as_str())
    );
}

fn hex_of_b64(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

// ------------------------------------------------------------ the requests

/// The retry (plan ruling O10): one per unlock, for a kid a file carries
/// that wasn't asked, beside the first, which stays open; the first grant on
/// either ends both. A new unlock drops the last one's `E`s.
#[test]
fn the_retry_is_one_beside_the_first_for_a_kid_a_file_carries() {
    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some("4e5f6a7b"))),
        "no_unlock",
        "no unlock to retry"
    );
    let (_, kids, first) = ask(&host);
    assert_eq!(kids, [OLD_KID, "4e5f6a7b"]);
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some(OLD_KID))),
        "no_unlock",
        "asked already"
    );
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some("ffffffff"))),
        "no_file"
    );
    let (challenge, second) = retry(&host, "4e5f6a7b");
    assert_eq!(challenge.storage_kid, "4e5f6a7b");
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some("4e5f6a7b"))),
        "no_unlock",
        "one retry"
    );
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 2);
    // A grant for the first request still unlocks, and ends both.
    let mac = custodian(&host, "dev-mac");
    finish(&host, &first, &mac.grant(&first, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 0);
    assert_eq!(
        code(finish(
            &host,
            &second,
            &mac.grant(&second, "4e5f6a7b", &[0x44; 32])
        )),
        "already_unlocked"
    );

    // A new unlock drops the last one's E: its grant answers nothing now.
    let host = locked_host();
    let (_, _, old) = ask(&host);
    let (_, _, new) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    assert_eq!(
        code(finish(&host, &old, &mac.grant(&old, OLD_KID, &OLD_KEY))),
        "no_unlock"
    );
    // A grant answering another request than the one named: step 4.
    let crossed = mac.grant(&old, OLD_KID, &OLD_KEY);
    assert_eq!(code(finish(&host, &new, &crossed)), "mismatch");
    finish(&host, &new, &mac.grant(&new, OLD_KID, &OLD_KEY)).unwrap();
}

/// The host judges grants at its committed head whatever its state ("When
/// the list is frozen, held, …, the agent accepts grants by the last
/// committed head"); with no list pinned there is nothing to judge by and
/// no home's branch (owner decision 2026-12-16).
#[test]
fn grants_are_judged_at_the_committed_head_and_need_one() {
    let host = locked_host();
    private(&host.pairing.freeze, "{}");
    let (_, _, request) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();

    let host = locked_host();
    let (_, _, request) = ask(&host);
    std::fs::remove_file(&host.pairing.membership).unwrap();
    assert_eq!(
        code(finish(
            &host,
            &request,
            &mac.grant(&request, OLD_KID, &OLD_KEY)
        )),
        "list_unavailable"
    );
    assert_eq!(
        code(host.agent.custody_unlock_begin(None)),
        "list_unavailable"
    );
    // A request that isn't the host's own: not in flight.
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let other = SignedWire {
        statement: base64(b"not a request"),
        ..request.clone()
    };
    assert_eq!(
        code(finish(
            &host,
            &other,
            &mac.grant(&request, OLD_KID, &OLD_KEY)
        )),
        "no_unlock"
    );
}

/// A build that doesn't serve custody refuses both requests (`custody_off`).
#[test]
fn a_build_without_custody_refuses_its_unlock() {
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let grant = custodian(&host, "dev-mac").grant(&request, OLD_KID, &OLD_KEY);
    let _off = custody::serve_off();
    assert_eq!(code(host.agent.custody_unlock_begin(None)), "custody_off");
    assert_eq!(code(finish(&host, &request, &grant)), "custody_off");
}

// ------------------------------------------------------------- the files

/// The design's table, row by row: which file is asked first, which the
/// grant opened, and what the files become.
#[test]
fn current_alone_or_with_prev() {
    // current: asked and opened; nothing moves, and a rotation may begin.
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
    host.agent.custody_begin(T, Reason::Unlock).unwrap();

    // current, .prev: a grant for the current kid; .prev goes.
    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    let (challenge, _, request) = ask(&host);
    assert_eq!(challenge.storage_kid, OLD_KID);
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
}

/// current, `.prev` the retry opens: a `.prev` custody doesn't record keeps
/// today's `via_prev` (no rotation until an unlock opens the current file);
/// one custody records becomes current, the current file `.prev`, and the
/// host may rotate (plan-fixes row 10, I5).
#[test]
fn prev_opened_by_the_retry() {
    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    let mac = custodian(&host, "dev-mac");
    let (_, _, _first) = ask(&host);
    let (_, request) = retry(&host, "4e5f6a7b");
    assert_eq!(
        finish(
            &host,
            &request,
            &mac.grant(&request, "4e5f6a7b", &[0x44; 32])
        )
        .unwrap(),
        unlocked("4e5f6a7b", "dev-mac", "prev", true)
    );
    assert_eq!(
        host.files(),
        (Some(OLD_KID.into()), None, Some("4e5f6a7b".into()))
    );
    assert_eq!(
        code(host.agent.custody_begin(T, Reason::Unlock)),
        "via_prev"
    );

    // Two complete rotations: the current file is the second's, `.prev`
    // the first's, which custody records (kept_prev, with its holders).
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, key1) = host.rotate(&mut store, 7);
    let (second, _) = host.rotate(&mut store, 7);
    assert_eq!(
        host.state().kept_prev.unwrap().storage_kid,
        first.storage_kid
    );
    host.restart();
    let (challenge, _, _) = ask(&host);
    assert_eq!(challenge.storage_kid, second.storage_kid);
    // dev-mac's newest copy is the first's (a restored Station): the
    // retry asks for it, and its grant opens `.prev`.
    let (_, request) = retry(&host, &first.storage_kid);
    let mac = custodian(&host, "dev-mac");
    assert_eq!(
        finish(
            &host,
            &request,
            &mac.grant(&request, &first.storage_kid, &key1)
        )
        .unwrap(),
        unlocked(&first.storage_kid, "dev-mac", "prev", false)
    );
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid.clone()),
            None,
            Some(second.storage_kid.clone())
        )
    );
    // The host rotates: the copies name the released kid.
    let third = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    let body = third.copies[0].sealed().unwrap().body().clone();
    assert_eq!(
        body.rotation.prev_storage_kid.as_deref(),
        Some(first.storage_kid.as_str())
    );
    put_all(&host, &mut store, &third, 7);
    host.agent.custody_complete(vec![]).unwrap();
}

/// A rotation's `.next` its process left (its puts done, never completed):
/// asked first. Opened, it becomes current and the current file `.prev`
/// (the older `.prev` dropped); a grant for the current kid instead (the
/// retry) keeps the unfinished `.next` as `.prev`.
#[test]
fn next_asked_first_and_its_retry() {
    let setup = |prev: bool| {
        let mut host = Host::new("host-a", 7);
        let mut store = ReferenceStore::default();
        let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
        put_all(&host, &mut store, &copies, 7);
        let key = host.key_of(&copies, 7);
        if prev {
            file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
        }
        host.restart();
        (host, copies.storage_kid, key)
    };
    // current, .next (and .prev): .next opened.
    for prev in [false, true] {
        let (host, next, key) = setup(prev);
        let (challenge, kids, request) = ask(&host);
        assert_eq!(challenge.storage_kid, next);
        assert_eq!(kids[..2], [next.clone(), OLD_KID.into()]);
        let mac = custodian(&host, "dev-mac");
        assert_eq!(
            finish(&host, &request, &mac.grant(&request, &next, &key)).unwrap(),
            unlocked(&next, "dev-mac", "next", false)
        );
        assert_eq!(
            host.files(),
            (Some(next.clone()), None, Some(OLD_KID.into()))
        );
        let after = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
        let body = after.copies[0].sealed().unwrap().body().clone();
        assert_eq!(
            body.rotation.prev_storage_kid.as_deref(),
            Some(next.as_str())
        );
    }
    // current, .next: the custodian holds only the current file's key (its
    // copy of .next's rotation was lost): storage_kid_not_current, the retry
    // for the current kid; .next becomes .prev.
    let (host, next, _) = setup(false);
    let (_, _, first) = ask(&host);
    let mac = custodian(&host, "dev-mac").holding(OLD_KID, OLD_KEY, 1);
    let CustodianAnswer::Denied {
        code: refused,
        held,
        ..
    } = mac.answer(&first)
    else {
        panic!("it doesn't hold .next's key");
    };
    assert_eq!(refused, "storage_kid_not_current");
    assert_eq!(held.unwrap()["storage_kid"], OLD_KID);
    let (_, request) = retry(&host, OLD_KID);
    let CustodianAnswer::Grant(grant) = mac.answer(&request) else {
        panic!("it holds the current key");
    };
    assert_eq!(
        finish(&host, &request, &grant).unwrap(),
        unlocked(OLD_KID, "dev-mac", "current", false)
    );
    assert_eq!(
        host.files(),
        (Some(OLD_KID.into()), None, Some(next.clone()))
    );
    host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    // The unfinished rotation's file is kept as .prev with its holders.
    let kept = host.state().kept_prev.unwrap();
    assert_eq!(kept.storage_kid, next);
    assert_eq!(kept.custodians, ["dev-mac", "dev-phone"]);
}

/// current, `.next`, `.prev` with the retry opening `.prev`: one custody
/// records (an abandoned rotation's, review I5's case) becomes current and
/// the next begin keeps `.next` as `.prev` in turn; one it doesn't record is
/// `via_prev`.
#[test]
fn prev_opened_beside_a_next() {
    let host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let first = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &first, 7);
    let key1 = host.key_of(&first, 7);
    // Locked before its completion; an unlock opened the current file, and
    // the next rotation began (none of its copies put).
    host.agent.lock_keys().unwrap();
    host.agent
        .load_unlocked(&host.host_id, &host.keys, OLD_KID, &OLD_KEY)
        .unwrap();
    let second = host.agent.custody_begin(T + 1, Reason::Unlock).unwrap();
    host.agent.lock_keys().unwrap();
    assert_eq!(
        host.files(),
        (
            Some(OLD_KID.into()),
            Some(second.storage_kid.clone()),
            Some(first.storage_kid.clone())
        )
    );
    let (challenge, _, _) = ask(&host);
    assert_eq!(challenge.storage_kid, second.storage_kid, ".next first");
    let (_, request) = retry(&host, &first.storage_kid);
    let mac = custodian(&host, "dev-mac");
    assert_eq!(
        finish(
            &host,
            &request,
            &mac.grant(&request, &first.storage_kid, &key1)
        )
        .unwrap(),
        unlocked(&first.storage_kid, "dev-mac", "prev", false)
    );
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid.clone()),
            Some(second.storage_kid.clone()),
            Some(OLD_KID.into())
        )
    );
    let third = host.agent.custody_begin(T + 2, Reason::Unlock).unwrap();
    let body = third.copies[0].sealed().unwrap().body().clone();
    assert_eq!(
        body.rotation.prev_storage_kid.as_deref(),
        Some(first.storage_kid.as_str())
    );
    assert_eq!(
        host.files(),
        (
            Some(first.storage_kid.clone()),
            Some(third.storage_kid.clone()),
            Some(second.storage_kid.clone())
        )
    );

    // A .prev custody doesn't record, beside .next: via_prev.
    let host = locked_host();
    file(&host, &host.cred.device_keys_next, "5c6d7e8f", &[0x55; 32]);
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    let (challenge, _, _) = ask(&host);
    assert_eq!(challenge.storage_kid, "5c6d7e8f");
    let (_, request) = retry(&host, "4e5f6a7b");
    assert_eq!(
        finish(
            &host,
            &request,
            &mac.grant(&request, "4e5f6a7b", &[0x44; 32])
        )
        .unwrap(),
        unlocked("4e5f6a7b", "dev-mac", "prev", true)
    );
    assert_eq!(
        host.files(),
        (
            Some(OLD_KID.into()),
            Some("5c6d7e8f".into()),
            Some("4e5f6a7b".into())
        )
    );
}

/// No current file (a crash inside a promotion, or a lost one): `.next`
/// opened becomes current; `.prev` opened (the retry, or alone) becomes
/// current again, `via_prev` only while a newer `.next` is kept beside it.
#[test]
fn no_current_file() {
    let mac_for = |host: &Host| custodian(host, "dev-mac");
    // .next, .prev: .next opened.
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    file(&host, &host.cred.device_keys_next, "5c6d7e8f", &[0x55; 32]);
    let (challenge, _, request) = ask(&host);
    assert_eq!(challenge.storage_kid, "5c6d7e8f");
    let mac = mac_for(&host);
    assert_eq!(
        finish(
            &host,
            &request,
            &mac.grant(&request, "5c6d7e8f", &[0x55; 32])
        )
        .unwrap(),
        unlocked("5c6d7e8f", "dev-mac", "next", false)
    );
    assert_eq!(
        host.files(),
        (Some("5c6d7e8f".into()), None, Some(OLD_KID.into()))
    );

    // .next, .prev: the retry opens .prev, which becomes current; .next is
    // newer and custody doesn't record .prev: via_prev.
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    file(&host, &host.cred.device_keys_next, "5c6d7e8f", &[0x55; 32]);
    let (_, _, _first) = ask(&host);
    let (_, request) = retry(&host, OLD_KID);
    let mac = mac_for(&host);
    assert_eq!(
        finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap(),
        unlocked(OLD_KID, "dev-mac", "prev", true)
    );
    assert_eq!(
        host.files(),
        (Some(OLD_KID.into()), Some("5c6d7e8f".into()), None)
    );

    // .prev alone: asked, opened, current again; nothing newer to keep.
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    let (challenge, _, request) = ask(&host);
    assert_eq!(challenge.storage_kid, OLD_KID);
    let mac = mac_for(&host);
    assert_eq!(
        finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap(),
        unlocked(OLD_KID, "dev-mac", "prev", false)
    );
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
    host.agent.custody_begin(T, Reason::Unlock).unwrap();

    // None: the reset.
    let host = locked_host();
    std::fs::remove_file(&host.cred.device_keys_sealed).unwrap();
    let error = host
        .agent
        .custody_unlock_begin(None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("no sealed keys"), "{error}");
}
