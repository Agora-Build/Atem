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
use crate::memory::custody::Reason;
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
    let (challenge, kids) = host.agent.custody_unlock_begin(None, None).unwrap();
    let request = request_at(host, &challenge, now_secs());
    (challenge, kids, request)
}

/// The unlock's one retry, for `kid`.
fn retry(host: &Host, kid: &str) -> (UnlockChallenge, SignedWire) {
    let (challenge, _) = host.agent.custody_unlock_begin(None, Some(kid)).unwrap();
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

/// A `K` grant installs after an unlock: the agent seals it into the file
/// that holds its keys (`persist`: `.prev` under `via_prev`, else the
/// current file), which must be where it expects (row 10's review I1).
fn install_k(host: &Host) {
    host.agent
        .lock()
        .unwrap()
        .install_key_for_test(ACCOUNT, "0123abcd", [42; 32])
        .unwrap_or_else(|e| panic!("K doesn't install: {e:#}"));
}

/// The agent is whole after an unlock (row 10's review M9): a `K` installs,
/// then custody's begin succeeds, or refuses with `begin`'s code.
fn assert_whole(host: &Host, begin: Option<&str>) {
    install_k(host);
    match begin {
        None => {
            host.agent.custody_begin(T, Reason::Unlock).unwrap();
        }
        Some(expected) => assert_eq!(code(host.agent.custody_begin(T, Reason::Unlock)), expected),
    }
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
/// does: another statement (`atem-unlock-grant-v1`), a signer the list
/// doesn't hold, an Ed25519 manager or a demoted one. The first grant wins,
/// and every `E` of the unlock goes with it.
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
    // Another statement (`atem-unlock-grant-v1`) in the grant's place.
    let v1 = UnlockGrantWire {
        grant: SignedWire {
            statement: base64(&v1_grant_statement(OLD_KID, [1; 32], [2; 32])),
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
    assert!(status.unlocked && status.custodian_held);
    assert_eq!(status.storage_kid.as_deref(), Some(OLD_KID));
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 0, "E gone");
    // Later grants are ignored: the first won.
    let phone = custodian(&host, "dev-phone").grant(&request, OLD_KID, &OLD_KEY);
    assert_eq!(code(finish(&host, &request, &phone)), "already_unlocked");
    assert_eq!(
        code(host.agent.custody_unlock_begin(None, None)),
        "already_unlocked"
    );
    // An unlock writes no `escrowed_storage_kid`.
    let written = std::fs::read_to_string(&host.cred.trust).unwrap();
    assert!(!written.contains("escrowed_storage_kid"), "{written}");
}

/// An `atem-unlock-grant-v1` statement, which no host accepts: label,
/// account, `sign_gen` 1, device, kid, request hash, sealed hash.
fn v1_grant_statement(kid: &str, request_hash: [u8; 32], sealed: [u8; 32]) -> Vec<u8> {
    use crate::memory::encoding::{enc, u64_field};
    enc(&[
        b"atem-unlock-grant-v1",
        ACCOUNT.as_bytes(),
        &u64_field(1),
        b"host-a",
        kid.as_bytes(),
        &request_hash,
        &sealed,
    ])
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
/// with the vectors' key. Every case is judged at a committed head (no list
/// pinned is `list_unavailable`,
/// `grants_are_judged_at_the_committed_head_and_need_one`).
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
    assert_eq!(cases.len(), 16);
    for case in cases {
        let name = s(&case["name"]);
        let head = case["host_head"].as_u64().unwrap();
        let mut host = Host::new("host-a", head);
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
        let expected = s(&case["expect"]["outcome"]);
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
    let (challenge, kids) = host.agent.custody_unlock_begin(None, None).unwrap();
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
        code(host.agent.custody_unlock_begin(None, Some("4e5f6a7b"))),
        "no_unlock",
        "no unlock to retry"
    );
    let (_, kids, first) = ask(&host);
    assert_eq!(kids, [OLD_KID, "4e5f6a7b"]);
    assert_eq!(
        code(host.agent.custody_unlock_begin(None, Some(OLD_KID))),
        "no_unlock",
        "asked already"
    );
    assert_eq!(
        code(host.agent.custody_unlock_begin(None, Some("ffffffff"))),
        "no_file"
    );
    let (challenge, second) = retry(&host, "4e5f6a7b");
    assert_eq!(challenge.storage_kid, "4e5f6a7b");
    assert_eq!(
        code(host.agent.custody_unlock_begin(None, Some("4e5f6a7b"))),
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
/// committed head"); with no list pinned there is nothing to judge by, and
/// no grant is accepted, the home Astation's neither.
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
        code(host.agent.custody_unlock_begin(None, None)),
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
    assert_whole(&host, None);

    // current, .prev: a grant for the current kid; .prev goes.
    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    let (challenge, _, request) = ask(&host);
    assert_eq!(challenge.storage_kid, OLD_KID);
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(host.files(), (Some(OLD_KID.into()), None, None));
    assert_whole(&host, None);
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
    assert_whole(&host, Some("via_prev"));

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
    install_k(&host);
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
        install_k(&host);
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
    install_k(&host);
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
    install_k(&host);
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
    assert_whole(&host, Some("via_prev"));
}

/// No current file (a crash inside a promotion, or a lost one): `.next`
/// opened becomes current; `.prev` opened (the retry, or alone) becomes
/// current again, never `via_prev` (as today's unlock: the opened file is
/// the current one now; row 10's review I1).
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
    assert_whole(&host, None);

    // .next, .prev: the retry opens .prev, which becomes current, not
    // via_prev; the unrecorded .next keeps custody's begin waiting until an
    // unlock opens the current file.
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    file(&host, &host.cred.device_keys_next, "5c6d7e8f", &[0x55; 32]);
    let (_, _, _first) = ask(&host);
    let (_, request) = retry(&host, OLD_KID);
    let mac = mac_for(&host);
    assert_eq!(
        finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap(),
        unlocked(OLD_KID, "dev-mac", "prev", false)
    );
    assert_eq!(
        host.files(),
        (Some(OLD_KID.into()), Some("5c6d7e8f".into()), None)
    );
    assert_whole(&host, Some("next_in_the_way"));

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
    assert_whole(&host, None);

    // None: the reset.
    let host = locked_host();
    std::fs::remove_file(&host.cred.device_keys_sealed).unwrap();
    let error = host
        .agent
        .custody_unlock_begin(None, None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("no sealed keys"), "{error}");
}

// ------------------------------------------------------------ the review

/// Review I1 (probe P6): `.next`, `.prev` and no current file; the retry
/// opens a `.prev` custody doesn't record. It is current again and the
/// agent says so (not `via_prev`), so a `K` installs into it.
#[test]
fn the_retry_that_makes_prev_current_keeps_k_installable() {
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    file(&host, &host.cred.device_keys_next, "5c6d7e8f", &[0x55; 32]);
    let (_, _, _first) = ask(&host);
    let (_, request) = retry(&host, OLD_KID);
    let mac = custodian(&host, "dev-mac");
    let done = finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert!(!done.via_prev);
    assert!(!host.agent.custody_status().unwrap().via_prev);
    install_k(&host);
    // K went into the current file, under the released key.
    let sealed = SealedDeviceKeys::load_from(&host.cred.device_keys_sealed)
        .unwrap()
        .unwrap();
    let unlock_auth = UnlockAuthKey::load_from(&host.cred.unlock_auth_key)
        .unwrap()
        .unwrap();
    let (_, accounts) = sealed.open_with_accounts(&OLD_KEY, unlock_auth).unwrap();
    assert_eq!(accounts.kids(ACCOUNT), ["0123abcd"], "K sealed in");
}

/// Review M1 (probes P1, P1b): a `.next` that doesn't read is passed over
/// at the grant as at the request: a lone `.prev`, or the retry for
/// `.prev`, still unlocks.
#[test]
fn a_damaged_next_never_blocks_the_file_it_passed_over() {
    let host = locked_host();
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_prev).unwrap();
    private(&host.cred.device_keys_next, "{not json");
    let (challenge, kids, request) = ask(&host);
    assert_eq!(
        (challenge.storage_kid.as_str(), kids),
        (OLD_KID, vec![OLD_KID.to_string()])
    );
    let mac = custodian(&host, "dev-mac");
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    let current = SealedDeviceKeys::load_from(&host.cred.device_keys_sealed)
        .unwrap()
        .unwrap();
    assert_eq!(current.storage_kid, OLD_KID);

    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    private(&host.cred.device_keys_next, "{not json");
    let (challenge, _, _first) = ask(&host);
    assert_eq!(challenge.storage_kid, OLD_KID);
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
    // The kid no readable file carries, with one that doesn't read: that
    // is the host's refusal (`files_unreadable`), not `no_file`; with none
    // damaged, `no_file`. `E` is kept either way.
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let grant = mac.grant(&request, OLD_KID, &OLD_KEY);
    let good = std::fs::read_to_string(&host.cred.device_keys_sealed).unwrap();
    private(&host.cred.device_keys_sealed, "{not json");
    assert_eq!(code(finish(&host, &request, &grant)), "files_unreadable");
    std::fs::remove_file(&host.cred.device_keys_sealed).unwrap();
    assert_eq!(code(finish(&host, &request, &grant)), "no_file");
    private(&host.cred.device_keys_sealed, &good);
    finish(&host, &request, &grant).unwrap();
}

/// Review M2 (probe P4): custody's records that don't read record nothing
/// here, the cautious side for a swap: an unrecorded `.prev` beside the
/// current file stays `.prev` under `via_prev`.
#[test]
fn custody_records_that_dont_read_swap_nothing_in() {
    for damage in ["floor", "state"] {
        let host = locked_host();
        file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
        match damage {
            "floor" => private(&host.cred.custody_floor, "{damaged"),
            _ => {
                let mut raw: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&host.cred.trust).unwrap()).unwrap();
                raw["custody"] = serde_json::json!({"v": 9});
                private(&host.cred.trust, &raw.to_string());
            }
        }
        let (_, _, _first) = ask(&host);
        let (_, request) = retry(&host, "4e5f6a7b");
        let mac = custodian(&host, "dev-mac");
        assert_eq!(
            finish(
                &host,
                &request,
                &mac.grant(&request, "4e5f6a7b", &[0x44; 32])
            )
            .unwrap(),
            unlocked("4e5f6a7b", "dev-mac", "prev", true),
            "{damage}"
        );
        assert_eq!(
            host.files(),
            (Some(OLD_KID.into()), None, Some("4e5f6a7b".into())),
            "{damage}"
        );
    }
}

/// Review M6: a sealed file whose version or fields don't read, or whose
/// authenticated content doesn't parse, is the host's fault
/// (`files_unreadable`), never the grant's `open_failed`; `E` is kept.
#[test]
fn a_sealed_file_that_doesnt_read_is_the_hosts_fault() {
    use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, Payload};
    use chacha20poly1305::{Key, XChaCha20Poly1305};
    let host = locked_host();
    let (_, _, request) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    let grant = mac.grant(&request, OLD_KID, &OLD_KEY);
    let good = std::fs::read(&host.cred.device_keys_sealed).unwrap();
    let mut sealed = SealedDeviceKeys::load_from(&host.cred.device_keys_sealed)
        .unwrap()
        .unwrap();
    sealed.version = 2;
    sealed.save_to(&host.cred.device_keys_sealed).unwrap();
    assert_eq!(code(finish(&host, &request, &grant)), "files_unreadable");
    // Authenticated under the released key, but not device keys.
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&OLD_KEY));
    let nonce = XChaCha20Poly1305::generate_nonce(&mut rand::rngs::OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: b"not device keys",
                aad: &crate::memory::storage_key::device_keys_aad("host-a", OLD_KID),
            },
        )
        .unwrap();
    sealed.version = 1;
    sealed.nonce = base64(&nonce);
    sealed.ciphertext = base64(&ciphertext);
    sealed.save_to(&host.cred.device_keys_sealed).unwrap();
    assert_eq!(code(finish(&host, &request, &grant)), "files_unreadable");
    assert!(!custody_grant::refuses_the_grant("files_unreadable"));
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 1);
    // Repaired, the same grant unlocks.
    private(
        &host.cred.device_keys_sealed,
        std::str::from_utf8(&good).unwrap(),
    );
    finish(&host, &request, &grant).unwrap();
}

// ------------------------------------------------------- the I5 swap (I2)

/// The restored Station's case: two complete rotations, the current file
/// the second's (newer), `.prev` the first's (custody records it); the
/// custodian's newest copy is the first's, so the retry asks for it. The
/// host, the first kid, its key, the second kid, the retry's request and
/// the custodian's grant for it.
fn restored_station() -> (Host, String, String, SignedWire, UnlockGrantWire) {
    let mut host = Host::new("host-a", 7);
    let mut store = ReferenceStore::default();
    let (first, key1) = host.rotate(&mut store, 7);
    let (second, _) = host.rotate(&mut store, 7);
    host.restart();
    let (_, _, _first) = ask(&host);
    let (_, request) = retry(&host, &first.storage_kid);
    let grant = custodian(&host, "dev-mac").grant(&request, &first.storage_kid, &key1);
    (host, first.storage_kid, second.storage_kid, request, grant)
}

/// Each file's bytes, by name.
fn bytes(host: &Host) -> [Option<Vec<u8>>; 4] {
    [
        &host.cred.device_keys_sealed,
        &host.cred.device_keys_next,
        &host.cred.device_keys_prev,
        &host.cred.device_keys_swap,
    ]
    .map(|path| std::fs::read(path).ok())
}

/// Review I2: the swap is one atomic exchange of the two names where the
/// filesystem can (Linux `renameat2(RENAME_EXCHANGE)`, macOS
/// `renamex_np(RENAME_SWAP)`), else three steps through `.swap`; either
/// way the two files trade names byte for byte and nothing is left over.
#[test]
fn the_swap_trades_the_two_files_byte_for_byte() {
    for three_names in [false, true] {
        let (host, first, second, request, grant) = restored_station();
        let [current, _, prev, _] = bytes(&host);
        let _hook = three_names.then(custody_grant::without_exchange);
        assert_eq!(
            finish(&host, &request, &grant).unwrap(),
            unlocked(&first, "dev-mac", "prev", false)
        );
        assert_eq!(bytes(&host), [prev, None, current, None], "{three_names}");
        assert_eq!(host.files(), (Some(first), None, Some(second)));
        assert_whole(&host, None);
    }
    // The call itself, on this filesystem.
    let dir = tempfile::tempdir().unwrap();
    let paths = crate::paths::CredPaths::in_dir(dir.path());
    std::fs::create_dir_all(&paths.dir).unwrap();
    std::fs::write(&paths.device_keys_sealed, b"current").unwrap();
    std::fs::write(&paths.device_keys_prev, b"prev").unwrap();
    let mut moved = false;
    let swapped = custody_grant::swap_files(&paths, &mut moved).unwrap();
    assert!(moved);
    eprintln!("this filesystem's swap: {swapped:?}");
    assert_eq!(swapped, custody_grant::Swapped::Exchanged);
    assert_eq!(std::fs::read(&paths.device_keys_sealed).unwrap(), b"prev");
    assert_eq!(std::fs::read(&paths.device_keys_prev).unwrap(), b"current");
}

/// Review I2: a crash at each step of the three-name swap loses no file:
/// the agent's next start finishes it (past the move) or undoes it (before
/// it), byte for byte, and the host still unlocks.
#[test]
fn a_crash_at_each_step_of_the_swap_loses_no_file() {
    for point in ["swap_after_copy", "swap_after_move"] {
        let (mut host, first, second, request, grant) = restored_station();
        let [current, _, prev, _] = bytes(&host);
        {
            let _three = custody_grant::without_exchange();
            let _stop = custody_grant::stop_swap_at(point);
            let error = format!("{:#}", finish(&host, &request, &grant).unwrap_err());
            assert!(error.contains(&format!("crashed at {point}")), "{error}");
        }
        let after_crash = bytes(&host);
        match point {
            "swap_after_copy" => assert_eq!(
                after_crash,
                [current.clone(), None, prev.clone(), current.clone()]
            ),
            _ => assert_eq!(after_crash, [prev.clone(), None, None, current.clone()]),
        }
        host.restart();
        let expected = match point {
            // Undone: the files as they were.
            "swap_after_copy" => [current.clone(), None, prev.clone(), None],
            // Finished: the opened file current, the replaced one .prev.
            _ => [prev.clone(), None, current.clone(), None],
        };
        assert_eq!(bytes(&host), expected, "{point}");
        // The next unlock asks for the kid now current.
        let (challenge, _, _) = ask(&host);
        let kid = if point == "swap_after_copy" {
            &second
        } else {
            &first
        };
        assert_eq!(&challenge.storage_kid, kid, "{point}");
    }
}

/// Review I2: a write that fails (out of space) before anything moved
/// leaves the files as they were, `E` kept, and the resend swaps; a failure
/// past the move leaves the replaced file at `.swap`, and the resend
/// finishes that swap (the replaced file kept as `.prev`, not deleted as
/// a current grant's `.prev` is).
#[test]
fn a_failed_swap_loses_no_file_and_its_resend_finishes_it() {
    let (host, first, second, request, grant) = restored_station();
    let [current, _, prev, _] = bytes(&host);
    {
        let _three = custody_grant::without_exchange();
        let _full = crate::memory::crypto::fail_writes_to(&host.cred.device_keys_swap);
        assert!(finish(&host, &request, &grant).is_err());
    }
    assert_eq!(bytes(&host), [current.clone(), None, prev.clone(), None]);
    assert_eq!(host.agent.lock().unwrap().custody_unlocks(), 2);
    finish(&host, &request, &grant).unwrap();
    assert_eq!(bytes(&host), [prev.clone(), None, current.clone(), None]);

    let (host, first2, second2, request, grant) = restored_station();
    let [current, _, prev, _] = bytes(&host);
    {
        let _three = custody_grant::without_exchange();
        let _stop = custody_grant::stop_swap_at("swap_after_move");
        assert!(finish(&host, &request, &grant).is_err());
    }
    assert!(!host.agent.status().unwrap().unlocked);
    assert_eq!(
        finish(&host, &request, &grant).unwrap(),
        unlocked(&first2, "dev-mac", "current", false)
    );
    assert_eq!(bytes(&host), [prev, None, current, None]);
    assert_eq!(host.files(), (Some(first2), None, Some(second2)));
    assert_whole(&host, None);
    let _ = (first, second);
}

// ------------------------------------------------- the re-review (R1, R2, N1)

/// Re-review R1 (probe P8): a failure past the swap's move, then another
/// grant of the unlock (refused) whose recovery finishes the swap, then the
/// resend of the grant that began it: the opened file is current and the
/// replaced one is kept as `.prev`, as the swap keeps it (the unlock
/// remembers the kid it swapped in), never deleted as a current grant's
/// `.prev`.
#[test]
fn a_resend_after_the_files_moved_keeps_the_replaced_file() {
    let (host, first, second, request, grant) = restored_station();
    let [current, _, prev, _] = bytes(&host);
    {
        let _three = custody_grant::without_exchange();
        let _stop = custody_grant::stop_swap_at("swap_after_move");
        assert!(finish(&host, &request, &grant).is_err());
    }
    // Another finish first: a grant that doesn't read (refused), whose
    // recovery finishes the swap.
    let garbage = UnlockGrantWire {
        grant: SignedWire {
            statement: base64(b"not a grant"),
            signature: base64(&[1; 64]),
        },
        ..grant.clone()
    };
    assert_eq!(code(finish(&host, &request, &garbage)), "malformed");
    assert_eq!(bytes(&host), [prev.clone(), None, current.clone(), None]);
    // The resend: the replaced (newer) file stays .prev.
    assert_eq!(
        finish(&host, &request, &grant).unwrap(),
        unlocked(&first, "dev-mac", "current", false)
    );
    assert_eq!(bytes(&host), [prev, None, current, None]);
    assert_eq!(host.files(), (Some(first), None, Some(second)));
}

/// Re-review R2 (probes P9, P9b): a `.swap` beside a `.prev` is removed
/// only when its bytes are the current file's (a copy the swap's first
/// step wrote); any other (another file, or with no current file to prove
/// it a copy) is set aside as `.swap.kept-<ms>`, never deleted, at the
/// agent's start and before an unlock request alike.
#[test]
fn a_swap_file_that_isnt_a_proven_copy_is_set_aside() {
    let kept = |host: &Host| -> Vec<Vec<u8>> {
        let mut found: Vec<_> = std::fs::read_dir(&host.cred.dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("device_keys.sealed.swap.kept-")
            })
            .map(|e| std::fs::read(e.path()).unwrap())
            .collect();
        found.sort();
        found
    };
    // Another file at .swap, beside .prev and the current file.
    let mut host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    file(&host, &host.cred.device_keys_swap, "5c6d7e8f", &[0x55; 32]);
    let other = std::fs::read(&host.cred.device_keys_swap).unwrap();
    let [current, _, prev, _] = bytes(&host);
    host.restart();
    assert_eq!(bytes(&host), [current, None, prev, None]);
    assert_eq!(kept(&host), [other]);

    // No current file: the current file's bytes at .swap can't be proven
    // a copy (there is nothing to compare): set aside, by the next unlock
    // request.
    let host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    std::fs::rename(&host.cred.device_keys_sealed, &host.cred.device_keys_swap).unwrap();
    let was_current = std::fs::read(&host.cred.device_keys_swap).unwrap();
    let (challenge, _, _) = ask(&host);
    assert_eq!(challenge.storage_kid, "4e5f6a7b");
    assert!(!host.cred.device_keys_swap.exists());
    assert_eq!(kept(&host), [was_current]);

    // A copy of the current file: it goes.
    let mut host = locked_host();
    file(&host, &host.cred.device_keys_prev, "4e5f6a7b", &[0x44; 32]);
    std::fs::copy(&host.cred.device_keys_sealed, &host.cred.device_keys_swap).unwrap();
    host.restart();
    assert!(!host.cred.device_keys_swap.exists());
    assert!(kept(&host).is_empty());
}

/// Re-review N1: the agent's start settles the temps a crash left inside
/// the swap's first step by the same rule: a copy of the current file goes,
/// anything else is set aside.
#[test]
fn the_swaps_stale_temps_are_settled_at_the_start() {
    let mut host = locked_host();
    let temp = |n: u32| {
        host.cred
            .dir
            .join(format!(".device_keys.sealed.swap.0.{n}.0badf00d.tmp"))
    };
    let (copy, partial) = (temp(1), temp(2));
    std::fs::copy(&host.cred.device_keys_sealed, &copy).unwrap();
    std::fs::write(&partial, b"{\"version\":1,\"dev").unwrap();
    host.restart();
    assert!(!copy.exists() && !partial.exists());
    let kept: Vec<_> = std::fs::read_dir(&host.cred.dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("device_keys.sealed.swap.kept-")
        })
        .map(|e| std::fs::read(e.path()).unwrap())
        .collect();
    assert_eq!(kept, [b"{\"version\":1,\"dev".to_vec()]);
}

/// Row 9 (R48, `unlock_owed`): a custodian's v2 grant that unlocks the
/// agent (`custody_unlock_finish`) owes a custody rotation: the agent's
/// `custody_status.unlock_owed` is set, as for every unlock; a refused
/// grant leaves it unset, and a completion clears it.
#[test]
fn a_custodians_grant_owes_a_rotation() {
    let host = locked_host();
    assert!(!host.agent.custody_status().unwrap().unlock_owed, "locked");
    let (_, _, request) = ask(&host);
    let mac = custodian(&host, "dev-mac");
    let bad = mac.grant_edited(&request, OLD_KID, &OLD_KEY, |g| {
        g.signer = "dev-evil".into()
    });
    assert!(finish(&host, &request, &bad).is_err());
    assert!(!host.agent.custody_status().unwrap().unlock_owed, "refused");
    finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap();
    assert!(
        host.agent.custody_status().unwrap().unlock_owed,
        "unlocked by a custodian's grant"
    );
    let mut store = ReferenceStore::default();
    let copies = host.agent.custody_begin(T, Reason::Unlock).unwrap();
    put_all(&host, &mut store, &copies, 7);
    host.agent.custody_complete(vec![]).unwrap();
    assert!(
        !host.agent.custody_status().unwrap().unlock_owed,
        "completed"
    );
}

// ------------------------------------------------------------ lock states

/// An unlock for `session` (none: the whole host): its request.
fn ask_for(host: &Host, session: Option<&str>) -> SignedWire {
    let (challenge, _) = host.agent.custody_unlock_begin(session, None).unwrap();
    request_at(host, &challenge, now_secs())
}

/// The sessions the agent serves; none while it serves everyone.
fn served(host: &Host) -> Option<Vec<String>> {
    let open = host.agent.status().unwrap().open.expect("open");
    open.sessions.map(|ids| ids.into_iter().collect())
}

/// Whether the agent refuses a credential op of a caller in `session`
/// because its keys aren't open for it (a grant that isn't one is refused
/// otherwise).
fn shut(host: &Host, session: Option<&str>) -> bool {
    let nothing = crate::memory::grant::GrantWire {
        signed: SignedWire {
            statement: String::new(),
            signature: String::new(),
        },
        encapped_key: String::new(),
        ciphertext: String::new(),
    };
    code(host.agent.cred_hmacs(session, &nothing, vec![], vec![])) == "cred_locked"
}

/// A grant for one session opens the keys for that session's callers
/// alone; one for another session serves both; the session's end closes
/// them with the last, and an unlock that asks meanwhile goes on. A grant
/// for the whole host serves everyone, whatever session ends.
#[test]
fn a_session_grant_opens_the_keys_for_that_session_alone() {
    let host = locked_host();
    let mac = custodian(&host, "dev-mac");
    let open = |session: Option<&str>| {
        let request = ask_for(&host, session);
        finish(&host, &request, &mac.grant(&request, OLD_KID, &OLD_KEY)).unwrap()
    };
    open(Some("ses-1"));
    assert_eq!(served(&host), Some(vec!["ses-1".into()]));
    assert_eq!(
        host.agent.status().unwrap().open.unwrap().by.as_deref(),
        Some("dev-mac")
    );
    assert!(!shut(&host, Some("ses-1")));
    assert!(shut(&host, None) && shut(&host, Some("ses-2")));
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some("ses-1"), None)),
        "already_unlocked"
    );

    open(Some("ses-2"));
    assert_eq!(served(&host), Some(vec!["ses-1".into(), "ses-2".into()]));
    host.agent.session_ended("ses-1").unwrap();
    assert!(shut(&host, Some("ses-1")) && !shut(&host, Some("ses-2")));
    let whole = ask_for(&host, None);
    host.agent.session_ended("ses-2").unwrap();
    assert!(!host.agent.status().unwrap().unlocked, "the last one ended");
    assert!(shut(&host, Some("ses-2")));

    // The whole host's unlock asked before: its grant still opens.
    finish(&host, &whole, &mac.grant(&whole, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(served(&host), None);
    assert!(!shut(&host, None) && !shut(&host, Some("ses-2")));
    host.agent.session_ended("ses-2").unwrap();
    assert!(!shut(&host, None), "open for everyone");
    assert_eq!(
        code(host.agent.custody_unlock_begin(Some("ses-3"), None)),
        "already_unlocked"
    );
}

/// A custodian sends its grant on each path it has: the second copy finds
/// the unlock done, for a session as for the whole host, as long as the keys
/// are open for it.
#[test]
fn a_second_copy_of_a_grant_finds_the_unlock_done() {
    let host = locked_host();
    let mac = custodian(&host, "dev-mac");
    let one = ask_for(&host, Some("ses-1"));
    let grant = mac.grant(&one, OLD_KID, &OLD_KEY);
    finish(&host, &one, &grant).unwrap();
    assert_eq!(code(finish(&host, &one, &grant)), "already_unlocked");

    // Another session's grant leaves it so.
    let two = ask_for(&host, Some("ses-2"));
    finish(&host, &two, &mac.grant(&two, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(code(finish(&host, &one, &grant)), "already_unlocked");

    // The session ended, and with it what was open for it.
    host.agent.session_ended("ses-1").unwrap();
    assert_eq!(code(finish(&host, &one, &grant)), "no_unlock");

    let whole = ask_for(&host, None);
    let grant = mac.grant(&whole, OLD_KID, &OLD_KEY);
    finish(&host, &whole, &grant).unwrap();
    assert_eq!(code(finish(&host, &whole, &grant)), "already_unlocked");
}

/// A grant for the whole host while the keys are open for a session widens
/// them to everyone, and drops that session's other requests.
#[test]
fn a_whole_host_grant_widens_a_sessions() {
    let host = locked_host();
    let mac = custodian(&host, "dev-mac");
    let granted = |request: &SignedWire| mac.grant(request, OLD_KID, &OLD_KEY);
    let one = ask_for(&host, Some("ses-1"));
    let two = ask_for(&host, Some("ses-2"));
    let whole = ask_for(&host, None);
    finish(&host, &one, &granted(&one)).unwrap();
    finish(&host, &whole, &granted(&whole)).unwrap();
    assert_eq!(served(&host), None);
    assert_eq!(
        code(finish(&host, &two, &granted(&two))),
        "already_unlocked"
    );
    assert_whole(&host, None);
}

/// A grant for the whole host ends the lock by `atem cred lock`, whatever
/// the two clocks say; one for a session leaves it.
#[test]
fn a_whole_host_grant_ends_the_lock_by_command() {
    use crate::memory::host_lock;
    let host = locked_host();
    let mac = custodian(&host, "dev-mac");
    let since = || host_lock::load(&host.cred).command_since;
    host_lock::update(&host.cred, |kept| kept.command_since = Some(u64::MAX)).unwrap();
    let one = ask_for(&host, Some("ses-1"));
    finish(&host, &one, &mac.grant(&one, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(served(&host), Some(vec!["ses-1".into()]));
    assert_eq!(since(), Some(u64::MAX));
    let whole = ask_for(&host, None);
    finish(&host, &whole, &mac.grant(&whole, OLD_KID, &OLD_KEY)).unwrap();
    assert_eq!(served(&host), None);
    assert_eq!(since(), None);
}

/// While the newest lock statement has `locked` set, no grant opens the
/// keys; the same grant does once a newer statement cleared it.
#[test]
fn no_grant_opens_the_keys_while_a_manager_keeps_them_locked() {
    use crate::memory::host_lock::{self, Applied};
    use atem_client::account_key::SignedStatement;
    use atem_client::credentials::HostLock;
    let host = locked_host();
    let apply = |counter: u64, locked: bool| {
        let statement = HostLock {
            account: ACCOUNT.into(),
            signer: "dev-phone".into(),
            host_id: "host-a".into(),
            counter,
            locked,
            auto: true,
            time: 1,
        };
        let signed = SignedStatement {
            statement: statement.encode(),
            signature: vec![0; 64],
        };
        let applied = Applied {
            statement,
            signed,
            at: 1,
        };
        host_lock::update(&host.cred, |kept| kept.applied = Some(applied)).unwrap();
    };
    let request = ask_for(&host, None);
    let grant = custodian(&host, "dev-mac").grant(&request, OLD_KID, &OLD_KEY);
    apply(1, true);
    assert_eq!(
        code(finish(&host, &request, &grant)),
        custody_grant::LOCKED_BY_MANAGER
    );
    assert!(!host.agent.status().unwrap().unlocked);
    apply(2, false);
    finish(&host, &request, &grant).unwrap();
    assert_eq!(served(&host), None);
}

/// A host locked before its first custody rotation (its plain
/// `device_keys` file still there): the agent's next start doesn't open the
/// file, and no unlock is asked for keys no custodian holds.
#[test]
fn a_host_locked_before_its_first_rotation_stays_locked() {
    let mut host = Host::new("host-a", 7);
    host.keys.save_to(&host.cred.device_keys).unwrap();
    host.restart();
    assert!(host.agent.status().unwrap().unlocked, "as paired");
    crate::memory::host_lock::update(&host.cred, |kept| kept.command_since = Some(1)).unwrap();
    host.keys.save_to(&host.cred.device_keys).unwrap();
    host.restart();
    assert!(!host.agent.status().unwrap().unlocked);
    assert!(host.cred.device_keys.exists());
    let refused = host.agent.custody_unlock_begin(None, None).unwrap_err();
    assert!(
        refused.to_string().contains("pair again") || refused.to_string().contains("atem pair")
    );
}
