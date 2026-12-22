//! K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"): the host's
//! judgement of a manager's state and grant at its committed head, the
//! book of what counts, a manager's builders and the migration report,
//! through the public API, on the keys test chain (`support::keys`) and on
//! `keys/keys-v1.json`.
mod support;

use std::collections::BTreeSet;

use atem_client::account_key::{
    AccountStateV2, GrantStep, HostKeyIdentity, Installed, KGrantV2, KGrantWire, KeyBook, KeyCode,
    KeyMode, KeyNeed, KeyRefusal, KeySigned, KeyStatement, KeyStatementRequest, KeyStatus,
    MAX_PENDING, MigrationReport, Outcome, PENDING_TTL_MS, Rejudged, SignedStatement,
    check_k_grant, check_state, current_kid, k_grant_info, key_grant_request, key_state_request,
    listed_kids, migration_proof, migration_proof_input, migration_report, sign_key_statement,
    signer_key, state_hash, verify_migration_report,
};
use atem_client::encoding::{Hash32, enc};
use atem_client::hpke;
use atem_client::membership::Membership;
use atem_client::{KeyId, KeyProvider};
use support::keys::*;
use support::*;

/// `state` signed by `signer`'s `auth` key (as `key_id`'s owner).
fn sign_state(chain: &KeysChain, state: &AccountStateV2, key_id: &str) -> SignedStatement {
    SignedStatement {
        statement: state.encode(),
        signature: low_s(
            &chain
                .book
                .provider
                .sign(&KeyId::new(key_id), &state.signing_input())
                .unwrap(),
        ),
    }
}

fn state_by(signer: &str, mode: KeyMode, kid: &str) -> AccountStateV2 {
    AccountStateV2 {
        account: ACCOUNT.into(),
        signer: signer.into(),
        mode,
        kid: kid.into(),
    }
}

/// A state by `signer` (its own `auth` key).
fn state(chain: &KeysChain, signer: &str, mode: KeyMode, kid: &str) -> SignedStatement {
    sign_state(
        chain,
        &state_by(signer, mode, kid),
        &format!("{signer}/auth"),
    )
}

fn host() -> HostKeyIdentity {
    HostKeyIdentity {
        account_id: ACCOUNT.into(),
        device_id: HOST.into(),
        device_pub: host_device_pub(),
    }
}

/// A grant of `kid`'s `K` to host-a by `signer`, its statement edited by
/// `edit` before it is signed (the seal stays the host's).
fn grant_with(
    chain: &KeysChain,
    signer: &str,
    kid: &str,
    edit: &dyn Fn(&mut KGrantV2),
) -> KGrantWire {
    let info = k_grant_info(ACCOUNT, HOST, &host_device_pub(), kid);
    let sealed = hpke::seal(&host_device_pub(), &info, b"", &k_of(kid)).unwrap();
    let mut statement = KGrantV2 {
        account: ACCOUNT.into(),
        signer: signer.into(),
        device_id: HOST.into(),
        device_pub: host_device_pub(),
        kid: kid.into(),
        sealed_hash: sealed.hash(),
    };
    edit(&mut statement);
    KGrantWire {
        statement: statement.encode(),
        signature: low_s(
            &chain
                .book
                .provider
                .sign(
                    &KeyId::new(format!("{signer}/auth")),
                    &statement.signing_input(),
                )
                .unwrap(),
        ),
        encapped_key: sealed.enc.to_vec(),
        ciphertext: sealed.ct,
    }
}

fn grant(chain: &KeysChain, signer: &str, kid: &str) -> KGrantWire {
    grant_with(chain, signer, kid, &|_| {})
}

fn state_code(list: &Membership, signed: &SignedStatement) -> Result<KeyMode, KeyCode> {
    check_state(list, signed)
        .map(|s| s.mode)
        .map_err(|r| r.code)
}

fn grant_code(list: &Membership, wire: &KGrantWire) -> Result<String, KeyCode> {
    check_k_grant(list, &host(), wire)
        .map(|c| c.kid().to_owned())
        .map_err(|r| r.code)
}

/// P-256's order `n`, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// A P-256 signature with low S (an Ed25519 one as it is): the provider
/// gives either S, as a platform key does.
fn low_s(signature: &[u8]) -> Vec<u8> {
    // `s > n / 2` exactly when `2s > n`.
    let s = &signature[32..];
    let mut doubled = [0u8; 33];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let d = (s[i] as u16) * 2 + carry;
        doubled[i + 1] = d as u8;
        carry = d >> 8;
    }
    doubled[0] = carry as u8;
    let mut n = [0u8; 33];
    n[1..].copy_from_slice(&N);
    if doubled > n {
        high_s(signature)
    } else {
        signature.to_vec()
    }
}

/// The other-S twin of a P-256 signature (the same `r`, `n − s`).
fn high_s(signature: &[u8]) -> Vec<u8> {
    let s = &signature[32..];
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - s[i] as i16 - borrow;
        borrow = i16::from(d < 0);
        out[i] = d.rem_euclid(256) as u8;
    }
    [&signature[..32], &out[..]].concat()
}

// ------------------------------------------------------------ the chain

/// The chain the vectors are about: its k_backups order the kids, its
/// standings are the ones the judgement reads.
#[test]
fn the_chain_orders_the_kids() {
    let chain = KeysChain::build();
    assert_eq!(chain.head(), 17);
    for seq in [6, 7] {
        assert_eq!(current_kid(chain.at(seq)), None, "no key yet at {seq}");
        assert!(listed_kids(chain.at(seq)).is_empty());
    }
    for seq in 8..=10 {
        assert_eq!(current_kid(chain.at(seq)), Some(KID1));
        assert_eq!(listed_kids(chain.at(seq)), [KID1]);
    }
    for seq in 11..=16 {
        assert_eq!(current_kid(chain.at(seq)), Some(KID2));
        assert_eq!(listed_kids(chain.at(seq)), [KID2, KID1]);
    }
    assert_eq!(current_kid(chain.at(17)), Some(KID3));
    assert_eq!(listed_kids(chain.at(17)), [KID3, KID2, KID1]);
    assert!(chain.at(15).host("host-b").is_some());
    assert!(chain.at(16).host("host-b").is_none());
    assert!(chain.at(16).removed_host("host-b").is_some());
    assert!(is_p256(&chain.public("dev-laptop/auth")));
}

// ------------------------------------------------------------ the signer

/// Step 2 at each head: a custodian (a P-256 manager in effect) signs;
/// absent is pending; anything else the list names is refused.
#[test]
fn the_signers_standing() {
    let chain = KeysChain::build();
    let at = |seq: u64, signer: &str| {
        signer_key(chain.at(seq), signer)
            .map(|_| ())
            .map_err(|r| r.code)
    };
    assert_eq!(at(8, "dev-mac"), Ok(()));
    assert_eq!(
        at(8, "dev-phone"),
        Ok(()),
        "a custodian before its demotion"
    );
    assert_eq!(
        at(9, "dev-phone"),
        Err(KeyCode::SignerNotManager),
        "demoted"
    );
    assert_eq!(
        at(8, "dev-desk"),
        Err(KeyCode::SignerNotP256),
        "an Ed25519 manager"
    );
    assert_eq!(at(8, "dev-ipad"), Err(KeyCode::SignerNotManager), "removed");
    assert_eq!(
        at(8, "svc-discord"),
        Err(KeyCode::SignerNotManager),
        "a service"
    );
    assert_eq!(at(8, "host-a"), Err(KeyCode::SignerNotManager), "a host");
    assert_eq!(
        at(8, "recovery"),
        Err(KeyCode::SignerNotManager),
        "the recovery key"
    );
    assert_eq!(
        at(9, "dev-laptop"),
        Err(KeyCode::SignerUnknown),
        "not added yet"
    );
    assert_eq!(at(10, "dev-laptop"), Ok(()));
    assert_eq!(
        at(12, "dev-laptop"),
        Err(KeyCode::SignerNotManager),
        "removed"
    );
    assert_eq!(
        at(13, "dev-newmac"),
        Err(KeyCode::SignerNotManager),
        "a pending recovery_add"
    );
    assert_eq!(
        at(14, "dev-newmac"),
        Err(KeyCode::SignerNotManager),
        "a cancelled one"
    );
    assert_eq!(
        at(12, "dev-newmac"),
        Err(KeyCode::SignerUnknown),
        "before its recovery_add"
    );
    assert_eq!(at(14, "dev-nobody"), Err(KeyCode::SignerUnknown));
    // A host before it is added is absent (pending); a current host and a
    // removed one are refused.
    assert_eq!(
        at(14, "host-b"),
        Err(KeyCode::SignerUnknown),
        "not added yet"
    );
    assert_eq!(at(15, "host-b"), Err(KeyCode::SignerNotManager), "a host");
    assert_eq!(
        at(16, "host-b"),
        Err(KeyCode::SignerNotManager),
        "a removed host"
    );
}

// ------------------------------------------------------------ the order

/// The first failing step decides: a malformed statement by an absent
/// signer is `malformed`; an absent signer with a bad signature is pending
/// (the signature can't be checked yet); a bad signature beats the account
/// and the kid.
#[test]
fn the_first_failing_step_decides() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let malformed = SignedStatement {
        statement: b"not a statement".to_vec(),
        signature: vec![0; 64],
    };
    assert_eq!(state_code(list, &malformed), Err(KeyCode::Malformed));
    let absent = SignedStatement {
        statement: state_by("dev-nobody", KeyMode::On, KID2).encode(),
        signature: vec![0; 64],
    };
    assert_eq!(state_code(list, &absent), Err(KeyCode::SignerUnknown));
    // A bad signature on another account's state for an unlisted kid.
    let wrong = AccountStateV2 {
        account: "acct-other".into(),
        ..state_by("dev-mac", KeyMode::On, "00000000")
    };
    let forged = SignedStatement {
        statement: wrong.encode(),
        signature: vec![1; 64],
    };
    assert_eq!(state_code(list, &forged), Err(KeyCode::BadSignature));
    // Signed, another account and an unlisted kid: the account.
    let signed = sign_state(&chain, &wrong, "dev-mac/auth");
    assert_eq!(state_code(list, &signed), Err(KeyCode::Mismatch));
    // A grant: the same order.
    let mut g = grant(&chain, "dev-mac", KID2);
    let mut statement = KGrantV2::parse(&g.statement).unwrap();
    statement.signer = "dev-nobody".into();
    g.statement = statement.encode();
    assert_eq!(grant_code(list, &g), Err(KeyCode::SignerUnknown));
    g.statement.push(0);
    assert_eq!(grant_code(list, &g), Err(KeyCode::Malformed));
}

/// Step 3: 64 bytes, low S, the signer's own key over the statement.
#[test]
fn the_signature_is_the_signers_low_s() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let good = state(&chain, "dev-mac", KeyMode::Enabling, KID2);
    assert_eq!(state_code(list, &good), Ok(KeyMode::Enabling));
    let high = SignedStatement {
        signature: high_s(&good.signature),
        ..good.clone()
    };
    assert_ne!(high.signature, good.signature);
    assert_eq!(
        state_code(list, &high),
        Err(KeyCode::BadSignature),
        "a high S"
    );
    let short = SignedStatement {
        signature: good.signature[..63].to_vec(),
        ..good.clone()
    };
    assert_eq!(state_code(list, &short), Err(KeyCode::BadSignature));
    // Another manager's key over dev-mac's statement.
    let other = sign_state(
        &chain,
        &state_by("dev-mac", KeyMode::Enabling, KID2),
        "dev-phone/auth",
    );
    assert_eq!(state_code(list, &other), Err(KeyCode::BadSignature));
    // The signature of another statement.
    let on = state(&chain, "dev-mac", KeyMode::On, KID2);
    let swapped = SignedStatement {
        signature: on.signature,
        ..good
    };
    assert_eq!(state_code(list, &swapped), Err(KeyCode::BadSignature));
}

// ------------------------------------------------------------ the kid

/// Step 5 of a state: only `kids[0]` counts; an unlisted kid (or no
/// `k_backup` yet) is pending, a listed older kid refused for good.
#[test]
fn a_state_names_the_current_kid() {
    let chain = KeysChain::build();
    let s1 = state(&chain, "dev-mac", KeyMode::On, KID1);
    let s2 = state(&chain, "dev-mac", KeyMode::Enabling, KID2);
    assert_eq!(
        state_code(chain.at(7), &s1),
        Err(KeyCode::KidNotListed),
        "no k_backup yet"
    );
    assert_eq!(state_code(chain.at(8), &s1), Ok(KeyMode::On));
    assert_eq!(state_code(chain.at(10), &s2), Err(KeyCode::KidNotListed));
    assert_eq!(state_code(chain.at(11), &s2), Ok(KeyMode::Enabling));
    assert_eq!(
        state_code(chain.at(11), &s1),
        Err(KeyCode::NotCurrentKid),
        "listed, not current"
    );
    let unlisted = state(&chain, "dev-mac", KeyMode::On, "00000000");
    assert_eq!(
        state_code(chain.at(11), &unlisted),
        Err(KeyCode::KidNotListed)
    );
    // A state by a removed manager at the head that removed it: refused,
    // whatever its kid.
    let laptop = state(&chain, "dev-laptop", KeyMode::Enabling, KID2);
    assert_eq!(state_code(chain.at(11), &laptop), Ok(KeyMode::Enabling));
    assert_eq!(
        state_code(chain.at(12), &laptop),
        Err(KeyCode::SignerNotManager)
    );
    // A frozen list is judged at its last committed head.
    let frozen = chain.frozen_at(11);
    assert_eq!(state_code(&frozen, &s2), Ok(KeyMode::Enabling));
    assert_eq!(state_code(&frozen, &laptop), Ok(KeyMode::Enabling));
}

/// Step 5 of a grant: any listed kid.
#[test]
fn a_grant_names_a_listed_kid() {
    let chain = KeysChain::build();
    assert_eq!(
        grant_code(chain.at(7), &grant(&chain, "dev-mac", KID1)),
        Err(KeyCode::KidNotListed)
    );
    assert_eq!(
        grant_code(chain.at(8), &grant(&chain, "dev-mac", KID1)),
        Ok(KID1.into())
    );
    assert_eq!(
        grant_code(chain.at(8), &grant(&chain, "dev-mac", KID2)),
        Err(KeyCode::KidNotListed)
    );
    assert_eq!(
        grant_code(chain.at(11), &grant(&chain, "dev-mac", KID2)),
        Ok(KID2.into())
    );
    assert_eq!(
        grant_code(chain.at(11), &grant(&chain, "dev-mac", KID1)),
        Ok(KID1.into()),
        "an older listed kid"
    );
    assert_eq!(
        grant_code(chain.at(9), &grant(&chain, "dev-phone", KID1)),
        Err(KeyCode::SignerNotManager)
    );
    assert_eq!(
        grant_code(chain.at(9), &grant(&chain, "dev-laptop", KID1)),
        Err(KeyCode::SignerUnknown)
    );
}

// ------------------------------------------------------------ the host

/// Step 4: the account (the list's and the host's), the host's own id and
/// pinned device key, the seal's hash.
#[test]
fn a_grant_names_this_host_and_its_seal() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    for (what, edit) in [
        (
            "another account",
            Box::new(|g: &mut KGrantV2| g.account = "acct-other".into())
                as Box<dyn Fn(&mut KGrantV2)>,
        ),
        (
            "another host",
            Box::new(|g: &mut KGrantV2| g.device_id = "host-b".into()),
        ),
        (
            "another device key",
            Box::new(|g: &mut KGrantV2| g.device_pub = [9; 32]),
        ),
        (
            "another seal",
            Box::new(|g: &mut KGrantV2| g.sealed_hash = Hash32([9; 32])),
        ),
    ] {
        let wire = grant_with(&chain, "dev-mac", KID2, &*edit);
        assert_eq!(grant_code(list, &wire), Err(KeyCode::Mismatch), "{what}");
    }
    // The seal changed after signing: its hash isn't the statement's.
    let mut wire = grant(&chain, "dev-mac", KID2);
    wire.ciphertext[0] ^= 1;
    assert_eq!(grant_code(list, &wire), Err(KeyCode::Mismatch));
    // A host of another account than its list's.
    let other = HostKeyIdentity {
        account_id: "acct-other".into(),
        ..host()
    };
    assert_eq!(
        check_k_grant(list, &other, &grant(&chain, "dev-mac", KID2)).map_err(|r| r.code),
        Err(KeyCode::Mismatch)
    );
}

/// Steps 7: the device key opens the seal to the 32-byte `K`; another key,
/// or a plaintext of another length, is `open_failed`.
#[test]
fn the_device_key_opens_a_grant() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let checked = check_k_grant(list, &host(), &grant(&chain, "dev-mac", KID2)).unwrap();
    assert_eq!(checked.signer(), "dev-mac");
    assert_eq!(checked.kid(), KID2);
    assert_eq!(
        checked.info(),
        k_grant_info(ACCOUNT, HOST, &host_device_pub(), KID2)
    );
    let opened_key = checked.open_with_secret(&host_device_secret()).unwrap();
    assert_eq!(*opened_key.bytes(), k_of(KID2));
    // Its Debug never prints K.
    assert_eq!(format!("{opened_key:?}"), "OpenedKey(..)");
    // Through the provider's open, as an app or the agent may.
    let opened = chain
        .book
        .provider
        .hpke_open(
            &KeyId::new("host-a/device"),
            checked.encapped_key(),
            checked.ciphertext(),
            checked.info(),
            b"",
        )
        .unwrap();
    assert_eq!(
        *checked.finish_open(Some(&opened)).unwrap().bytes(),
        k_of(KID2)
    );
    assert_eq!(
        checked
            .open_with_secret(&[3; 32])
            .map(|_| ())
            .map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    assert_eq!(
        checked.finish_open(None).map(|_| ()).map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    assert_eq!(
        checked
            .finish_open(Some(&[1; 31]))
            .map(|_| ())
            .map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    // A grant whose seal holds 31 bytes: signed, listed, but not a key.
    let info = k_grant_info(ACCOUNT, HOST, &host_device_pub(), KID2);
    let sealed = hpke::seal(&host_device_pub(), &info, b"", &[5; 31]).unwrap();
    let statement = KGrantV2 {
        account: ACCOUNT.into(),
        signer: "dev-mac".into(),
        device_id: HOST.into(),
        device_pub: host_device_pub(),
        kid: KID2.into(),
        sealed_hash: sealed.hash(),
    };
    let wire = KGrantWire {
        statement: statement.encode(),
        signature: low_s(
            &chain
                .book
                .provider
                .sign(&KeyId::new("dev-mac/auth"), &statement.signing_input())
                .unwrap(),
        ),
        encapped_key: sealed.enc.to_vec(),
        ciphertext: sealed.ct,
    };
    let checked = check_k_grant(list, &host(), &wire).unwrap();
    assert_eq!(
        checked
            .open_with_secret(&host_device_secret())
            .map(|_| ())
            .map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    // Its wire comes back exactly (the book keeps it while locked).
    assert_eq!(checked.wire(), wire);
    // R-2: KID2's K sealed to the same device key under v1's info
    // (`atem-grant-info-v1`), the v2 statement naming that seal: signed,
    // listed, but the seal doesn't open under v2's info.
    let v1_info = enc(&[
        b"atem-grant-info-v1",
        ACCOUNT.as_bytes(),
        b"K",
        HOST.as_bytes(),
        &host_device_pub(),
        KID2.as_bytes(),
        b"",
    ]);
    let sealed = hpke::seal(&host_device_pub(), &v1_info, b"", &k_of(KID2)).unwrap();
    let statement = KGrantV2 {
        sealed_hash: sealed.hash(),
        ..statement
    };
    let wire = KGrantWire {
        statement: statement.encode(),
        signature: low_s(
            &chain
                .book
                .provider
                .sign(&KeyId::new("dev-mac/auth"), &statement.signing_input())
                .unwrap(),
        ),
        encapped_key: sealed.enc.to_vec(),
        ciphertext: sealed.ct,
    };
    let checked = check_k_grant(list, &host(), &wire).unwrap();
    assert_eq!(
        checked
            .open_with_secret(&host_device_secret())
            .map(|_| ())
            .map_err(|r| r.code),
        Err(KeyCode::OpenFailed),
        "a v1 seal never opens under a v2 statement"
    );
}

// ------------------------------------------------------------ the book

fn held(kids: &[&str]) -> BTreeSet<String> {
    kids.iter().map(|k| (*k).to_owned()).collect()
}

const NOW: u64 = JUDGE_NOW;

/// No `k_backup`: no key yet. Nothing counts, nothing is sealed, nothing is
/// asked.
#[test]
fn no_k_backup_is_no_key_yet() {
    let chain = KeysChain::build();
    let book = KeyBook::new(ACCOUNT);
    let status = book.status(chain.at(7), &held(&[KID1]), false, NOW);
    assert_eq!(status.current_kid, None);
    assert!(status.listed.is_empty());
    assert_eq!(status.state, None);
    assert_eq!(status.need, None);
    assert_eq!(status.lacking, None);
    assert!(status.held.is_empty(), "a key no k_backup lists isn't held");
    assert!(!status.may_seal());
    assert!(!status.may_open(KID1));
    assert_eq!(status.head, chain.at(7).head());
}

/// `on` supersedes `enabling` for one kid; a state already applied (or a
/// weaker one) is `duplicate`, whoever signed it.
#[test]
fn on_supersedes_enabling() {
    let chain = KeysChain::build();
    let list = chain.at(8);
    let mut book = KeyBook::new(ACCOUNT);
    let enabling = state(&chain, "dev-mac", KeyMode::Enabling, KID1);
    let on = state(&chain, "dev-mac", KeyMode::On, KID1);
    assert_eq!(book.offer_state(list, &enabling, NOW), Outcome::Applied);
    assert_eq!(book.offer_state(list, &enabling, NOW), Outcome::Duplicate);
    assert_eq!(
        book.status(list, &held(&[KID1]), false, NOW).state,
        Some(KeyMode::Enabling)
    );
    assert_eq!(book.offer_state(list, &on, NOW), Outcome::Applied);
    assert_eq!(
        book.status(list, &held(&[KID1]), false, NOW).state,
        Some(KeyMode::On)
    );
    // Another custodian's enabling and on: duplicates.
    let phone = state(&chain, "dev-phone", KeyMode::Enabling, KID1);
    assert_eq!(book.offer_state(list, &phone, NOW), Outcome::Duplicate);
    let phone_on = state(&chain, "dev-phone", KeyMode::On, KID1);
    assert_eq!(book.offer_state(list, &phone_on, NOW), Outcome::Duplicate);
    assert_eq!(book.applied().len(), 2);
    // A refusal keeps nothing.
    let desk = state(&chain, "dev-desk", KeyMode::On, KID1);
    assert_eq!(
        book.offer_state(list, &desk, NOW).code(),
        Some(KeyCode::SignerNotP256)
    );
    assert_eq!(book.pending().count(), 0);
}

/// What was applied stays applied: a state keeps counting after its signer
/// is removed; a new `k_backup` stops the old kid's state counting.
#[test]
fn an_applied_state_outlives_its_signer_not_its_kid() {
    let chain = KeysChain::build();
    let host = host();
    let mut book = KeyBook::new(ACCOUNT);
    let laptop = state(&chain, "dev-laptop", KeyMode::Enabling, KID2);
    assert_eq!(
        book.offer_state(chain.at(11), &laptop, NOW),
        Outcome::Applied
    );
    let r = book.list_moved(chain.at(12), &host, false, NOW);
    assert_eq!(r, Rejudged::default());
    let status = book.status(chain.at(12), &held(&[KID2, KID1]), false, NOW);
    assert_eq!(
        status.state,
        Some(KeyMode::Enabling),
        "dev-laptop removed at 12"
    );
    // A new k_backup: KID1's `on` stops counting at 11.
    let mut book = KeyBook::new(ACCOUNT);
    let on1 = state(&chain, "dev-mac", KeyMode::On, KID1);
    assert_eq!(book.offer_state(chain.at(8), &on1, NOW), Outcome::Applied);
    assert_eq!(
        book.status(chain.at(10), &held(&[KID1]), false, NOW).state,
        Some(KeyMode::On)
    );
    book.list_moved(chain.at(11), &host, false, NOW);
    let status = book.status(chain.at(11), &held(&[KID1]), false, NOW);
    assert_eq!(status.current_kid.as_deref(), Some(KID2));
    assert_eq!(status.state, None);
    assert_eq!(status.lacking.as_deref(), Some(KID2));
    assert_eq!(status.need, Some(KeyNeed::Grant));
    assert_eq!(status.held, [KID1], "KID1 still listed, so still held");
    assert_eq!(book.applied().len(), 1, "KID1 is still listed: kept");
}

/// Pending items are judged again when the list moves: an absent signer
/// added, then a kid committed.
#[test]
fn pending_items_are_judged_again_at_a_later_head() {
    let chain = KeysChain::build();
    let host = host();
    let mut book = KeyBook::new(ACCOUNT);
    let laptop = state(&chain, "dev-laptop", KeyMode::Enabling, KID2);
    let id = laptop.statement_hash();
    assert_eq!(
        book.offer_state(chain.at(9), &laptop, NOW),
        Outcome::Pending(KeyCode::SignerUnknown)
    );
    // Offered again: still one copy.
    assert_eq!(
        book.offer_state(chain.at(9), &laptop, NOW + 1),
        Outcome::Pending(KeyCode::SignerUnknown)
    );
    assert_eq!(book.pending().count(), 1);
    let r = book.list_moved(chain.at(10), &host, false, NOW + 2);
    assert!(r.states.is_empty(), "still pending");
    let kept: Vec<_> = book.pending().collect();
    assert_eq!(
        kept[0].code,
        KeyCode::KidNotListed,
        "the signer is known now"
    );
    assert_eq!(kept[0].kept_at, NOW, "its first time kept");
    assert_eq!(kept[0].id(), id);
    let r = book.list_moved(chain.at(11), &host, false, NOW + 3);
    assert_eq!(r.states, [(id, Outcome::Applied)]);
    assert_eq!(book.pending().count(), 0);
    assert_eq!(
        book.status(chain.at(11), &held(&[KID2]), false, NOW).state,
        Some(KeyMode::Enabling)
    );
    // Judged again and refused: a pending state whose kid is no longer
    // current by then.
    let mut book = KeyBook::new(ACCOUNT);
    let late = state(&chain, "dev-laptop", KeyMode::On, KID1);
    assert_eq!(
        book.offer_state(chain.at(9), &late, NOW),
        Outcome::Pending(KeyCode::SignerUnknown)
    );
    let r = book.list_moved(chain.at(11), &host, false, NOW);
    assert_eq!(r.states.len(), 1);
    assert_eq!(r.states[0].1.code(), Some(KeyCode::NotCurrentKid));
    assert_eq!(book.pending().count(), 0);
    // A grant for a kid not committed yet, opened once it is.
    let mut book = KeyBook::new(ACCOUNT);
    let g = grant(&chain, "dev-mac", KID2);
    assert_eq!(
        book.offer_grant(chain.at(10), &host, &g, false, NOW),
        GrantStep::Done(Outcome::Pending(KeyCode::KidNotListed))
    );
    let r = book.list_moved(chain.at(11), &host, false, NOW);
    assert_eq!(r.grants_to_open.len(), 1);
    assert_eq!(r.grants_to_open[0].kid(), KID2);
    assert_eq!(book.pending().count(), 1, "until the install settles it");
    book.settle_grant(&g, &Outcome::Refused(KeyRefusal::malformed("x")));
    assert_eq!(book.pending().count(), 0);
    // The same grant pending, then offered again at a head where it opens:
    // settled, no pending copy is left to count or open again.
    let mut book = KeyBook::new(ACCOUNT);
    book.offer_grant(chain.at(10), &host, &g, false, NOW);
    assert_eq!(book.pending().count(), 1);
    let GrantStep::Open(_) = book.offer_grant(chain.at(11), &host, &g, false, NOW) else {
        panic!("opens at 11")
    };
    book.settle_grant(&g, &Outcome::Applied);
    assert_eq!(book.pending().count(), 0);
    assert_eq!(
        book.list_moved(chain.at(11), &host, false, NOW),
        Rejudged::default()
    );
    // M7(b): a pending item whose signer is removed by the time it is
    // judged again is refused at the new head, never applied on its old
    // judgement.
    let mut book = KeyBook::new(ACCOUNT);
    let laptop = state(&chain, "dev-laptop", KeyMode::Enabling, KID2);
    assert_eq!(
        book.offer_state(chain.at(9), &laptop, NOW),
        Outcome::Pending(KeyCode::SignerUnknown)
    );
    let r = book.list_moved(chain.at(12), &host, false, NOW);
    assert_eq!(r.states.len(), 1);
    assert_eq!(r.states[0].1.code(), Some(KeyCode::SignerNotManager));
    assert!(book.applied().is_empty());
    assert_eq!(book.pending().count(), 0);
}

/// A grant offered while the cred agent is locked is kept pending
/// (`locked`) and handed back to open at the unlock.
#[test]
fn locked_grants_are_opened_at_the_unlock() {
    let chain = KeysChain::build();
    let host = host();
    let list = chain.at(11);
    let mut book = KeyBook::new(ACCOUNT);
    let g = grant(&chain, "dev-mac", KID2);
    assert_eq!(
        book.offer_grant(list, &host, &g, true, NOW),
        GrantStep::Done(Outcome::Pending(KeyCode::Locked))
    );
    // Still locked when the list moves: still pending.
    let r = book.list_moved(list, &host, true, NOW);
    assert!(r.grants_to_open.is_empty());
    assert_eq!(book.pending().count(), 1);
    // The unlock.
    let r = book.list_moved(list, &host, false, NOW);
    assert_eq!(r.grants_to_open.len(), 1);
    assert_eq!(r.grants_to_open[0].wire(), g);
    assert_eq!(
        *r.grants_to_open[0]
            .open_with_secret(&host_device_secret())
            .unwrap()
            .bytes(),
        k_of(KID2)
    );
    // Kept pending until its install settles it: an install that fails
    // loses nothing.
    assert_eq!(book.pending().count(), 1);
    book.settle_grant(&g, &Outcome::Pending(KeyCode::Locked));
    assert_eq!(
        book.pending().count(),
        1,
        "a pending outcome settles nothing"
    );
    book.settle_grant(&g, &Outcome::Applied);
    assert_eq!(book.pending().count(), 0);
    // A grant that doesn't verify isn't kept, locked or not.
    let mut bad = g.clone();
    bad.signature = vec![1; 64];
    assert_eq!(
        book.offer_grant(list, &host, &bad, true, NOW),
        GrantStep::Done(Outcome::Refused(KeyRefusal::new(
            KeyCode::BadSignature,
            "the signature doesn't verify with the signer's auth_key (64 bytes, low S)"
        )))
    );
    assert_eq!(book.pending().count(), 0);
    // Step 8: what the install did.
    assert_eq!(Outcome::of_installed(Installed::New), Outcome::Applied);
    assert_eq!(Outcome::of_installed(Installed::Same), Outcome::Duplicate);
    assert_eq!(
        Outcome::of_installed(Installed::Conflict).code(),
        Some(KeyCode::KeyConflict)
    );
}

/// At most 8 pending items: a ninth drops the oldest. Each is kept 24 h.
#[test]
fn pending_items_are_bounded_in_number_and_time() {
    let chain = KeysChain::build();
    let host = host();
    let list = chain.at(11);
    let mut book = KeyBook::new(ACCOUNT);
    let items: Vec<SignedStatement> = (0..9)
        .map(|i| state(&chain, "dev-mac", KeyMode::Enabling, &format!("0000000{i}")))
        .collect();
    for (i, item) in items.iter().enumerate() {
        assert_eq!(
            book.offer_state(list, item, NOW + i as u64),
            Outcome::Pending(KeyCode::KidNotListed)
        );
    }
    assert_eq!(book.pending().count(), MAX_PENDING);
    assert_eq!(book.take_dropped(), [items[0].statement_hash()]);
    assert_eq!(book.take_dropped(), Vec::<Hash32>::new());
    assert_eq!(
        book.pending().next().unwrap().id(),
        items[1].statement_hash()
    );
    // items[1] was kept at NOW + 1: past its 24 h, a status no longer
    // counts it, even before anything expires it.
    let held_none = held(&[]);
    assert_eq!(book.status(list, &held_none, false, NOW).pending, 8);
    assert_eq!(
        book.status(list, &held_none, false, NOW + 1 + PENDING_TTL_MS)
            .pending,
        7
    );
    // It goes 24 h later, the others after.
    let r = book.list_moved(list, &host, false, NOW + 1 + PENDING_TTL_MS);
    assert_eq!(r.dropped, [items[1].statement_hash()]);
    assert_eq!(book.pending().count(), 7);
    let r = book.list_moved(list, &host, false, NOW + 9 + PENDING_TTL_MS);
    assert_eq!(r.dropped.len(), 7);
    assert_eq!(book.pending().count(), 0);
    // The dropped list waiting for the log is bounded: the oldest go.
    let mut book = KeyBook::new(ACCOUNT);
    let many: Vec<SignedStatement> = (0..80)
        .map(|i| state(&chain, "dev-mac", KeyMode::Enabling, &format!("1000{i:04}")))
        .collect();
    for item in &many {
        book.offer_state(list, item, NOW);
    }
    let dropped = book.take_dropped();
    assert_eq!(dropped.len(), atem_client::account_key::MAX_DROPPED);
    assert_eq!(dropped.last(), Some(&many[71].statement_hash()));
}

/// What the host may seal and open (Atem's reading R-9), and what it needs
/// (R-13).
#[test]
fn what_the_host_may_seal_and_open() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let mut book = KeyBook::new(ACCOUNT);
    let status = book.status(list, &held(&[]), false, NOW);
    assert_eq!(status.need, Some(KeyNeed::Grant));
    assert_eq!(status.lacking.as_deref(), Some(KID2));
    assert!(!status.may_seal());
    let status = book.status(list, &held(&[KID2, KID1]), false, NOW);
    assert_eq!(status.need, Some(KeyNeed::State), "K held, no state counts");
    assert_eq!(status.held, [KID2, KID1]);
    assert!(!status.may_seal(), "no state counts");
    assert!(status.may_open(KID2));
    assert!(status.may_open(KID1));
    assert!(!status.may_open("00000000"));
    book.offer_state(
        list,
        &state(&chain, "dev-mac", KeyMode::Enabling, KID2),
        NOW,
    );
    let status = book.status(list, &held(&[KID2, KID1]), false, NOW);
    assert_eq!(status.need, None);
    assert!(status.may_seal());
    assert!(status.may_open(KID1), "an older kid opens until on");
    book.offer_state(list, &state(&chain, "dev-mac", KeyMode::On, KID2), NOW);
    let status = book.status(list, &held(&[KID2, KID1]), false, NOW);
    assert!(status.may_seal());
    assert!(status.may_open(KID2));
    assert!(!status.may_open(KID1), "after on, an older kid is refused");
    // Locked: nothing held, nothing lacking, nothing asked.
    let status = book.status(list, &held(&[KID2, KID1]), true, NOW);
    assert!(status.locked);
    assert!(status.held.is_empty());
    assert_eq!(status.lacking, None);
    assert_eq!(status.need, None);
    assert!(!status.may_seal());
    assert!(!status.may_open(KID2));
    // A frozen list: nothing asked.
    let frozen = chain.frozen_at(11);
    assert_eq!(book.status(&frozen, &held(&[]), false, NOW).need, None);
    assert_eq!(
        book.status(&frozen, &held(&[]), false, NOW)
            .lacking
            .as_deref(),
        Some(KID2)
    );
    // The status reads back.
    let status = book.status(list, &held(&[KID1]), false, NOW);
    assert_eq!(
        KeyStatus::from_json(&status.to_json()),
        Some(status.clone())
    );
    let mut v = status.to_json();
    v["need"] = serde_json::json!("off");
    assert_eq!(KeyStatus::from_json(&v), None);
    // Another account's list: no state counts.
    assert_eq!(KeyBook::new("acct-other").counting_state(list), None);
}

/// R-9 as amended: an applied `on` retires, for good, every kid the
/// newest `k_backup` lists after its own. A later rotation that keeps the
/// old kid listed never reopens it; the kid before the new one opens until
/// the new one's `on`.
#[test]
fn an_on_retires_the_older_kids_for_good() {
    let chain = KeysChain::build();
    let host = host();
    let all = held(&[KID3, KID2, KID1]);
    let mut book = KeyBook::new(ACCOUNT);
    book.offer_state(
        chain.at(8),
        &state(&chain, "dev-mac", KeyMode::On, KID1),
        NOW,
    );
    assert!(book.retired().is_empty(), "nothing listed after KID1 at 8");
    book.list_moved(chain.at(11), &host, false, NOW);
    let status = book.status(chain.at(11), &all, false, NOW);
    assert!(status.may_open(KID1), "KID2 has no on yet");
    book.offer_state(
        chain.at(11),
        &state(&chain, "dev-mac", KeyMode::Enabling, KID2),
        NOW,
    );
    book.offer_state(
        chain.at(11),
        &state(&chain, "dev-mac", KeyMode::On, KID2),
        NOW,
    );
    assert_eq!(book.retired().iter().collect::<Vec<_>>(), [KID1]);
    let status = book.status(chain.at(11), &all, false, NOW);
    assert_eq!(status.retired, [KID1]);
    assert!(!status.may_open(KID1));
    // The next rotation lists KID1 again: it stays refused.
    book.list_moved(chain.at(17), &host, false, NOW);
    let status = book.status(chain.at(17), &all, false, NOW);
    assert_eq!(status.current_kid.as_deref(), Some(KID3));
    assert_eq!(status.state, None, "no state for KID3 yet");
    assert!(status.may_open(KID2), "KID2 opens until on KID3");
    assert!(!status.may_open(KID1), "KID1 never opens again");
    let status = book.status(chain.at(17), &held(&[KID2, KID1]), false, NOW);
    assert_eq!(status.need, Some(KeyNeed::Grant));
    book.offer_state(
        chain.at(17),
        &state(&chain, "dev-mac", KeyMode::Enabling, KID3),
        NOW,
    );
    let status = book.status(chain.at(17), &all, false, NOW);
    assert!(status.may_seal());
    assert!(status.may_open(KID2) && !status.may_open(KID1));
    book.offer_state(
        chain.at(17),
        &state(&chain, "dev-mac", KeyMode::On, KID3),
        NOW,
    );
    let status = book.status(chain.at(17), &all, false, NOW);
    assert_eq!(status.retired, [KID2, KID1]);
    assert!(status.may_open(KID3));
    assert!(!status.may_open(KID2) && !status.may_open(KID1));
    // It survives a restart.
    let reread = KeyBook::from_json(&book.to_json()).unwrap();
    assert_eq!(reread.retired(), book.retired());
    assert_eq!(book.to_json()["retired"], serde_json::json!([KID2, KID1]));
    // A retired kid listed first again never counts: nothing seals, nothing
    // opens, nothing is asked.
    let mut status = book.status(chain.at(17), &all, false, NOW);
    status.retired = vec![KID3.into(), KID2.into(), KID1.into()];
    assert!(!status.may_seal());
    assert!(!status.may_open(KID3));
    // The applied states stay within their bound.
    assert!(book.applied().len() <= atem_client::account_key::book::MAX_APPLIED);
}

/// A status reads back only when its fields agree (a damaged answer never
/// makes a kid open), and `may_open` asks for a listed kid.
#[test]
fn a_status_reads_back_only_when_consistent() {
    let chain = KeysChain::build();
    let mut book = KeyBook::new(ACCOUNT);
    book.offer_state(
        chain.at(11),
        &state(&chain, "dev-mac", KeyMode::Enabling, KID2),
        NOW,
    );
    let status = book.status(chain.at(11), &held(&[KID2, KID1]), false, NOW);
    assert_eq!(
        KeyStatus::from_json(&status.to_json()),
        Some(status.clone())
    );
    let bad = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = status.to_json();
        f(&mut v);
        KeyStatus::from_json(&v)
    };
    use serde_json::json;
    for (what, f) in [
        (
            "a held kid not listed",
            &(|v: &mut serde_json::Value| v["held"] = json!([KID2, "00000000"]))
                as &dyn Fn(&mut serde_json::Value),
        ),
        ("held out of order", &|v| v["held"] = json!([KID1, KID2])),
        ("a held kid twice", &|v| v["held"] = json!([KID2, KID2])),
        ("an upper-case held kid", &|v| {
            v["held"] = json!([KID2.to_uppercase()])
        }),
        ("a listed kid twice", &|v| v["listed"] = json!([KID2, KID2])),
        ("current isn't listed first", &|v| {
            v["current_kid"] = json!(KID1)
        }),
        ("a retired kid not listed", &|v| {
            v["retired"] = json!(["00000000"])
        }),
        ("locked with keys held", &|v| v["locked"] = json!(true)),
        ("lacking a held kid", &|v| v["lacking"] = json!(KID2)),
        ("need grant with the key held", &|v| {
            v["need"] = json!("grant")
        }),
        ("need on without enabling", &|v| {
            v["need"] = json!("on");
            v["state"] = json!("on");
        }),
        ("no retired field", &|v| {
            v.as_object_mut().unwrap().remove("retired");
        }),
    ] {
        assert_eq!(bad(f), None, "{what}");
    }
    // Not held: lacking must name the current kid.
    let lacking = book.status(chain.at(11), &held(&[KID1]), false, NOW);
    assert_eq!(
        KeyStatus::from_json(&lacking.to_json()),
        Some(lacking.clone())
    );
    let mut v = lacking.to_json();
    v["lacking"] = json!(null);
    assert_eq!(KeyStatus::from_json(&v), None);
    // may_open asks for a listed kid, whatever `held` says.
    let mut odd = status.clone();
    odd.held.push("00000000".into());
    assert!(!odd.may_open("00000000"));
}

/// The book reads back exactly; a damaged one is refused whole.
#[test]
fn the_book_reads_back_and_refuses_damage() {
    let chain = KeysChain::build();
    let host = host();
    let mut book = KeyBook::new(ACCOUNT);
    book.offer_state(
        chain.at(8),
        &state(&chain, "dev-mac", KeyMode::Enabling, KID1),
        NOW,
    );
    book.offer_state(
        chain.at(8),
        &state(&chain, "dev-mac", KeyMode::On, KID1),
        NOW,
    );
    book.offer_state(
        chain.at(9),
        &state(&chain, "dev-laptop", KeyMode::Enabling, KID2),
        NOW,
    );
    book.offer_grant(
        chain.at(11),
        &host,
        &grant(&chain, "dev-mac", KID2),
        true,
        NOW + 5,
    );
    let v = book.to_json();
    assert_eq!(v["v"], 1);
    assert_eq!(v["pending"][0]["kind"], "state");
    assert_eq!(v["pending"][1]["kind"], "grant");
    assert_eq!(v["pending"][1]["code"], "locked");
    assert_eq!(KeyBook::from_json(&v), Some(book.clone()));
    type Edit = Box<dyn Fn(&mut serde_json::Value)>;
    let edits: Vec<Edit> = vec![
        Box::new(|v| v["v"] = serde_json::json!(2)),
        Box::new(|v| v["account"] = serde_json::json!("")),
        Box::new(|v| v["extra"] = serde_json::json!(1)),
        Box::new(|v| v["pending"][0]["code"] = serde_json::json!("bad_signature")),
        Box::new(|v| v["pending"][0]["kind"] = serde_json::json!("grant")),
        Box::new(|v| v["pending"][0]["kept_at"] = serde_json::json!(-1)),
        Box::new(|v| {
            let first = v["applied"][0].clone();
            v["applied"].as_array_mut().unwrap().push(first);
        }),
        Box::new(|v| v["applied"][0]["statement"] = serde_json::json!("AAAA")),
        Box::new(|v| v["account"] = serde_json::json!("acct-other")),
        Box::new(|v| v["retired"] = serde_json::json!([KID1, KID2])),
        Box::new(|v| v["retired"] = serde_json::json!([KID1, KID1])),
        Box::new(|v| v["retired"] = serde_json::json!([KID1.to_uppercase()])),
        Box::new(|v| {
            v.as_object_mut().unwrap().remove("retired");
        }),
    ];
    // The retired kids read back, sorted (KID2 sorts before KID1).
    let mut retired = v.clone();
    retired["retired"] = serde_json::json!([KID2, KID1]);
    assert_eq!(KeyBook::from_json(&retired).unwrap().retired().len(), 2);
    for (i, edit) in edits.iter().enumerate() {
        let mut damaged = v.clone();
        edit(&mut damaged);
        assert_eq!(KeyBook::from_json(&damaged), None, "edit {i}");
    }
}

// ------------------------------------------------------------ the builders

fn signed_state(request: &KeyStatementRequest, chain: &KeysChain, key: &str) -> SignedStatement {
    match sign_key_statement(&chain.book.provider, &KeyId::new(key), request).unwrap() {
        KeySigned::State(s) => s,
        other => panic!("not a state: {other:?}"),
    }
}

fn signed_grant(request: &KeyStatementRequest, chain: &KeysChain, key: &str) -> KGrantWire {
    match sign_key_statement(&chain.book.provider, &KeyId::new(key), request).unwrap() {
        KeySigned::Grant(g) => g,
        other => panic!("not a grant: {other:?}"),
    }
}

/// What a manager builds and signs, a host applies.
#[test]
fn a_built_item_is_applied() {
    let chain = KeysChain::build();
    let host = host();
    let list = chain.at(11);
    let request = key_state_request(list, "dev-mac", KeyMode::Enabling, KID2).unwrap();
    assert_eq!(request.signer(), "dev-mac");
    assert_eq!(
        request.statement(),
        &KeyStatement::State(state_by("dev-mac", KeyMode::Enabling, KID2))
    );
    assert_eq!(
        request.bytes(),
        state_by("dev-mac", KeyMode::Enabling, KID2).encode()
    );
    let state = signed_state(&request, &chain, "dev-mac/auth");
    let mut book = KeyBook::new(ACCOUNT);
    assert_eq!(book.offer_state(list, &state, NOW), Outcome::Applied);
    let request = key_grant_request(list, "dev-mac", &host, KID2, &k_of(KID2)).unwrap();
    let KeyStatement::Grant(statement) = request.statement() else {
        panic!("a grant")
    };
    assert_eq!(statement.device_id, HOST);
    assert_eq!(statement.device_pub, host_device_pub());
    let wire = signed_grant(&request, &chain, "dev-mac/auth");
    assert_eq!(wire.sealed_hash(), statement.sealed_hash);
    let GrantStep::Open(checked) = book.offer_grant(list, &host, &wire, false, NOW) else {
        panic!("to open")
    };
    assert_eq!(
        *checked
            .open_with_secret(&host_device_secret())
            .unwrap()
            .bytes(),
        k_of(KID2)
    );
    // A grant of an older listed kid too.
    let request = key_grant_request(list, "dev-mac", &host, KID1, &k_of(KID1)).unwrap();
    let wire = signed_grant(&request, &chain, "dev-mac/auth");
    assert!(matches!(
        book.judge_grant(list, &host, &wire, false),
        GrantStep::Open(_)
    ));
    // Each seal is fresh.
    let again = key_grant_request(list, "dev-mac", &host, KID2, &k_of(KID2)).unwrap();
    assert_ne!(again.bytes(), request.bytes());
}

/// The builder refuses before any signature what a host would refuse.
#[test]
fn the_builders_refuse_before_signing() {
    let chain = KeysChain::build();
    let host = host();
    let state_code = |list: &Membership, signer: &str, kid: &str| {
        key_state_request(list, signer, KeyMode::On, kid)
            .map(|_| ())
            .map_err(|r| r.code)
    };
    let grant_code = |list: &Membership, signer: &str, host: &HostKeyIdentity, kid: &str| {
        key_grant_request(list, signer, host, kid, &[5; 32])
            .map(|_| ())
            .map_err(|r| r.code)
    };
    let list = chain.at(11);
    assert_eq!(state_code(list, "dev-mac", KID2), Ok(()));
    assert_eq!(
        state_code(&chain.frozen_at(11), "dev-mac", KID2),
        Err(KeyCode::SignerNotManager)
    );
    assert_eq!(
        state_code(list, "dev-phone", KID2),
        Err(KeyCode::SignerNotManager)
    );
    assert_eq!(
        state_code(list, "dev-desk", KID2),
        Err(KeyCode::SignerNotP256)
    );
    assert_eq!(
        state_code(list, "dev-nobody", KID2),
        Err(KeyCode::SignerUnknown)
    );
    assert_eq!(
        state_code(list, "dev-mac", KID1),
        Err(KeyCode::NotCurrentKid)
    );
    assert_eq!(
        state_code(list, "dev-mac", "00000000"),
        Err(KeyCode::KidNotListed)
    );
    assert_eq!(
        state_code(list, "dev-mac", "7A3C9E10"),
        Err(KeyCode::Malformed)
    );
    assert_eq!(
        state_code(chain.at(7), "dev-mac", KID1),
        Err(KeyCode::KidNotListed)
    );
    assert_eq!(grant_code(list, "dev-mac", &host, KID1), Ok(()));
    assert_eq!(
        grant_code(&chain.frozen_at(11), "dev-mac", &host, KID2),
        Err(KeyCode::SignerNotManager)
    );
    let host_b = HostKeyIdentity {
        device_id: "host-b".into(),
        ..host.clone()
    };
    assert_eq!(
        grant_code(list, "dev-mac", &host_b, KID2),
        Err(KeyCode::Mismatch)
    );
    let other = HostKeyIdentity {
        account_id: "acct-other".into(),
        ..host.clone()
    };
    assert_eq!(
        grant_code(list, "dev-mac", &other, KID2),
        Err(KeyCode::Mismatch)
    );
    let bad_id = HostKeyIdentity {
        device_id: "host a".into(),
        ..host.clone()
    };
    assert_eq!(
        grant_code(list, "dev-mac", &bad_id, KID2),
        Err(KeyCode::Malformed)
    );
    assert_eq!(
        grant_code(list, "dev-mac", &host, "00000000"),
        Err(KeyCode::KidNotListed)
    );
    assert_eq!(
        grant_code(chain.at(8), "dev-mac", &host, KID2),
        Err(KeyCode::KidNotListed)
    );
    let low_order = HostKeyIdentity {
        device_pub: [0; 32],
        ..host.clone()
    };
    assert_eq!(
        grant_code(list, "dev-mac", &low_order, KID2),
        Err(KeyCode::Mismatch)
    );
}

/// `finish` takes either S of the signer's own signature over the held
/// statement, and gives it with low S; anything else is `bad_signature`.
#[test]
fn a_signature_is_finished_to_low_s() {
    let chain = KeysChain::build();
    let request = key_state_request(chain.at(11), "dev-mac", KeyMode::On, KID2).unwrap();
    let raw = chain
        .book
        .provider
        .sign(&KeyId::new("dev-mac/auth"), &request.signing_input())
        .unwrap();
    let low = low_s(&raw);
    for given in [low.clone(), high_s(&low)] {
        let KeySigned::State(signed) = request.finish(&given).unwrap() else {
            panic!("a state")
        };
        assert_eq!(signed.signature, low);
        assert_eq!(signed.statement, request.bytes());
    }
    assert_eq!(
        request.finish(&low[..63]).unwrap_err().code,
        KeyCode::BadSignature
    );
    let other = chain
        .book
        .provider
        .sign(&KeyId::new("dev-phone/auth"), &request.signing_input())
        .unwrap();
    assert_eq!(
        request.finish(&other).unwrap_err().code,
        KeyCode::BadSignature
    );
    // Through the provider: another manager's key, or a key it doesn't hold.
    assert_eq!(
        sign_key_statement(
            &chain.book.provider,
            &KeyId::new("dev-phone/auth"),
            &request
        )
        .unwrap_err()
        .code,
        KeyCode::BadSignature
    );
    assert_eq!(
        sign_key_statement(&chain.book.provider, &KeyId::new("nobody/auth"), &request)
            .unwrap_err()
            .code,
        KeyCode::SigningFailed
    );
}

// ------------------------------------------------------------ the report

/// A host's migration report under the counting `enabling` state: kept,
/// served, needing `on`; a custodian holding `K` checks it; `on` answers it.
#[test]
fn the_migration_report_asks_for_on() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let mut book = KeyBook::new(ACCOUNT);
    let k2 = k_of(KID2);
    let report_for = |state: &SignedStatement| {
        migration_report(&k2, ACCOUNT, HOST, KID2, &state_hash(&state.statement), 0)
    };
    let enabling = state(&chain, "dev-mac", KeyMode::Enabling, KID2);
    // No state counts yet: nothing kept.
    assert_eq!(
        book.keep_migration(list, report_for(&enabling))
            .unwrap_err()
            .code,
        KeyCode::Mismatch
    );
    book.offer_state(list, &enabling, NOW);
    let report = report_for(&enabling);
    // A report of a statement that never applied.
    let other = migration_report(&k2, ACCOUNT, HOST, KID2, &Hash32([1; 32]), 0);
    assert!(book.keep_migration(list, other).is_err());
    let stale = migration_report(
        &k_of(KID1),
        ACCOUNT,
        HOST,
        KID1,
        &state_hash(&enabling.statement),
        0,
    );
    assert!(book.keep_migration(list, stale).is_err(), "another kid");
    book.keep_migration(list, report.clone()).unwrap();
    assert_eq!(book.migration(list), Some(&report));
    let status = book.status(list, &held(&[KID2, KID1]), false, NOW);
    assert_eq!(status.need, Some(KeyNeed::On));
    let hash = state_hash(&enabling.statement);
    assert!(verify_migration_report(
        &k2, ACCOUNT, HOST, KID2, &hash, &report
    ));
    assert!(!verify_migration_report(
        &k_of(KID1),
        ACCOUNT,
        HOST,
        KID2,
        &hash,
        &report
    ));
    // The custodian expects the enabling it saw: another state's hash, or
    // another kid, refuses the report.
    assert!(!verify_migration_report(
        &k2,
        ACCOUNT,
        HOST,
        KID2,
        &Hash32([1; 32]),
        &report
    ));
    assert!(!verify_migration_report(
        &k2, ACCOUNT, HOST, KID1, &hash, &report
    ));
    assert_eq!(
        report.key_proof,
        migration_proof(
            &k2,
            &migration_proof_input(ACCOUNT, HOST, KID2, &state_hash(&enabling.statement), 0)
        )
    );
    // A later pass that left rows replaces it, its count kept and bound.
    let left = migration_report(&k2, ACCOUNT, HOST, KID2, &hash, 12);
    book.keep_migration(list, left.clone()).unwrap();
    assert_eq!(book.migration(list), Some(&left));
    assert_eq!(
        KeyBook::from_json(&book.to_json()).unwrap().migration(list),
        Some(&left)
    );
    assert!(verify_migration_report(
        &k2, ACCOUNT, HOST, KID2, &hash, &left
    ));
    let fewer = MigrationReport {
        remaining: 0,
        ..left.clone()
    };
    assert!(!verify_migration_report(
        &k2, ACCOUNT, HOST, KID2, &hash, &fewer
    ));
    assert_eq!(
        book.status(list, &held(&[KID2, KID1]), false, NOW).need,
        None,
        "rows left: no `on` asked (the Station refuses it while rows are left)"
    );
    book.keep_migration(list, report.clone()).unwrap();
    // A report an earlier build kept (no `remaining`) is dropped, never the
    // book: the next pass reports again.
    let mut earlier = book.to_json();
    earlier["migration"]
        .as_object_mut()
        .unwrap()
        .remove("remaining");
    let reread = KeyBook::from_json(&earlier).expect("the book still reads");
    assert_eq!(reread.migration(list), None);
    assert_eq!(
        reread.status(list, &held(&[KID2, KID1]), false, NOW).need,
        None
    );
    // The book keeps it across a restart.
    let reread = KeyBook::from_json(&book.to_json()).unwrap();
    assert_eq!(reread.migration(list), Some(&report));
    assert_eq!(
        MigrationReport::from_json(&report.to_json()),
        Some(report.clone())
    );
    // `on` answers it.
    book.offer_state(list, &state(&chain, "dev-mac", KeyMode::On, KID2), NOW);
    assert_eq!(book.migration(list), None);
    let status = book.status(list, &held(&[KID2, KID1]), false, NOW);
    assert_eq!(status.need, None);
    assert_eq!(book.to_json()["migration"], serde_json::Value::Null);
    // A report for a state that stopped counting isn't served.
    let mut book = KeyBook::new(ACCOUNT);
    let enabling1 = state(&chain, "dev-mac", KeyMode::Enabling, KID1);
    book.offer_state(chain.at(8), &enabling1, NOW);
    let report1 = migration_report(
        &k_of(KID1),
        ACCOUNT,
        HOST,
        KID1,
        &state_hash(&enabling1.statement),
        0,
    );
    book.keep_migration(chain.at(8), report1.clone()).unwrap();
    assert_eq!(book.migration(chain.at(10)), Some(&report1));
    assert_eq!(book.migration(chain.at(11)), None, "KID2 is current");
    book.list_moved(chain.at(11), &host(), false, NOW);
    assert_eq!(
        book.to_json()["migration"],
        serde_json::Value::Null,
        "dropped"
    );
}

// ======================================== keys/keys-v1.json (the vectors)

/// `keys/keys-v1.json`, written by `scripts/gen-key-vectors.py`, with the
/// lists at each head its judgements and books name (`"frozen-11"`: the
/// list at 11 frozen by the file's sibling).
struct KeyVectors {
    v: serde_json::Value,
    lists: std::collections::BTreeMap<String, Membership>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

impl KeyVectors {
    fn load() -> KeyVectors {
        let v = load("keys/keys-v1");
        let entries: Vec<atem_client::membership::Entry> = v["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                atem_client::membership::Entry::from_strict(&strict(&item["entry"])).unwrap()
            })
            .collect();
        let now = Clock::at(v["inputs"]["judge_now"].as_u64().unwrap()).now;
        let mut lists = std::collections::BTreeMap::new();
        for seq in 6..=entries.len() {
            let list = Membership::verify_chain(ACCOUNT, &genesis_hash(), &entries[..seq], &now)
                .unwrap()
                .membership;
            lists.insert(seq.to_string(), list);
        }
        let sibling =
            atem_client::SignedObject::from_strict(&strict(&v["frozen"]["sibling"]["entry"]))
                .unwrap();
        let frozen = lists["11"].evaluate_objects(&[sibling], &now).next;
        assert!(frozen.frozen().is_some());
        lists.insert("frozen-11".into(), frozen);
        KeyVectors { v, lists }
    }

    fn list(&self, head: &serde_json::Value) -> &Membership {
        let key = match head {
            serde_json::Value::String(s) => s.clone(),
            n => n.to_string(),
        };
        &self.lists[&key]
    }

    fn record(&self, name: &str) -> &serde_json::Value {
        ["statements", "grants"]
            .iter()
            .flat_map(|k| self.v[*k].as_array().unwrap())
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("no record {name}"))
    }

    fn state(&self, name: &str) -> SignedStatement {
        let r = self.record(name);
        let signed = SignedStatement {
            statement: unhex(r["statement_hex"].as_str().unwrap()),
            signature: unhex(r["signature_hex"].as_str().unwrap()),
        };
        assert_eq!(SignedStatement::from_json(&r["wire"]).unwrap(), signed);
        signed
    }

    fn grant(&self, name: &str) -> KGrantWire {
        let r = self.record(name);
        let wire = KGrantWire::from_json(&r["wire"]).unwrap();
        assert_eq!(wire.statement, unhex(r["statement_hex"].as_str().unwrap()));
        assert_eq!(
            wire.encapped_key,
            unhex(r["encapped_key_hex"].as_str().unwrap())
        );
        assert_eq!(
            wire.ciphertext,
            unhex(r["ciphertext_hex"].as_str().unwrap())
        );
        assert_eq!(
            wire.sealed_hash().to_hex(),
            r["sealed_hash"].as_str().unwrap()
        );
        wire
    }

    fn host(&self) -> HostKeyIdentity {
        let h = &self.v["inputs"]["host"];
        HostKeyIdentity {
            account_id: h["account_id"].as_str().unwrap().into(),
            device_id: h["device_id"].as_str().unwrap().into(),
            device_pub: unhex32(h["device_pub"].as_str().unwrap()),
        }
    }

    fn device_secret(&self) -> [u8; 32] {
        unhex32(self.v["inputs"]["host"]["device_secret"].as_str().unwrap())
    }

    /// A record's name by its statement's hash (the book names dropped and
    /// re-judged items so).
    fn name_of(&self, hash: &Hash32) -> String {
        ["statements", "grants"]
            .iter()
            .flat_map(|k| self.v[*k].as_array().unwrap())
            .find(|r| Hash32::of(&unhex(r["statement_hex"].as_str().unwrap())) == *hash)
            .map(|r| r["name"].as_str().unwrap().to_owned())
            .unwrap()
    }
}

fn outcome_pair(outcome: &Outcome) -> (String, Option<String>) {
    (
        outcome.as_str().to_owned(),
        outcome.code().map(|c| c.as_str().to_owned()),
    )
}

fn expected_pair(e: &serde_json::Value) -> (String, Option<String>) {
    (
        e["outcome"].as_str().unwrap().to_owned(),
        e["code"].as_str().map(str::to_owned),
    )
}

/// The chain the vectors write is the one the core drafts and signs
/// (`support::keys`), byte for byte, and each head's kids and custodians
/// are the core's.
#[test]
fn the_vector_chain_is_the_cores() {
    let kv = KeyVectors::load();
    let chain = KeysChain::build();
    let file = kv.v["chain"].as_array().unwrap();
    assert_eq!(file.len(), chain.entries.len());
    for (item, object) in file.iter().zip(&chain.entries) {
        assert_eq!(object.to_json(), item["entry"], "{}", item["label"]);
        assert_eq!(object.jcs(), item["jcs"].as_str().unwrap());
    }
    for head in kv.v["heads"].as_array().unwrap() {
        let list = kv.list(&head["seq"]);
        assert_eq!(list.head().hash.to_hex(), head["hash"].as_str().unwrap());
        assert_eq!(current_kid(list), head["current_kid"].as_str());
        let listed: Vec<String> = serde_json::from_value(head["listed"].clone()).unwrap();
        assert_eq!(listed_kids(list), listed.as_slice());
        let custodians: Vec<String> = atem_client::custody::custodians(list)
            .into_iter()
            .map(|c| c.device_id)
            .collect();
        assert_eq!(
            custodians,
            head["custodians"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
                .collect::<Vec<_>>()
        );
    }
    // The file's frozen sibling is the core's own fork at 11.
    let frozen = chain.frozen_at(11);
    assert_eq!(
        frozen.head(),
        kv.list(&serde_json::json!("frozen-11")).head()
    );
    assert_eq!(
        kv.v["inputs"]["host"]["device_pub"].as_str().unwrap(),
        atem_client::encoding::hex(&host_device_pub())
    );
    for kid in [KID1, KID2, KID3] {
        assert_eq!(
            kv.v["inputs"]["k"][kid]["secret"].as_str().unwrap(),
            atem_client::encoding::hex(&k_of(kid))
        );
    }
}

/// Each honest statement and grant is what a manager's builder makes at a
/// head where it signs: the same bytes, the same RFC 6979 signature (low
/// S), the same seal from the vector's ephemeral.
#[test]
fn the_vector_statements_are_the_builders() {
    let kv = KeyVectors::load();
    let chain = KeysChain::build();
    for (name, head, signer, mode, kid) in [
        ("S1", 8, "dev-mac", KeyMode::Enabling, KID1),
        ("S2", 8, "dev-mac", KeyMode::On, KID1),
        ("S3", 8, "dev-phone", KeyMode::Enabling, KID1),
        ("S4", 11, "dev-mac", KeyMode::Enabling, KID2),
        ("S5", 11, "dev-mac", KeyMode::On, KID2),
        ("S6", 11, "dev-laptop", KeyMode::Enabling, KID2),
        ("S21", 17, "dev-mac", KeyMode::Enabling, KID3),
        ("S22", 17, "dev-mac", KeyMode::On, KID3),
    ] {
        let request = key_state_request(chain.at(head), signer, mode, kid).unwrap();
        let KeySigned::State(signed) = sign_key_statement(
            &chain.book.provider,
            &KeyId::new(format!("{signer}/auth")),
            &request,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(signed, kv.state(name), "{name}");
        assert_eq!(
            state_hash(&signed.statement).to_hex(),
            kv.record(name)["state_hash"].as_str().unwrap()
        );
    }
    for (name, head, signer, kid) in [
        ("G1", 8, "dev-mac", KID1),
        ("G2", 11, "dev-mac", KID2),
        ("G3", 11, "dev-laptop", KID2),
        ("G10", 8, "dev-phone", KID1),
        ("G16", 17, "dev-mac", KID3),
    ] {
        let r = kv.record(name);
        let ikm = unhex32(r["ikmE_hex"].as_str().unwrap());
        let request = atem_client::account_key::key_grant_request_with_ikm(
            chain.at(head),
            signer,
            &kv.host(),
            kid,
            &k_of(kid),
            &ikm,
        )
        .unwrap();
        let KeySigned::Grant(wire) = sign_key_statement(
            &chain.book.provider,
            &KeyId::new(format!("{signer}/auth")),
            &request,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(wire, kv.grant(name), "{name}");
        let KeyStatement::Grant(statement) = request.statement() else {
            panic!()
        };
        assert_eq!(
            atem_client::encoding::hex(&statement.info()),
            r["info_hex"].as_str().unwrap()
        );
    }
    // Every statement that parses re-encodes to its bytes.
    for r in kv.v["statements"].as_array().unwrap() {
        let bytes = unhex(r["statement_hex"].as_str().unwrap());
        if let Ok(state) = AccountStateV2::parse(&bytes) {
            assert_eq!(state.encode(), bytes);
        }
    }
}

/// Every judgement: each item at each head (and on the frozen list at 11),
/// steps 1 to 5, and for a grant that passes them the open with the host's
/// device key.
#[test]
fn the_vector_judgements() {
    let kv = KeyVectors::load();
    let host = kv.host();
    let secret = kv.device_secret();
    let judgements = kv.v["judgements"].as_array().unwrap();
    assert!(judgements.len() > 200);
    for j in judgements {
        let list = kv.list(&j["head"]);
        let name = j["item"].as_str().unwrap();
        let what = format!("{name} at {}", j["head"]);
        let (outcome, code, opened) = if j["kind"] == "state" {
            match check_state(list, &kv.state(name)) {
                Ok(_) => ("ok".to_owned(), None, None),
                Err(r) => (
                    Outcome::of_refusal(r.clone()).as_str().to_owned(),
                    Some(r.code.as_str().to_owned()),
                    None,
                ),
            }
        } else {
            match check_k_grant(list, &host, &kv.grant(name)) {
                Ok(checked) => {
                    let opened = match checked.open_with_secret(&secret) {
                        Ok(_) => checked.kid().to_owned(),
                        Err(r) => r.code.as_str().to_owned(),
                    };
                    ("ok".to_owned(), None, Some(opened))
                }
                Err(r) => (
                    Outcome::of_refusal(r.clone()).as_str().to_owned(),
                    Some(r.code.as_str().to_owned()),
                    None,
                ),
            }
        };
        assert_eq!(outcome, j["outcome"].as_str().unwrap(), "{what}");
        assert_eq!(code.as_deref(), j["code"].as_str(), "{what}");
        assert_eq!(
            opened.as_deref(),
            j.get("opened").and_then(serde_json::Value::as_str),
            "{what}"
        );
    }
}

/// Every book: each step's outcome, re-judgement, drop and status, the
/// cred agent's install modelled beside it (a new kid applied, the same
/// bytes duplicate, other bytes a conflict).
#[test]
fn the_vector_books() {
    let kv = KeyVectors::load();
    let host = kv.host();
    let secret = kv.device_secret();
    let reports: Vec<MigrationReport> = kv.v["migration_reports"]["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            MigrationReport::from_json(&serde_json::json!({
                "kid": r["kid"], "state_hash": r["state_hash"],
                "remaining": r["remaining"], "key_proof": r["key_proof"],
            }))
            .unwrap()
        })
        .collect();
    let report_named = |name: &str| {
        let i = kv.v["migration_reports"]["reports"]
            .as_array()
            .unwrap()
            .iter()
            .position(|r| r["name"] == name)
            .unwrap();
        reports[i].clone()
    };
    for book_v in kv.v["books"].as_array().unwrap() {
        let mut book = KeyBook::new(ACCOUNT);
        let mut held: std::collections::BTreeMap<String, [u8; 32]> = Default::default();
        let install =
            |checked: &atem_client::account_key::CheckedKGrant,
             held: &mut std::collections::BTreeMap<String, [u8; 32]>| {
                match checked.open_with_secret(&secret) {
                    Err(r) => Outcome::Refused(r),
                    Ok(k) => Outcome::of_installed(match held.get(checked.kid()) {
                        None => {
                            held.insert(checked.kid().to_owned(), *k.bytes());
                            Installed::New
                        }
                        Some(h) if h == k.bytes() => Installed::Same,
                        Some(_) => Installed::Conflict,
                    }),
                }
            };
        for (i, step) in book_v["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{} step {i}", book_v["name"]);
            let list = kv.list(&step["head"]);
            let now = step["now"].as_u64().unwrap();
            let locked = step["locked"].as_bool().unwrap();
            let e = &step["expect"];
            match step["op"].as_str().unwrap() {
                "offer_state" => {
                    let got =
                        book.offer_state(list, &kv.state(step["item"].as_str().unwrap()), now);
                    assert_eq!(outcome_pair(&got), expected_pair(e), "{what}");
                }
                "offer_grant" => {
                    let wire = kv.grant(step["item"].as_str().unwrap());
                    let got = match book.offer_grant(list, &host, &wire, locked, now) {
                        GrantStep::Open(checked) => {
                            let outcome = install(&checked, &mut held);
                            book.settle_grant(&wire, &outcome);
                            outcome
                        }
                        GrantStep::Done(o) => o,
                    };
                    assert_eq!(outcome_pair(&got), expected_pair(e), "{what}");
                }
                "list_moved" => {
                    let r = book.list_moved(list, &host, locked, now);
                    let mut states: Vec<serde_json::Value> = r
                        .states
                        .iter()
                        .map(|(h, o)| {
                            let (out, code) = outcome_pair(o);
                            serde_json::json!([kv.name_of(h), out, code])
                        })
                        .collect();
                    let mut grants: Vec<serde_json::Value> = r
                        .grants
                        .iter()
                        .map(|(h, o)| {
                            let (out, code) = outcome_pair(o);
                            serde_json::json!([kv.name_of(h), out, code])
                        })
                        .collect();
                    for checked in &r.grants_to_open {
                        let outcome = install(checked, &mut held);
                        book.settle_grant(&checked.wire(), &outcome);
                        let (out, code) = outcome_pair(&outcome);
                        let name = kv.name_of(&Hash32::of(&checked.wire().statement));
                        grants.push(serde_json::json!([name, out, code]));
                    }
                    let key = |v: &serde_json::Value| v[0].as_str().unwrap().to_owned();
                    states.sort_by_key(key);
                    grants.sort_by_key(key);
                    assert_eq!(serde_json::Value::from(states), e["states"], "{what}");
                    assert_eq!(serde_json::Value::from(grants), e["grants"], "{what}");
                    let dropped: Vec<String> = r.dropped.iter().map(|h| kv.name_of(h)).collect();
                    assert_eq!(serde_json::json!(dropped), e["dropped"], "{what}");
                }
                "take_dropped" => {
                    let dropped: Vec<String> =
                        book.take_dropped().iter().map(|h| kv.name_of(h)).collect();
                    assert_eq!(serde_json::json!(dropped), e["dropped"], "{what}");
                }
                "keep_migration" => {
                    let result = match book
                        .keep_migration(list, report_named(step["report"].as_str().unwrap()))
                    {
                        Ok(()) => "kept",
                        Err(r) => r.code.as_str(),
                    };
                    assert_eq!(result, e["result"].as_str().unwrap(), "{what}");
                }
                "status" => {
                    let kids: BTreeSet<String> = held.keys().cloned().collect();
                    let status = book.status(list, &kids, locked, now);
                    assert_eq!(status.to_json(), e["status"], "{what}");
                    assert_eq!(
                        KeyStatus::from_json(&status.to_json()),
                        Some(status.clone())
                    );
                    assert_eq!(
                        status.may_seal(),
                        e["may_seal"].as_bool().unwrap(),
                        "{what}"
                    );
                    for (kid, may) in e["may_open"].as_object().unwrap() {
                        assert_eq!(
                            status.may_open(kid),
                            may.as_bool().unwrap(),
                            "{what}: {kid}"
                        );
                    }
                }
                op => panic!("{op}"),
            }
        }
        // The book reads back as it is.
        assert_eq!(KeyBook::from_json(&book.to_json()), Some(book.clone()));
    }
}

/// The migration reports: their input and proof, and a custodian's check
/// with each `K`.
#[test]
fn the_vector_migration_reports() {
    let kv = KeyVectors::load();
    let k = |kid: &str| unhex32(kv.v["inputs"]["k"][kid]["secret"].as_str().unwrap());
    let reports = kv.v["migration_reports"]["reports"].as_array().unwrap();
    for r in reports {
        let kid = r["kid"].as_str().unwrap();
        let state = Hash32::from_hex(r["state_hash"].as_str().unwrap()).unwrap();
        let account = r["account"].as_str().unwrap();
        let device = r["device_id"].as_str().unwrap();
        let remaining = r["remaining"].as_u64().unwrap();
        let input = migration_proof_input(account, device, kid, &state, remaining);
        assert_eq!(
            atem_client::encoding::hex(&input),
            r["proof_input_hex"].as_str().unwrap()
        );
        let made = migration_report(&k(kid), account, device, kid, &state, remaining);
        assert_eq!(
            atem_client::encoding::hex(&made.key_proof),
            r["key_proof"].as_str().unwrap()
        );
        assert_eq!(made.to_json()["remaining"], r["remaining"]);
    }
    for c in kv.v["migration_reports"]["checks"].as_array().unwrap() {
        let r = reports.iter().find(|r| r["name"] == c["report"]).unwrap();
        // The report as presented: `remaining` the check's (its own, or
        // edited under the same proof).
        let report = MigrationReport::from_json(&serde_json::json!({
            "kid": r["kid"], "state_hash": r["state_hash"],
            "remaining": c["remaining"], "key_proof": r["key_proof"],
        }))
        .unwrap();
        assert_eq!(
            verify_migration_report(
                &k(c["k_kid"].as_str().unwrap()),
                c["account"].as_str().unwrap(),
                c["device_id"].as_str().unwrap(),
                c["kid"].as_str().unwrap(),
                &Hash32::from_hex(c["state_hash"].as_str().unwrap()).unwrap(),
                &report
            ),
            c["verified"].as_bool().unwrap(),
            "{c}"
        );
    }
}
