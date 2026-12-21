//! K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"): the host's
//! judgement of a manager's state and grant at its committed head, the
//! book of what counts, a manager's builders and the migration report,
//! through the public API, on the keys test chain (`support::keys`) and on
//! `keys/keys-v1.json`.
mod support;

use atem_client::account_key::{
    AccountStateV2, HostKeyIdentity, KGrantV2, KGrantWire, KeyCode, KeyMode, SignedStatement,
    check_k_grant, check_state, current_kid, k_grant_info, listed_kids, signer_key,
};
use atem_client::encoding::Hash32;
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
    assert_eq!(chain.head(), 14);
    for seq in [6, 7] {
        assert_eq!(current_kid(chain.at(seq)), None, "no key yet at {seq}");
        assert!(listed_kids(chain.at(seq)).is_empty());
    }
    for seq in 8..=10 {
        assert_eq!(current_kid(chain.at(seq)), Some(KID1));
        assert_eq!(listed_kids(chain.at(seq)), [KID1]);
    }
    for seq in 11..=14 {
        assert_eq!(current_kid(chain.at(seq)), Some(KID2));
        assert_eq!(listed_kids(chain.at(seq)), [KID2, KID1]);
    }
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
    assert_eq!(
        *checked.open_with_secret(&host_device_secret()).unwrap(),
        k_of(KID2)
    );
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
    assert_eq!(*checked.finish_open(Some(&opened)).unwrap(), k_of(KID2));
    assert_eq!(
        checked.open_with_secret(&[3; 32]).map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    assert_eq!(
        checked.finish_open(None).map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    assert_eq!(
        checked.finish_open(Some(&[1; 31])).map_err(|r| r.code),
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
            .map_err(|r| r.code),
        Err(KeyCode::OpenFailed)
    );
    // Its wire comes back exactly (the book keeps it while locked).
    assert_eq!(checked.wire(), wire);
}
