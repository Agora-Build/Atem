//! Unlock custody, the host's acceptance of a custodian's grant: the cred
//! agent's part (e2e-encryption.md "Unlock custody (#234)": "The grant back:
//! `atem-unlock-grant-v2`", "Files across a crash" and its file states;
//! agreed with Astation, #120 7727695614; plan row 10). Only custodians'
//! `atem-unlock-grant-v2` grants unlock through here, judged at the host's
//! committed device list, which this agent reads itself: no home's branch
//! (owner decision 2026-12-16, no legacy migration), no `v1` grant.
//!
//! Two requests, refused `custody_off` unless this build serves custody
//! (`custody::served`: debug builds until the cutover, as the runtime's
//! custody gate is), and `already_unlocked` once the keys are unlocked:
//! - `custody_unlock_begin{retry_kid?}`: a request's single-use X25519 key
//!   `E` and nonce, for the newest sealed file's kid (`.next` first, then
//!   the current file, then a lone `.prev`; "The unlock request names the
//!   kid of the newest file"), with the kids every file carries (for the
//!   one retry). It starts a new unlock, dropping the last one's `E`s. With
//!   `retry_kid` it adds the unlock's one retry (plan ruling O10, posted to
//!   Astation on #234 7761400937 and agreed in its answer, 7777373284 item
//!   3): a new request beside the first, which stays open, for a kid a
//!   custodian named as held (`storage_kid_not_current`) that a file of the
//!   host carries and that wasn't asked yet.
//! - `custody_unlock_finish{request, grant}`: the grant for one of the
//!   requests in flight (the host's own statement, read with the shared
//!   core's one strict reader, `UnlockRequest::parse`: the host's `atem_id`
//!   is ASCII, owner decision 2026-12-16), steps 1 to 4 by the core's
//!   `check_grant` at the committed head whatever its state (frozen, held:
//!   "the agent accepts grants by the last committed head"), then step 5:
//!   the open with that request's `E`, whose plaintext must be 32 bytes, and
//!   the sealed file that carries the released kid, opened with it. Only
//!   then is the unlock done: every `E` of it is dropped, and the file
//!   states move as the design's table says. Until then each `E` is kept
//!   (plan ruling O12, and its spirit for the file, plan-fixes row 10): a
//!   grant refused at any step, or whose key opens `E`'s seal but not the
//!   file, leaves the unlock as it was for the next grant.
//!
//! **The refusals** (each a `cred_keys::Coded`): a grant's own, by the
//! core's codes (`malformed`, `signer_unknown`, `signer_not_p256`,
//! `signer_not_custodian`, `bad_signature`, `mismatch`, `open_failed`: a
//! key that opens `E`'s seal but not the file is `open_failed` too), which a
//! carrier answers `refused` ([`refuses_the_grant`]); and the host's, which
//! say nothing about the grant (`list_unavailable`, `not_verified`,
//! `files_unreadable`, `no_file`, `keys_not_pinned`, and an uncoded error),
//! so a resend is judged afresh; `no_unlock` for a request not in flight.
//!
//! **The files** (the design's table, "The file states, and what an unlock
//! does"), once the opened file is known:
//! - the current file opened: `.prev` goes (a grant for the current kid);
//!   an unfinished rotation's `.next` becomes `.prev` instead (its key isn't
//!   held: that rotation is never finished);
//! - `.next` opened: it becomes current, the current file `.prev`;
//! - `.prev` opened (the retry): with no current file it becomes current
//!   again; a `.prev` custody records (its kid in cred/state.json's custody
//!   state or floor, `custody::names_kid`) becomes current, the current file
//!   `.prev` (plan-fixes row 10, the coordinator's ruling on row 8's review
//!   I5, Atem's reading): never `via_prev`, which would block custody for
//!   good, since a custodian just released its key. Any other `.prev` is
//!   today's `via_prev` (no rotation until an unlock opens the current file)
//!   while a newer file (current or `.next`) is kept beside it, which may
//!   hold keys it lacks; a lone `.prev` has nothing newer and is simply
//!   current again, as today's unlock does (Atem's reading: the design's
//!   table says `via_prev` there too, which would only cost one more
//!   unlock).
//!
//! The rotation after an unlock is the runtime's driver's (plan row 9):
//! nothing here rotates. A plain `device_keys` file stays until custody's
//! first rotation completes, as `custody::complete` decides.
use anyhow::{Result, anyhow};
use atem_client::custody::unlock::{
    GrantCode, GrantRefusal, GrantWire, Judge, MAX_STATEMENT_BYTES, UnlockRequest, check_grant,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::memory::account_keys::AccountKeys;
use crate::memory::cred_keys::{Coded, LIST_UNAVAILABLE};
use crate::memory::custody;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey};
use crate::memory::grant::hpke_open;
use crate::memory::storage_key::{SealedDeviceKeys, StorageKey, UnlockGrantWire};
use crate::paths::CredPaths;
use crate::session_protocol::membership::committed_head;

// The refusals' codes (`cred_keys::Coded`), beside custody's and the core's.
/// The keys are unlocked already: the first grant won, later ones are
/// ignored.
pub const ALREADY_UNLOCKED: &str = "already_unlocked";
/// No unlock is in flight for this request (none begun, a newer one begun
/// since, the request isn't this host's own, or a retry the unlock can't
/// take).
pub const NO_UNLOCK: &str = "no_unlock";
/// No sealed file of the host carries the storage kid.
pub const NO_FILE: &str = "no_file";

/// The unlock's requests: its first, and at most one retry.
const MAX_REQUESTS: usize = 2;

/// Whether a refusal's `code` is the grant's own (steps 1 to 5: a carrier
/// answers its custodian `refused`), as opposed to the host's (a list or a
/// file that doesn't read, a request not in flight), after which the grant
/// may be judged again.
pub fn refuses_the_grant(code: &str) -> bool {
    GrantCode::of_str(code).is_some()
}

/// One request of the unlock in flight: what it names, and its `E`
/// (`StaticSecret` zeroizes on drop). No `Debug`: the key never shows.
struct Pending {
    account: String,
    device_id: String,
    storage_kid: String,
    e_secret: StaticSecret,
    e_pub: [u8; 32],
    nonce: [u8; 32],
}

/// The agent's unlock in flight (none, or its requests).
#[derive(Default)]
pub struct Unlocking {
    requests: Vec<Pending>,
}

impl Unlocking {
    /// Drops every `E`.
    pub fn clear(&mut self) {
        self.requests.clear();
    }

    /// How many requests are in flight (tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.requests.len()
    }

    /// A request in flight with a known `E` (the vectors' `E`, tests).
    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &mut self,
        e_secret: [u8; 32],
        nonce: [u8; 32],
        storage_kid: &str,
        account: &str,
        device_id: &str,
    ) {
        let e_secret = StaticSecret::from(e_secret);
        self.requests.push(Pending {
            account: account.into(),
            device_id: device_id.into(),
            storage_kid: storage_kid.into(),
            e_pub: PublicKey::from(&e_secret).to_bytes(),
            e_secret,
            nonce,
        });
    }
}

/// What a request is built from (the CLI's `build_unlock_request`), and the
/// kids every file carries now, for the one retry
/// (`UnlockRun::retry_kid`'s `file_kids`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub e_pub: [u8; 32],
    pub nonce: [u8; 32],
    pub storage_kid: String,
    pub device_id: String,
    pub account: String,
    pub file_kids: Vec<String>,
}

/// What a finished unlock opened, for the agent to hold, and its reply.
pub struct Opened {
    pub keys: DeviceKeys,
    pub accounts: AccountKeys,
    pub device_id: String,
    pub storage_key: StorageKey,
    pub unlocked: Unlocked,
}

/// The reply: the kid released, who released it (its device-list id, the
/// signer the core verified at the committed head), the file it opened
/// (`current`, `next` or `prev`, as it was before the files moved) and
/// whether the keys came from a `.prev` custody doesn't record (then no
/// rotation until an unlock opens the current file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unlocked {
    pub storage_kid: String,
    pub signer: String,
    pub file: String,
    pub via_prev: bool,
}

/// Which sealed file a kid is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    Current,
    Next,
    Prev,
}

impl Which {
    fn as_str(self) -> &'static str {
        match self {
            Which::Current => "current",
            Which::Next => "next",
            Which::Prev => "prev",
        }
    }
}

fn unreadable(path: &std::path::Path, error: anyhow::Error) -> anyhow::Error {
    Coded::error(
        custody::FILES_UNREADABLE,
        format!("{} doesn't read ({error:#})", path.display()),
    )
}

/// The newest sealed file to ask for, and the kids every readable file
/// carries. `.next` first (an unfinished rotation's, which a custodian's
/// newest copy may name); one that doesn't read is a damaged spare, passed
/// over. The current file decides otherwise: one that doesn't read fails
/// closed, so no request names a stale kid; only with none does a lone
/// `.prev` stand in.
fn newest(paths: &CredPaths) -> Result<(SealedDeviceKeys, Vec<String>)> {
    let next = SealedDeviceKeys::load_from(&paths.device_keys_next)
        .ok()
        .flatten();
    let current = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
        .map_err(|error| unreadable(&paths.device_keys_sealed, error))?;
    let prev = match SealedDeviceKeys::load_from(&paths.device_keys_prev) {
        Ok(prev) => prev,
        Err(_) if next.is_some() || current.is_some() => None,
        Err(error) => return Err(unreadable(&paths.device_keys_prev, error)),
    };
    let kids = [&next, &current, &prev]
        .into_iter()
        .flatten()
        .map(|file| file.storage_kid.clone())
        .collect();
    let newest = next.or(current).or(prev).ok_or_else(|| {
        anyhow!(
            "this device has no sealed keys; {}",
            crate::memory::cred_agent::RESET
        )
    })?;
    Ok((newest, kids))
}

/// The committed list's account and this device's pins in it, as custody
/// reads them (`custody::read_list`: never the carriage or the intent, its
/// account this device's verified one). No list to judge by is
/// `list_unavailable`: the home's branch is gone.
fn account_of(paths: &CredPaths, device_id: &str) -> Result<custody::ListRead> {
    custody::read_list(paths, device_id).map_err(|error| match error.downcast_ref::<Coded>() {
        Some(coded) if coded.code == LIST_UNAVAILABLE => Coded::error(
            LIST_UNAVAILABLE,
            format!(
                "{}: a custodian's grant is judged at this host's committed device list, and with none pinned no grant unlocks this host; {}",
                coded.text,
                crate::memory::cred_agent::RESET
            ),
        ),
        _ => error,
    })
}

/// `custody_unlock_begin` (module docs). `locked`: the agent holds no keys.
pub fn begin(
    paths: &CredPaths,
    unlocking: &mut Unlocking,
    locked: bool,
    retry_kid: Option<&str>,
) -> Result<Challenge> {
    custody::gate()?;
    if !locked {
        return Err(Coded::error(
            ALREADY_UNLOCKED,
            "this device's keys are already unlocked",
        ));
    }
    let (newest, file_kids) = newest(paths)?;
    let read = account_of(paths, &newest.device_id)?;
    let account = read.list.account_id().to_string();
    let storage_kid = match retry_kid {
        None => {
            unlocking.clear();
            newest.storage_kid.clone()
        }
        Some(kid) => {
            if unlocking.requests.len() != 1 {
                return Err(Coded::error(
                    NO_UNLOCK,
                    "no unlock is in flight to retry, or its one retry was made",
                ));
            }
            let first = &unlocking.requests[0];
            if first.storage_kid == kid
                || first.device_id != newest.device_id
                || first.account != account
            {
                return Err(Coded::error(
                    NO_UNLOCK,
                    format!("the unlock in flight already asks for {kid}, or for another device"),
                ));
            }
            if !file_kids.iter().any(|k| k == kid) {
                return Err(Coded::error(
                    NO_FILE,
                    format!("no sealed file of this host carries storage key {kid}"),
                ));
            }
            kid.to_string()
        }
    };
    debug_assert!(unlocking.requests.len() < MAX_REQUESTS);
    let e_secret = StaticSecret::random_from_rng(OsRng);
    let e_pub = PublicKey::from(&e_secret).to_bytes();
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    unlocking.requests.push(Pending {
        account: account.clone(),
        device_id: newest.device_id.clone(),
        storage_kid: storage_kid.clone(),
        e_secret,
        e_pub,
        nonce,
    });
    Ok(Challenge {
        e_pub,
        nonce,
        storage_kid,
        device_id: newest.device_id,
        account,
        file_kids,
    })
}

/// The shared core's `GrantWire`, built from the link message's own fields
/// (plan-fixes, row 10: the core's `GrantWire::from_json` is strict on the
/// exact object, and the link's `unlockGrant` may gain fields), each
/// standard base64 of at most 1 KiB decoded, checked before decoding;
/// anything else is step 1's `malformed`.
pub fn grant_wire(grant: &UnlockGrantWire) -> std::result::Result<GrantWire, GrantRefusal> {
    const MAX_TEXT: usize = MAX_STATEMENT_BYTES.div_ceil(3) * 4;
    let field = |text: &str| {
        Some(text)
            .filter(|t| t.len() <= MAX_TEXT)
            .and_then(|t| STANDARD.decode(t).ok())
            .filter(|bytes| bytes.len() <= MAX_STATEMENT_BYTES)
            .ok_or_else(|| {
                GrantRefusal::new(
                    GrantCode::Malformed,
                    "a grant field isn't standard base64 of at most 1 KiB",
                )
            })
    };
    Ok(GrantWire {
        statement: field(&grant.grant.statement)?,
        signature: field(&grant.grant.signature)?,
        encapped_key: field(&grant.encapped_key)?,
        ciphertext: field(&grant.ciphertext)?,
    })
}

/// The sealed file that carries `kid`, and which it is. One that doesn't
/// read is `files_unreadable` (the host's, never the grant's).
fn file_with(paths: &CredPaths, kid: &str) -> Result<(SealedDeviceKeys, Which)> {
    for (path, which) in [
        (&paths.device_keys_sealed, Which::Current),
        (&paths.device_keys_next, Which::Next),
        (&paths.device_keys_prev, Which::Prev),
    ] {
        match SealedDeviceKeys::load_from(path) {
            Ok(Some(file)) if file.storage_kid == kid => return Ok((file, which)),
            Ok(_) => {}
            Err(error) => return Err(unreadable(path, error)),
        }
    }
    Err(Coded::error(
        NO_FILE,
        format!("no sealed file of this host carries storage key {kid}"),
    ))
}

/// `custody_unlock_finish` (module docs): `request` is the host's own
/// statement (standard base64) that the grant answers.
pub fn finish(
    paths: &CredPaths,
    unlocking: &mut Unlocking,
    locked: bool,
    request: &str,
    grant: &UnlockGrantWire,
) -> Result<Opened> {
    custody::gate()?;
    if !locked {
        return Err(Coded::error(
            ALREADY_UNLOCKED,
            "this device's keys are already unlocked: the first grant won",
        ));
    }
    let not_in_flight = || {
        Coded::error(
            NO_UNLOCK,
            "no unlock is in flight for this request; run `atem cred unlock` again",
        )
    };
    let request = STANDARD.decode(request).map_err(|_| not_in_flight())?;
    // The host's own request, read with the core's one strict reader.
    let sent = UnlockRequest::parse(&request).map_err(|_| not_in_flight())?;
    let pending = unlocking
        .requests
        .iter()
        .find(|p| p.e_pub == sent.e_pub && p.nonce == sent.nonce)
        .ok_or_else(not_in_flight)?;
    if sent.storage_kid != pending.storage_kid
        || sent.account != pending.account
        || sent.device_id != pending.device_id
    {
        return Err(Coded::error(
            NO_UNLOCK,
            "the request names another kid, account or device than its challenge",
        ));
    }
    // Steps 1 to 4, at the committed head whatever its state.
    let (list, _) = committed_head(&custody::pairing_of(paths)).map_err(|refused| {
        Coded::error(
            LIST_UNAVAILABLE,
            format!(
                "{}: no device list to judge a custodian's grant by",
                refused.text
            ),
        )
    })?;
    let refused = |refusal: GrantRefusal| Coded::error(refusal.code(), refusal.to_string());
    let wire = grant_wire(grant).map_err(refused)?;
    let checked = check_grant(
        &wire,
        &request,
        Judge::list(&list),
        &pending.account,
        &pending.device_id,
    )
    .map_err(refused)?;
    let signer = checked
        .signer()
        .expect("the list's judge verifies its signer")
        .to_string();
    // Step 5: the open with E, kept until a grant's key opens the file.
    let opened = {
        let e_secret = Zeroizing::new(pending.e_secret.to_bytes());
        hpke_open(
            &e_secret,
            checked.encapped_key(),
            checked.ciphertext(),
            checked.info(),
        )
        .ok()
    };
    let key: StorageKey = checked
        .finish_open(opened.as_ref().map(|plain| plain.as_slice()))
        .map_err(refused)?;
    drop(opened);
    let kid = checked.storage_kid().to_string();
    let (sealed, which) = file_with(paths, &kid)?;
    if sealed.device_id != pending.device_id {
        return Err(anyhow!(
            "the sealed file under {kid} belongs to another device ({})",
            sealed.device_id
        ));
    }
    let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?.ok_or_else(|| {
        anyhow!(
            "unlock_auth_key is missing. {}",
            crate::memory::cred_agent::RESET
        )
    })?;
    let (keys, accounts) = sealed.open_with_accounts(&key, unlock_auth).map_err(|error| {
        Coded::error(
            GrantCode::OpenFailed.as_str(),
            format!(
                "the key {signer} released for {kid} doesn't open this host's {} sealed file ({error:#})",
                which.as_str()
            ),
        )
    })?;
    let read = account_of(paths, &pending.device_id)?;
    custody::check_pins(
        &read.pins,
        &custody::Keys {
            device: &keys,
            accounts: &accounts,
            device_id: &pending.device_id,
            storage_kid: &kid,
            storage_key: &key,
            via_prev: false,
        },
    )?;
    let via_prev = move_files(paths, which, &kid)?;
    let device_id = pending.device_id.clone();
    // Done: every E of this unlock goes.
    unlocking.clear();
    Ok(Opened {
        keys,
        accounts,
        device_id,
        storage_key: key,
        unlocked: Unlocked {
            storage_kid: kid,
            signer,
            file: which.as_str().into(),
            via_prev,
        },
    })
}

/// The file states after `which` opened under `kid` (module docs). Gives
/// whether the keys came from a `.prev` custody doesn't record
/// (`via_prev`). Each step is a rename (or a removal) with its directory
/// synced; a step that fails leaves the unlock in flight, and the next
/// grant finds the file where it is then.
fn move_files(paths: &CredPaths, which: Which, kid: &str) -> Result<bool> {
    let (current, next, prev) = (
        &paths.device_keys_sealed,
        &paths.device_keys_next,
        &paths.device_keys_prev,
    );
    match which {
        Which::Current => {
            if next.symlink_metadata().is_ok() {
                // An unfinished rotation's .next: its key isn't held, so the
                // rotation is never finished; kept as .prev (some
                // custodian's newest copy may name its kid).
                custody::move_file(next, prev)?;
            } else {
                // A grant for the current kid: the file it replaced goes.
                custody::remove_synced(prev)?;
            }
            Ok(false)
        }
        Which::Next => {
            if current.symlink_metadata().is_ok() {
                custody::move_file(current, prev)?;
            }
            custody::move_file(next, current)?;
            Ok(false)
        }
        Which::Prev => {
            let recorded = custody::names_kid(paths, None, kid);
            let has_current = current.symlink_metadata().is_ok();
            // Keys from a .prev custody doesn't record, with a newer file
            // beside it: no rotation until an unlock opens the current file
            // (a newer file may hold keys this one lacks). A lone .prev has
            // nothing newer (today's rule: it is simply current again).
            let via_prev = !recorded && (has_current || next.symlink_metadata().is_ok());
            if !has_current {
                custody::move_file(prev, current)?;
                return Ok(via_prev);
            }
            if !recorded {
                return Ok(via_prev);
            }
            // A custodian released the key of a .prev custody records: it
            // becomes current, the current file .prev (plan-fixes row 10,
            // I5). The current file's bytes are held while .prev moves over
            // it, then written as .prev (a crash between the two loses only
            // that older file: the opened one is current).
            let replaced = SealedDeviceKeys::load_from(current)?;
            custody::move_file(prev, current)?;
            if let Some(replaced) = replaced {
                replaced.save_to(prev)?;
            }
            Ok(false)
        }
    }
}
