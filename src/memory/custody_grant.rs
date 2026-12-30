//! Unlock custody, the host's acceptance of a custodian's grant: the cred
//! agent's part (e2e-encryption.md "Unlock custody (#234)": "The grant back:
//! `atem-unlock-grant-v2`", "Files across a crash" and its file states;
//! agreed with Astation, #120 7727695614; plan row 10). Only custodians'
//! `atem-unlock-grant-v2` grants unlock through here, judged at the host's
//! committed device list, which this agent reads itself (the home Astation
//! too must be a custodian there).
//!
//! Three requests, refused `already_unlocked` once the keys are open for
//! whom the unlock is (but for the end). An unlock is for the whole host,
//! or for one session (designs/credentials.md "For one session"); the agent
//! keeps at most one of each:
//! - `custody_unlock_begin{session?, retry_kid?}`: a request's single-use X25519 key
//!   `E` and nonce, for the newest sealed file's kid (`.next` first, then
//!   the current file, then a lone `.prev`; "The unlock request names the
//!   kid of the newest file"), with the kids every file carries (for the
//!   one retry). It starts a new unlock, dropping the `E`s of the last one
//!   for the same session, or for the whole host. With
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
//!   then is the unlock done: every `E` of it is dropped (of every unlock,
//!   when it was for the whole host), and the file states move as the
//!   design's table says, unless the keys were open for a session already:
//!   then the agent keeps the keys and the files it has, and only serves
//!   more callers. Until then each `E` is kept
//!   (plan ruling O12, and its spirit for the file, plan-fixes row 10): a
//!   grant refused at any step, or whose key opens `E`'s seal but not the
//!   file, leaves the unlock as it was for the next grant.
//! - `custody_unlock_end{requests}`: the unlock those requests (the host's
//!   own statements, base64) belong to ended otherwise (denied, expired,
//!   cancelled): their `E`s are dropped before the end is reported, so the
//!   agent itself orders "end" against "finish": a grant for one of them
//!   after it is `no_unlock`. A request not in flight is no error (the end
//!   is said again, or a grant won first).
//!
//! **The refusals** (each a `cred_keys::Coded`): a grant's own, by the
//! core's codes (`malformed`, `signer_unknown`, `signer_not_p256`,
//! `signer_not_custodian`, `bad_signature`, `mismatch`, `open_failed`: a
//! key whose AEAD doesn't open the sealed file is `open_failed` too), which
//! a carrier answers `refused` ([`refuses_the_grant`]); and the host's,
//! which say nothing about the grant (`list_unavailable`, `not_verified`,
//! `locked_by_manager`; `files_unreadable`: a file that doesn't read, or
//! whose authenticated content doesn't parse; `no_file`, `keys_not_pinned`, and an uncoded
//! error), so a resend is judged afresh; `no_unlock` for a request not in
//! flight.
//!
//! **The files** (the design's table, "The file states, and what an unlock
//! does"), once the opened file is known:
//! - the current file opened: `.prev` goes (a grant for the current kid);
//!   an unfinished rotation's `.next` becomes `.prev` instead (its key isn't
//!   held: that rotation is never finished);
//! - `.next` opened: it becomes current, the current file `.prev`;
//! - `.prev` opened (the retry): with no current file it becomes current
//!   again, as today's unlock does (never `via_prev`: the opened file is the
//!   current one now; an unrecorded `.next` beside it keeps custody's begin
//!   waiting, `next_in_the_way`, until an unlock opens the current file).
//!   Beside a current file, a `.prev` custody records (its kid in
//!   cred/state.json's custody state or floor, `custody::records_kid`: one
//!   that doesn't read records nothing) becomes current and the current file
//!   `.prev`, in one atomic exchange of the two names ([`swap_files`]; plan-
//!   fixes row 10, the coordinator's ruling on row 8's review I5): never
//!   `via_prev`, which would block custody for good, since a custodian just
//!   released its key. Any other `.prev` beside a current file is today's
//!   `via_prev` (no rotation until an unlock opens the current file): the
//!   current file may hold keys it lacks.
//!
//! **The swap** is the file table's one move that isn't a single rename.
//! Where the filesystem exchanges two names atomically (`renameat2` with
//! `RENAME_EXCHANGE` on Linux, `renamex_np` with `RENAME_SWAP` on macOS) it
//! is that one call; elsewhere it takes three names: the current file's
//! exact bytes written to `device_keys.sealed.swap`, `.prev` renamed over
//! the current file, `.swap` renamed to `.prev`. A crash or a failure at
//! any step loses no file: [`recover_swap`] (at the agent's start, and
//! before each unlock request) renames a `.swap` with no `.prev` to `.prev`
//! (the swap was past its second step), removes one beside a `.prev` only
//! when its bytes are the current file's (a copy the first step wrote), and
//! sets any other aside (`.swap.kept-<ms>`), never deleting a key file not
//! proven a copy; the agent's start settles `.swap`'s stale temps the same
//! way. A grant of the same unlock resent after the names moved (a failure
//! past the second step, or the exchange's directory sync) finds its file
//! current and keeps the replaced one as `.prev`: the unlock remembers the
//! kid it swapped in (after the agent's restart, the next unlock's grant
//! for the current kid drops `.prev` as any such grant does). The file it
//! replaces, older or newer than the opened one, is kept as `.prev`; the
//! rotation that follows seals from the opened file's account keys, so a
//! `K` only the replaced file carried is asked for again, and a retired `K`
//! only it carried goes with it at that rotation's completion.
//!
//! The rotation after an unlock is the runtime's driver's (plan row 9):
//! nothing here rotates. A plain `device_keys` file stays until custody's
//! first rotation completes, as `custody::complete` decides.
use std::collections::BTreeSet;

use anyhow::{Context, Result, anyhow};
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
use crate::memory::storage_key::{OpenError, SealedDeviceKeys, StorageKey, UnlockGrantWire};
use crate::paths::CredPaths;
use crate::session_protocol::membership::committed_head;

// The refusals' codes (`cred_keys::Coded`), beside custody's and the core's.
/// The keys are open already for whom the unlock is: the first grant won,
/// later ones are ignored.
pub const ALREADY_UNLOCKED: &str = "already_unlocked";
/// No unlock is in flight for this request (none begun, a newer one begun
/// since, the request isn't this host's own, or a retry the unlock can't
/// take).
pub const NO_UNLOCK: &str = "no_unlock";
/// The newest lock statement this host applied has `locked` set: a grant
/// opens nothing until a newer one clears it (designs/credentials.md "Lock
/// by hand, and the off switch").
pub const LOCKED_BY_MANAGER: &str = "locked_by_manager";
/// No sealed file of the host carries the storage kid.
pub const NO_FILE: &str = "no_file";

/// One unlock's requests: its first, and at most one retry.
const MAX_REQUESTS: usize = 2;

/// Whether a refusal's `code` is the grant's own (steps 1 to 5: a carrier
/// answers its custodian `refused`), as opposed to the host's (a list or a
/// file that doesn't read, a request not in flight), after which the grant
/// may be judged again.
pub fn refuses_the_grant(code: &str) -> bool {
    GrantCode::of_str(code).is_some()
}

/// One request of an unlock in flight: whom the unlock is for, what the
/// request names, and its `E` (`StaticSecret` zeroizes on drop). No
/// `Debug`: the key never shows.
struct Pending {
    /// The session the unlock is for; `None` for the whole host.
    session: Option<String>,
    account: String,
    device_id: String,
    storage_kid: String,
    e_secret: StaticSecret,
    e_pub: [u8; 32],
    nonce: [u8; 32],
}

/// A request of a session's unlock that is done.
struct Granted {
    session: String,
    e_pub: [u8; 32],
    nonce: [u8; 32],
}

/// The agent's unlocks in flight, by their requests: at most one unlock for
/// the whole host and one for each session.
#[derive(Default)]
pub struct Unlocking {
    requests: Vec<Pending>,
    /// The requests of each session's unlock that a grant finished (their
    /// public halves): a second copy of that grant is `already_unlocked`.
    granted: Vec<Granted>,
    /// The kid a swap of one of them made current, once the names moved
    /// (the exchange, or the three-name swap's second step), though the call
    /// then failed: a resend of that grant finds its file current and keeps
    /// the replaced one as `.prev`, as the swap does (re-review R1).
    swapped: Option<String>,
}

impl Unlocking {
    /// Drops every `E` (and what a swap of an unlock left).
    pub fn clear(&mut self) {
        self.drop_requests(|_| true);
        self.granted.clear();
    }

    /// Drops the `E` of each request `which` picks; with none left, what a
    /// swap left goes too.
    fn drop_requests(&mut self, which: impl Fn(&Pending) -> bool) {
        self.requests.retain(|pending| !which(pending));
        if self.requests.is_empty() {
            self.swapped = None;
        }
    }

    /// The unlock for `session` ended: its `E`s go.
    pub fn end_for(&mut self, session: Option<&str>) {
        self.drop_requests(|pending| pending.session.as_deref() == session);
        self.granted
            .retain(|done| Some(done.session.as_str()) != session);
    }

    /// The unlock for `session` is done: its `E`s go, and its requests are
    /// kept as granted.
    fn done_for(&mut self, session: &str) {
        let granted: Vec<Granted> = self
            .requests
            .iter()
            .filter(|pending| pending.session.as_deref() == Some(session))
            .map(|pending| Granted {
                session: session.to_owned(),
                e_pub: pending.e_pub,
                nonce: pending.nonce,
            })
            .collect();
        self.end_for(Some(session));
        self.granted.extend(granted);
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
            session: None,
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
    /// The session it was for; `None` for the whole host.
    pub session: Option<String>,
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
/// `list_unavailable`.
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

/// Whether the host was locked by hand before its first custody rotation:
/// its plain `device_keys` is still there, which the agent then leaves
/// alone, and the sealed file's key went with the agent that drew it.
pub fn held_by_hand(paths: &CredPaths) -> bool {
    paths.device_keys.symlink_metadata().is_ok()
        && crate::memory::host_lock::load(paths).in_force().is_some()
}

/// Whom the agent's open keys serve, as an unlock asks it: nobody (they are
/// sealed), some sessions, or everyone.
#[derive(Debug, Clone, Copy)]
pub enum Serves<'a> {
    Nobody,
    Sessions(&'a BTreeSet<String>),
    Everyone,
}

impl Serves<'_> {
    /// Whether an unlock for `session` (`None`: the whole host) has nothing
    /// left to open.
    fn already(self, session: Option<&str>) -> bool {
        match self {
            Serves::Nobody => false,
            Serves::Sessions(served) => session.is_some_and(|id| served.contains(id)),
            Serves::Everyone => true,
        }
    }
}

/// `custody_unlock_begin` (module docs): an unlock for `session`, or for
/// the whole host. `serves`: whom the agent's keys are open for now.
pub fn begin(
    paths: &CredPaths,
    unlocking: &mut Unlocking,
    serves: Serves<'_>,
    session: Option<&str>,
    retry_kid: Option<&str>,
) -> Result<Challenge> {
    if serves.already(session) {
        return Err(Coded::error(
            ALREADY_UNLOCKED,
            "this device's keys are already unlocked",
        ));
    }
    if held_by_hand(paths) {
        return Err(anyhow!(
            "this host was locked before a custodian held its key, so none can unlock it; {}",
            crate::memory::cred_agent::RESET
        ));
    }
    recover_swap(paths)?;
    let (newest, file_kids) = newest(paths)?;
    let read = account_of(paths, &newest.device_id)?;
    let account = read.list.account_id().to_string();
    let storage_kid = match retry_kid {
        None => {
            unlocking.end_for(session);
            newest.storage_kid.clone()
        }
        Some(kid) => {
            let mut requests = unlocking
                .requests
                .iter()
                .filter(|pending| pending.session.as_deref() == session);
            let (Some(first), None) = (requests.next(), requests.next()) else {
                return Err(Coded::error(
                    NO_UNLOCK,
                    "no unlock is in flight to retry, or its one retry was made",
                ));
            };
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
    debug_assert!(
        unlocking
            .requests
            .iter()
            .filter(|pending| pending.session.as_deref() == session)
            .count()
            < MAX_REQUESTS
    );
    let e_secret = StaticSecret::random_from_rng(OsRng);
    let e_pub = PublicKey::from(&e_secret).to_bytes();
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    unlocking.requests.push(Pending {
        session: session.map(str::to_owned),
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

/// `custody_unlock_end` (module docs): drops the `E` of each of
/// `requests` (the host's own statements, standard base64) still in
/// flight; with none left, what a swap of the unlock left goes too. How
/// many were dropped.
pub fn end(unlocking: &mut Unlocking, requests: &[String]) -> usize {
    let before = unlocking.requests.len();
    for request in requests {
        let Some(sent) = STANDARD
            .decode(request)
            .ok()
            .and_then(|bytes| UnlockRequest::parse(&bytes).ok())
        else {
            continue;
        };
        unlocking.drop_requests(|p| p.e_pub == sent.e_pub && p.nonce == sent.nonce);
    }
    before - unlocking.requests.len()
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
/// read can't carry it and is passed over, as `begin` passes over a damaged
/// `.next` (the key still has to open the file found); when no file carries
/// it and one didn't read, that is the refusal (`files_unreadable`, the
/// host's), else `no_file`.
fn file_with(paths: &CredPaths, kid: &str) -> Result<(SealedDeviceKeys, Which)> {
    let mut damaged = None;
    for (path, which) in [
        (&paths.device_keys_sealed, Which::Current),
        (&paths.device_keys_next, Which::Next),
        (&paths.device_keys_prev, Which::Prev),
    ] {
        match SealedDeviceKeys::load_from(path) {
            Ok(Some(file)) if file.storage_kid == kid => return Ok((file, which)),
            Ok(_) => {}
            Err(error) => damaged = damaged.or(Some(unreadable(path, error))),
        }
    }
    Err(damaged.unwrap_or_else(|| {
        Coded::error(
            NO_FILE,
            format!("no sealed file of this host carries storage key {kid}"),
        )
    }))
}

/// `custody_unlock_finish` (module docs): `request` is the host's own
/// statement (standard base64) that the grant answers. `serves`: whom the
/// agent's keys are open for now.
pub fn finish(
    paths: &CredPaths,
    unlocking: &mut Unlocking,
    serves: Serves<'_>,
    request: &str,
    grant: &UnlockGrantWire,
) -> Result<Opened> {
    let first_won = || {
        Coded::error(
            ALREADY_UNLOCKED,
            "this device's keys are already unlocked: the first grant won",
        )
    };
    if serves.already(None) {
        return Err(first_won());
    }
    if let Some(by) = crate::memory::host_lock::load(paths).locked_by() {
        return Err(Coded::error(
            LOCKED_BY_MANAGER,
            format!(
                "{by} locked this host by hand: a manager's app has to end that lock before a grant can unlock it"
            ),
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
    if unlocking.granted.iter().any(|done| {
        done.e_pub == sent.e_pub && done.nonce == sent.nonce && serves.already(Some(&done.session))
    }) {
        return Err(first_won());
    }
    // A swap an earlier grant of this unlock left half done (a failure past
    // its second step) is finished first: that grant's outcome.
    let recovered = recover_swap(paths)?;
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
    let signer = checked.signer().to_string();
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
    let (keys, accounts) = sealed.open_classified(&key, unlock_auth).map_err(
        |error| match error {
            // The AEAD didn't open: the released key isn't this file's.
            OpenError::Key => Coded::error(
                GrantCode::OpenFailed.as_str(),
                format!(
                    "the key {signer} released for {kid} doesn't open this host's {} sealed file",
                    which.as_str()
                ),
            ),
            // The file's own fault: a version or fields that don't read,
            // or authenticated content that doesn't parse.
            OpenError::File(error) => Coded::error(
                custody::FILES_UNREADABLE,
                format!(
                    "this host's {} sealed file under {kid} doesn't read ({error:#})",
                    which.as_str()
                ),
            ),
        },
    )?;
    let device_id = pending.device_id.clone();
    let read = account_of(paths, &device_id)?;
    custody::check_pins(
        &read.pins,
        &custody::Keys {
            device: &keys,
            accounts: &accounts,
            device_id: &device_id,
            storage_kid: &kid,
            storage_key: &key,
            via_prev: false,
        },
    )?;
    let session = pending.session.clone();
    let finished_swap =
        recovered == Recovered::Finished || unlocking.swapped.as_deref() == Some(kid.as_str());
    let via_prev = if matches!(serves, Serves::Sessions(_)) {
        // The keys are open: the agent keeps them, and the files with them.
        false
    } else if which == Which::Current && finished_swap {
        // A swap this unlock began is done: the file it opened is current,
        // the one it replaced `.prev`, kept as the swap keeps it.
        false
    } else {
        let mut moved = false;
        let result = move_files(paths, which, &kid, &mut moved);
        if moved {
            unlocking.swapped = Some(kid.clone());
        }
        result?
    };
    if session.is_none() {
        // The grant ends the lock by command, before the keys open: one that
        // is kept means locked.
        crate::memory::host_lock::update(paths, |kept| kept.command_since = None)
            .context("this host's lock by `atem cred lock` couldn't be ended")?;
    }
    // Done: every E of this unlock goes; for the whole host, every one's.
    match &session {
        Some(session) => unlocking.done_for(session),
        None => unlocking.clear(),
    }
    Ok(Opened {
        session,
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
/// whether the keys came from a `.prev` custody doesn't record beside the
/// current file (`via_prev`). Each step is a rename (or a removal) with its
/// directory synced, or the swap; a step that fails leaves the unlock in
/// flight, and the next grant finds the file where it is then.
fn move_files(paths: &CredPaths, which: Which, kid: &str, moved: &mut bool) -> Result<bool> {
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
            if current.symlink_metadata().is_err() {
                // Current again, as today's unlock makes it.
                custody::move_file(prev, current)?;
                return Ok(false);
            }
            if !custody::records_kid(paths, kid) {
                // Beside a current file that may hold keys it lacks.
                return Ok(true);
            }
            // A custodian released the key of a .prev custody records: it
            // becomes current, the current file .prev (plan-fixes row 10,
            // I5), the two names exchanged.
            swap_files(paths, moved)?;
            Ok(false)
        }
    }
}

/// How the current file and `.prev` were exchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Swapped {
    /// In one atomic call.
    Exchanged,
    /// Through `device_keys.sealed.swap` (no atomic exchange here).
    ThroughSwap,
}

/// Exchanges `device_keys.sealed` and `device_keys.sealed.prev` (module
/// docs, "The swap"): atomically where the filesystem can, else through
/// `.swap` in three steps that [`recover_swap`] finishes or undoes; the
/// directory synced after. `moved` is set once the names moved (the
/// exchange, or the second step), whatever follows.
pub(crate) fn swap_files(paths: &CredPaths, moved: &mut bool) -> Result<Swapped> {
    let (current, prev, swap) = (
        &paths.device_keys_sealed,
        &paths.device_keys_prev,
        &paths.device_keys_swap,
    );
    match exchange(prev, current) {
        Ok(()) => {
            *moved = true;
            sync_dir(current)?;
            return Ok(Swapped::Exchanged);
        }
        Err(error) if !unsupported(&error) => return Err(error.into()),
        Err(_) => {}
    }
    // 1. The current file's exact bytes at .swap (written, synced).
    crate::memory::crypto::write_private(swap, &std::fs::read(current)?)?;
    swap_step("swap_after_copy")?;
    // 2. .prev over the current file (the opened file is current now; the
    //    replaced one lives at .swap).
    custody::move_file(prev, current)?;
    *moved = true;
    swap_step("swap_after_move")?;
    // 3. .swap to .prev.
    custody::move_file(swap, prev)?;
    Ok(Swapped::ThroughSwap)
}

/// What [`recover_swap`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovered {
    /// No swap was cut short.
    Nothing,
    /// One past its second step, finished: the opened file is current, the
    /// replaced one `.prev`.
    Finished,
    /// One before its second step, undone: `.swap` was the current file's
    /// exact bytes, a copy, and is gone; the files are as they were.
    Undone,
    /// A `.swap` beside a `.prev` that isn't a copy of the current file (no
    /// swap step leaves one; another flow moved the files since): set aside
    /// at this path, never deleted.
    Kept(std::path::PathBuf),
}

/// A swap through `.swap` a crash or a failure cut short, finished or
/// undone (module docs, "The swap"); never a key file deleted that isn't
/// proven a copy (re-review R2):
/// - a `.swap` with no `.prev` is the replaced current file, past the
///   swap's second step: it becomes `.prev` (a rename to a free name);
/// - one beside a `.prev` whose bytes are the current file's, a copy step
///   one wrote, goes;
/// - any other is set aside as `device_keys.sealed.swap.kept-<ms>` (a name
///   never overwritten), with a log line.
pub fn recover_swap(paths: &CredPaths) -> Result<Recovered> {
    let (prev, swap) = (&paths.device_keys_prev, &paths.device_keys_swap);
    if swap.symlink_metadata().is_err() {
        return Ok(Recovered::Nothing);
    }
    if prev.symlink_metadata().is_err() {
        custody::move_file(swap, prev)?;
        return Ok(Recovered::Finished);
    }
    settle_copy(paths, swap)
}

/// `candidate` (`.swap`, or a temp of it) removed when its bytes are the
/// current file's, else set aside under a fresh `.swap.kept-<ms>` name.
fn settle_copy(paths: &CredPaths, candidate: &std::path::Path) -> Result<Recovered> {
    let copy = std::fs::read(&paths.device_keys_sealed)
        .ok()
        .is_some_and(|current| std::fs::read(candidate).ok().as_deref() == Some(&current[..]));
    if copy {
        custody::remove_synced(candidate)?;
        return Ok(Recovered::Undone);
    }
    let kept = keep_aside(paths, candidate)?;
    eprintln!(
        "cred agent: {} isn't a copy of device_keys.sealed; set aside as {}",
        candidate.display(),
        kept.display()
    );
    Ok(Recovered::Kept(kept))
}

/// Moves `candidate` to a `device_keys.sealed.swap.kept-<ms>[-<n>]` name no
/// file has (a hard link, which never replaces, then the old name removed;
/// where links aren't made, a rename to a name found free), synced.
fn keep_aside(paths: &CredPaths, candidate: &std::path::Path) -> Result<std::path::PathBuf> {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let base = paths
        .device_keys_swap
        .as_os_str()
        .to_string_lossy()
        .into_owned();
    for n in 0..1000 {
        let kept = std::path::PathBuf::from(if n == 0 {
            format!("{base}.kept-{ms}")
        } else {
            format!("{base}.kept-{ms}-{n}")
        });
        match std::fs::hard_link(candidate, &kept) {
            Ok(()) => {
                custody::remove_synced(candidate)?;
                return Ok(kept);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) if kept.symlink_metadata().is_err() => {
                custody::move_file(candidate, &kept)?;
                return Ok(kept);
            }
            Err(_) => continue,
        }
    }
    anyhow::bail!("no free name to set {} aside", candidate.display())
}

/// The temps a crash left inside the swap's first step (`write_private` of
/// `.swap`), as the agent's start sweeps every key file's (they hold a
/// sealed file's bytes): each removed when it is a copy of the current
/// file, else set aside as [`recover_swap`] sets a `.swap` aside. Best
/// effort, logged.
pub fn sweep_swap_temps(paths: &CredPaths) {
    for temp in crate::memory::crypto::stale_temps(&paths.device_keys_swap) {
        if let Err(error) = settle_copy(paths, &temp) {
            eprintln!(
                "cred agent: {} couldn't be settled: {error:#}",
                temp.display()
            );
        }
    }
}

fn sync_dir(path: &std::path::Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// The filesystem (or the kernel) can't exchange two names atomically.
fn unsupported(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP)
    ) || error.raw_os_error() == Some(libc::EOPNOTSUPP)
}

/// Exchanges the names `a` and `b` in one call, where the platform can.
fn exchange(a: &std::path::Path, b: &std::path::Path) -> std::io::Result<()> {
    #[cfg(test)]
    if NO_EXCHANGE.with(std::cell::Cell::get) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    exchange_names(a, b)
}

#[cfg(target_os = "linux")]
fn exchange_names(a: &std::path::Path, b: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let a = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let b = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: two NUL-terminated paths that live through the call.
    let done = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if done == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn exchange_names(a: &std::path::Path, b: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let a = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let b = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: two NUL-terminated paths that live through the call.
    let done = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    if done == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
thread_local! {
    static NO_EXCHANGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SWAP_STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Test hook: this thread's swaps take the three-name path, as on a
/// filesystem without an atomic exchange, until the guard is dropped.
#[cfg(test)]
pub(crate) fn without_exchange() -> TestHook {
    NO_EXCHANGE.with(|off| off.set(true));
    TestHook
}

/// Test hook: this thread's next three-name swap stops after `point`
/// (`swap_after_copy`, `swap_after_move`), as a process death would.
#[cfg(test)]
pub(crate) fn stop_swap_at(point: &'static str) -> TestHook {
    assert!(matches!(point, "swap_after_copy" | "swap_after_move"));
    SWAP_STOP.with(|stop| stop.set(Some(point)));
    TestHook
}

#[cfg(test)]
pub(crate) struct TestHook;

#[cfg(test)]
impl Drop for TestHook {
    fn drop(&mut self) {
        NO_EXCHANGE.with(|off| off.set(false));
        SWAP_STOP.with(|stop| stop.set(None));
    }
}

fn swap_step(point: &'static str) -> Result<()> {
    #[cfg(test)]
    if SWAP_STOP.with(std::cell::Cell::get) == Some(point) {
        anyhow::bail!("crashed at {point}");
    }
    let _ = point;
    Ok(())
}
