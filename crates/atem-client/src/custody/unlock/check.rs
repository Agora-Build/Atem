//! A custodian's checks of an unlock request (e2e-encryption.md "Unlock
//! custody (#234)", "A custodian's checks of an unlock request"; agreed with
//! Astation, #120 7727695614). A custodian that didn't verify the host never
//! pinned its unlock-auth key, so it takes `unlock_auth_pub` from the copy it
//! holds, which the host's device-list key signed. Before any prompt it
//! checks, in this order; the first check that fails decides:
//!
//! 1. `not_a_custodian`: it isn't one at its head;
//! 2. `bad_request`: the request isn't an `atem-unlock-request-v1`
//!    ([`UnlockRequest::parse`]);
//! 3. `no_custody`: it holds no copy for the request's `device_id` (read
//!    now, by a custodian's read): none, or one a read wouldn't accept now
//!    (`require_held`: another account or genesis than its list's, a host
//!    no longer current at its head, or not the host's newest generation
//!    there);
//! 4. `bad_request`: the signature doesn't verify with the copy's
//!    `unlock_auth_pub`, or the account isn't its list's;
//! 5. `storage_kid_not_current`: the request's `storage_kid` isn't the
//!    copy's (a custodian never releases another kid); the refusal names the
//!    kid and epoch it holds ([`HeldKid`]), for the host's one retry;
//! 6. `time`: `time` is more than 300 s from its clock ([`REQUEST_WINDOW_MS`];
//!    exactly 300 s still passes);
//! 7. `copy_too_old`: the copy's `created_at` is more than W before its
//!    clock ([`W_MS`]; exactly W still releases). Past this point it
//!    releases only through the stale-key confirmation ([`Mode::Stale`]),
//!    and an automatic unlock never does ([`super::auto`], whose condition 5
//!    this is).
//!
//! Each refusal is a `denied.code` ([`DeniedCode`]), recorded by the host and
//! never ending the unlock. Then the owner is asked ([`Verdict`]): every
//! grant needs a fresh confirmation (no 5-minute reuse: the grant's signing
//! asks every time); beyond W, through the stale-key path only, a second,
//! distinct confirmation after the first, never remembered, batched or
//! reused. An automatic unlock ([`super::check_request_auto`]) needs none.
//! The owner's denial is `owner_denied` ("Deny and revoke" too), the one
//! code that ends an unlock.
//!
//! **A frozen list** (a fork, §R9.4; Atem's reading, for Astation's
//! agreement): a custodian whose own list is frozen releases nothing. Its
//! head isn't settled, so it isn't a custodian at its head: step 1,
//! `not_a_custodian`, recorded by the host and never ending the unlock, so
//! the owner can answer on another custodian. This is the core's convention
//! (its verifiers that admit, authorize or verify credentials refuse on a
//! frozen list), applied to the one decision that hands a key out. A
//! custodian's read of a copy still judges at the committed head
//! ([`crate::custody::reader`]): it releases nothing. And the host itself
//! still accepts grants on a frozen list, by its last committed head (the
//! design's "The cred agent reads the list itself"), so its owner can unlock
//! it through a custodian whose list isn't frozen. The cost, for Astation: a
//! fork across the account (every custodian's list frozen) keeps every
//! locked host locked until a manager reconciles the list.
//!
//! **What the custodian holds** (`held`): the body of the copy its read
//! accepted for the request's host, now ([`crate::custody::Opened::body`]),
//! or the one a manager handoff carried
//! ([`crate::custody::check_bridge`]); none when it has neither. The core
//! takes no body on trust: step 3 checks again what a read now would (the
//! copy's account and genesis are the list's, its host is current at the
//! list's head, at the copy's generation), so a host removed, or paired
//! again (a new generation), since the read, or another account's copy, is
//! `no_custody`; and the grant's builder checks it again at the list it
//! signs at.
//!
//! **At signing** ([`super::UnlockGrantRequest::new`]) the custodian's
//! standing, the held copy's (step 3's check) and steps 6 and 7 are checked
//! again, at the list and the clock it signs by: the owner may have taken a
//! while. A verdict that would now ask more than the owner gave (a copy that
//! crossed W while asked) is `copy_too_old`.
use serde_json::{Value, json};

use super::request::{UnlockRequest, request_hash};
use super::window::{StaleKey, W_MS};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::custody::custodians::{Custodian, custodian, standing};
use crate::custody::object::{CustodyBody, kid_ok};
use crate::encoding::Hash32;
use crate::membership::Membership;

/// A request's `time` more than this from a custodian's clock is refused
/// `time` (300 s either way, today's window; exactly 300 s still passes).
pub const REQUEST_WINDOW_MS: u64 = 300_000;

/// A custodian's `denied.code`: the refusals of its checks, in their order,
/// and the owner's denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeniedCode {
    /// 1. It isn't a custodian at its head (or its list is frozen).
    NotACustodian,
    /// 2. Not an `atem-unlock-request-v1`; 4. a signature that doesn't
    ///    verify with the copy's `unlock_auth_pub`, or another account.
    BadRequest,
    /// 3. No copy held for the request's `device_id`.
    NoCustody,
    /// 5. Not the held copy's kid: the refusal names it ([`HeldKid`]).
    StorageKidNotCurrent,
    /// 6. `time` more than 300 s from its clock.
    Time,
    /// 7. The copy made more than W before its clock (outside the stale-key
    ///    path).
    CopyTooOld,
    /// The owner denied ("Deny" or "Deny and revoke"): the only code that
    /// ends an unlock.
    OwnerDenied,
}

impl DeniedCode {
    pub const ALL: [DeniedCode; 7] = [
        DeniedCode::NotACustodian,
        DeniedCode::BadRequest,
        DeniedCode::NoCustody,
        DeniedCode::StorageKidNotCurrent,
        DeniedCode::Time,
        DeniedCode::CopyTooOld,
        DeniedCode::OwnerDenied,
    ];

    /// The stable code (`denied.code`, the vectors' `outcome`).
    pub const fn as_str(self) -> &'static str {
        match self {
            DeniedCode::NotACustodian => "not_a_custodian",
            DeniedCode::BadRequest => "bad_request",
            DeniedCode::NoCustody => "no_custody",
            DeniedCode::StorageKidNotCurrent => "storage_kid_not_current",
            DeniedCode::Time => "time",
            DeniedCode::CopyTooOld => "copy_too_old",
            DeniedCode::OwnerDenied => "owner_denied",
        }
    }

    /// Exactly one of the seven.
    pub fn of_str(code: &str) -> Option<DeniedCode> {
        DeniedCode::ALL.into_iter().find(|c| c.as_str() == code)
    }

    /// Whether this answer ends the unlock: only the owner's denial, the
    /// owner's one authenticated decision (Astation #327). A custodian's
    /// automatic refusals are recorded, and the unlock stays open for the
    /// other custodians.
    pub const fn ends_unlock(self) -> bool {
        matches!(self, DeniedCode::OwnerDenied)
    }
}

/// The kid and epoch of the copy a custodian holds, named by its
/// `storage_kid_not_current` (`held`), for the host's one retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKid {
    pub storage_kid: String,
    pub epoch: u64,
}

impl HeldKid {
    pub fn of(held: &CustodyBody) -> HeldKid {
        HeldKid {
            storage_kid: held.rotation.storage_kid.clone(),
            epoch: held.rotation.epoch,
        }
    }

    /// `{"storage_kid", "epoch"}` (the vectors' `held`).
    pub fn to_json(&self) -> Value {
        json!({"storage_kid": self.storage_kid, "epoch": self.epoch})
    }

    /// Exactly those two fields: a kid of 8 lowercase hex, an epoch from 1
    /// to 2^53−1.
    pub fn from_json(value: &Value) -> Option<HeldKid> {
        let o = value.as_object().filter(|o| o.len() == 2)?;
        Some(HeldKid {
            storage_kid: o
                .get("storage_kid")?
                .as_str()
                .filter(|k| kid_ok(k))?
                .to_owned(),
            epoch: o
                .get("epoch")?
                .as_u64()
                .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))?,
        })
    }
}

/// Why a custodian answers `denied` without asking the owner: its code, the
/// reason in words, and for `storage_kid_not_current` the kid and epoch it
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRefusal {
    pub code: DeniedCode,
    pub reason: String,
    pub held: Option<HeldKid>,
}

impl RequestRefusal {
    pub fn new(code: DeniedCode, reason: impl Into<String>) -> Self {
        RequestRefusal {
            code,
            reason: reason.into(),
            held: None,
        }
    }

    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

impl std::fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

impl std::error::Error for RequestRefusal {}

/// How the custodian asks the owner: for the grant ([`Mode::Prompt`]), or
/// through the stale-key confirmation the owner chose for a copy beyond W
/// ([`Mode::Stale`]). An automatic unlock is no mode of the caller's:
/// [`super::check_request_auto`] decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Prompt,
    Stale,
}

impl Mode {
    /// The vectors' `mode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Prompt => "prompt",
            Mode::Stale => "stale",
        }
    }

    pub fn of_str(mode: &str) -> Option<Mode> {
        [Mode::Prompt, Mode::Stale]
            .into_iter()
            .find(|m| m.as_str() == mode)
    }
}

/// How a request is released: with the owner asked, or by itself. Only
/// [`super::check_request_auto`] makes the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Release {
    Asked(Mode),
    Auto,
}

/// A confirmation the owner gives before a grant is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confirmation {
    /// The grant's own: fresh every time (Touch ID, Face ID or the
    /// passcode); never §R9.6's 5-minute reuse.
    Fresh,
    /// The stale-key confirmation, after the first: states the key's age in
    /// days, the host and the date ([`StaleKey`]); never remembered,
    /// batched or reused.
    StaleKey,
}

impl Confirmation {
    /// The vectors' `confirmations`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Confirmation::Fresh => "fresh",
            Confirmation::StaleKey => "stale_key",
        }
    }
}

/// A request every check passed: what the custodian does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Ask the owner: one fresh confirmation.
    Prompt,
    /// A copy beyond W, through the stale-key path: the grant's fresh
    /// confirmation, then the stale-key confirmation with these facts.
    StaleKeyPrompt(StaleKey),
    /// An automatic unlock, every condition of it met
    /// ([`super::check_request_auto`]): no confirmation.
    AutoRelease,
}

impl Verdict {
    /// The vectors' `outcome`.
    pub const fn outcome(&self) -> &'static str {
        match self {
            Verdict::Prompt => "prompt",
            Verdict::StaleKeyPrompt(_) => "stale_key_prompt",
            Verdict::AutoRelease => "auto_release",
        }
    }

    /// The confirmations the owner gives, in order, before the grant.
    pub const fn confirmations(&self) -> &'static [Confirmation] {
        match self {
            Verdict::Prompt => &[Confirmation::Fresh],
            Verdict::StaleKeyPrompt(_) => &[Confirmation::Fresh, Confirmation::StaleKey],
            Verdict::AutoRelease => &[],
        }
    }
}

/// A request every check passed, with what the grant needs: the request
/// (and its exact statement and hash), the copy held, the custodian (with
/// the `auth_key` its list names) and the verdict. Only
/// [`check_request`] and [`super::check_request_auto`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRequest {
    request: UnlockRequest,
    statement: Vec<u8>,
    request_hash: Hash32,
    held: CustodyBody,
    custodian: Custodian,
    release: Release,
    verdict: Verdict,
}

impl CheckedRequest {
    pub(crate) fn of(
        custodian: Custodian,
        request: UnlockRequest,
        held: &CustodyBody,
        statement: &[u8],
        release: Release,
        verdict: Verdict,
    ) -> CheckedRequest {
        CheckedRequest {
            request_hash: request_hash(statement),
            statement: statement.to_vec(),
            request,
            held: held.clone(),
            custodian,
            release,
            verdict,
        }
    }

    pub fn request(&self) -> &UnlockRequest {
        &self.request
    }

    /// The request's exact statement bytes.
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    /// `SHA-256` of the statement: what an `unlock_requested` hint seals,
    /// and what the grant names.
    pub fn request_hash(&self) -> Hash32 {
        self.request_hash
    }

    /// The copy held for the request's host.
    pub fn held(&self) -> &CustodyBody {
        &self.held
    }

    /// The custodian's device id.
    pub fn custodian(&self) -> &str {
        &self.custodian.device_id
    }

    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// How the custodian meant to ask the owner, as it was checked; none
    /// for an automatic unlock.
    pub fn mode(&self) -> Option<Mode> {
        match self.release {
            Release::Asked(mode) => Some(mode),
            Release::Auto => None,
        }
    }

    pub(crate) fn release(&self) -> Release {
        self.release
    }
}

/// Step 1 for `device_id` at `list`'s head, a frozen list first: the
/// custodian with its keys.
pub(crate) fn require_custodian(
    list: &Membership,
    device_id: &str,
) -> Result<Custodian, RequestRefusal> {
    if list.frozen().is_some() {
        return Err(RequestRefusal::new(
            DeniedCode::NotACustodian,
            "the custodian's device list is frozen (a fork): it releases nothing until the list is reconciled",
        ));
    }
    custodian(list, device_id).ok_or_else(|| {
        RequestRefusal::new(
            DeniedCode::NotACustodian,
            format!(
                "{device_id} isn't a custodian at its head ({})",
                standing(list, device_id).as_str()
            ),
        )
    })
}

/// Step 3: `held` is a copy of the request's host (`device_id`) that a read
/// at `list`'s head would accept now: its account and genesis the list's,
/// its host current there, at the copy's generation (the host's newest).
/// Anything else is `no_custody` ("holds no copy … read now").
pub(crate) fn require_held<'a>(
    list: &Membership,
    held: Option<&'a CustodyBody>,
    device_id: &str,
) -> Result<&'a CustodyBody, RequestRefusal> {
    let no_custody = |why: String| RequestRefusal::new(DeniedCode::NoCustody, why);
    let held = held
        .filter(|held| held.rotation.host_id == device_id)
        .ok_or_else(|| no_custody(format!("no copy held for {device_id}")))?;
    let r = &held.rotation;
    if r.account_id != list.account_id() || r.genesis_hash != list.genesis_hash() {
        return Err(no_custody(
            "the copy held is another account's or genesis's than the custodian's list".into(),
        ));
    }
    match list.host(device_id) {
        None => Err(no_custody(format!(
            "{device_id} isn't current at the custodian's head: no copy of it counts"
        ))),
        Some(host) if host.host_trust_gen != r.host_trust_gen => Err(no_custody(format!(
            "the copy held is of generation {}, not {device_id}'s newest ({})",
            r.host_trust_gen, host.host_trust_gen
        ))),
        Some(_) => Ok(held),
    }
}

/// Step 6 at the custodian's clock `now_ms`.
pub(crate) fn require_time(request: &UnlockRequest, now_ms: u64) -> Result<(), RequestRefusal> {
    // In i128: `time` is any u64 of seconds.
    let skew = (i128::from(request.time) * 1000 - i128::from(now_ms)).abs();
    if skew > i128::from(REQUEST_WINDOW_MS) {
        return Err(RequestRefusal::new(
            DeniedCode::Time,
            format!("the request's time is {skew} ms from the custodian's clock"),
        ));
    }
    Ok(())
}

/// Step 7 at the custodian's clock `now_ms`, and the verdict `release`
/// gives.
pub(crate) fn release_verdict_at_w(
    held: &CustodyBody,
    now_ms: u64,
    release: Release,
) -> Result<Verdict, RequestRefusal> {
    let age = now_ms.saturating_sub(held.rotation.created_at);
    Ok(if age > W_MS {
        match release {
            Release::Asked(Mode::Stale) => Verdict::StaleKeyPrompt(StaleKey::of(held, now_ms)),
            Release::Asked(Mode::Prompt) | Release::Auto => {
                return Err(RequestRefusal::new(
                    DeniedCode::CopyTooOld,
                    format!(
                        "the copy was made {age} ms before the custodian's clock, more than W: only the stale-key confirmation releases it"
                    ),
                ));
            }
        }
    } else {
        match release {
            Release::Auto => Verdict::AutoRelease,
            Release::Asked(Mode::Prompt | Mode::Stale) => Verdict::Prompt,
        }
    })
}

/// Steps 6 and 7 at the custodian's clock `now_ms`, and the verdict
/// `release` gives.
pub(crate) fn release_verdict(
    request: &UnlockRequest,
    held: &CustodyBody,
    now_ms: u64,
    release: Release,
) -> Result<Verdict, RequestRefusal> {
    require_time(request, now_ms)?;
    release_verdict_at_w(held, now_ms, release)
}

/// Steps 1 to 5: the custodian, the request and the held copy.
pub(crate) fn require_request<'a>(
    list: &Membership,
    custodian: &str,
    held: Option<&'a CustodyBody>,
    statement: &[u8],
    signature: &[u8],
) -> Result<(Custodian, UnlockRequest, &'a CustodyBody), RequestRefusal> {
    // 1.
    let custodian = require_custodian(list, custodian)?;
    // 2.
    let request = UnlockRequest::parse(statement).map_err(|e| {
        RequestRefusal::new(
            DeniedCode::BadRequest,
            format!("not an atem-unlock-request-v1: {e}"),
        )
    })?;
    // 3.
    let held = require_held(list, held, &request.device_id)?;
    // 4.
    if !request.verify(signature, &held.rotation.unlock_auth_pub) {
        return Err(RequestRefusal::new(
            DeniedCode::BadRequest,
            "the signature doesn't verify with the copy's unlock_auth_pub",
        ));
    }
    if request.account != list.account_id() {
        return Err(RequestRefusal::new(
            DeniedCode::BadRequest,
            "the request's account isn't the custodian's list's",
        ));
    }
    // 5.
    if request.storage_kid != held.rotation.storage_kid {
        let kid = HeldKid::of(held);
        return Err(RequestRefusal {
            code: DeniedCode::StorageKidNotCurrent,
            reason: format!(
                "the request names {}; the copy held is {} at epoch {}",
                request.storage_kid, kid.storage_kid, kid.epoch
            ),
            held: Some(kid),
        });
    }
    Ok((custodian, request, held))
}

/// A custodian's checks of a request, in the design's order: `custodian`
/// (its device id) at `list`'s head, `held` the copy it holds for the
/// request's host (read now; none if it holds none), the request's exact
/// `statement` and its unlock-auth `signature`, its clock `now_ms`
/// ([`crate::custody::custodian_now`]), and how it means to ask the owner
/// (`mode`). Gives the [`Verdict`] with what the grant needs, or the
/// refusal its `denied` carries.
pub fn check_request(
    list: &Membership,
    custodian: &str,
    held: Option<&CustodyBody>,
    statement: &[u8],
    signature: &[u8],
    now_ms: u64,
    mode: Mode,
) -> Result<CheckedRequest, RequestRefusal> {
    let (custodian, request, held) = require_request(list, custodian, held, statement, signature)?;
    let release = Release::Asked(mode);
    let verdict = release_verdict(&request, held, now_ms, release)?;
    Ok(CheckedRequest::of(
        custodian, request, held, statement, release, verdict,
    ))
}
