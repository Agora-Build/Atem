//! Automatic unlock (designs/credentials.md "Unlock", "Automatic unlock"):
//! whether a custodian's app grants a request by itself, with no
//! confirmation. [`check_request_auto`] runs [`super::check_request`]'s
//! checks 1 to 6 first (a refusal is its refusal), then the five conditions
//! in the contract's order; the first that fails decides, and the app asks
//! a person ([`AskPerson`] says which one):
//!
//! 1. the host asked by itself (`ask.by` is `auto`), over the custodian's
//!    own r9 channel;
//! 2. the host's lock statement allows it: it is one a custodian takes
//!    ([`verify_host_lock_for_custodian`]: its signer a current manager, its
//!    counter not below the highest seen), it names the request's host,
//!    `locked` is clear and `auto` is set. That the Station has none
//!    ([`StationLock::HasNone`]) passes only a custodian that has seen none;
//! 3. the Station's two answers: the host's link comes from the network of
//!    its last unlock, and no other link claims to be this host;
//! 4. `ask.machine` verifies against the machine the host registered
//!    ([`verify_machine_proof`]);
//! 5. the copy is inside W (check 7).
//!
//! All hold: the checked request's verdict is `auto_release`
//! ([`super::Verdict::AutoRelease`]), which no other function gives, and a
//! grant built from it ([`super::UnlockGrantRequest`]) asks nobody. The
//! person asked instead approves an unlock by a person: the app checks the
//! request again with [`super::check_request`].
//!
//! Vectors: `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
use super::ask::{Ask, AskedBy, verify_machine_proof};
use super::check::{
    CheckedRequest, Release, RequestRefusal, release_verdict_at_w, require_request, require_time,
};
use super::request::request_hash;
use crate::credentials::read::Signed;
use crate::credentials::verify_host_lock_for_custodian;
use crate::custody::object::CustodyBody;
use crate::encoding::Hash32;
use crate::membership::Membership;

/// What the Station answered about the host's lock statement. It takes an
/// answer: with none (the read failed) there is no evidence, and the app asks
/// a person without calling [`check_request_auto`].
#[derive(Debug, Clone, Copy)]
pub enum StationLock<'a> {
    /// The statement it holds, as it came.
    Statement(&'a Signed),
    /// It holds none for this host.
    HasNone,
}

/// What the app knows of a request besides the request, for the conditions.
#[derive(Debug, Clone, Copy)]
pub struct AutoEvidence<'a> {
    /// The request came over this custodian's own r9 channel to the host:
    /// the answer of `unlock_get` or `unlock_begin` on a connection the app
    /// made to that host.
    pub own_channel: bool,
    /// The host's lock statement, as the Station answered for this request.
    pub lock: StationLock<'a>,
    /// The highest counter this custodian has seen in the host's lock
    /// statements; 0 when it has seen none.
    pub highest_seen: u64,
    /// The Station says the host's link comes from the network of the
    /// host's last unlock.
    pub same_network: bool,
    /// The Station says no other link claims to be this host.
    pub only_link: bool,
}

/// The first condition that failed: the app asks a person, and says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskPerson {
    /// 1 to 5, the contract's number.
    pub condition: u8,
    /// Why, in words.
    pub reason: String,
}

/// What [`check_request_auto`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoUnlock {
    /// Every condition holds: grant it, with no confirmation.
    Release(Box<CheckedRequest>),
    /// One failed: ask a person.
    AskPerson(AskPerson),
}

/// Whether a custodian's app grants a request by itself: what
/// [`super::check_request`] takes, the `ask` beside the request, and the
/// evidence. `Err` is that function's refusal by checks 1 to 6, answered as
/// it is.
#[allow(clippy::too_many_arguments)]
pub fn check_request_auto(
    list: &Membership,
    custodian: &str,
    held: Option<&CustodyBody>,
    statement: &[u8],
    signature: &[u8],
    now_ms: u64,
    ask: &Ask,
    evidence: &AutoEvidence<'_>,
) -> Result<AutoUnlock, RequestRefusal> {
    // Checks 1 to 5, then 6.
    let (custodian, request, held) = require_request(list, custodian, held, statement, signature)?;
    require_time(&request, now_ms)?;
    let ask_person =
        |condition: u8, reason: String| Ok(AutoUnlock::AskPerson(AskPerson { condition, reason }));
    let host_id = request.device_id.as_str();
    if let Err(reason) = asked_by_itself(ask, evidence) {
        return ask_person(1, reason);
    }
    if let Err(reason) = lock_allows(list, host_id, evidence) {
        return ask_person(2, reason);
    }
    if let Err(reason) = station_agrees(evidence) {
        return ask_person(3, reason);
    }
    if let Err(reason) = machine_proved(list, host_id, &request_hash(statement), ask) {
        return ask_person(4, reason);
    }
    match release_verdict_at_w(held, now_ms, Release::Auto) {
        Err(too_old) => ask_person(5, too_old.reason),
        Ok(verdict) => Ok(AutoUnlock::Release(Box::new(CheckedRequest::of(
            custodian,
            request,
            held,
            statement,
            Release::Auto,
            verdict,
        )))),
    }
}

fn asked_by_itself(ask: &Ask, evidence: &AutoEvidence<'_>) -> Result<(), String> {
    if ask.by != AskedBy::Auto {
        return Err(format!(
            "the host didn't ask by itself (ask.by is {})",
            ask.by.as_str()
        ));
    }
    if !evidence.own_channel {
        return Err("the request didn't come over this custodian's own channel to the host".into());
    }
    Ok(())
}

fn lock_allows(
    list: &Membership,
    host_id: &str,
    evidence: &AutoEvidence<'_>,
) -> Result<(), String> {
    let lock = match evidence.lock {
        StationLock::Statement(lock) => lock,
        StationLock::HasNone if evidence.highest_seen == 0 => return Ok(()),
        StationLock::HasNone => {
            return Err(format!(
                "the Station has no lock statement for the host, and this custodian has seen \
                 counter {}",
                evidence.highest_seen
            ));
        }
    };
    let lock = verify_host_lock_for_custodian(
        list,
        &lock.statement,
        &lock.signature,
        evidence.highest_seen,
    )
    .map_err(|refusal| format!("the lock statement can't be checked: {}", refusal.reason))?;
    if lock.host_id != host_id {
        return Err("the lock statement is another host's".into());
    }
    if lock.locked {
        return Err("the host is locked by hand".into());
    }
    if !lock.auto {
        return Err("automatic unlock is switched off for the host".into());
    }
    Ok(())
}

fn station_agrees(evidence: &AutoEvidence<'_>) -> Result<(), String> {
    if !evidence.same_network {
        return Err("the host's link isn't from the network of its last unlock".into());
    }
    if !evidence.only_link {
        return Err("another link claims to be this host".into());
    }
    Ok(())
}

fn machine_proved(
    list: &Membership,
    host_id: &str,
    request_hash: &Hash32,
    ask: &Ask,
) -> Result<(), String> {
    let proof = ask
        .machine
        .as_ref()
        .ok_or("the unlock carries no machine proof")?;
    verify_machine_proof(list, host_id, request_hash, proof)
        .map_err(|refusal| refusal.reason().to_owned())
}
