//! Unlock custody's unlock (e2e-encryption.md "Unlock custody (#234)",
//! "Unlock requests: the carrier", "`atem cred unlock`"; agreed with
//! Astation, #120 7727695614, and its answers on #234 7777373284; plan rows
//! 10 and 11): the runtime's side of `atem cred unlock`, of an app's
//! `unlock_begin`, of a session's unlock and of a host that starts. Its
//! [`Ask`] says which, on both paths, with the machine proof of each request
//! (designs/credentials.md "The machine proof"). One unlock asks every
//! custodian at the host's committed head at once, over two paths that share
//! one run (`runtime::custody::unlock`, [`Unlocks`]):
//! - **the hints** (row 11): the runtime's bridge signs an
//!   `unlock_requested` hint to each custodian and answers its
//!   `unlock_get` and `unlock_answer` over r9 (`runtime::custody::carrier`);
//! - **the Astation link** (row 10), when the paired Astation is a
//!   custodian and its link is authenticated (now, or once it comes while
//!   the unlock is open): `unlockRequest` with `unlock_id`, answered
//!   `atem-unlock-grant-v2` or `unlockDenied` with its `code` (and `held`).
//!
//! What ends the unlock is the shared core's `UnlockRun`: only a grant the
//! cred agent accepted (it opened `E` and its key opened the sealed file:
//! `custody_grant`, row 3's review M5), the owner's denial (`owner_denied`)
//! or expiry. The first grant that verifies and opens the file wins (the
//! agent unlocks once; a later grant finds it `already_unlocked`). A
//! custodian's automatic refusals are recorded and shown as they come,
//! from either path, and the unlock stays open; a `denied.code` the core
//! doesn't know is no answer at all. The command waits until the unlock
//! ends: it no longer stops when the link has nothing waiting (row 10's
//! stand-in), it works with no Astation link at all, and when the paired
//! Astation isn't a custodian (the hints alone). A
//! `storage_kid_not_current` whose `held` kid a file of the host carries is
//! asked again once, as a new unlock beside the first (plan ruling O10,
//! Astation's item 3: a fresh `unlock_id`, `E`, request and hints; on the
//! link too when it is up). A grant on the link that doesn't answer a
//! request of the run (stale or replayed) is skipped; one the agent
//! refuses is shown and the wait goes on. One ahead of the statement that
//! clears a lock by hand isn't refused for that ([`Unlocks::judge`]).
//!
//! **How it ends** (O25): with the unlock's end. Expired, it names the
//! refusals recorded; with none, it says whether any custodian was reached
//! (a hint the relay acknowledged, or the link), and with no link and no
//! hint delivered within 300 s, says so. With no custodian at the committed
//! head (or no list) it stops at once with the reset steps ("No custodian
//! left").
//!
//! **`revoked`** on the link: the `revoked` flag is recorded in
//! `cred/state.json` before the run judges the denial (plan-fixes row 10,
//! row 3's review R25), whatever its code: the run itself keeps `revoked`
//! only beside `owner_denied`. `atem status` shows it, and `atem pair`
//! refuses; `atem unpair` then `atem pair` set the host up again.
//! An r9 custodian's "Deny and revoke" (`owner_denied` with `revoked`) is
//! named in the command's error only: Astation commits `remove_host` right
//! after it, and that entry is the revocation (Astation's item 8; Atem's
//! reading of plan ruling O16, which asked for a recorded hint: the device
//! list's entry records it).
use anyhow::{Result, anyhow, bail};
use atem_client::custody::custodians;
use atem_client::custody::unlock::{
    Answer, Ask, AskedBy, DeniedCode, HeldKid, MachineProof, UnlockGrantV2, machine_proof_input,
    request_hash,
};
use atem_client::session::unlock::UnlockOutcome;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::memory::cred_agent::{CredAgentApi, RESET, blocking, build_unlock_request};
use crate::memory::cred_keys::Coded;
use crate::memory::custody_grant::{self, ALREADY_UNLOCKED};
use crate::memory::device_keys::UnlockAuthKey;
use crate::memory::storage_key::UnlockGrantWire;
use crate::memory::trust::TrustStore;
use crate::memory::unlock::{AstationLink, boot_id, now_secs, shown};
use crate::paths::CredPaths;
use crate::runtime::custody::unlock::{
    Event, GrantEnd, Judged, Outcome, Request, RunId, Unlocks, session_of,
};
use crate::runtime::protocol::PrintLevel;
use crate::session_protocol::membership::{committed_head, committed_host};
use crate::websocket_client::AstationMessage;

/// What an unlock gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub storage_kid: String,
    /// The custodian whose grant the agent accepted (its device-list id);
    /// none when the keys were unlocked otherwise meanwhile.
    pub signer: Option<String>,
}

/// The owner denied the unlock: a session that asked for it opens no other
/// (designs/credentials.md "Unlock").
#[derive(Debug)]
pub struct OwnerDenied(String);

impl std::fmt::Display for OwnerDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OwnerDenied {}

/// The custodians at the host's committed head, by device id, and the
/// paired Astation's own id there when it is one of them (its pinned
/// `astation_sign_pub` a custodian's `auth_key`, "the Mac's device-list
/// `auth_key`"): the link path's custodian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custodians {
    pub all: Vec<String>,
    pub link: Option<String>,
}

/// [`Custodians`] of the host whose cred files are `paths`, its pairing
/// with `paired` (none: no link path). Refused, with the reset steps, when
/// there is no list or no custodian at its head (the design's "No
/// custodian left").
pub(crate) fn custodians_of(paths: &CredPaths, paired: Option<&str>) -> Result<Custodians> {
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let (list, _) = committed_head(&pairing).map_err(|refused| {
        anyhow!(
            "{}: this host's keys are unlocked by the custodians at its committed device list, and it has none. {RESET}",
            refused.text
        )
    })?;
    let at_head = custodians(&list);
    if at_head.is_empty() {
        bail!(
            "No custodian at this host's committed device list (seq {}) holds its storage key, so its keys can't be unlocked. {RESET}",
            list.head().seq
        );
    }
    let key = match paired {
        Some(astation_id) => TrustStore::load_from(&paths.trust)?
            .verified(astation_id)
            .and_then(|pins| STANDARD.decode(&pins.astation_sign_pub).ok()),
        None => None,
    };
    let link = at_head
        .iter()
        .find(|c| key.as_deref() == Some(c.auth_key.as_bytes()))
        .map(|c| c.device_id.clone());
    Ok(Custodians {
        all: at_head.into_iter().map(|c| c.device_id).collect(),
        link,
    })
}

/// The link path: the paired Astation `astation_id`, a custodian there as
/// `device`, and its link when it is up.
pub(crate) enum LinkSlot<'a, L> {
    /// No link path (the paired Astation isn't a custodian), or its link
    /// went away.
    None,
    /// Asked for; the future gives it once up (none: it won't come).
    Waiting(Pin<Box<dyn Future<Output = Option<L>> + Send + 'a>>),
    Up(L),
}

/// The paired Astation as the link path's custodian.
pub(crate) struct LinkPath<'a, L> {
    pub astation_id: String,
    pub device: String,
    pub slot: LinkSlot<'a, L>,
}

impl<L> LinkPath<'_, L> {
    fn who(&self) -> String {
        format!("Astation {} ({})", self.astation_id, self.device)
    }
}

/// A request of the run sent on the link.
struct Sent {
    unlock_id: String,
    /// Answered on the link (a denial), or expired: nothing more comes for
    /// it there.
    done: bool,
}

/// A new request of the unlock: the agent's challenge (for the newest
/// file, or the retry's `kid`), signed by the unlock-auth key, with a fresh
/// `unlock_id` and its machine proof. Gives the kids the host's files carry
/// too.
async fn new_request(
    unlocks: &Unlocks,
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    by: &AskedBy,
    retry_kid: Option<&str>,
    ttl: Duration,
) -> Result<(Request, Vec<String>)> {
    let (agent, paths, by) = (agent.clone(), paths.clone(), by.clone());
    let retry_kid = retry_kid.map(str::to_string);
    let (statement, signature, ask, kid, kids) = blocking(move || {
        let (challenge, kids) =
            agent.custody_unlock_begin(session_of(&by), retry_kid.as_deref())?;
        let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?
            .ok_or_else(|| anyhow!("unlock_auth_key is missing. {RESET}"))?;
        let wire = build_unlock_request(&challenge, &boot_id(), now_secs(), &unlock_auth);
        let statement = STANDARD.decode(&wire.statement)?;
        let signature: [u8; 64] = STANDARD
            .decode(&wire.signature)?
            .try_into()
            .map_err(|_| anyhow!("the unlock request's signature isn't 64 bytes"))?;
        let machine = machine_proof(&paths, &statement)
            .inspect_err(|why| {
                eprintln!(
                    "atem runtime: unlock custody: this unlock goes without a machine proof, so an app asks its person: {why}"
                )
            })
            .ok();
        let ask = Ask {
            by,
            machine,
        };
        Ok((statement, signature, ask, challenge.storage_kid, kids))
    })
    .await?;
    let request = unlocks.request(
        uuid::Uuid::new_v4().to_string(),
        statement,
        signature,
        ask,
        kid,
        ttl.as_millis() as u64,
    );
    Ok((request, kids))
}

/// The proof for the request `statement`, of the kind this host's own
/// `add_host` names at its pinned list; or why there is none.
fn machine_proof(paths: &CredPaths, statement: &[u8]) -> Result<MachineProof, String> {
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let host = committed_host(&pairing).map_err(|refused| refused.text)?;
    let machine = host
        .list
        .host(&host.host_id)
        .and_then(|record| record.machine.as_ref())
        .ok_or("this host's device list names no machine for it; pair it again")?;
    let account = host.list.account_id();
    let input = machine_proof_input(account, &host.host_id, &request_hash(statement));
    crate::machine_proof::prove(machine, &pairing, &input)
}

async fn send<L: AstationLink>(link: &mut L, request: &Request) -> Result<()> {
    link.send(AstationMessage::UnlockRequest {
        request: STANDARD.encode(&request.statement),
        signature: STANDARD.encode(request.signature),
        unlock_id: request.unlock_id.clone(),
        ask: request.ask.to_json(),
    })
    .await
}

/// What a code means to the owner reading `atem cred unlock`.
fn refusal_text(code: DeniedCode) -> &'static str {
    match code {
        DeniedCode::NotACustodian => "it isn't a custodian at its own device list",
        DeniedCode::BadRequest => "it couldn't verify this host's request",
        DeniedCode::NoCustody => "it holds no copy of this host's storage key",
        DeniedCode::StorageKidNotCurrent => "its copy is of another storage key",
        DeniedCode::Time => "this host's clock is more than 5 minutes from its own",
        DeniedCode::CopyTooOld => "its copy is older than 7 days",
        DeniedCode::OwnerDenied => "the owner denied it",
    }
}

/// Leaves the run, cancelling it if the operation ends before it (its CLI
/// went away, an error): its unlocks are resolved, later answers `ended`, and, unless a
/// grant ended it or the command dropped them already (`ended`), the run's
/// `E`s go in the agent (`custody_unlock_end`, on a thread of its own: the
/// command's future may be dropped anywhere).
struct RunGuard<'a> {
    unlocks: &'a Unlocks,
    run: RunId,
    ended: bool,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        let requests = self.unlocks.requests_of(self.run);
        let outcome = self.unlocks.leave(self.run);
        if self.ended || matches!(outcome, Some(Outcome::Granted { .. })) {
            return;
        }
        if let Some((agent, requests)) = requests {
            std::thread::spawn(move || {
                if let Err(error) = agent.custody_unlock_end(&requests) {
                    eprintln!(
                        "atem runtime: unlock custody: the cred agent didn't drop a cancelled unlock's single-use keys ({error:#}); the next `atem cred unlock` does"
                    );
                }
            });
        }
    }
}

/// The run ended otherwise than by a grant (denied, expired, cancelled, or
/// the keys unlocked meanwhile): its `E`s go in the agent before the end is
/// reported (`custody_unlock_end`), so a grant for one of its requests
/// after it finds no unlock in flight. One the agent can't take is said, and
/// the next unlock drops them anyway.
async fn end_in_agent(
    unlocks: &Unlocks,
    run: RunId,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
) {
    let Some((agent, requests)) = unlocks.requests_of(run) else {
        return;
    };
    if let Err(error) = blocking(move || agent.custody_unlock_end(&requests)).await {
        say(
            PrintLevel::Warn,
            &format!(
                "⚠️  The cred agent didn't drop this unlock's single-use keys ({}); the next `atem cred unlock` does.",
                shown(&format!("{error:#}"))
            ),
        );
    }
}

/// What woke the wait.
enum Wake<L> {
    Link(Option<L>),
    Message(Option<Box<AstationMessage>>),
    Changed,
    Tick,
}

/// How often the wait looks at expiry itself (the bridge's pass does too).
const POLL: Duration = Duration::from_millis(250);

/// One unlock (the module docs), asked for by `by`: its first request, the
/// shared run, both paths until it ends. `say` shows a line to the user;
/// `ttl` is each request's life (300 s). Gives the grant, or the reason the
/// keys stay locked ([`OwnerDenied`] among them).
pub(crate) async fn unlock<L: AstationLink>(
    unlocks: &Unlocks,
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    by: &AskedBy,
    link: &mut Option<LinkPath<'_, L>>,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
    ttl: Duration,
) -> Result<Granted> {
    let (first, mut file_kids) = new_request(unlocks, agent, paths, by, None, ttl).await?;
    // Every request of the run, as the link sends it.
    let mut requests = vec![first.clone()];
    let run = unlocks.start(agent.clone(), first);
    let mut guard = RunGuard {
        unlocks,
        run,
        ended: false,
    };
    let mut version = unlocks.subscribe();
    let mut sent: Vec<Sent> = Vec::new();
    let mut revoked = false;
    let mut said_v1 = false;
    let mut link_used = false;
    if let Some(path) = link.as_mut()
        && let LinkSlot::Up(l) = &mut path.slot
    {
        link_used = true;
        if let Err(error) = send_all(l, &requests, &mut sent, unlocks, run).await {
            link_failed(path, &error, say);
        }
    }
    loop {
        for event in unlocks.take_events(run) {
            if let Some(held) = event_line(&event, link.as_ref(), say) {
                retry(
                    unlocks,
                    agent,
                    paths,
                    by,
                    run,
                    &held,
                    ttl,
                    &mut file_kids,
                    &mut requests,
                    &mut sent,
                    link,
                    say,
                )
                .await?;
            }
        }
        if unlocks.outcome(run).is_some() {
            break;
        }
        unlocks.expire_due(unlocks.now());
        if unlocks.outcome(run).is_some() {
            continue;
        }
        let wake = {
            let (waiting, up) = match link.as_mut().map(|p| &mut p.slot) {
                Some(LinkSlot::Waiting(f)) => (Some(f), None),
                Some(LinkSlot::Up(l)) => (None, Some(l)),
                _ => (None, None),
            };
            let (has_waiting, has_up) = (waiting.is_some(), up.is_some());
            tokio::select! {
                l = async { waiting.expect("checked").await }, if has_waiting => Wake::Link(l),
                m = async { up.expect("checked").recv().await }, if has_up => Wake::Message(m.map(Box::new)),
                _ = version.changed() => Wake::Changed,
                _ = tokio::time::sleep(POLL) => Wake::Tick,
            }
        };
        match wake {
            Wake::Changed | Wake::Tick => {}
            Wake::Link(None) => {
                if let Some(path) = link.as_mut() {
                    path.slot = LinkSlot::None;
                }
            }
            Wake::Link(Some(mut l)) => {
                let path = link.as_mut().expect("a link path");
                say(PrintLevel::Info, &format!("Approve on {} too…", path.who()));
                link_used = true;
                match send_all(&mut l, &requests, &mut sent, unlocks, run).await {
                    Ok(()) => path.slot = LinkSlot::Up(l),
                    Err(error) => link_failed(path, &error, say),
                }
            }
            Wake::Message(None) => {
                let path = link.as_mut().expect("a link path");
                say(
                    PrintLevel::Warn,
                    &format!(
                        "⚠️  {}'s connection closed; waiting for the other custodians…",
                        path.who()
                    ),
                );
                path.slot = LinkSlot::None;
            }
            Wake::Message(Some(message)) => {
                let held = on_link_message(
                    *message,
                    unlocks,
                    paths,
                    run,
                    &requests,
                    &mut sent,
                    link,
                    say,
                    &mut revoked,
                    &mut said_v1,
                )
                .await?;
                if let Some(held) = held {
                    retry(
                        unlocks,
                        agent,
                        paths,
                        by,
                        run,
                        &held,
                        ttl,
                        &mut file_kids,
                        &mut requests,
                        &mut sent,
                        link,
                        say,
                    )
                    .await?;
                }
            }
        }
    }
    // What came in its last pass (a recorded refusal beside the end).
    for event in unlocks.take_events(run) {
        event_line(&event, link.as_ref(), say);
    }
    let outcome = unlocks.outcome(run).expect("ended");
    if !matches!(outcome, Outcome::Granted { .. }) {
        end_in_agent(unlocks, run, say).await;
    }
    guard.ended = true;
    let who = |custodian: &str| match link.as_ref() {
        Some(path) if path.device == custodian => path.who(),
        _ => custodian.to_string(),
    };
    let revoked_note = if revoked {
        "; this device was revoked; run `atem unpair`, then `atem pair`, to set it up again"
    } else {
        ""
    };
    match outcome {
        Outcome::Granted {
            custodian,
            storage_kid,
            ..
        } => Ok(Granted {
            storage_kid,
            signer: Some(custodian),
        }),
        Outcome::UnlockedMeanwhile => {
            let agent = agent.clone();
            let status = blocking(move || agent.status()).await?;
            Ok(Granted {
                storage_kid: status.storage_kid.unwrap_or_default(),
                signer: None,
            })
        }
        Outcome::Denied {
            custodian,
            revoked: deny_and_revoke,
            reason,
            ..
        } => {
            let note = if deny_and_revoke && !revoked {
                "; it also revoked this host (Deny and revoke): its device list removes this host; run `atem unpair`, then `atem pair`, to set it up again"
            } else {
                revoked_note
            };
            Err(anyhow::Error::new(OwnerDenied(format!(
                "{} denied the unlock: {}{note}",
                who(&custodian),
                shown(&reason)
            ))))
        }
        Outcome::Withdrawn(why) => bail!("The keys stay locked: {why}"),
        Outcome::Expired | Outcome::Cancelled => {
            let recorded: Vec<String> = unlocks
                .recorded(run)
                .iter()
                .map(|r| {
                    format!(
                        "{} answered {} ({})",
                        who(&r.custodian),
                        r.code.as_str(),
                        refusal_text(r.code)
                    )
                })
                .collect();
            let secs = ttl.as_secs();
            let why = if !recorded.is_empty() {
                format!("no custodian released the key: {}", recorded.join("; "))
            } else if !link_used && !unlocks.delivered(run) {
                // O25: nothing shows any custodian was told.
                format!(
                    "no custodian was reached within {secs} s: no notice to a custodian was delivered, and no Astation link carried the request"
                )
            } else {
                format!("no custodian released the key within {secs} s")
            };
            bail!("The keys stay locked: {why}{revoked_note}")
        }
    }
}

/// The link path ends: a request couldn't be sent on it (its connection
/// went away); the other custodians are still waited for.
fn link_failed<L>(
    path: &mut LinkPath<'_, L>,
    error: &anyhow::Error,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
) {
    say(
        PrintLevel::Warn,
        &format!(
            "⚠️  The request couldn't go on {}'s link ({}); waiting for the other custodians…",
            path.who(),
            shown(&format!("{error:#}"))
        ),
    );
    path.slot = LinkSlot::None;
}

/// Sends every request of the run still open, not sent yet, on the link.
async fn send_all<L: AstationLink>(
    l: &mut L,
    requests: &[Request],
    sent: &mut Vec<Sent>,
    unlocks: &Unlocks,
    run: RunId,
) -> Result<()> {
    for request in requests {
        let unlock_id = &request.unlock_id;
        if !unlocks.is_open(run, unlock_id) || sent.iter().any(|s| &s.unlock_id == unlock_id) {
            continue;
        }
        send(l, request).await?;
        sent.push(Sent {
            unlock_id: unlock_id.clone(),
            done: false,
        });
    }
    Ok(())
}

/// Shows one of the run's events; gives a recorded refusal's `held`, which
/// may start the retry.
fn event_line<L>(
    event: &Event,
    link: Option<&LinkPath<'_, L>>,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
) -> Option<HeldKid> {
    match event {
        Event::Hinted { custodians, .. } => {
            say(
                PrintLevel::Info,
                &format!(
                    "Notified {}; approve on one of them…",
                    custodians.join(", ")
                ),
            );
            None
        }
        Event::NotHinted { why, .. } => {
            let rest = match link {
                Some(path) if !matches!(path.slot, LinkSlot::None) => {
                    format!(" Waiting for {}…", path.who())
                }
                _ => String::new(),
            };
            say(
                PrintLevel::Warn,
                &format!(
                    "⚠️  The custodians couldn't be notified: {}.{rest}",
                    shown(why)
                ),
            );
            None
        }
        Event::Recorded {
            custodian,
            code,
            reason,
            held,
            ..
        } => {
            say(
                PrintLevel::Info,
                &format!(
                    "{custodian} can't release the key: {} ({}; {})",
                    code.as_str(),
                    refusal_text(*code),
                    shown(reason)
                ),
            );
            held.clone()
        }
        Event::GrantRefused {
            custodian,
            code,
            text,
            host_fault,
        } => {
            let line = if *host_fault {
                format!(
                    "⚠️  A grant from {custodian} couldn't be taken: {}. It can send it again. Still waiting…",
                    shown(text)
                )
            } else {
                format!(
                    "⚠️  A grant from {custodian} was refused ({}): {}. Still waiting…",
                    code.as_deref().unwrap_or("refused"),
                    shown(text)
                )
            };
            say(PrintLevel::Warn, &line);
            None
        }
    }
}

/// The retry for a held kid (O10): a new request for `held`'s kid when a
/// file carries it and the run takes one; its hints are the bridge's, and
/// it goes on the link when that is up. A retry the agent can't begin is
/// shown, and the unlock goes on.
#[allow(clippy::too_many_arguments)]
async fn retry<L: AstationLink>(
    unlocks: &Unlocks,
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    by: &AskedBy,
    run: RunId,
    held: &HeldKid,
    ttl: Duration,
    file_kids: &mut Vec<String>,
    requests: &mut Vec<Request>,
    sent: &mut Vec<Sent>,
    link: &mut Option<LinkPath<'_, L>>,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
) -> Result<()> {
    let kids: Vec<&str> = file_kids.iter().map(String::as_str).collect();
    let Some(kid) = unlocks.retry_kid(run, held, &kids) else {
        return Ok(());
    };
    let (request, kids) = match new_request(unlocks, agent, paths, by, Some(&kid), ttl).await {
        Ok(asked) => asked,
        Err(error) => {
            say(
                PrintLevel::Warn,
                &format!(
                    "⚠️  Couldn't ask again for storage key {kid}: {}",
                    shown(&format!("{error:#}"))
                ),
            );
            return Ok(());
        }
    };
    *file_kids = kids;
    if !unlocks.retry(run, request.clone()) {
        return Ok(());
    }
    say(
        PrintLevel::Info,
        &format!("Asking again, for storage key {kid}, which it holds…"),
    );
    requests.push(request);
    if let Some(path) = link.as_mut()
        && let LinkSlot::Up(l) = &mut path.slot
        && let Err(error) = send_all(l, requests, sent, unlocks, run).await
    {
        link_failed(path, &error, say);
    }
    Ok(())
}

/// One message on the link: a grant (judged by the agent), a denial
/// (recorded, or the owner's ending the run), or other traffic. Gives
/// a recorded refusal's `held`.
#[allow(clippy::too_many_arguments)]
async fn on_link_message<L: AstationLink>(
    message: AstationMessage,
    unlocks: &Unlocks,
    paths: &CredPaths,
    run: RunId,
    requests: &[Request],
    sent: &mut [Sent],
    link: &mut Option<LinkPath<'_, L>>,
    say: &(dyn Fn(PrintLevel, &str) + Send + Sync),
    revoked: &mut bool,
    said_v1: &mut bool,
) -> Result<Option<HeldKid>> {
    let path = link.as_mut().expect("a link path");
    let (who, device, astation_id) = (path.who(), path.device.clone(), path.astation_id.clone());
    let LinkSlot::Up(_) = &path.slot else {
        return Ok(None);
    };
    match message {
        AstationMessage::UnlockGrant {
            grant,
            encapped_key,
            ciphertext,
        } => {
            let grant = UnlockGrantWire {
                grant,
                encapped_key,
                ciphertext,
            };
            // Which request it answers: the core's reader, and the request
            // hash it names; anything else is skipped unspent.
            let statement = custody_grant::grant_wire(&grant)
                .map_err(|refusal| refusal.to_string())
                .and_then(|wire| UnlockGrantV2::parse(&wire.statement).map_err(|r| r.to_string()));
            let statement = match statement {
                Ok(statement) => statement,
                Err(why) => {
                    if !*said_v1 {
                        *said_v1 = true;
                        say(
                            PrintLevel::Warn,
                            &format!(
                                "⚠️  {who} sent a grant that isn't an atem-unlock-grant-v2 ({}); it may need an update for unlock custody. Still waiting…",
                                shown(&why)
                            ),
                        );
                    }
                    return Ok(None);
                }
            };
            let Some(answered) = requests.iter().find(|request| {
                unlocks.is_open(run, &request.unlock_id)
                    && request.request_hash() == statement.request_hash
            }) else {
                return Ok(None);
            };
            // Counted on the run while the agent judges it, as the r9
            // path's are: no other end of the run is final meanwhile.
            let Some(ticket) = unlocks.begin_grant(&answered.unlock_id, unlocks.now()) else {
                return Ok(None);
            };
            let (judge, unlock_id) = (unlocks.clone(), ticket.unlock_id.clone());
            let (agent, request) = (ticket.agent.clone(), ticket.request.clone());
            let judged =
                blocking(move || judge.judge(agent.as_ref(), &unlock_id, &request, &grant));
            match judged.await {
                Ok(unlocked) => {
                    unlocks.end_grant(
                        &ticket,
                        GrantEnd::Unlocked {
                            signer: unlocked.signer,
                            storage_kid: unlocked.storage_kid,
                        },
                    );
                }
                Err(error) => {
                    let code = error.downcast_ref::<Coded>().map(|c| c.code.clone());
                    if code.as_deref() == Some(ALREADY_UNLOCKED) {
                        unlocks.end_grant(&ticket, GrantEnd::AlreadyUnlocked);
                        return Ok(None);
                    }
                    unlocks.end_grant(&ticket, GrantEnd::NotTaken);
                    eprintln!(
                        "atem runtime: unlock custody: unlock {}: {device}'s grant on the link refused ({})",
                        ticket.unlock_id,
                        code.as_deref().unwrap_or("uncoded")
                    );
                    let error = shown(&format!("{error:#}"));
                    let text = match code.as_deref() {
                        Some(code) if custody_grant::refuses_the_grant(code) => format!(
                            "⚠️  A grant naming {} was refused ({code}): {error}. Still waiting…",
                            statement.signer
                        ),
                        // This host's fault: Astation sends its grant once,
                        // so only a new unlock can use it again.
                        _ => format!(
                            "⚠️  A grant naming {} couldn't be taken: {error}. Astation sends a grant once: run `atem cred unlock` again once this is fixed. Still waiting…",
                            statement.signer
                        ),
                    };
                    say(PrintLevel::Warn, &text);
                }
            }
            Ok(None)
        }
        AstationMessage::UnlockDenied {
            reason,
            revoked: flag,
            code,
            held,
            unlock_id: named,
        } => {
            // Today's recording first, whatever the code.
            if flag && !*revoked {
                *revoked = true;
                let (path, at) = (paths.trust.clone(), now_secs());
                let recorded = blocking(move || {
                    TrustStore::update(&path, |store| {
                        store.record_revoked(&astation_id, at);
                        Ok(())
                    })
                })
                .await;
                if let Err(error) = recorded {
                    say(
                        PrintLevel::Warn,
                        &format!("⚠️  The revocation couldn't be recorded: {error:#}"),
                    );
                }
            }
            // The request it answers: the one it names, when Astation
            // echoes `unlock_id` (asked of Astation, row 10's review M4),
            // so a late denial of an earlier run's request answers nothing
            // here; else the oldest still waiting on the link (R53: one
            // waits at a time), while no other unlock is open that it may
            // answer.
            let named = named.as_ref().and_then(serde_json::Value::as_str);
            let answered = match named {
                Some(id) => sent.iter_mut().find(|s| !s.done && s.unlock_id == id),
                None if unlocks.open_runs() > 1 => None,
                None => sent
                    .iter_mut()
                    .find(|s| !s.done && unlocks.is_open(run, &s.unlock_id)),
            };
            let Some(answered) = answered else {
                return Ok(None);
            };
            answered.done = true;
            let unlock_id = answered.unlock_id.clone();
            let known = code
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .and_then(DeniedCode::of_str);
            let Some(code) = known else {
                let code = code.map_or_else(
                    || "none".to_string(),
                    |c| c.as_str().map_or_else(|| c.to_string(), str::to_string),
                );
                say(
                    PrintLevel::Warn,
                    &format!(
                        "⚠️  {who} denied the unlock without a code this host knows ({}): {}",
                        shown(&code),
                        shown(&reason)
                    ),
                );
                return Ok(None);
            };
            let held = held.as_ref().and_then(HeldKid::from_json);
            let judged = unlocks.link_denied(
                run,
                &unlock_id,
                &device,
                Answer::Denied {
                    code,
                    revoked: flag,
                    held: held.clone(),
                },
                &reason,
            );
            if judged != Judged::Now(UnlockOutcome::Recorded) {
                return Ok(None);
            }
            say(
                PrintLevel::Info,
                &format!(
                    "{who} can't release the key: {} ({}; {})",
                    code.as_str(),
                    refusal_text(code),
                    shown(&reason)
                ),
            );
            Ok(held.filter(|_| code == DeniedCode::StorageKidNotCurrent))
        }
        // Other traffic on the link (the link's `K` messages are retired
        // with K rotation v2) is no answer.
        _ => Ok(None),
    }
}
