//! Unlock custody's unlock on the Astation link (e2e-encryption.md "Unlock
//! custody (#234)", "Unlock requests: the carrier", "`atem cred unlock`";
//! agreed with Astation, #120 7727695614, and its answers on #234
//! 7777373284; plan row 10): the runtime's side of `atem cred unlock` when
//! its custody gate is on. The paired Astation, a custodian at the host's
//! committed head, is sent `unlockRequest` with `unlock_id` and answers
//! `atem-unlock-grant-v2`, or `unlockDenied` with its `code` (and `held`).
//! The r9 carrier to every other custodian (hints, `unlock_get`,
//! `unlock_answer`) is plan row 11's; it joins the same [`UnlockRun`].
//!
//! What ends the unlock is the shared core's [`UnlockRun`]: only a grant
//! the cred agent accepted (it opened `E` and its key opened the sealed
//! file: `custody_grant`, row 3's review M5), the owner's denial
//! (`owner_denied`) or expiry. A custodian's automatic refusals are recorded
//! and shown as they come, and the unlock stays open; a `denied.code` the
//! core doesn't know is no answer at all. A `storage_kid_not_current` whose
//! `held` kid a file of the host carries is asked again once, as a new
//! unlock beside the first (plan ruling O10, Astation's item 3: a fresh
//! `unlock_id`, `E` and request). A grant that doesn't answer a request of
//! the run (stale or replayed) is skipped; one the agent refuses is shown
//! and the wait goes on, as today's unlock skips a grant that doesn't
//! verify. With the link the only path (until row 11), the unlock ends once
//! every request sent on it was answered, or expired.
//!
//! **`revoked`** on the link: today's recording stays (plan ruling O16, and
//! Astation's item 8: "If the Mac-link record still guards something now
//! that `--again` is gone, keep it"): the `revoked` flag, or a reason saying
//! "revoked" or "does not belong to this verified device", is recorded in
//! `cred/state.json` before the run judges the denial (plan-fixes row 10,
//! row 3's review R25), whatever its code: the run itself keeps `revoked`
//! only beside `owner_denied`. `atem status` shows it, and `atem pair
//! verify` refuses; `atem unpair` then `atem pair` set the host up again.
use anyhow::{Result, anyhow, bail};
use atem_client::custody::custodians;
use atem_client::custody::unlock::{
    Answer, DeniedCode, Ended, HeldKid, Step, UnlockGrantV2, UnlockRun, request_hash,
};
use atem_client::encoding::Hash32;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

use crate::memory::cred_agent::{CredAgentApi, RESET, blocking, build_unlock_request};
use crate::memory::cred_keys::Coded;
use crate::memory::custody_grant::{self, ALREADY_UNLOCKED};
use crate::memory::device_keys::UnlockAuthKey;
use crate::memory::statements::SignedWire;
use crate::memory::storage_key::UnlockGrantWire;
use crate::memory::trust::TrustStore;
use crate::memory::unlock::{
    AstationLink, apply_encryption_message, boot_id, denial_revokes, now_secs, shown,
};
use crate::paths::CredPaths;
use crate::runtime::protocol::PrintLevel;
use crate::session_protocol::membership::committed_head;
use crate::websocket_client::AstationMessage;

/// What an unlock through the link gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub storage_kid: String,
    /// The custodian whose grant the agent accepted (its device-list id, as
    /// the core verified it); none when the keys were unlocked otherwise
    /// meanwhile.
    pub signer: Option<String>,
}

/// The paired Astation `astation_id` as a custodian of this host: its
/// device-list id, the custodian at the committed head whose `auth_key` is
/// the key this device pinned for it (`astation_sign_pub`, "the Mac's
/// device-list `auth_key`"). Refused, saying why, when there is no list, no
/// custodian at all (the reset), or the paired Astation isn't one.
pub(crate) fn link_custodian(paths: &CredPaths, astation_id: &str) -> Result<String> {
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
    let key = TrustStore::load_from(&paths.trust)?
        .verified(astation_id)
        .and_then(|pins| STANDARD.decode(&pins.astation_sign_pub).ok());
    match at_head
        .iter()
        .find(|c| key.as_deref() == Some(c.auth_key.as_bytes()))
    {
        Some(custodian) => Ok(custodian.device_id.clone()),
        None => bail!(
            "Astation {astation_id} isn't a custodian at this host's committed device list (seq {}), so it can't unlock this host; its custodians are {}",
            list.head().seq,
            at_head
                .iter()
                .map(|c| c.device_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// One request of the run sent on the link.
struct Sent {
    unlock_id: String,
    request: SignedWire,
    request_hash: Hash32,
    deadline: Instant,
    /// Answered on the link (a denial), or expired: nothing more comes for
    /// it there.
    done: bool,
}

/// A new request of the unlock: the agent's challenge (for the newest
/// file, or the retry's `kid`), signed by the unlock-auth key, with a fresh
/// `unlock_id`. Gives the kids the host's files carry too.
async fn ask(
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    retry_kid: Option<&str>,
    wait: Duration,
) -> Result<(Sent, String, Vec<String>)> {
    let (agent, paths, retry_kid) = (agent.clone(), paths.clone(), retry_kid.map(str::to_string));
    let (request, kid, kids) = blocking(move || {
        let (challenge, kids) = agent.custody_unlock_begin(retry_kid.as_deref())?;
        let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)?
            .ok_or_else(|| anyhow!("unlock_auth_key is missing. {RESET}"))?;
        let request = build_unlock_request(&challenge, &boot_id(), now_secs(), &unlock_auth);
        Ok((request, challenge.storage_kid, kids))
    })
    .await?;
    let statement = STANDARD.decode(&request.statement)?;
    Ok((
        Sent {
            unlock_id: uuid::Uuid::new_v4().to_string(),
            request_hash: request_hash(&statement),
            request,
            deadline: Instant::now() + wait,
            done: false,
        },
        kid,
        kids,
    ))
}

async fn send<L: AstationLink>(link: &mut L, sent: &Sent) -> Result<()> {
    link.send(AstationMessage::UnlockRequest {
        request: sent.request.statement.clone(),
        signature: sent.request.signature.clone(),
        unlock_id: Some(sent.unlock_id.clone()),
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

/// `atem cred unlock` on the link to the paired Astation `astation_id` (a
/// custodian), each request waiting `wait` (300 s): module docs.
pub(crate) async fn unlock_via_link<L: AstationLink>(
    link: &mut L,
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    astation_id: &str,
    wait: Duration,
) -> Result<Granted> {
    let device = {
        let (paths, astation_id) = (paths.clone(), astation_id.to_string());
        blocking(move || link_custodian(&paths, &astation_id)).await?
    };
    let who = format!("Astation {astation_id} ({device})");
    let (first, kid, mut file_kids) = ask(agent, paths, None, wait).await?;
    let mut run = UnlockRun::new(&first.unlock_id, &kid);
    send(link, &first).await?;
    let mut sent = vec![first];
    let mut denial = String::new();
    let mut revoked = false;
    let mut said_v1 = false;
    loop {
        if run.ended().is_some() {
            break;
        }
        let Some(deadline) = sent.iter().filter(|s| !s.done).map(|s| s.deadline).min() else {
            // Every request was answered on the link; nothing else asks.
            break;
        };
        let message = tokio::select! {
            message = link.recv() => message,
            _ = tokio::time::sleep_until(deadline) => {
                for s in sent.iter_mut().filter(|s| !s.done && s.deadline <= Instant::now()) {
                    s.done = true;
                    run.expire(&s.unlock_id);
                }
                continue;
            }
        };
        let Some(message) = message else {
            bail!("Astation's connection closed before it answered");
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
                // Which request it answers: the core's reader, and the
                // request hash it names; anything else is skipped unspent.
                let statement = custody_grant::grant_wire(&grant)
                    .map_err(|refusal| refusal.to_string())
                    .and_then(|wire| {
                        UnlockGrantV2::parse(&wire.statement).map_err(|r| r.to_string())
                    });
                let statement = match statement {
                    Ok(statement) => statement,
                    Err(why) => {
                        if !said_v1 {
                            said_v1 = true;
                            link.print(
                                PrintLevel::Warn,
                                &format!(
                                    "⚠️  {who} sent a grant that isn't an atem-unlock-grant-v2 ({}); it may need an update for unlock custody. Still waiting…",
                                    shown(&why)
                                ),
                            );
                        }
                        continue;
                    }
                };
                let Some(answers) = sent.iter().find(|s| {
                    s.request_hash == statement.request_hash && run.is_open(&s.unlock_id)
                }) else {
                    continue;
                };
                let (finisher, request) = (agent.clone(), answers.request.statement.clone());
                let unlock_id = answers.unlock_id.clone();
                match blocking(move || finisher.custody_unlock_finish(&request, &grant)).await {
                    Ok(unlocked) => {
                        run.answer(&unlock_id, &unlocked.signer, Answer::Granted);
                        return Ok(Granted {
                            storage_kid: unlocked.storage_kid,
                            signer: Some(unlocked.signer),
                        });
                    }
                    Err(error) => {
                        let code = error.downcast_ref::<Coded>().map(|c| c.code.clone());
                        if code.as_deref() == Some(ALREADY_UNLOCKED) {
                            let agent = agent.clone();
                            let status = blocking(move || agent.status()).await?;
                            return Ok(Granted {
                                storage_kid: status.storage_kid.unwrap_or_default(),
                                signer: None,
                            });
                        }
                        let error = shown(&format!("{error:#}"));
                        let text = match code.as_deref() {
                            Some(code) if custody_grant::refuses_the_grant(code) => format!(
                                "⚠️  A grant naming {} was refused ({code}): {error}. Still waiting…",
                                statement.signer
                            ),
                            // This host's fault: Astation sends its grant
                            // once, so only a new unlock can use it again.
                            _ => format!(
                                "⚠️  A grant naming {} couldn't be taken: {error}. Astation sends a grant once: run `atem cred unlock` again once this is fixed. Still waiting…",
                                statement.signer
                            ),
                        };
                        link.print(PrintLevel::Warn, &text);
                    }
                }
            }
            AstationMessage::UnlockDenied {
                reason,
                revoked: flag,
                code,
                held,
                unlock_id: named,
            } => {
                // Today's recording first, whatever the code.
                if denial_revokes(&reason, flag) && !revoked {
                    revoked = true;
                    let (path, astation_id, at) =
                        (paths.trust.clone(), astation_id.to_string(), now_secs());
                    let recorded = blocking(move || {
                        TrustStore::update(&path, |store| {
                            store.record_revoked(&astation_id, at);
                            Ok(())
                        })
                    })
                    .await;
                    if let Err(error) = recorded {
                        link.print(
                            PrintLevel::Warn,
                            &format!("⚠️  The revocation couldn't be recorded: {error:#}"),
                        );
                    }
                }
                // The request it answers: the one it names, when Astation
                // echoes `unlock_id` (asked of Astation, row 10's review
                // M4), so a late denial of an earlier run's request answers
                // nothing here; else the oldest still waiting on the link
                // (R53: one waits at a time).
                let named = named.as_ref().and_then(serde_json::Value::as_str);
                let answered = match named {
                    Some(id) => sent.iter_mut().find(|s| !s.done && s.unlock_id == id),
                    None => sent.iter_mut().find(|s| !s.done),
                };
                let Some(answered) = answered else {
                    continue;
                };
                answered.done = true;
                let unlock_id = answered.unlock_id.clone();
                denial = shown(&reason);
                let known = code
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .and_then(DeniedCode::of_str);
                let Some(code) = known else {
                    let code = code.map_or_else(
                        || "none".to_string(),
                        |c| c.as_str().map_or_else(|| c.to_string(), str::to_string),
                    );
                    link.print(
                        PrintLevel::Warn,
                        &format!(
                            "⚠️  {who} denied the unlock without a code this host knows ({}): {denial}",
                            shown(&code)
                        ),
                    );
                    continue;
                };
                let held = held.as_ref().and_then(HeldKid::from_json);
                let step = run.answer(
                    &unlock_id,
                    &device,
                    Answer::Denied {
                        code,
                        revoked: flag,
                        held: held.clone(),
                    },
                );
                if step != Step::Recorded {
                    continue;
                }
                link.print(
                    PrintLevel::Info,
                    &format!(
                        "{who} can't release the key: {} ({}; {denial})",
                        code.as_str(),
                        refusal_text(code)
                    ),
                );
                let kids: Vec<&str> = file_kids.iter().map(String::as_str).collect();
                if let Some(kid) = held.and_then(|held| run.retry_kid(&held, &kids)) {
                    // A retry the agent can't begin (a file changed since,
                    // say) is shown; the first request goes on waiting.
                    let (retry, _, kids) = match ask(agent, paths, Some(&kid), wait).await {
                        Ok(asked) => asked,
                        Err(error) => {
                            link.print(
                                PrintLevel::Warn,
                                &format!(
                                    "⚠️  Couldn't ask again for storage key {kid}: {}",
                                    shown(&format!("{error:#}"))
                                ),
                            );
                            continue;
                        }
                    };
                    file_kids = kids;
                    run.retry(&retry.unlock_id, &kid);
                    link.print(
                        PrintLevel::Info,
                        &format!("Asking again, for storage key {kid}, which it holds…"),
                    );
                    send(link, &retry).await?;
                    sent.push(retry);
                }
            }
            other => apply_encryption_message(link, &other).await,
        }
    }
    let revoked_note = if revoked {
        "; this device was revoked; run `atem unpair`, then `atem pair`, to set it up again"
    } else {
        ""
    };
    match run.ended() {
        Some(Ended::OwnerDenied { .. }) => {
            bail!("{who} denied the unlock: {denial}{revoked_note}")
        }
        Some(Ended::Expired) | None => {
            let recorded: Vec<String> = run
                .recorded()
                .iter()
                .map(|r| {
                    format!(
                        "{} answered {} ({})",
                        r.custodian,
                        r.code.as_str(),
                        refusal_text(r.code)
                    )
                })
                .collect();
            let why = match (run.ended(), recorded.is_empty()) {
                (_, false) => format!("no custodian released the key: {}", recorded.join("; ")),
                (Some(_), true) => {
                    format!("no custodian released the key within {} s", wait.as_secs())
                }
                // The link answered every request, with no code this host
                // knows.
                (None, true) => {
                    format!("{who} denied the unlock without a code this host knows: {denial}")
                }
            };
            bail!("The keys stay locked: {why}{revoked_note}")
        }
        Some(Ended::Granted { .. }) => unreachable!("a grant returns at once"),
    }
}
