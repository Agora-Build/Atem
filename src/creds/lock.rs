//! This host's newest lock statement, as `GET device` hands it out
//! (designs/credentials.md "Unlock", "Lock by hand, and the off switch"): a
//! read gives one this host hasn't applied to the runtime, which judges it,
//! keeps it and locks (`runtime::lock_state`), before the read goes on.
use atem_client::account_key::SignedStatement;
use atem_client::credentials::verify_host_lock_for_host;
use atem_client::membership::Membership;

use super::read::{Failure, signed_of};
use crate::memory::host_lock;
use crate::memory::statements::SignedWire;
use crate::paths::CredPaths;
use crate::runtime::client::RuntimeClient;
use crate::runtime::protocol::{ClientMsg, RuntimeMsg};

/// What the runtime says once a statement is applied, or refused.
pub const HEEDED: &str = "Lock statement judged";
/// How long a read waits for that.
const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// `wire` as the shared core takes it.
pub fn statement_of(wire: &SignedWire) -> Result<SignedStatement, Failure> {
    let signed = signed_of(wire)?;
    Ok(SignedStatement {
        statement: signed.statement,
        signature: signed.signature,
    })
}

/// Gives the runtime `lock`, when it is one for host `host_id` that this
/// host hasn't applied, and waits until it judged it. Whether it locks the
/// host. Blocking.
pub fn heed(
    list: &Membership,
    host_id: &str,
    cred: &CredPaths,
    lock: Option<&SignedWire>,
) -> Result<bool, Failure> {
    let Some(wire) = lock else {
        return Ok(false);
    };
    let signed = statement_of(wire)?;
    let applied = host_lock::load(cred).counter();
    let judged =
        verify_host_lock_for_host(list, &signed.statement, &signed.signature, host_id, applied);
    // An older one, or one that isn't a manager's word on this host: nothing
    // to do for it.
    let Ok(statement) = judged else {
        return Ok(false);
    };
    tell_runtime(wire).map_err(|error| {
        Failure::unavailable(format!(
            "Atem's runtime couldn't be given this host's lock statement: {error:#}"
        ))
    })?;
    Ok(statement.locked)
}

/// The statement to the runtime (the running one, else one started here),
/// from a thread of its own: a read runs off the async threads.
fn tell_runtime(lock: &SignedWire) -> anyhow::Result<()> {
    let message = ClientMsg::HostLock { lock: lock.clone() };
    let told = async move {
        let mut client = RuntimeClient::reconnect().await?;
        client.send(&message).await?;
        loop {
            match client.recv().await? {
                Some(RuntimeMsg::Notice { text }) if text == HEEDED => return Ok(()),
                Some(RuntimeMsg::Error { text, .. }) => anyhow::bail!(text),
                Some(_) => {}
                None => anyhow::bail!("it went away"),
            }
        }
    };
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async { tokio::time::timeout(WAIT, told).await })
            .map_err(|_| anyhow::anyhow!("it didn't answer within {} s", WAIT.as_secs()))?
    })
    .join()
    .unwrap_or_else(|_| anyhow::bail!("the request's thread failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
    use base64::Engine;

    fn wire(signed: &SignedStatement) -> SignedWire {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        SignedWire {
            statement: b64(&signed.statement),
            signature: b64(&signed.signature),
        }
    }

    /// Only a statement this host would apply is given to the runtime (a
    /// newer one: `tests/cred_read_binary.rs`).
    #[test]
    fn a_read_gives_nothing_the_host_would_not_apply() {
        let dir = tempfile::tempdir().unwrap();
        let cred = CredPaths::in_dir(dir.path());
        let mut log = TestLog::genesis("acct", &secret("heed mac"));
        log.add_host("host", 1, &secret("heed host"));
        log.add_native("dev-phone", &["view"]);
        let heed = |lock: Option<SignedStatement>| {
            super::heed(&log.log, "host", &cred, lock.as_ref().map(wire).as_ref()).unwrap()
        };
        assert!(!heed(None));
        assert!(!heed(Some(log.host_lock(
            "dev-phone",
            "host",
            1,
            (true, true)
        ))));
        assert!(!heed(Some(log.host_lock(MAC, "host-2", 1, (true, true)))));
        let mut damaged = wire(&log.host_lock(MAC, "host", 1, (true, true)));
        damaged.signature = "%".into();
        let refused = super::heed(&log.log, "host", &cred, Some(&damaged)).unwrap_err();
        assert_eq!(refused.exit, 6);

        let signed = log.host_lock(MAC, "host", 5, (true, true));
        let statement = atem_client::credentials::HostLock::parse(&signed.statement).unwrap();
        host_lock::update(&cred, |kept| {
            kept.applied = Some(host_lock::Applied {
                statement,
                signed: signed.clone(),
                at: 1,
            })
        })
        .unwrap();
        assert!(!heed(Some(signed)), "applied already");
        assert!(!heed(Some(log.host_lock(MAC, "host", 4, (true, true)))));
    }
}
