//! Durable routing metadata; never an account trust or agent permission.
use anyhow::{Context as _, Result, anyhow, bail};
use atem_client::station_route::{Context, Offer, Request};
use serde::{Deserialize, Serialize};

use crate::{paths::PairingPaths, profile::Sources};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub offer: Offer,
}

/// The runtime.log line when a selection an older build saved is dropped.
pub(crate) const OLDER_SELECTION_DROPPED: &str = "the selected Station an older build saved \
     (with the removed relay-only fields) was dropped; the configured Station is used \
     until Astation's next offer";

impl Selection {
    pub fn revision(&self) -> u64 {
        self.offer.request.route_revision + 1
    }
}

pub(crate) fn identity(
    src: &Sources,
    atem_id: &str,
) -> Result<(Context, zeroize::Zeroizing<String>)> {
    // The caller holds the pairing lock while authenticating an offer.
    let state = crate::pairing::load(src)?;
    let binding = state
        .binding
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    let record = crate::records::PairingRecord::load(&src.paths.pairing)?
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    if record.astation_id != binding.astation_id {
        bail!(crate::pairing::CHANGED);
    }
    // Expiry ends session authorization, not a previously authenticated
    // endpoint: r9 host-route proofs can still use the retained Station.
    let session = record
        .session
        .as_ref()
        .ok_or_else(|| anyhow!("no saved paired session for Station routing"))?;
    let pin = crate::session_protocol::membership::peek_pin_genesis(&src.paths.pairing);
    if pin
        .as_ref()
        .is_some_and(|p| p.1.host_trust_gen != state.host_trust_gen)
    {
        bail!("selected Station host generation does not match pinned membership");
    }
    Ok((
        Context {
            astation_id: binding.astation_id,
            atem_id: atem_id.into(),
            binding_id: binding.binding_id,
            host_trust_gen: state.host_trust_gen,
            session_id: session.session_id.clone(),
            host_device_id: pin.as_ref().map(|p| p.1.host_id.clone()),
            account_id: pin.as_ref().map(|p| p.0.clone()),
            genesis_hash: pin.map(|p| p.2),
        },
        zeroize::Zeroizing::new(session.token.clone()),
    ))
}

fn read(paths: &PairingPaths) -> Result<Option<Selection>> {
    let path = &paths.station_route;
    let Some(bytes) =
        crate::session_protocol::membership::store::read_private(path).map_err(|e| anyhow!(e))?
    else {
        return Ok(None);
    };
    if bytes.len() > 8192 {
        bail!("selected Station file too large");
    }
    match serde_json::from_slice(&bytes) {
        Ok(selection) => Ok(Some(selection)),
        // An older build's selection (the host policy's `direct_blocked`
        // beside its offer, which also carried `relay_only`): recognized
        // only to be dropped, never read, so its proof is never checked.
        // Every other file that doesn't read still fails closed.
        Err(_) if older_shape(&bytes) => {
            drop_older(path, &bytes);
            Ok(None)
        }
        Err(e) => Err(e).context("selected Station file unreadable"),
    }
}

/// Whether `bytes` are the selection an older build saved: exactly
/// `{offer, direct_blocked}`, `direct_blocked` a boolean.
fn older_shape(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .is_some_and(|o| {
            o.len() == 2 && o.contains_key("offer") && o["direct_blocked"].is_boolean()
        })
}

/// Removes the older build's selection read as `bytes`, unless the file
/// changed since (a new selection saved meanwhile stays).
fn drop_older(path: &std::path::Path, bytes: &[u8]) {
    let current = crate::session_protocol::membership::store::read_private(path);
    if !matches!(current, Ok(Some(ref now)) if now.as_slice() == bytes) {
        return;
    }
    match std::fs::remove_file(path) {
        Ok(()) => eprintln!("atem: {OLDER_SELECTION_DROPPED}"),
        Err(e) => eprintln!("atem: {OLDER_SELECTION_DROPPED}, but it couldn't be removed: {e}"),
    }
}

pub(crate) fn load(src: &Sources, context: &Context, token: &str) -> Result<Option<Selection>> {
    let Some(selection) = read(&src.paths.pairing)? else {
        return Ok(None);
    };
    if selection.offer.request.context != *context {
        return Ok(None);
    }
    selection
        .offer
        .verify(token.as_bytes())
        .map_err(|e| anyhow!(e))?;
    if selection.offer.request.route_revision >= atem_client::canonical::MAX_SAFE_INTEGER {
        bail!("selected Station revision exhausted");
    }
    Ok(Some(selection))
}

pub(crate) fn save(paths: &PairingPaths, selection: &Selection) -> Result<()> {
    crate::memory::crypto::write_private(&paths.station_route, &serde_json::to_vec(selection)?)
}

/// Both the automatic link and its reconnect use this: the relay origin.
/// A saved selection takes priority over config; an unavailable selected
/// Station never falls back to the compiled default.
pub(crate) fn destination(src: &Sources, atem_id: &str) -> Result<String> {
    if std::fs::symlink_metadata(&src.paths.pairing.station_route)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(src.config.astation_relay_url().into());
    }
    let (context, token) = identity(src, atem_id)?;
    match load(src, &context, &token)? {
        Some(s) => Ok(s.offer.relay_url),
        None => Ok(src.config.astation_relay_url().into()),
    }
}

/// Saves an offer that answers the pending `request`: `true` when the
/// selected relay changed.
pub(crate) fn apply(
    src: &Sources,
    context: &Context,
    token: &str,
    request: &Request,
    offer: &Offer,
) -> Result<bool> {
    if offer.request != *request || request.context != *context {
        bail!("stale Station selection");
    }
    offer.verify(token.as_bytes()).map_err(|e| anyhow!(e))?;
    let previous = load(src, context, token)?;
    if request.route_revision != previous.as_ref().map_or(0, Selection::revision)
        || request.route_revision >= atem_client::canonical::MAX_SAFE_INTEGER
    {
        bail!("Station selection conflict");
    }
    let changed = previous
        .as_ref()
        .is_none_or(|p| p.offer.relay_url != offer.relay_url);
    save(
        &src.paths.pairing,
        &Selection {
            offer: offer.clone(),
        },
    )?;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ATEM: &str = "atem-test";
    const ASTATION: &str = "astation-test";
    const TOKEN: &str = "test-session-token";

    fn setup() -> (
        tempfile::TempDir,
        crate::test_profile::Scope,
        Sources,
        Context,
        Request,
    ) {
        let (dir, scope) = crate::test_profile::temp();
        crate::pairing::tests::write_bound(
            dir.path(),
            ASTATION,
            15,
            "binding-test",
            ("session-test", TOKEN),
        );
        let src = Sources::in_dir(dir.path());
        let (context, _) = identity(&src, ATEM).unwrap();
        let request = Request {
            id: uuid::Uuid::new_v4().to_string(),
            context: context.clone(),
            route_revision: 0,
        };
        (dir, scope, src, context, request)
    }

    #[test]
    fn selected_dev_and_custom_replace_default_and_persist_without_token() {
        let (_dir, _scope, src, context, mut request) = setup();
        for (revision, url) in [
            "https://station-dev.agora.build",
            "https://custom.example:8443",
        ]
        .into_iter()
        .enumerate()
        {
            request.route_revision = revision as u64;
            request.id = uuid::Uuid::new_v4().to_string();
            let offer = Offer::sign(request.clone(), url, TOKEN.as_bytes()).unwrap();
            assert!(apply(&src, &context, TOKEN, &request, &offer).unwrap());
            assert_eq!(destination(&src, ATEM).unwrap(), url);
            assert_eq!(
                load(&src, &context, TOKEN).unwrap().unwrap().revision(),
                revision as u64 + 1
            );
        }
        // The same relay again: saved, not a change.
        request.route_revision = 2;
        request.id = uuid::Uuid::new_v4().to_string();
        let offer = Offer::sign(
            request.clone(),
            "https://custom.example:8443",
            TOKEN.as_bytes(),
        )
        .unwrap();
        assert!(!apply(&src, &context, TOKEN, &request, &offer).unwrap());
        let bytes = std::fs::read(src.paths.pairing.dir().join("station_route.json")).unwrap();
        assert!(!String::from_utf8(bytes).unwrap().contains(TOKEN));
    }

    #[test]
    fn stale_forged_conflicting_and_old_context_offers_do_not_redirect() {
        let (_dir, _scope, src, context, request) = setup();
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        let forged = Offer::sign(request.clone(), "https://forged.example", b"wrong-key").unwrap();
        assert!(apply(&src, &context, TOKEN, &request, &forged).is_err());
        apply(&src, &context, TOKEN, &request, &offer).unwrap();
        assert!(
            apply(&src, &context, TOKEN, &request, &offer).is_err(),
            "CAS prevents replay"
        );
        let mut different = request.clone();
        different.id = uuid::Uuid::new_v4().to_string();
        assert!(
            apply(&src, &context, TOKEN, &different, &offer).is_err(),
            "another connection's nonce"
        );
        different.context.account_id = Some("different-account".into());
        assert!(apply(&src, &different.context, TOKEN, &different, &offer).is_err());
        let mut changed = context.clone();
        changed.binding_id = "new-binding".into();
        assert!(load(&src, &changed, TOKEN).unwrap().is_none());
        assert!(load(&src, &context, "new-session-token").is_err());
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            "https://station-dev.agora.build"
        );
    }

    #[test]
    fn damaged_or_unwritable_selection_never_falls_back_to_production() {
        let (_dir, _scope, src, context, request) = setup();
        let path = src.paths.pairing.dir().join("station_route.json");
        std::fs::write(&path, b"damaged").unwrap();
        assert!(destination(&src, ATEM).is_err());
        std::fs::remove_file(&path).unwrap();
        let _fault = crate::memory::crypto::fail_writes_to(&path);
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        assert!(apply(&src, &context, TOKEN, &request, &offer).is_err());
        assert!(!path.exists());
    }

    /// A selection in this build's shape that no longer verifies (its
    /// proof altered, or another field added) fails closed: no
    /// destination, the file kept. Only an older build's shape is dropped.
    #[test]
    fn a_damaged_selection_of_this_shape_still_fails_closed() {
        let (_dir, _scope, src, context, request) = setup();
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        apply(&src, &context, TOKEN, &request, &offer).unwrap();
        let path = src.paths.pairing.dir().join("station_route.json");
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut forged = saved.clone();
        forged["offer"]["proof"] = serde_json::json!("A".repeat(43));
        let mut extra = saved.clone();
        extra["offer"]["relay_only"] = serde_json::json!(true);
        for damaged in [forged, extra] {
            let bytes = serde_json::to_vec(&damaged).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            assert!(destination(&src, ATEM).is_err(), "{damaged}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "kept");
        }
    }

    /// An older build's selection (`{offer, direct_blocked}`, its offer
    /// with `relay_only` and its request with `policy_revision`) is dropped
    /// at its first read: the configured Station, the file gone, until
    /// Astation's next offer.
    #[test]
    fn an_older_builds_selection_is_dropped() {
        let (_dir, _scope, src, context, request) = setup();
        let path = src.paths.pairing.dir().join("station_route.json");
        let mut old_request = serde_json::to_value(&request).unwrap();
        old_request["policy_revision"] = serde_json::json!(0);
        let older = serde_json::json!({
            "offer": {
                "request": old_request,
                "relay_url": "https://station-dev.agora.build",
                "relay_only": true,
                "proof": "A".repeat(43),
            },
            "direct_blocked": true,
        });
        std::fs::write(&path, serde_json::to_vec(&older).unwrap()).unwrap();
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            src.config.astation_relay_url()
        );
        assert!(!path.exists(), "dropped");
        // Astation's next offer selects again.
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        assert!(apply(&src, &context, TOKEN, &request, &offer).unwrap());
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            "https://station-dev.agora.build"
        );
        // Not the older shape: `direct_blocked` that isn't a boolean, or a
        // third field, still fails closed.
        for damaged in [
            serde_json::json!({"offer": {}, "direct_blocked": "yes"}),
            serde_json::json!({"offer": {}, "direct_blocked": true, "extra": 1}),
        ] {
            std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
            assert!(destination(&src, ATEM).is_err(), "{damaged}");
            assert!(path.exists());
        }
    }

    #[test]
    fn session_expiry_does_not_lose_the_retained_r9_transport_endpoint() {
        let (_dir, _scope, src, context, request) = setup();
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        apply(&src, &context, TOKEN, &request, &offer).unwrap();
        crate::records::PairingRecord::update_locked(&src.paths.pairing, ASTATION, |record| {
            record.session.as_mut().unwrap().last_activity = 0
        })
        .unwrap();
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            "https://station-dev.agora.build"
        );
    }
}
