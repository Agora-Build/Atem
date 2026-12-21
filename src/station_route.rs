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
const OLDER_SELECTION_DROPPED: &str = "the selected Station an older build saved \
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
        // An older build's selection (the host policy's fields): no
        // selection, never read, so its proof is never checked. Only the
        // runtime removes it ([`drop_older_selection`]). Every other file
        // that doesn't read still fails closed.
        Err(_) if older_shape(&bytes) => Ok(None),
        Err(e) => Err(e).context("selected Station file unreadable"),
    }
}

/// Whether `bytes` are exactly the selection an older build saved:
/// `{offer, direct_blocked}`, `direct_blocked` a boolean, the offer
/// `{request, relay_url, relay_only, proof}` with `relay_only` a boolean,
/// and its request `{id, context, route_revision, policy_revision}`.
fn older_shape(bytes: &[u8]) -> bool {
    use serde_json::{Map, Value};
    fn exactly(o: &Map<String, Value>, keys: &[&str]) -> bool {
        o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k))
    }
    let Ok(Value::Object(top)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(Value::Object(offer)) = top.get("offer") else {
        return false;
    };
    let Some(Value::Object(request)) = offer.get("request") else {
        return false;
    };
    exactly(&top, &["offer", "direct_blocked"])
        && top.get("direct_blocked").is_some_and(Value::is_boolean)
        && exactly(offer, &["request", "relay_url", "relay_only", "proof"])
        && offer.get("relay_url").is_some_and(Value::is_string)
        && offer.get("relay_only").is_some_and(Value::is_boolean)
        && offer.get("proof").is_some_and(Value::is_string)
        && exactly(
            request,
            &["id", "context", "route_revision", "policy_revision"],
        )
        && request.get("policy_revision").is_some_and(Value::is_u64)
}

/// The runtime at its start: removes a selection an older build saved
/// (`true` when it did), under the pairing lock (`trust_gen.lock`, as an
/// offer's `apply` holds it), with one runtime.log line. Every other
/// reader takes such a file for no selection and leaves it (a CLI never
/// removes or reports it).
pub(crate) fn drop_older_selection(paths: &PairingPaths) -> bool {
    let path = &paths.station_route;
    let older = |path: &std::path::Path| {
        crate::session_protocol::membership::store::read_private(path)
            .ok()
            .flatten()
            .is_some_and(|bytes| bytes.len() <= 8192 && older_shape(&bytes))
    };
    if !older(path) {
        return false;
    }
    let _lock = match crate::pairing::lock_paths(paths) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("atem runtime: {OLDER_SELECTION_DROPPED}, but not now: {e:#}");
            return false;
        }
    };
    // Checked again under the lock: a new selection saved meanwhile stays.
    if !older(path) {
        return false;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {
            eprintln!("atem runtime: {OLDER_SELECTION_DROPPED}");
            true
        }
        Err(e) => {
            eprintln!("atem runtime: {OLDER_SELECTION_DROPPED}, but it couldn't be removed: {e}");
            false
        }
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
    /// with `relay_only` and its request with `policy_revision`) is no
    /// selection for every reader (the configured Station; a CLI neither
    /// removes nor reports it); the runtime removes it at its start, once,
    /// and Astation's next offer selects again.
    #[test]
    fn an_older_builds_selection_is_no_selection_and_the_runtime_drops_it() {
        let (_dir, _scope, src, context, request) = setup();
        let path = src.paths.pairing.dir().join("station_route.json");
        let older = older_file(&request);
        let bytes = serde_json::to_vec(&older).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            src.config.astation_relay_url()
        );
        assert!(load(&src, &context, TOKEN).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "a reader keeps it");
        assert!(drop_older_selection(&src.paths.pairing));
        assert!(!path.exists(), "the runtime dropped it");
        assert!(!drop_older_selection(&src.paths.pairing), "once");
        // Astation's next offer selects again, and the runtime keeps it.
        let offer = Offer::sign(
            request.clone(),
            "https://station-dev.agora.build",
            TOKEN.as_bytes(),
        )
        .unwrap();
        assert!(apply(&src, &context, TOKEN, &request, &offer).unwrap());
        assert!(!drop_older_selection(&src.paths.pairing));
        assert_eq!(
            destination(&src, ATEM).unwrap(),
            "https://station-dev.agora.build"
        );
    }

    /// The selection file an older build saved for `request`.
    fn older_file(request: &Request) -> serde_json::Value {
        let mut old_request = serde_json::to_value(request).unwrap();
        old_request["policy_revision"] = serde_json::json!(0);
        serde_json::json!({
            "offer": {
                "request": old_request,
                "relay_url": "https://station-dev.agora.build",
                "relay_only": true,
                "proof": "A".repeat(43),
            },
            "direct_blocked": true,
        })
    }

    /// Only the older build's exact shape is no selection: any other file
    /// that doesn't read, two keys and `offer` included, fails closed for
    /// every reader (never a panic), and the runtime leaves it.
    #[test]
    fn a_damaged_file_never_reads_as_an_older_builds() {
        let (_dir, _scope, src, _context, request) = setup();
        let path = src.paths.pairing.dir().join("station_route.json");
        let older = older_file(&request);
        let mut no_relay_only = older.clone();
        no_relay_only["offer"]
            .as_object_mut()
            .unwrap()
            .remove("relay_only");
        let mut no_policy_revision = older.clone();
        no_policy_revision["offer"]["request"]
            .as_object_mut()
            .unwrap()
            .remove("policy_revision");
        let mut relay_only_text = older.clone();
        relay_only_text["offer"]["relay_only"] = serde_json::json!("yes");
        let mut extra_in_offer = older.clone();
        extra_in_offer["offer"]["extra"] = serde_json::json!(1);
        for damaged in [
            serde_json::json!({"offer": {}, "proof": "x"}),
            serde_json::json!({"offer": {}, "direct_blocked": true}),
            serde_json::json!({"offer": older["offer"], "extra": 1}),
            serde_json::json!({"offer": older["offer"], "direct_blocked": "yes"}),
            serde_json::json!({"offer": older["offer"], "direct_blocked": true, "extra": 1}),
            serde_json::json!({"offer": "x", "direct_blocked": true}),
            serde_json::json!([1, 2]),
            no_relay_only,
            no_policy_revision,
            relay_only_text,
            extra_in_offer,
        ] {
            let bytes = serde_json::to_vec(&damaged).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            assert!(destination(&src, ATEM).is_err(), "{damaged}");
            assert!(!drop_older_selection(&src.paths.pairing), "{damaged}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "kept: {damaged}");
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
