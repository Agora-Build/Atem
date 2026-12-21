//! Select a transport without touching the broker, workers or receipts.
use std::time::{Duration, Instant};

use super::App;
use atem_client::station_route::{Accepted, Message, Request};

const REFRESH: Duration = Duration::from_secs(30);

/// How often one reason a stationRoute message doesn't read is logged.
const PARSE_LOG_EVERY: Duration = Duration::from_secs(3600);

/// The runtime.log lines for stationRoute messages that don't read (each
/// is ignored, as before): one per reason an hour, so skew between Atem's
/// and Astation's builds (a field one side still sends) can be diagnosed.
/// The reasons are the shared reader's own, a short fixed set.
#[derive(Default)]
pub(super) struct ParseLog(std::collections::HashMap<&'static str, Instant>);

impl ParseLog {
    /// Writes the line for `reason` unless it was written within the hour;
    /// `true` when it was written now.
    fn log(&mut self, reason: &'static str, now: Instant) -> bool {
        if self
            .0
            .get(reason)
            .is_some_and(|at| now.duration_since(*at) < PARSE_LOG_EVERY)
        {
            return false;
        }
        self.0.insert(reason, now);
        eprintln!(
            "atem runtime: ignored a stationRoute message that doesn't read ({reason}); \
             Atem and Astation may run different builds"
        );
        true
    }
}

#[derive(Default)]
pub(super) struct Routing {
    link_gen: u64,
    pending: Option<(Request, Instant)>,
    next: Option<Instant>,
    sent: Option<Instant>,
    /// A switch to the selected Station: the link generation it applies
    /// to (the link drops once the acceptance was written, at most 5 s).
    switch: Option<u64>,
    switch_receipt: Option<crate::websocket_client::DeliveryReceipt>,
    switch_due: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::websocket_client::{AstationClient, LinkVia};
    use atem_client::station_route::Offer;

    async fn connected() -> (App, tempfile::TempDir, crate::test_profile::Scope) {
        let (dir, scope) = crate::test_profile::temp();
        crate::pairing::tests::write_bound(
            dir.path(),
            "native-test",
            2,
            "binding-test",
            ("session-test", "test-token"),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            use futures_util::StreamExt;
            while ws.next().await.is_some() {}
        });
        let mut app = App::new();
        app.astation_client = AstationClient::new_with_test_state("atem-test", dir.path());
        app.astation_client
            .connect_raw(&format!("ws://{address}"))
            .await
            .unwrap();
        app.astation_client.pin_astation_for_test("native-test");
        app.astation_client.set_via_for_test(LinkVia::Local);
        app.astation_connected = true;
        app.astation_link_gen = 1;
        app.poll_station_route();
        (app, dir, scope)
    }

    /// [`connected`], on a relay link to another Station than the one
    /// [`offer`] selects.
    async fn connected_relay() -> (App, tempfile::TempDir, crate::test_profile::Scope) {
        let (mut app, dir, scope) = connected().await;
        app.astation_client.set_via_for_test(LinkVia::Relay {
            label: "test relay".into(),
        });
        (app, dir, scope)
    }

    fn offer(app: &App) -> String {
        let request = app.station_routing.pending.as_ref().unwrap().0.clone();
        Message::Offer {
            v: 1,
            offer: Offer::sign(request, "https://station-dev.agora.build", b"test-token").unwrap(),
        }
        .to_json()
    }

    #[tokio::test]
    async fn station_route_nonce_is_single_use_expiring_and_bound_to_its_link() {
        let (mut app, dir, _scope) = connected_relay().await;
        let text = offer(&app);
        let pending = app.station_routing.pending.clone();
        app.station_routing.pending.as_mut().unwrap().1 = Instant::now() - Duration::from_secs(1);
        app.receive_station_route(&text);
        assert!(!dir.path().join("pairing/station_route.json").exists());
        app.station_routing.pending = pending;
        app.astation_link_gen += 1;
        app.receive_station_route(&text);
        assert!(!dir.path().join("pairing/station_route.json").exists());
        app.astation_link_gen -= 1;
        app.receive_station_route(&text);
        assert!(dir.path().join("pairing/station_route.json").exists());
        assert_eq!(app.station_routing.switch, Some(app.astation_link_gen));
        let saved = std::fs::read(dir.path().join("pairing/station_route.json")).unwrap();
        app.receive_station_route(&text);
        assert_eq!(
            std::fs::read(dir.path().join("pairing/station_route.json")).unwrap(),
            saved
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while app.astation_connected && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
            app.check_station_switch();
        }
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_some());
    }

    #[tokio::test]
    async fn station_route_replaced_pairing_or_session_cannot_apply_old_offer() {
        let (mut app, dir, _scope) = connected().await;
        let text = offer(&app);
        crate::pairing::tests::write_bound(
            dir.path(),
            "native-test",
            3,
            "new-binding",
            ("new-session", "new-token"),
        );
        app.receive_station_route(&text);
        assert!(!dir.path().join("pairing/station_route.json").exists());
        assert!(app.astation_connected);
    }

    #[tokio::test]
    async fn station_route_migration_survives_reauthentication_and_waits_for_an_operation() {
        let (mut app, _dir, _scope) = connected_relay().await;
        let operation = app.open_op_route(false).unwrap();
        app.receive_station_route(&offer(&app));
        app.check_station_switch();
        assert!(
            app.astation_connected,
            "the running operation keeps its socket"
        );
        app.astation_link_gen += 1;
        app.poll_station_route();
        assert_eq!(
            app.station_routing.switch,
            Some(app.astation_link_gen),
            "the durable selection survives the old nonce/generation"
        );
        drop(operation);
        app.close_op_route();
        app.check_station_switch();
        assert!(!app.astation_connected);
    }

    #[test]
    fn short_lived_connections_use_a_bounded_retry_delay() {
        let (_dir, _scope) = crate::test_profile::temp();
        let mut app = App::new();
        app.astation_connected_at = Some(Instant::now());
        assert!(app.connected_retry_at().duration_since(Instant::now()) > Duration::from_secs(29));
        app.astation_connected_at = Some(Instant::now() - Duration::from_secs(11));
        assert!(app.connected_retry_at() <= Instant::now());
    }

    /// An offer an older Astation build sends (with the removed host
    /// policy's `relay_only`) doesn't read: ignored, nothing saved, the
    /// challenge still pending and the link kept, and logged once an hour
    /// per reason.
    #[tokio::test]
    async fn an_offer_that_does_not_read_is_ignored_and_logged_hourly() {
        let (mut app, dir, _scope) = connected_relay().await;
        let mut old: serde_json::Value = serde_json::from_str(&offer(&app)).unwrap();
        old["data"]["offer"]["relay_only"] = true.into();
        let text = old.to_string();
        app.receive_station_route(&text);
        assert!(!dir.path().join("pairing/station_route.json").exists());
        assert!(app.station_routing.pending.is_some(), "not spent");
        assert!(app.astation_connected);
        let reason = Message::parse(text.as_bytes()).unwrap_err();
        let now = Instant::now();
        assert!(!app.station_route_log.log(reason, now), "logged already");
        assert!(app.station_route_log.log("another reason", now));
        assert!(
            app.station_route_log
                .log(reason, now + PARSE_LOG_EVERY + Duration::from_secs(1)),
            "again after the hour"
        );
        // The offer this build reads still applies.
        app.receive_station_route(&offer(&app));
        assert!(dir.path().join("pairing/station_route.json").exists());
    }

    /// A local link (pairing's) reaches no Station: a selection is saved
    /// and acknowledged, and the link stays.
    #[tokio::test]
    async fn a_local_link_saves_a_selection_and_stays() {
        let (mut app, dir, _scope) = connected().await;
        app.receive_station_route(&offer(&app));
        assert!(dir.path().join("pairing/station_route.json").exists());
        assert!(app.station_routing.switch.is_none());
        app.check_station_switch();
        assert!(app.astation_connected);
    }

    #[tokio::test]
    async fn an_unsupported_station_protocol_requires_upgrade_and_backs_off() {
        for version in [None, Some(0), Some(2)] {
            let (mut app, dir, _scope) = connected().await;
            let mut message: serde_json::Value = serde_json::from_str(&offer(&app)).unwrap();
            match version {
                Some(version) => message["data"]["v"] = version.into(),
                None => {
                    message["data"].as_object_mut().unwrap().remove("v");
                }
            }
            app.receive_station_route(&message.to_string());
            assert!(!app.astation_connected);
            assert!(
                app.status_message
                    .as_deref()
                    .unwrap()
                    .contains("upgrade Atem and Astation")
            );
            assert!(
                app.astation_reconnect_at
                    .unwrap()
                    .duration_since(Instant::now())
                    > Duration::from_secs(29)
            );
            assert!(!dir.path().join("pairing/station_route.json").exists());
        }
    }
}

impl App {
    pub(super) fn poll_station_route(&mut self) {
        if !self.astation_connected || self.astation_reauth.is_some() {
            self.station_routing = Routing::default();
            return;
        }
        if self.station_routing.link_gen != self.astation_link_gen {
            self.station_routing = Routing {
                link_gen: self.astation_link_gen,
                ..Routing::default()
            };
        }
        let now = Instant::now();
        if self.station_routing.next.is_some_and(|next| now < next) {
            return;
        }
        self.station_routing.next = Some(now + REFRESH);
        self.station_routing.pending = None;
        let request = self
            .astation_client
            .with_station_route(|src, context, token| {
                let previous = crate::station_route::load(src, context, token)?;
                let request = Request {
                    id: uuid::Uuid::new_v4().to_string(),
                    context: context.clone(),
                    route_revision: previous
                        .as_ref()
                        .map_or(0, crate::station_route::Selection::revision),
                };
                Ok((request, previous))
            });
        if let Ok((request, previous)) = request {
            if let Some(selection) = previous {
                self.plan_station_switch(&selection.offer.relay_url);
            }
            let message = Message::Request {
                v: 1,
                request: request.clone(),
            };
            if self
                .astation_client
                .try_send_wire(message.to_json(), false)
                .is_ok()
            {
                self.station_routing.pending = Some((request, now + REFRESH));
                self.station_routing.sent = Some(now);
            }
        }
    }

    pub(super) fn receive_station_route(&mut self, text: &str) {
        if !self.astation_connected || self.station_routing.link_gen != self.astation_link_gen {
            return;
        }
        let message = match Message::parse(text.as_bytes()) {
            Ok(message) => message,
            Err(atem_client::station_route::UNSUPPORTED_VERSION) => {
                let reason = atem_client::station_route::UNSUPPORTED_VERSION;
                eprintln!("atem runtime: {reason}");
                self.drop_astation_link(reason.into());
                self.astation_reconnect_at = Some(Instant::now() + REFRESH);
                return;
            }
            Err(reason) => {
                self.station_route_log.log(reason, Instant::now());
                return;
            }
        };
        if matches!(message, Message::Changed { .. }) {
            let due = self
                .station_routing
                .sent
                .map_or_else(Instant::now, |sent| sent + Duration::from_secs(2));
            self.station_routing.next =
                Some(self.station_routing.next.map_or(due, |next| next.min(due)));
            return;
        }
        let Message::Offer { offer, .. } = message else {
            return;
        };
        let Some((request, deadline)) = &self.station_routing.pending else {
            return;
        };
        if Instant::now() >= *deadline || offer.request != *request {
            return;
        }
        let result = self
            .astation_client
            .with_station_route(|src, context, token| {
                crate::station_route::apply(src, context, token, request, &offer)?;
                let accepted = Accepted::sign(offer.clone(), token.as_bytes())
                    .map_err(|e| anyhow::anyhow!(e))?;
                Ok(Message::Accepted { v: 1, accepted }.to_json())
            });
        if let Ok(acceptance) = result {
            // Spend a valid challenge even for an unchanged selection.
            self.station_routing.pending = None;
            self.station_routing.next = Some(Instant::now() + REFRESH);
            self.plan_station_switch(&offer.relay_url);
            if let Ok(receipt) = self.astation_client.try_send_wire_receipt(acceptance)
                && self.station_routing.switch.is_some()
            {
                self.station_routing.switch_receipt = Some(receipt);
                self.station_routing.switch_due = None;
            }
        }
    }

    /// A relay link to another Station than the selected one switches to
    /// it. A local link never does: it reaches no Station (a paired host's
    /// local link is dropped by relay only, and its reconnect uses the
    /// selection).
    fn plan_station_switch(&mut self, relay: &str) {
        let is_local = self.astation_client.via() == Some(&crate::websocket_client::LinkVia::Local);
        let same_relay = self.astation_client.relay_origin() == Some(relay);
        self.station_routing.switch = (!same_relay && !is_local).then_some(self.astation_link_gen);
    }

    pub(super) fn check_station_switch(&mut self) {
        let Some(generation) = self.station_routing.switch else {
            return;
        };
        if generation != self.astation_link_gen || !self.astation_connected {
            self.station_routing.switch = None;
            return;
        }
        // Existing pairing/unlock work owns its socket until it finishes.
        if self
            .op_route
            .as_ref()
            .is_some_and(|r| r.link_gen == generation && !r.tx.is_closed())
            || self.relay_only_drop.is_some()
        {
            return;
        }
        if self.station_routing.switch_receipt.is_some() {
            let deadline = *self
                .station_routing
                .switch_due
                .get_or_insert_with(|| Instant::now() + Duration::from_secs(5));
            let delivered = self
                .station_routing
                .switch_receipt
                .as_mut()
                .is_some_and(|receipt| {
                    !matches!(
                        receipt.try_recv(),
                        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                    )
                });
            if !delivered && Instant::now() < deadline {
                return;
            }
        }
        self.station_routing.switch = None;
        self.drop_astation_link("Astation selected another Station; reconnecting".into());
    }
}
