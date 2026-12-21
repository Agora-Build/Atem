//! The connect loop's pace after a failed connect (Astation's notes, #120
//! 7908054663):
//!
//! - item 2: the relay refused this host's route `unknown_host` (the
//!   Station's device list doesn't hold this host: removed, while this
//!   host's own list hasn't caught up). The next try comes after 30 s,
//!   doubling while the refusal repeats, at most [`UNKNOWN_HOST_MAX`]; any
//!   other outcome resets it. Meanwhile `atem status`'s Relay line says so
//!   ([`crate::session_protocol::membership::HOST_UNKNOWN_TO_STATION`]).
//!
//! Every other failure keeps the usual [`RETRY`].

use std::time::Duration;

/// The connect loop's usual retry after a failed connect.
pub const RETRY: Duration = Duration::from_secs(30);

/// The longest wait between tries while the relay keeps refusing this
/// host's route `unknown_host`.
pub const UNKNOWN_HOST_MAX: Duration = Duration::from_secs(300);

/// What a failed connect was, for its retry's pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The relay refused this host's route `unknown_host`.
    UnknownHost,
    Other,
}

impl Failure {
    /// The failure a connect's error names (typed by the client).
    pub fn of(error: &anyhow::Error) -> Self {
        match error.downcast_ref::<crate::websocket_client::RouteRefusedError>() {
            Some(refused) => Self::of_code(&refused.code),
            None => Self::Other,
        }
    }

    /// A `host_route_refused` code.
    pub fn of_code(code: &str) -> Self {
        if code == "unknown_host" {
            Self::UnknownHost
        } else {
            Self::Other
        }
    }
}

/// The failures since the last link came up, as the pace needs them.
#[derive(Debug, Default)]
pub struct ConnectRetry {
    /// `unknown_host` refusals in a row.
    unknown_host: u32,
}

impl ConnectRetry {
    /// A connect failed with `failure` (or a routed link was refused with
    /// it): how long until the next try.
    pub fn failed(&mut self, failure: Failure) -> Duration {
        match failure {
            Failure::UnknownHost => {
                self.unknown_host = self.unknown_host.saturating_add(1);
                let doublings = (self.unknown_host - 1).min(4);
                RETRY.saturating_mul(1 << doublings).min(UNKNOWN_HOST_MAX)
            }
            Failure::Other => {
                self.unknown_host = 0;
                RETRY
            }
        }
    }

    /// A link came up (routed, or authenticated by Astation).
    pub fn linked(&mut self) {
        *self = Self::default();
    }

    /// The relay's latest answer was `unknown_host`, and nothing since.
    pub fn unknown_host(&self) -> bool {
        self.unknown_host > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use crate::websocket_client::RouteRefusedError;
    use std::time::Instant;

    fn refused(code: &str) -> anyhow::Error {
        anyhow::Error::new(RouteRefusedError { code: code.into() })
    }

    /// `unknown_host` in a row: 30 s, then doubling, at most 5 minutes;
    /// any other outcome resets it.
    #[test]
    fn unknown_host_backs_off_to_five_minutes_and_resets() {
        let mut retry = ConnectRetry::default();
        assert!(!retry.unknown_host());
        let waits: Vec<u64> = (0..7)
            .map(|_| retry.failed(Failure::UnknownHost).as_secs())
            .collect();
        assert_eq!(waits, [30, 60, 120, 240, 300, 300, 300]);
        assert!(retry.unknown_host());
        // Another failure: the usual 30 s, and the next refusal starts over.
        assert_eq!(retry.failed(Failure::Other), RETRY);
        assert!(!retry.unknown_host());
        assert_eq!(retry.failed(Failure::UnknownHost), RETRY);
        assert_eq!(retry.failed(Failure::UnknownHost), 2 * RETRY);
        // A link: reset.
        retry.linked();
        assert!(!retry.unknown_host());
        assert_eq!(retry.failed(Failure::UnknownHost), RETRY);
    }

    #[test]
    fn a_connects_error_names_its_failure() {
        assert_eq!(Failure::of(&refused("unknown_host")), Failure::UnknownHost);
        assert_eq!(Failure::of(&refused("bad_sig")), Failure::Other);
        assert_eq!(
            Failure::of(&refused("unknown_host").context("with context")),
            Failure::UnknownHost
        );
        assert_eq!(
            Failure::of(&anyhow::anyhow!("unknown_host")),
            Failure::Other
        );
    }

    fn poll(app: &mut App, error: anyhow::Error) -> Duration {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.astation_connect_rx = Some(rx);
        tx.send(Err(error)).ok().unwrap();
        let before = Instant::now();
        app.poll_astation_connect();
        app.astation_reconnect_at
            .expect("a retry")
            .saturating_duration_since(before)
    }

    /// The connect loop: the refusals back off and are shown; another
    /// failure goes back to the usual 30 s and clears it.
    #[test]
    fn the_connect_loop_backs_off_on_unknown_host() {
        let _profile = crate::test_profile::temp();
        let mut app = App::new();
        let near = |wait: Duration, secs: u64| {
            wait >= Duration::from_secs(secs) && wait <= Duration::from_secs(secs + 1)
        };
        assert!(near(poll(&mut app, refused("unknown_host")), 30));
        assert!(app.connect_retry.unknown_host());
        assert!(near(poll(&mut app, refused("unknown_host")), 60));
        assert!(near(poll(&mut app, refused("unknown_host")), 120));
        assert!(near(
            poll(&mut app, anyhow::anyhow!("Astation not reachable")),
            30
        ));
        assert!(!app.connect_retry.unknown_host());
        assert!(near(poll(&mut app, refused("unknown_host")), 30));
    }
}
