//! Credential requests and a host's lock state (`atem_client::session::creds`;
//! designs/credentials.md "Requests", "Lock states").
//!
//! - **The lock state**, `CredState`: whether the host's keys are open, and
//!   for whom. The welcome gives it (`WelcomeInfo.cred`), and each change
//!   arrives as `ClientEvent::CredChanged`.
use atem_client::session::creds as ops;

// ------------------------------------------------------- the lock state

io_data_enum! {
    /// Whether a host's keys are open, and for whom.
    pub enum LockState {
        /// The keys are sealed: agents see the names and can use no
        /// credential.
        Locked,
        /// The keys are open.
        Unlocked,
        /// Locked, except for these sessions.
        Session { sessions: Vec<String> },
    }
}

io_unit_enum! {
    /// What began the state.
    pub enum CredCause {
        /// The host started.
        Start,
        /// `atem cred lock` on the host.
        Command,
        /// A manager's lock statement.
        Manager,
        /// The last session it was open for ended.
        SessionEnd,
        /// The host was removed.
        Removed,
        /// A custodian's grant.
        Grant,
    }
}

io_data_enum! {
    /// Where a default set on the host counts.
    pub enum DefaultScope {
        /// The host's own.
        Host,
        Project { project_id: String },
        Session { session_id: String },
    }
}

io_record! {
    /// One default set on the host: what `service` alone means there.
    pub struct HostDefault {
        pub service: String,
        pub reference: String,
        pub scope: DefaultScope,
    }
}

io_record! {
    /// A host's lock state.
    pub struct CredState {
        pub state: LockState,
        /// When it began, in ms on the host's clock.
        pub since: u64,
        pub cause: CredCause,
        /// The device id of the manager whose lock statement or grant caused
        /// it.
        pub by: Option<String>,
        /// The counter of the newest lock statement the host applied, or 0.
        pub lock: u64,
        /// The defaults set on the host, sorted by service.
        pub defaults: Vec<HostDefault>,
    }
}

pub(crate) fn state_info(s: &ops::CredState) -> CredState {
    CredState {
        state: match &s.state {
            ops::LockState::Locked => LockState::Locked,
            ops::LockState::Unlocked => LockState::Unlocked,
            ops::LockState::Session { sessions } => LockState::Session {
                sessions: sessions.clone(),
            },
        },
        since: s.since,
        cause: match s.cause {
            ops::CredCause::Start => CredCause::Start,
            ops::CredCause::Command => CredCause::Command,
            ops::CredCause::Manager => CredCause::Manager,
            ops::CredCause::SessionEnd => CredCause::SessionEnd,
            ops::CredCause::Removed => CredCause::Removed,
            ops::CredCause::Grant => CredCause::Grant,
        },
        by: s.by.clone(),
        lock: s.lock,
        defaults: s
            .defaults
            .iter()
            .map(|d| HostDefault {
                service: d.service.clone(),
                reference: d.reference.clone(),
                scope: match &d.scope {
                    ops::DefaultScope::Host => DefaultScope::Host,
                    ops::DefaultScope::Project { project_id } => DefaultScope::Project {
                        project_id: project_id.clone(),
                    },
                    ops::DefaultScope::Session { session_id } => DefaultScope::Session {
                        session_id: session_id.clone(),
                    },
                },
            })
            .collect(),
    }
}
