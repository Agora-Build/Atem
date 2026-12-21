//! Delegated host work (the delegated host-work design, Part I;
//! host-work-v1 §11 and §11.6, session-v1 R9.14): the lifecycle a delegated
//! sender's task has, behind `host.delegated` and `host.alerts`, and host
//! senders' side of it behind `host.senders`. The runtime's start decides
//! them once (`host_work::startup_features`, `HostMode`): `host.delegated`
//! with the `[delegated]` opt-in (the owner's decision, 2026-12-13), and
//! with `host.senders` the `[host_senders]` opt-in, in every build;
//! `host.alerts` only with the debug-only hook (`test_hooks::host_features`),
//! which can turn the others on too and which release builds compile out.
//! Not opted in, a host keeps at most the control feeds' enforcement
//! (controls only) and admits nothing delegated.
//!
//! Here: who is delegated ([`classify`]: design I.1.3),
//! the admission record a delegated sender's task gets ([`Admission`],
//! I.4.1), its attempts ([`attempts`], I.6.4), the start check and the
//! gates ([`start`], [`gate`], I.4.3, I.5.8) and the same check of a
//! delegated sender's launch at the spawn boundary
//! ([`start::launch_check`], I.4.3 "Launches"), who may query, cancel or
//! complete it ([`authority`], I.4.5), the interrupt intents
//! that stop its attempt at its deadline ([`intents`], I.4.4, I.5.7), which
//! `work_interrupt` shares (§11.2; the bridge serves it), what the bridge
//! answers the delegated ops it doesn't serve ([`request`]), the owner's
//! alerts and the capacity limits on unknown outcomes ([`alerts`], I.4.6),
//! the resolution of an unknown outcome ([`resolve`], I.4.6), §11.6's
//! detail texts ([`details`]), the host's Station link with its own
//! device-list fetch ([`station`], [`fetch`], I.5.8), and the control feed
//! store ([`feeds`], I.5.4, I.5.5: records applied with the cursor in one
//! transaction, the senders' standings), what the records do to the
//! tasks, in that transaction ([`effects`], I.5.5 to I.5.7), and the
//! acknowledgments of their results to the host's Station, written there
//! too ([`acks`], I.5.8, §11.4). Host senders (`host:<host_id>`, design
//! Part II; host-work-v1 §11.5), behind `host.senders`, which the opt-in
//! turns on with `host.delegated` (and the hook only with it): who they are
//! and what they may do
//! ([`host_senders`]); on the receiving host the mailbox ([`mailbox`],
//! [`mailbox_store`]) and the admission of what it opens ([`admit`]); on
//! the sending host the plan, the delivery rows and the puts
//! ([`send_plan`], [`remote_send`], [`outbox`], [`puts`]); and the results
//! back on both ([`results_back`]). Natives' sealed objects (designs/
//! offline-tasks.md, behind `host.native_mail`): the native mailbox, a
//! second client on the same Station link ([`mailbox`]) over its own tables
//! ([`native_mail_store`], admission's early stops among them), and the
//! admission of what it opens (the bridge's `admit_native.rs`: tasks with
//! [`Admission::for_native`], closed records, stops and early stops).
pub mod acks;
pub mod admit;
pub mod alerts;
pub mod attempts;
pub mod authority;
pub mod details;
pub mod effects;
pub mod feeds;
pub mod fetch;
pub mod gate;
pub mod host_senders;
pub mod intents;
pub mod mailbox;
pub mod mailbox_store;
pub mod native_mail_store;
pub mod outbox;
pub mod puts;
pub mod remote_send;
pub mod resolve;
pub mod results_back;
pub mod retired_dones;
pub mod send_plan;
pub mod start;
pub mod station;
pub mod sync;
pub mod task_hints;

use crate::runtime::test_hooks::HostFeatures;
use crate::session_protocol::r9::HostWorkError;
use atem_client::membership::entry::MemberKind;
use atem_client::membership::{MemberStatus, Membership, service_key_fingerprint};
use atem_client::principal::{Authority, Need, Op, op_names};
use atem_client::session::host_work::{DELEGATED_FEATURE, Request, ResultBody};
use atem_client::session::wire::is_delegated_sender;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The detail of a `host.delegated` op the host advertises but doesn't
/// serve yet (`busy`, host-work-v1 §7: a request it can't take now). Not a
/// §11.6 detail: it names no task's state.
pub const DELEGATED_NOT_SERVED: &str = "host.delegated is not served yet";

/// The Station feed that covers a service (design I.5.2): the Station's
/// origin and the feed's id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedRef {
    pub origin: String,
    pub feed_id: String,
}

/// A sender whose every stop the host learns from signed data (design
/// I.1.3), so its tasks run while it is offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DelegatedSender {
    /// A native member (`member:<id>`): its stops come from the device list.
    Native { device_id: String },
    /// A service (`service:<id>`) the feed covers: its stops come from that
    /// feed's control records and the device list.
    Service { device_id: String, feed: FeedRef },
    /// Another host of the account (`host:<host_id>`, design II.2.1), with
    /// `host.senders` on: its stops come from the device list
    /// (`host_sender_revoke`, `remove_host`, project narrowing) and a
    /// native manager's `interrupt_running` record (II.3). What it held when
    /// classified: its authorization generation (II.3.1: the `seq` of its
    /// first `add_host` or latest `host_sender_readmit`) and its membership
    /// epoch (II.2.2), which a task records at admission and the start check
    /// compares (I.4.3, condition 2).
    Host {
        host_id: String,
        generation: u64,
        epoch: u64,
    },
}

/// Which lifecycle a sender's tasks get, decided when a task is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderClass {
    Delegated(DelegatedSender),
    /// Host-work v1's (§4): browser grants, services no feed covers,
    /// `local`, and everyone while `host.delegated` is off.
    V1,
    /// A service in effect on the list while the host's control state
    /// can't be read (`feeds::Feeds` damaged or not loaded): whether a feed
    /// covers it, revoked it or holds it isn't known, so its requests are
    /// `busy` and nothing is stored; never v1, which a revoke or hold
    /// wouldn't stop (ruling T32b: damage loosens nothing). `classify`
    /// never gives it: the bridge does (`HostBridge::sender_class`).
    Unchecked,
    /// A host sender (`host:<host_id>`) that may not send now: `host.senders`
    /// off, not a current host of the list, or revoked as a sender. Never v1:
    /// a host sender has no v1 path (it never opens a channel, design
    /// II.2.1), so its work is refused. No channel principal is a `host:`
    /// one, so with the hook off nothing reaches this (as on main).
    Refused,
}

/// What the host's control state says of a principal: revoked (by which
/// record), held, and the feed that covers it. The host's own view, so the
/// lifecycle doesn't wait for the shared feed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SenderStanding {
    pub revoked: Option<String>,
    pub held: bool,
    pub coverage: Option<FeedRef>,
}

/// The host's control state, read by principal.
pub trait ControlView {
    fn standing(&self, principal: &str) -> SenderStanding;
}

/// The view while the host's control feeds aren't loaded, or don't read
/// ([`feeds::Feeds`]): nobody is revoked, held or covered. The bridge never
/// lets that loosen anything: a service is `SenderClass::Unchecked` then
/// (`busy`), and no delegated task starts (`StartView::controls_damaged`).
pub struct NoFeeds;

impl ControlView for NoFeeds {
    fn standing(&self, _principal: &str) -> SenderStanding {
        SenderStanding::default()
    }
}

/// A delegated sender's task's admission record (design I.4.1): what its
/// execution depends on, stored with the task before the enqueue is
/// answered and never changed. The task's own fields hold the rest of
/// I.4.1's record: `task_id`, `workflow_id`, the deadline, the target
/// triple with `session_id` and `process_gen`, the inputs and their
/// digest, the profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    /// `member:<id>` or `service:<id>`.
    pub principal: String,
    /// Hex SHA-256 of the principal's `auth_key` (its raw bytes), as
    /// `r9_svc` is computed.
    pub principal_key: String,
    pub sender: DelegatedSender,
    /// The feed whose control records apply to it: a covered service's.
    /// None for a native member, whose gate is the host's own Station's
    /// (design I.5.8), not a feed of its own.
    pub feed: Option<FeedRef>,
    pub route_id: String,
    pub route_revision: u64,
    /// The ops it held (`notify` and `prompt` among them), sorted: a
    /// service's grant's, every op for a native member holding `control`.
    pub ops_at_admission: Vec<String>,
    /// A service's grant scope (`ops`, `hosts`, and `sessions` and
    /// `projects` when it has them); null for a native member (roles, no
    /// scope).
    pub scope_at_admission: Value,
    /// A service's grant expiry; none for a native member.
    pub grant_expires_at: Option<u64>,
    /// The device list's head `seq` at admission.
    pub device_list_seq: u64,
    /// A service's `projects` scope entries the task's launch project
    /// matched at admission, sorted (`h1.<kid>.<hash>`; Task 20 review I1):
    /// a current grant covers the task's project when one of its entries
    /// equals one of these, with no hash from the cred agent, whatever
    /// became of the session ([`Admission::project_matches`]). Empty
    /// without a `projects` scope, and in records written before it was
    /// kept: the live comparison is the rule then.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects_matched: Vec<String>,
    /// A host sender's grant at admission (design I.4.1, II.2.3): the route
    /// entry that consented and the projects whose ops admitted it. None
    /// for every other sender (written as before: no field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostGrant>,
    /// A native's task admitted from its native mailbox, or a rollback task
    /// a native's `interrupt` from there queued (designs/offline-tasks.md
    /// §3.3 step 7): the object it came in, for logs. None for every other
    /// task (written as before: no field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<MailboxProvenance>,
}

/// The native mailbox object a task came in (designs/offline-tasks.md
/// §3.3 step 7): its object id and the head its sender signed at
/// (`signed_at_head.seq`). For logs: nothing decides on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxProvenance {
    pub object_id: String,
    pub signed_seq: u64,
}

/// The authority native member `device_id` holds on `list` now, as its
/// channel would resolve it (`Authority::of_member`): `view`, and `control`
/// with every op when it holds that role; no scope, no expiry. None when
/// `list` has no such native member in effect. What a native's mailbox
/// objects are admitted under (designs/offline-tasks.md §3.3): the same
/// checks as its channel's `work_enqueue`, with no channel. Its standing
/// over time is `native_standing`'s, checked before.
pub fn native_authority(list: &Membership, device_id: &str) -> Option<Authority> {
    let member = list
        .member(device_id)
        .filter(|m| m.status == MemberStatus::Active)?;
    let principal = atem_client::channel::Principal::Native {
        device_id: device_id.to_owned(),
    };
    // The host id and the clock matter only to a service's grant.
    Authority::of_member(&principal, &member.member, "", 0).ok()
}

/// What admitted a host sender's task (design I.4.1, "Changed for host
/// senders"): the route entry that consented (`host:<host_id>` or
/// `project:<name>`) and the projects whose ops admitted it. Its authority
/// has no expiry (projects never expire, II.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGrant {
    pub consent: String,
    pub projects: Vec<String>,
}

impl Admission {
    /// The record of a host sender's task (design I.4.1, II.3.1) admitted
    /// through `route_id` at `route_revision` under `permit`
    /// ([`host_senders::host_sender_permits`]) on `list`: its principal
    /// `host:<host_id>` and principal key (the hex SHA-256 of its newest
    /// `add_host` key, kept for audit: authorization follows the `host_id`),
    /// its generation and epoch, the consent and projects, their ops, no
    /// feed and no expiry. None when `host_id` isn't a current host of
    /// `list`. Mailbox admission (`admit_pass.rs`) is its caller; tests make
    /// host senders' tasks with it too.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn for_host(
        list: &Membership,
        host_id: &str,
        permit: &host_senders::HostPermit,
        route_id: &str,
        route_revision: u64,
    ) -> Option<Admission> {
        use atem_client::host_principal::{host_principal, host_principal_key};
        let key = &list.host(host_id)?.host_key;
        Some(Admission {
            principal: host_principal(host_id),
            principal_key: host_principal_key(key).to_hex(),
            sender: DelegatedSender::Host {
                host_id: host_id.to_owned(),
                generation: permit.generation,
                epoch: permit.epoch,
            },
            feed: None,
            route_id: route_id.to_owned(),
            route_revision,
            ops_at_admission: permit.ops.iter().map(|op| op.as_str().to_owned()).collect(),
            scope_at_admission: Value::Null,
            grant_expires_at: None,
            device_list_seq: list.head().seq,
            projects_matched: Vec::new(),
            host: Some(HostGrant {
                consent: permit.consent.clone(),
                projects: permit.projects.clone(),
            }),
            mailbox: None,
        })
    }

    /// The record of native member `device_id`'s task admitted from its
    /// native mailbox (designs/offline-tasks.md §3.3 step 7), through
    /// `route_id` at `route_revision` on `list`: what its channel's
    /// `work_enqueue` would freeze ([`Admission::freeze`]: principal
    /// `member:<id>`, its key's digest, every op for a native holding
    /// `control`, no scope or expiry, the head's `seq`), and the object it
    /// came in (`mailbox`). None when `list` names no such native.
    pub fn for_native(
        list: &Membership,
        device_id: &str,
        route_id: &str,
        route_revision: u64,
        mailbox: MailboxProvenance,
    ) -> Option<Admission> {
        let authority = native_authority(list, device_id)?;
        let sender = DelegatedSender::Native {
            device_id: device_id.to_owned(),
        };
        Some(Admission {
            mailbox: Some(mailbox),
            ..Admission::freeze(
                &authority,
                sender,
                route_id,
                route_revision,
                list.head().seq,
            )
        })
    }

    /// A host sender's task: its `host_id` and what its admission recorded
    /// (the generation, epoch and consent [`host_senders`] compares). None
    /// for every other sender, and for a host sender's record without its
    /// grant (unreadable as one: fail closed).
    pub fn host_admitted(&self) -> Option<(&str, host_senders::Admitted<'_>)> {
        let DelegatedSender::Host {
            host_id,
            generation,
            epoch,
        } = &self.sender
        else {
            return None;
        };
        let grant = self.host.as_ref()?;
        Some((
            host_id,
            host_senders::Admitted {
                generation: *generation,
                epoch: *epoch,
                consent: &grant.consent,
            },
        ))
    }

    /// The record of a task `authority` enqueued through `route_id` at
    /// `route_revision`, its sender classified `sender` ([`classify`]) on
    /// the device list whose head is `device_list_seq`.
    pub fn freeze(
        authority: &Authority,
        sender: DelegatedSender,
        route_id: &str,
        route_revision: u64,
        device_list_seq: u64,
    ) -> Admission {
        let feed = match &sender {
            DelegatedSender::Service { feed, .. } => Some(feed.clone()),
            DelegatedSender::Native { .. } | DelegatedSender::Host { .. } => None,
        };
        let ops = Op::ALL
            .into_iter()
            .filter(|op| authority.allows(Need::Op(*op)))
            .collect();
        let scope_at_admission = authority.scope.as_ref().map_or(Value::Null, |scope| {
            let mut out = json!({"ops": op_names(&scope.ops)});
            for (key, list) in [
                ("hosts", &scope.hosts),
                ("sessions", &scope.sessions),
                ("projects", &scope.projects),
            ] {
                if let Some(list) = list {
                    out[key] = json!(list);
                }
            }
            out
        });
        Admission {
            principal: authority.name(),
            // `r9_svc`'s one definition. An auth key is P-256 or Ed25519
            // (the device list's verifier); any other gives no fingerprint,
            // which no caller's key ever matches (fail closed).
            principal_key: service_key_fingerprint(&authority.key).unwrap_or_default(),
            sender,
            feed,
            route_id: route_id.to_owned(),
            route_revision,
            ops_at_admission: op_names(&ops).into_iter().map(String::from).collect(),
            scope_at_admission,
            grant_expires_at: authority.expires_at,
            device_list_seq,
            projects_matched: Vec::new(),
            host: None,
            mailbox: None,
        }
    }

    /// Whether the task's session is in the current grant's `projects`
    /// entry `entry` (Task 20 review I1): yes when it equals an entry the
    /// task's project matched at admission; no when another of those has
    /// its kid (the project's hash under that kid is the frozen one); else,
    /// for a kid the admission didn't see, the live comparison (`live`:
    /// none while it can't be made). Without frozen entries, `live` alone,
    /// as before they were kept.
    pub fn project_matches(
        &self,
        entry: &str,
        live: &dyn Fn(&str) -> Option<bool>,
    ) -> Option<bool> {
        use crate::runtime::project_scope::kid_of;
        if self.projects_matched.iter().any(|m| m == entry) {
            return Some(true);
        }
        let kid = kid_of(entry);
        if kid.is_some() && self.projects_matched.iter().any(|m| kid_of(m) == kid) {
            return Some(false);
        }
        live(entry)
    }

    /// With the `projects` scope entries the task's project matched at
    /// admission (sorted, once each).
    pub fn with_projects(mut self, mut matched: Vec<String>) -> Admission {
        matched.sort();
        matched.dedup();
        self.projects_matched = matched;
        self
    }
}

/// Who is delegated (design I.1.3, step 4's Decision 13), with
/// `host.delegated` on: a native member in effect on the host's pinned
/// device list (`list`), and a service in effect there that a feed this
/// host syncs covers (`controls`). Everyone else keeps v1: browser grants,
/// services no feed covers, `local` and anything that isn't a principal of
/// the list.
///
/// A host sender (`host:<host_id>`, design II.2.1) is delegated only with
/// `host.senders` on (which needs `host.delegated`), while it is a current
/// host of the list (an `add_host`, no `remove_host` since) and authorized
/// as a sender (II.3.1), with its generation and epoch now
/// ([`DelegatedSender::Host`]); otherwise it is [`SenderClass::Refused`],
/// whatever the hook says: it has no v1 path. Whether a route and a project
/// let it send is [`host_senders::host_sender_permits`].
///
/// The caller passes the host's device list only while it is open and
/// serving (pinned, not held, frozen or faulted): otherwise a native member
/// is v1, never delegated (`HostBridge::sender_class`).
pub fn classify(
    principal: &str,
    list: &Membership,
    controls: &dyn ControlView,
    features: HostFeatures,
) -> SenderClass {
    if principal.starts_with("host:") {
        return host_senders::classify_host(principal, list, features);
    }
    if !features.delegated || !is_delegated_sender(principal) {
        return SenderClass::V1;
    }
    let kind = |device_id: &str| {
        list.member(device_id)
            .filter(|m| m.status == MemberStatus::Active)
            .map(|m| &m.member.kind)
    };
    if let Some(device_id) = principal.strip_prefix("member:")
        && matches!(kind(device_id), Some(MemberKind::Native { .. }))
    {
        return SenderClass::Delegated(DelegatedSender::Native {
            device_id: device_id.to_owned(),
        });
    }
    if let Some(device_id) = active_service(principal, list)
        && let Some(feed) = controls.standing(principal).coverage
    {
        return SenderClass::Delegated(DelegatedSender::Service {
            device_id: device_id.to_owned(),
            feed,
        });
    }
    SenderClass::V1
}

/// The device id of `principal` when it is `service:<id>` and a service in
/// effect on `list`: whom a feed may cover (`classify`'s service test).
pub fn active_service<'p>(principal: &'p str, list: &Membership) -> Option<&'p str> {
    let device_id = principal.strip_prefix("service:")?;
    list.member(device_id)
        .filter(|m| m.status == MemberStatus::Active)
        .filter(|m| matches!(m.member.kind, MemberKind::Service { .. }))
        .map(|_| device_id)
}

/// What the bridge answers a `host.delegated` or `host.alerts` op that
/// reached it (`work_interrupt`, `work_resolve`, `alert_list`) while it
/// doesn't serve it, after the checks every host-work request has. With its
/// feature off: `busy` and nothing else, as before the hook existed (the
/// channel refuses the op while the feature isn't listed, so none gets here
/// then; one that did is never half-served). `host.delegated`'s ops with it
/// on: `busy`, saying the feature isn't served yet ([`DELEGATED_NOT_SERVED`]);
/// none comes here now: the bridge serves `work_resolve` and
/// `work_interrupt` with `host.delegated` on ([`resolve`], [`intents`]), and
/// `alert_list` with `host.alerts` on ([`alerts`]).
pub fn request(features: HostFeatures, req: &Request) -> Result<ResultBody, HostWorkError> {
    let detail =
        (req.feature() == DELEGATED_FEATURE && features.delegated).then_some(DELEGATED_NOT_SERVED);
    Err(HostWorkError {
        code: "busy",
        detail: detail.map(Into::into),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
    use atem_client::session::host_work::{self as hw, HostTarget};

    const HOST: &str = "host-d";

    /// The Mac (genesis), this host, a phone (native, `control`), a native
    /// removed since, and a bot (a service on this host).
    fn list() -> TestLog {
        let mut log = TestLog::genesis("acct-d", &secret("astation"));
        log.add_host(HOST, 1, &secret("host seed"));
        log.add_native("dev-phone", &["control", "view"]);
        log.add_native("dev-old", &["control", "view"]);
        log.remove("dev-old");
        log.add_service(
            "svc-bot",
            &[HOST],
            None,
            &["notify", "prompt", "view"],
            host_now().wall_ms + 3_600_000,
        );
        log
    }

    /// The hook's value with `host.delegated` on.
    fn on() -> HostFeatures {
        HostFeatures::parse("host.delegated").unwrap()
    }

    fn feed() -> FeedRef {
        FeedRef {
            origin: "https://station-dev.agora.build".into(),
            feed_id: "feed-1".into(),
        }
    }

    /// A control view whose feeds cover these principals (as the feeds
    /// will, PR 10; until then the host's view is [`NoFeeds`]).
    struct Covers(Vec<&'static str>);

    impl ControlView for Covers {
        fn standing(&self, principal: &str) -> SenderStanding {
            SenderStanding {
                coverage: self.0.contains(&principal).then(feed),
                ..SenderStanding::default()
            }
        }
    }

    fn native(id: &str) -> SenderClass {
        SenderClass::Delegated(DelegatedSender::Native {
            device_id: id.into(),
        })
    }

    /// The three delegated ops, as a channel hands them to the runtime.
    fn ops() -> [hw::Request; 3] {
        let host = HostTarget {
            account_id: "acct-d".into(),
            atem_device_id: HOST.into(),
            host_trust_gen: 1,
        };
        let id = || uuid::Uuid::new_v4().to_string();
        [
            hw::Request::WorkInterrupt {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: id(),
                rollback: None,
            },
            hw::Request::WorkResolve {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: id(),
                resolution: hw::Resolution::Failed {
                    detail: "agent exited".into(),
                },
            },
            hw::Request::AlertList {
                v: 1,
                id: id(),
                host,
                after: None,
            },
        ]
    }

    /// `busy` with no detail: what the bridge answered before the hook
    /// existed.
    fn busy() -> Result<hw::ResultBody, HostWorkError> {
        Err(HostWorkError {
            code: "busy",
            detail: None,
        })
    }

    /// Design I.1.3, Decision 13: a native member on a host with a pinned
    /// device list is delegated (its stops come from the device list, so no
    /// feed is needed), once the hook turns `host.delegated` on. Only a
    /// native member in effect on the list is.
    #[test]
    fn native_member_tasks_are_delegated() {
        let log = list();
        assert_eq!(
            classify("member:dev-phone", &log.log, &NoFeeds, on()),
            native("dev-phone")
        );
        assert_eq!(
            classify("member:dev-mac", &log.log, &NoFeeds, on()),
            native("dev-mac")
        );
        // A feed's standing changes nothing for a native.
        assert_eq!(
            classify(
                "member:dev-phone",
                &log.log,
                &Covers(vec!["member:dev-phone"]),
                on()
            ),
            native("dev-phone")
        );
        // Without the hook nobody is delegated.
        assert_eq!(
            classify(
                "member:dev-phone",
                &log.log,
                &NoFeeds,
                HostFeatures::default()
            ),
            SenderClass::V1
        );
        // Removed, unknown, or a service named as a member: not a native
        // member in effect.
        for principal in ["member:dev-old", "member:dev-unknown", "member:svc-bot"] {
            assert_eq!(
                classify(principal, &log.log, &NoFeeds, on()),
                SenderClass::V1,
                "{principal}"
            );
        }
    }

    /// Design I.1.3: a service is delegated only while a feed this host
    /// syncs covers it (none while the feeds aren't loaded: [`NoFeeds`]); browser
    /// grants, `local` and anything else keep v1, covered or not. A host
    /// sender is never v1 (`host_senders_are_delegated_only_with_the_hook`).
    #[test]
    fn uncovered_service_browser_and_local_keep_v1() {
        let log = list();
        assert_eq!(
            classify("service:svc-bot", &log.log, &NoFeeds, on()),
            SenderClass::V1
        );
        let covers = Covers(vec![
            "service:svc-bot",
            "service:dev-phone",
            "service:svc-gone",
            "browser:grant-1",
            "local",
            "host:host-other",
            "host-work",
        ]);
        assert_eq!(
            classify("service:svc-bot", &log.log, &covers, on()),
            SenderClass::Delegated(DelegatedSender::Service {
                device_id: "svc-bot".into(),
                feed: feed(),
            })
        );
        assert_eq!(
            classify(
                "service:svc-bot",
                &log.log,
                &covers,
                HostFeatures::default()
            ),
            SenderClass::V1,
            "not without the hook"
        );
        for principal in [
            // Covered, but not a service in effect on the list.
            "service:dev-phone",
            "service:svc-gone",
            "browser:grant-1",
            "local",
            "host-work",
            "",
            "member:",
            "service:",
            "member:dev phone",
        ] {
            assert_eq!(
                classify(principal, &log.log, &covers, on()),
                SenderClass::V1,
                "{principal:?}"
            );
        }
        // Covered or not, a host sender is never v1.
        assert_eq!(
            classify("host:host-other", &log.log, &covers, on()),
            SenderClass::Refused
        );
    }

    /// designs/offline-tasks.md §3.3 step 7: a native's task from its
    /// native mailbox is admitted as its channel's `work_enqueue` would
    /// freeze it (`Admission::freeze` of the native's authority on the list,
    /// at its head), with the object it came in; none for a device that
    /// isn't a native member in effect (a service, a removed native, a
    /// device no entry names). The
    /// provenance is kept with the task and read back.
    #[test]
    fn a_natives_mailbox_task_is_admitted_as_its_channel_would() {
        use atem_client::channel::Principal;
        let log = list();
        let head = log.log.head().seq;
        let now = host_now();
        let phone = Authority::resolve(
            &log.log,
            &Principal::Native {
                device_id: "dev-phone".into(),
            },
            None,
            HOST,
            1,
            &now,
            &|_| false,
        )
        .unwrap();
        assert_eq!(native_authority(&log.log, "dev-phone"), Some(phone.clone()));
        let provenance = MailboxProvenance {
            object_id: "1c0f7d0e-6a59-4a1b-9e8f-3d2c1b0a9f8e".into(),
            signed_seq: head,
        };
        let a =
            Admission::for_native(&log.log, "dev-phone", "direct", 1, provenance.clone()).unwrap();
        let sender = DelegatedSender::Native {
            device_id: "dev-phone".into(),
        };
        assert_eq!(
            a,
            Admission {
                mailbox: Some(provenance),
                ..Admission::freeze(&phone, sender, "direct", 1, head)
            }
        );
        let text = serde_json::to_string(&a).unwrap();
        assert!(text.contains("\"mailbox\":{\"object_id\""), "{text}");
        assert_eq!(serde_json::from_str::<Admission>(&text).unwrap(), a);
        // A channel's admission has none, and writes none.
        let channel = Admission::freeze(
            &phone,
            DelegatedSender::Native {
                device_id: "dev-phone".into(),
            },
            "direct",
            1,
            head,
        );
        assert!(!serde_json::to_string(&channel).unwrap().contains("mailbox"));
        for device in ["svc-bot", "dev-old", "dev-unknown"] {
            assert_eq!(
                Admission::for_native(&log.log, device, "direct", 1, a.mailbox.clone().unwrap()),
                None,
                "{device}"
            );
        }
    }

    /// The hook's value with `host.delegated` and `host.senders` on.
    fn senders_on() -> HostFeatures {
        HostFeatures::parse("host.delegated,host.senders").unwrap()
    }

    fn host_sender(host_id: &str, generation: u64, epoch: u64) -> SenderClass {
        SenderClass::Delegated(DelegatedSender::Host {
            host_id: host_id.into(),
            generation,
            epoch,
        })
    }

    /// Design I.1.3, II.2.1, II.3.1: a host sender (`host:<host_id>`) is
    /// delegated only with `host.senders` on (it needs `host.delegated`),
    /// while it is a current host of the list and authorized as a sender;
    /// its class names its authorization generation and its membership
    /// epoch. Otherwise it is refused, never v1: hook off, a host no
    /// `add_host` names, a removed one, a revoked one. Key changes never
    /// change its authorization: a re-verification keeps both numbers; a
    /// readmit gives a new generation, a re-add a new epoch.
    #[test]
    fn host_senders_are_delegated_only_with_the_hook() {
        use crate::session_protocol::membership::r9log::MAC;
        use atem_client::membership::entry::Action;
        use atem_client::membership::{host_sender_readmit, host_sender_revoke};
        let mut log = list();
        log.add_host("host-b", 1, &secret("host b"));
        let added = log.log.head().seq;
        let class = |log: &TestLog, features| classify("host:host-b", &log.log, &NoFeeds, features);
        assert_eq!(
            class(&log, senders_on()),
            host_sender("host-b", added, added)
        );
        // The hook off, or `host.delegated` alone: refused, never v1.
        for features in [HostFeatures::default(), on()] {
            assert_eq!(class(&log, features), SenderClass::Refused, "{features:?}");
        }
        // No `add_host` names it, or not a host principal of the grammar.
        for principal in ["host:host-z", "host:", "host:a b", "host:host-b "] {
            assert_eq!(
                classify(principal, &log.log, &NoFeeds, senders_on()),
                SenderClass::Refused,
                "{principal:?}"
            );
        }
        // Re-verification (a newer `add_host`, no removal): unchanged.
        log.add_host("host-b", 2, &secret("host b 2"));
        assert_eq!(
            class(&log, senders_on()),
            host_sender("host-b", added, added)
        );
        // Revoked: refused; readmitted: the readmit's generation.
        log.append(MAC, host_sender_revoke("host-b", false, 0).unwrap());
        assert_eq!(class(&log, senders_on()), SenderClass::Refused);
        log.add_host("host-b", 3, &secret("host b 3"));
        assert_eq!(
            class(&log, senders_on()),
            SenderClass::Refused,
            "a new key never readmits"
        );
        log.append(MAC, host_sender_readmit("host-b", 0).unwrap());
        let readmitted = log.log.head().seq;
        assert_eq!(
            class(&log, senders_on()),
            host_sender("host-b", readmitted, added)
        );
        // Removed: refused; added again: a new epoch, the same generation.
        log.append(
            MAC,
            Action::RemoveHost {
                host_id: "host-b".into(),
            },
        );
        assert_eq!(class(&log, senders_on()), SenderClass::Refused);
        log.add_host("host-b", 4, &secret("host b 4"));
        let re_added = log.log.head().seq;
        assert_eq!(
            class(&log, senders_on()),
            host_sender("host-b", readmitted, re_added)
        );
        // The admission record reads back (its sender is the task's).
        let SenderClass::Delegated(sender) = class(&log, senders_on()) else {
            unreachable!()
        };
        let text = serde_json::to_value(&sender).unwrap();
        assert_eq!(
            text,
            serde_json::json!({"kind": "host", "host_id": "host-b",
                "generation": readmitted, "epoch": re_added})
        );
        assert_eq!(
            serde_json::from_value::<DelegatedSender>(text).unwrap(),
            sender
        );
    }

    /// Design I.4.1: what a delegated sender held at admission, frozen:
    /// its principal and key fingerprint (hex SHA-256 of its `auth_key`, as
    /// `r9_svc` is computed), its kind and feed, the route, the ops it
    /// held, its scope, its grant's expiry and the device list's head.
    #[test]
    fn admission_freezes_what_the_sender_held() {
        use atem_client::channel::Principal;
        use atem_client::membership::service_key_fingerprint;
        use atem_client::principal::{Authority, Op, op_names};
        let log = list();
        let now = host_now();
        let resolve = |principal: Principal| {
            Authority::resolve(&log.log, &principal, None, HOST, 1, &now, &|_| false).unwrap()
        };
        let head = log.log.head().seq;

        let phone = resolve(Principal::Native {
            device_id: "dev-phone".into(),
        });
        let SenderClass::Delegated(sender) = classify(&phone.name(), &log.log, &NoFeeds, on())
        else {
            panic!("a native member is delegated");
        };
        let a = Admission::freeze(&phone, sender.clone(), "r", 3, head);
        assert_eq!(
            a,
            Admission {
                principal: "member:dev-phone".into(),
                principal_key: service_key_fingerprint(&phone.key).unwrap(),
                sender,
                feed: None,
                route_id: "r".into(),
                route_revision: 3,
                // A native member holding `control` holds every op.
                ops_at_admission: op_names(&Op::ALL.into_iter().collect())
                    .into_iter()
                    .map(String::from)
                    .collect(),
                scope_at_admission: serde_json::Value::Null,
                grant_expires_at: None,
                device_list_seq: head,
                projects_matched: vec![],
                host: None,
                mailbox: None,
            }
        );

        let bot = resolve(Principal::Service {
            device_id: "svc-bot".into(),
        });
        let covers = Covers(vec!["service:svc-bot"]);
        let SenderClass::Delegated(sender) = classify(&bot.name(), &log.log, &covers, on()) else {
            panic!("a covered service is delegated");
        };
        let a = Admission::freeze(&bot, sender, "r", 1, head);
        assert_eq!(a.principal, "service:svc-bot");
        assert_eq!(a.principal_key, service_key_fingerprint(&bot.key).unwrap());
        assert_eq!(a.feed, Some(feed()));
        assert_eq!(a.ops_at_admission, ["notify", "prompt", "view"]);
        assert_eq!(
            a.scope_at_admission,
            serde_json::json!({"ops": ["notify", "prompt", "view"], "hosts": [HOST]})
        );
        assert_eq!(a.grant_expires_at, bot.expires_at);
        assert!(a.grant_expires_at.is_some());
        // Stored with the task, and read back the same.
        let text = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Admission>(&text).unwrap(), a);
        // The sender check (`authority::interaction`) compares the raw
        // key's digest with it: the same value.
        assert_eq!(
            hw::digest(bot.key.as_bytes()),
            a.principal_key,
            "one definition of the key's fingerprint"
        );
    }

    /// An admission stored before `projects_matched` existed (as e1bb860
    /// wrote it) reads with none, and one with none is written as before
    /// (no field): records of either build read the same.
    #[test]
    fn an_admission_without_projects_matched_reads_and_writes_as_before() {
        let old = serde_json::json!({
            "principal": "service:svc-bot",
            "principal_key": "ab".repeat(32),
            "sender": {"kind": "service", "device_id": "svc-bot",
                "feed": {"origin": "https://station-dev.agora.build", "feed_id": "feed-1"}},
            "feed": {"origin": "https://station-dev.agora.build", "feed_id": "feed-1"},
            "route_id": "r",
            "route_revision": 1,
            "ops_at_admission": ["notify", "prompt", "view"],
            "scope_at_admission": {"ops": ["notify", "prompt", "view"], "hosts": [HOST]},
            "grant_expires_at": 1_800_000_000_000_u64,
            "device_list_seq": 6,
        });
        let a: Admission = serde_json::from_value(old.clone()).unwrap();
        assert!(a.projects_matched.is_empty());
        assert_eq!(
            a.sender,
            DelegatedSender::Service {
                device_id: "svc-bot".into(),
                feed: feed(),
            }
        );
        assert_eq!(serde_json::to_value(&a).unwrap(), old);
    }

    /// With the hook off the delegated ops that reach the bridge are
    /// answered as before it existed: `busy`, no detail, nothing else.
    /// `host.alerts` without `host.delegated` turns nothing on, and
    /// `alert_list` needs `host.alerts`.
    #[test]
    fn delegated_ops_stay_busy_without_the_hook() {
        let alerts_only = HostFeatures {
            delegated: false,
            alerts: true,
            senders: true,
            native_mail: true,
            task_hints: true,
            controls: true,
        };
        for req in &ops() {
            assert_eq!(request(HostFeatures::default(), req), busy(), "{req:?}");
            assert_eq!(request(alerts_only, req), busy(), "{req:?}");
        }
        assert_eq!(
            request(on(), &ops()[2]),
            busy(),
            "alert_list needs host.alerts"
        );
    }

    /// With the hook on, `host.delegated`'s ops that reach `delegated` are
    /// `busy` (§7: a request the host can't take now), saying their feature
    /// isn't served yet. None does: `work_resolve` (Task 23) and
    /// `work_interrupt` (Task 27) are the bridge's, and never come here with
    /// the hook on. `alert_list` is the bridge's (Task 22): here, whatever
    /// the hook, it is `busy` with no detail, as before the hook existed.
    #[test]
    fn hooked_delegated_ops_are_busy_until_served() {
        let both = HostFeatures::parse("host.delegated,host.alerts").unwrap();
        let [interrupt, resolve, alerts] = ops();
        for req in [&interrupt, &resolve] {
            assert_eq!(
                request(both, req),
                Err(HostWorkError {
                    code: "busy",
                    detail: Some(DELEGATED_NOT_SERVED.into()),
                }),
                "{req:?}"
            );
        }
        assert_eq!(request(both, &alerts), busy());
        assert!(DELEGATED_NOT_SERVED.starts_with(hw::DELEGATED_FEATURE));
        // Not a detail of §11.6's table: it says nothing about a task.
        assert!(!details::ALL.contains(&DELEGATED_NOT_SERVED));
    }

    /// Release builds compile the hook out (step 4, Decision 10): with the
    /// variable set (every feature named), the hook reads no features, and
    /// with them the engine lists none of `host.delegated`, `host.alerts`
    /// and `host.senders` with hosting on, nobody is delegated and the ops
    /// are answered as before (only the opt-ins turn them on in a release
    /// build: the first `[delegated]` or `[host_senders]`, the last
    /// `[host_senders]`). Run by every release test job
    /// (`.github/workflows/test.yml`).
    #[cfg(not(debug_assertions))]
    #[test]
    fn release_builds_never_turn_on_host_features() {
        use crate::session_protocol::r9::R9Host;
        // SAFETY: the tests that write this variable (this one and
        // `test_hooks::tests::host_features_are_off_in_release`) write this
        // one value, and release builds never read it at all.
        unsafe {
            std::env::set_var(
                "ATEM_TEST_HOST_FEATURES",
                "host.delegated,host.alerts,host.senders",
            )
        };
        let features = crate::runtime::test_hooks::host_features();
        assert_eq!(features, HostFeatures::default());
        assert!(!features.senders);
        // The hook off, a host is paired as the link rules read it (relay
        // only, the owner's decision of 2026-12-20) only with a pinned
        // list, never for the control feeds.
        assert!(!crate::app::paired_host_for(features, false));
        assert!(crate::app::paired_host_for(features, true));
        let mut r9 = R9Host::default();
        r9.enable_host_work(true);
        r9.set_delegated_features(features.delegated, features.alerts);
        r9.set_senders_feature(features.senders);
        r9.set_native_mail_feature(features.native_mail);
        r9.set_task_hints_feature(features.task_hints);
        let advertised = r9.advertised_features();
        assert!(
            advertised.iter().any(|f| f == hw::WORK_FEATURE),
            "hosting is on: {advertised:?}"
        );
        for feature in [
            hw::DELEGATED_FEATURE,
            hw::ALERTS_FEATURE,
            hw::SENDERS_FEATURE,
            hw::NATIVE_MAIL_FEATURE,
            hw::TASK_HINTS_FEATURE,
        ] {
            assert!(!advertised.iter().any(|f| f == feature), "{feature}");
        }
        let log = list();
        assert_eq!(
            classify("member:dev-phone", &log.log, &NoFeeds, features),
            SenderClass::V1
        );
        for req in &ops() {
            assert_eq!(request(features, req), busy(), "{req:?}");
        }
    }
}
