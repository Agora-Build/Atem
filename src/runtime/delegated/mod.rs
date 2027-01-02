//! Host work's one lifecycle (the delegated host-work design, Part I;
//! host-work-v1 §11 and §11.6, session-v1 R9.14): every task's, whoever sent
//! it, and host senders' side of it. It runs on every host with a pinned
//! device list.
//!
//! Here: who sent a task ([`DelegatedSender`]: design I.1.3), the admission
//! record it gets ([`Admission`], I.4.1), its attempts ([`attempts`], I.6.4),
//! the start check and the gates ([`start`], [`gate`], I.4.3, I.5.8) and the
//! same check of a launch at the spawn boundary ([`start::launch_check`], I.4.3
//! "Launches"), who may query, cancel or decide it ([`authority`], I.4.5),
//! what a person decides about it ([`decisions`]), what the
//! people in Astation see of all of them ([`activity`]), the schedules that
//! make some of them ([`schedules`]),
//! the interrupt intents that stop its attempt at its deadline ([`intents`],
//! I.4.4, I.5.7), which `work_interrupt` shares (§11.2; the bridge serves it),
//! a launch's detail texts ([`details`]), the host's Station link with its own device-list
//! fetch ([`station`], [`fetch`], I.5.8), and the control feed store
//! ([`feeds`], I.5.4, I.5.5: records applied with the cursor in one
//! transaction, the senders' standings), what the records do to the tasks, in
//! that transaction ([`effects`], I.5.5 to I.5.7), and the acknowledgments of
//! their results to the host's Station, written there too ([`acks`], I.5.8,
//! §11.4). Host senders (`host:<host_id>`, design Part II; host-work-v1 §11.5):
//! who they are and what they may do ([`host_senders`]); on the receiving host
//! the mailbox ([`mailbox`], [`mailbox_store`]) and the admission of what it
//! opens ([`admit`]); on the sending host the plan, the delivery rows and the
//! puts ([`send_plan`], [`remote_send`], [`outbox`], [`puts`]); and the results
//! back on both ([`results_back`]). Natives' sealed objects (designs/
//! offline-tasks.md): the native mailbox, a second client on the same Station
//! link ([`mailbox`]) over its own tables ([`native_mail_store`], admission's
//! early stops among them), and the admission of what it opens (the bridge's
//! `admit_native.rs`: tasks with [`Admission::for_native`], closed records,
//! stops and early stops).
pub mod acks;
pub mod activity;
pub mod admit;
pub mod attempts;
pub mod authority;
pub mod decisions;
pub mod details;
pub mod effects;
pub mod feeds;
pub mod fetch;
pub mod gate;
pub mod host_senders;
pub mod intents;
pub mod mailbox;
pub mod mailbox_store;
pub mod message_agents;
pub mod native_mail_store;
pub mod outbox;
pub mod puts;
pub mod remote_send;
pub mod results_back;
pub mod retired_dones;
pub mod schedules;
pub mod send_plan;
pub mod start;
pub mod station;
pub mod sync;
pub mod task_hints;

use atem_client::channel::Principal;
use atem_client::membership::entry::{MemberKind, Role};
use atem_client::membership::{MemberStatus, Membership, service_key_fingerprint};
use atem_client::principal::{Authority, Need, Op, op_names};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The Station feed that covers a service (design I.5.2): the Station's
/// origin and the feed's id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedRef {
    pub origin: String,
    pub feed_id: String,
}

/// Who sent a task (design I.1.3; designs/messages-and-tasks.md §2): where
/// its stops come from, so its tasks run while it is offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DelegatedSender {
    /// A native member (`member:<id>`): its stops come from the device list.
    Native { device_id: String },
    /// A service (`service:<id>`): its stops come from the device list and
    /// the control records of the feed that covers it now
    /// ([`SenderStanding::coverage`]); with none its tasks wait.
    Service { device_id: String },
    /// Another host of the account (`host:<host_id>`): its stops come from
    /// the device list (`remove_host`, and a group entry after which it
    /// may no longer send to this host, designs/groups.md §6). Its
    /// membership epoch at admission, which the start check compares
    /// (I.4.3, condition 2).
    Host { host_id: String, epoch: u64 },
    /// A browser grant (`browser:<grant_id>`): its stops come from the
    /// device list (its issuer, the native `issuer` under the key of
    /// fingerprint `issuer_key`, removed or without `control`) and from its
    /// revocation (`revoke_grant`). The grant itself never changes: its ops,
    /// session and expiry are the record's `ops_at_admission`,
    /// `scope_at_admission` and `grant_expires_at`.
    Browser { issuer: String, issuer_key: String },
    /// This host's own agents and terminal (`local`): nobody revokes it.
    Local,
}

impl DelegatedSender {
    /// The sender a channel's `authority`, resolved on `list`, is: none for
    /// a browser grant whose issuer isn't in the list.
    pub fn of(authority: &Authority, list: &Membership) -> Option<DelegatedSender> {
        Some(match &authority.principal {
            Principal::Native { device_id } => DelegatedSender::Native {
                device_id: device_id.clone(),
            },
            Principal::Service { device_id } => DelegatedSender::Service {
                device_id: device_id.clone(),
            },
            Principal::Browser { .. } => {
                let issuer = authority.issuer.clone()?;
                let key = &list.member(&issuer)?.member.auth_key;
                DelegatedSender::Browser {
                    issuer_key: service_key_fingerprint(key).ok()?,
                    issuer,
                }
            }
        })
    }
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

/// A task's admission record (design I.4.1): what its execution depends
/// on, stored with the task before the enqueue is answered and never
/// changed. The task's own fields hold the rest of I.4.1's record:
/// `task_id`, `workflow_id`, the deadline, the target triple with
/// `session_id` and `process_gen`, the inputs and their digest, the
/// profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    /// `member:<id>`, `service:<id>`, `host:<id>`, `browser:<grant_id>` or
    /// `local`.
    pub principal: String,
    /// Hex SHA-256 of the principal's `auth_key` (its raw bytes), as
    /// `r9_svc` is computed; a browser grant's `browser_key`'s; empty for
    /// `local`, which has none.
    pub principal_key: String,
    pub sender: DelegatedSender,
    /// The ops it held (`notify` and `prompt` among them), sorted: a
    /// service's or a browser's grant's, every op for a native member
    /// holding `control`, none for a host sender (a group's `messaging`
    /// is its whole grant) and `local`.
    pub ops_at_admission: Vec<String>,
    /// A service's or a browser's grant's scope (`ops`, `hosts`, and
    /// `sessions` and `groups` when it has them); null for every other
    /// sender.
    pub scope_at_admission: Value,
    /// A service's or a browser's grant's expiry; none for every other
    /// sender.
    pub grant_expires_at: Option<u64>,
    /// The device list's head `seq` at admission.
    pub device_list_seq: u64,
    /// A native's task admitted from its native mailbox, or a rollback task
    /// a native's `interrupt` from there queued (designs/offline-tasks.md
    /// §3.3 step 6): the object it came in, for logs. None for every other
    /// task (no field is written then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<MailboxProvenance>,
}

/// The native mailbox object a task came in (designs/offline-tasks.md
/// §3.3 step 6): its object id and the head its sender signed at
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
    let principal = Principal::Native {
        device_id: device_id.to_owned(),
    };
    // The host id and the clock matter only to a service's grant.
    Authority::of_member(&principal, &member.member, "", 0).ok()
}

/// The issuer of a browser grant on `list` now: a native member in effect
/// under the key of fingerprint `key`, holding `control` (R9.6).
pub fn grant_issuer(list: &Membership, device_id: &str, key: &str) -> bool {
    list.member(device_id).is_some_and(|m| {
        m.status == MemberStatus::Active
            && m.member.is_native()
            && m.member.has_role(Role::Control)
            && service_key_fingerprint(&m.member.auth_key).is_ok_and(|now| now == key)
    })
}

impl Admission {
    /// The record of a host sender's task (design I.4.1) admitted on `list`,
    /// its sender in the membership epoch `epoch`
    /// ([`host_senders::host_sender_permits`]): its principal `host:<host_id>`
    /// and principal key (the hex SHA-256 of its newest `add_host` key, kept
    /// for audit: authorization follows the `host_id`), no ops (a group's
    /// `messaging` is its whole grant) and no expiry. None when `host_id` isn't
    /// a current host of `list`. Mailbox admission (`admit_pass.rs`) is its
    /// caller; tests make host senders' tasks with it too.
    pub fn for_host(list: &Membership, host_id: &str, epoch: u64) -> Option<Admission> {
        use atem_client::host_principal::{host_principal, host_principal_key};
        let key = &list.host(host_id)?.host_key;
        Some(Admission {
            principal: host_principal(host_id),
            principal_key: host_principal_key(key).to_hex(),
            sender: DelegatedSender::Host {
                host_id: host_id.to_owned(),
                epoch,
            },
            ops_at_admission: Vec::new(),
            scope_at_admission: Value::Null,
            grant_expires_at: None,
            device_list_seq: list.head().seq,
            mailbox: None,
        })
    }

    /// The record of a task of this host's own (`local`), admitted on the
    /// device list whose head is `device_list_seq`.
    pub fn for_local(device_list_seq: u64) -> Admission {
        Admission {
            principal: "local".into(),
            principal_key: String::new(),
            sender: DelegatedSender::Local,
            ops_at_admission: Vec::new(),
            scope_at_admission: Value::Null,
            grant_expires_at: None,
            device_list_seq,
            mailbox: None,
        }
    }

    /// The record of native member `device_id`'s task admitted from its
    /// native mailbox (designs/offline-tasks.md §3.3 step 6),
    /// on `list`: what its channel's
    /// `work_enqueue` would freeze ([`Admission::freeze`]: principal
    /// `member:<id>`, its key's digest, every op for a native holding
    /// `control`, no scope or expiry, the head's `seq`), and the object it
    /// came in (`mailbox`). None when `list` names no such native.
    pub fn for_native(
        list: &Membership,
        device_id: &str,
        mailbox: MailboxProvenance,
    ) -> Option<Admission> {
        let authority = native_authority(list, device_id)?;
        Some(Admission {
            mailbox: Some(mailbox),
            ..Admission::freeze(&authority, list)?
        })
    }

    /// A host sender's task: its `host_id` and the membership epoch its
    /// admission recorded ([`host_senders`] compares it). None for every
    /// other sender.
    pub fn host_admitted(&self) -> Option<(&str, u64)> {
        match &self.sender {
            DelegatedSender::Host { host_id, epoch } => Some((host_id, *epoch)),
            _ => None,
        }
    }

    /// The record of a task `authority`, resolved on `list`, enqueued. None
    /// when it is no sender of `list` ([`DelegatedSender::of`]).
    pub fn freeze(authority: &Authority, list: &Membership) -> Option<Admission> {
        let sender = DelegatedSender::of(authority, list)?;
        let ops = Op::ALL
            .into_iter()
            .filter(|op| authority.allows(Need::Op(*op)))
            .collect();
        let scope_at_admission = authority.scope.as_ref().map_or(Value::Null, |scope| {
            let mut out = json!({"ops": op_names(&scope.ops)});
            for (key, list) in [
                ("hosts", &scope.hosts),
                ("sessions", &scope.sessions),
                ("groups", &scope.groups),
            ] {
                if let Some(list) = list {
                    out[key] = json!(list);
                }
            }
            out
        });
        Some(Admission {
            principal: authority.name(),
            // `r9_svc`'s one definition. An auth key is P-256 or Ed25519
            // (the device list's verifier); any other gives no fingerprint,
            // which no caller's key ever matches (fail closed).
            principal_key: service_key_fingerprint(&authority.key).unwrap_or_default(),
            sender,
            ops_at_admission: op_names(&ops).into_iter().map(String::from).collect(),
            scope_at_admission,
            grant_expires_at: authority.expires_at,
            device_list_seq: list.head().seq,
            mailbox: None,
        })
    }
}

/// A task's sender as it is named outside this host's store (a receipt's
/// provenance): `principal`, and for this host's own tasks
/// (`local`) `host:<host_id>`, this host's id.
pub fn wire_sender(principal: &str, host_id: &str) -> String {
    match principal {
        "local" => atem_client::host_principal::host_principal(host_id),
        sender => sender.to_owned(),
    }
}

/// The device id of `principal` when it is `service:<id>` and a service in
/// effect on `list`: whom a control record may cover, hold or revoke.
pub fn active_service<'p>(principal: &'p str, list: &Membership) -> Option<&'p str> {
    let device_id = principal.strip_prefix("service:")?;
    list.member(device_id)
        .filter(|m| m.status == MemberStatus::Active)
        .filter(|m| matches!(m.member.kind, MemberKind::Service { .. }))
        .map(|_| device_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
    use atem_client::session::host_work::{self as hw};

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

    fn resolve(log: &TestLog, principal: Principal) -> Authority {
        Authority::resolve(&log.log, &principal, None, HOST, 1, &host_now(), &|_| false).unwrap()
    }

    /// designs/offline-tasks.md §3.3 step 6: a native's task from its
    /// native mailbox is admitted as its channel's `work_enqueue` would
    /// freeze it (`Admission::freeze` of the native's authority on the list,
    /// at its head), with the object it came in; none for a device that
    /// isn't a native member in effect (a service, a removed native, a
    /// device no entry names). The
    /// provenance is kept with the task and read back.
    #[test]
    fn a_natives_mailbox_task_is_admitted_as_its_channel_would() {
        let log = list();
        let phone = resolve(
            &log,
            Principal::Native {
                device_id: "dev-phone".into(),
            },
        );
        assert_eq!(native_authority(&log.log, "dev-phone"), Some(phone.clone()));
        let provenance = MailboxProvenance {
            object_id: "1c0f7d0e-6a59-4a1b-9e8f-3d2c1b0a9f8e".into(),
            signed_seq: log.log.head().seq,
        };
        let a = Admission::for_native(&log.log, "dev-phone", provenance.clone()).unwrap();
        let channel = Admission::freeze(&phone, &log.log).unwrap();
        // A channel's admission has none, and writes none.
        assert!(!serde_json::to_string(&channel).unwrap().contains("mailbox"));
        assert_eq!(
            a,
            Admission {
                mailbox: Some(provenance),
                ..channel
            }
        );
        let text = serde_json::to_string(&a).unwrap();
        assert!(text.contains("\"mailbox\":{\"object_id\""), "{text}");
        assert_eq!(serde_json::from_str::<Admission>(&text).unwrap(), a);
        for device in ["svc-bot", "dev-old", "dev-unknown"] {
            assert_eq!(
                Admission::for_native(&log.log, device, a.mailbox.clone().unwrap()),
                None,
                "{device}"
            );
        }
    }

    /// Design I.4.1: what each sender held at admission, frozen: its
    /// principal and key fingerprint (hex SHA-256 of its `auth_key`, as
    /// `r9_svc` is computed), its kind, the ops it held, its scope, its
    /// grant's expiry and the device list's head; a browser grant's issuer
    /// and the issuer's key too; `local`, that it is this host's own.
    #[test]
    fn admission_freezes_what_the_sender_held() {
        let mut log = list();
        let wall = host_now().wall_ms;
        let (grant, _) = log.grant(
            "dev-phone",
            "aaaaaaaa-1111-4111-8111-000000000001",
            HOST,
            1,
            Some("ses-aaaaaaaaaaaa"),
            &["notify", "prompt", "view"],
            wall,
            wall + 600_000,
        );
        let head = log.log.head().seq;
        let phone = resolve(
            &log,
            Principal::Native {
                device_id: "dev-phone".into(),
            },
        );
        let phone_key = service_key_fingerprint(&phone.key).unwrap();
        assert_eq!(
            Admission::freeze(&phone, &log.log).unwrap(),
            Admission {
                principal: "member:dev-phone".into(),
                principal_key: phone_key.clone(),
                sender: DelegatedSender::Native {
                    device_id: "dev-phone".into()
                },
                // A native member holding `control` holds every op.
                ops_at_admission: op_names(&Op::ALL.into_iter().collect())
                    .into_iter()
                    .map(String::from)
                    .collect(),
                scope_at_admission: Value::Null,
                grant_expires_at: None,
                device_list_seq: head,
                mailbox: None,
            }
        );

        let bot = resolve(
            &log,
            Principal::Service {
                device_id: "svc-bot".into(),
            },
        );
        let a = Admission::freeze(&bot, &log.log).unwrap();
        assert_eq!(a.principal, "service:svc-bot");
        assert_eq!(a.principal_key, service_key_fingerprint(&bot.key).unwrap());
        assert_eq!(a.ops_at_admission, ["notify", "prompt", "view"]);
        assert_eq!(
            a.scope_at_admission,
            json!({"ops": ["notify", "prompt", "view"], "hosts": [HOST]})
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

        let grant = atem_client::principal::BrowserGrant::parse(grant).unwrap();
        let browser = Authority::of_grant(&grant, &log.log, HOST, 1, wall, &|_| false).unwrap();
        let a = Admission::freeze(&browser, &log.log).unwrap();
        assert_eq!(a.principal, "browser:aaaaaaaa-1111-4111-8111-000000000001");
        assert_eq!(a.principal_key, hw::digest(browser.key.as_bytes()));
        assert_eq!(
            a.sender,
            DelegatedSender::Browser {
                issuer: "dev-phone".into(),
                issuer_key: phone_key,
            }
        );
        assert_eq!(
            a.scope_at_admission["sessions"],
            json!(["ses-aaaaaaaaaaaa"])
        );
        assert_eq!(a.grant_expires_at, Some(wall + 600_000));
        let text = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Admission>(&text).unwrap(), a);

        let local = Admission::for_local(head);
        assert_eq!(
            (
                local.principal.as_str(),
                &local.sender,
                local.device_list_seq
            ),
            ("local", &DelegatedSender::Local, head)
        );
    }
}
