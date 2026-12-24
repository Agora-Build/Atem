// The sending host's plan (designs/projects.md §6; host-work-v1 §11.5,
// "`select` from host senders"): a list of this host `a`, hosts `b` and
// `c` with keys, `d` without one; project `build` holds a, b, c, `docs`
// a and d, `notes` a and b, each with messaging on; `quiet` holds a and c
// with messaging off; `far` holds b and c (not a).
use super::*;
use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
use atem_client::membership::{host_enc_key, sign_host_enc_key};
use atem_client::{KeyId, KeyProvider, PublicKey, SoftwareKeys};

const ME: Me<'static> = Me {
    host_id: "a",
    atem_id: "a",
    host_trust_gen: 1,
};

/// `host`'s encryption key in `log` (its `enc_sig` by its host key, seeded
/// by `host`).
pub(crate) fn add_enc(log: &mut TestLog, host: &str) -> PublicKey {
    let mut keys = SoftwareKeys::new();
    let (host_key, enc) = (KeyId::new("host"), KeyId::new("enc"));
    keys.insert_ed25519(host_key.clone(), &secret(host));
    keys.insert_x25519(enc.clone(), &secret(&format!("{host} enc")));
    let enc_key = keys.public_key(&enc).unwrap();
    let genesis = log.genesis_hash();
    let sig = sign_host_enc_key(
        &keys,
        &host_key,
        &log.account.clone(),
        &genesis,
        host,
        1,
        enc_key.as_32().unwrap(),
    )
    .unwrap();
    log.append(
        MAC,
        host_enc_key(host, 1, &enc_key, &sig, false, 0).unwrap(),
    );
    enc_key
}

fn list() -> TestLog {
    let mut log = TestLog::genesis("acct", &secret("plan astation"));
    for host in ["a", "b", "c", "d"] {
        log.add_host(host, 1, &secret(host));
    }
    for host in ["a", "b", "c"] {
        add_enc(&mut log, host);
    }
    for (address, hosts, messaging) in [
        ("build", &["a", "b", "c"][..], true),
        ("docs", &["a", "d"], true),
        ("notes", &["a", "b"], true),
        ("quiet", &["a", "c"], false),
        ("far", &["b", "c"], true),
    ] {
        log.set_project(address, hosts, messaging);
    }
    log
}

fn to(selectors: &[&str]) -> Vec<String> {
    selectors.iter().map(|s| s.to_string()).collect()
}

/// (host, selectors, budget) of each planned host.
fn remote(plan: &Plan) -> Vec<(&str, Vec<&str>, u32)> {
    plan.remote
        .iter()
        .map(|t| {
            (
                t.host_id.as_str(),
                t.selectors.iter().map(String::as_str).collect(),
                t.budget,
            )
        })
        .collect()
}

/// Each selector form: `atem:` of another host (and a route), `project:`
/// fan-out by the project's address with labels riding along, several
/// `project:` terms, this host's own `atem:`, and labels alone (local
/// only).
#[test]
fn each_selector_form_plans_its_hosts() {
    let log = list();
    let plan_of = |s: &[&str]| plan(&log.log, ME, &to(s)).unwrap();
    let p = plan_of(&["atem:b/auth"]);
    assert_eq!(p.local, None);
    assert_eq!(remote(&p), [("b", vec!["atem:b/auth"], 32)]);
    let target = &p.remote[0];
    assert_eq!(target.host_trust_gen, 1);
    let p = plan_of(&["project:build+tag:auth"]);
    assert_eq!(p.local, Some(11));
    assert_eq!(
        remote(&p),
        [
            ("b", vec!["project:build+tag:auth"], 11),
            ("c", vec!["project:build+tag:auth"], 10),
        ]
    );
    // Every named project's hosts: `build` and `notes` share only b.
    let p = plan_of(&["project:build+project:notes"]);
    assert_eq!(remote(&p), [("b", vec!["project:build+project:notes"], 16)]);
    let p = plan_of(&["atem:a", "tag:auth", "self:tokens"]);
    assert_eq!(
        p,
        Plan {
            local: Some(32),
            remote: vec![],
            skipped: vec![],
        }
    );
    // A project that doesn't hold this host, one with messaging off, and
    // no project at all reach no other host; neither does a selector
    // naming one of them beside a project that would.
    for selector in [
        "project:far",
        "project:quiet",
        "project:nothing",
        "project:build+project:quiet",
        "project:build+project:far",
    ] {
        let p = plan_of(&[selector]);
        assert_eq!((p.local, remote(&p)), (Some(32), vec![]), "{selector}");
    }
    // Selectors that plan the same host are its selectors, in order.
    let p = plan_of(&["atem:b", "project:build", "atem:c/r"]);
    assert_eq!(
        remote(&p),
        [
            ("b", vec!["atem:b", "project:build"], 11),
            ("c", vec!["project:build", "atem:c/r"], 10),
        ]
    );
    assert_eq!(p.local, Some(11));
}

#[test]
fn an_unknown_host_is_refused() {
    let log = list();
    assert_eq!(
        plan(&log.log, ME, &to(&["atem:z/auth"])),
        Err("atem:z: no current host of this account's device list has that id".into())
    );
}

/// A host without a current key: an `atem:` selector naming it refuses
/// the send; a `project:` fan-out skips it and says why (ruling R40), the
/// budget split across the hosts it reaches.
#[test]
fn a_host_without_a_key_is_refused_by_name_and_skipped_by_a_fan_out() {
    let mut log = list();
    const NO_KEY: &str = "host d has no encryption key in the device list yet; it can't receive messages from other hosts";
    assert_eq!(plan(&log.log, ME, &to(&["atem:d"])), Err(NO_KEY.into()));
    let p = plan(&log.log, ME, &to(&["project:docs"])).unwrap();
    assert_eq!((p.local, p.remote.len()), (Some(32), 0));
    assert_eq!(
        p.skipped,
        [Skipped {
            host_id: "d".into(),
            host_trust_gen: 1,
            reason: NO_KEY.into(),
        }]
    );
    log.set_project("wide", &["a", "b", "d"], true);
    let p = plan(&log.log, ME, &to(&["project:wide"])).unwrap();
    assert_eq!(remote(&p), [("b", vec!["project:wide"], 16)]);
    assert_eq!((p.local, p.skipped.len()), (Some(16), 1));
    // Named as well as fanned out to: the name refuses.
    assert_eq!(
        plan(&log.log, ME, &to(&["project:wide", "atem:d"])),
        Err(NO_KEY.into())
    );
}

/// A host this one may not message (designs/projects.md §6: no live
/// project with messaging on holds both) is refused when named; a
/// `project:` selector of a project with messaging off stays a local one,
/// with nothing skipped.
#[test]
fn a_host_no_messaging_project_holds_with_this_one_is_refused_by_name() {
    let mut log = list();
    for host in ["e", "f"] {
        log.add_host(host, 1, &secret(host));
        add_enc(&mut log, host);
    }
    // f shares a project with messaging off; e shares none.
    log.set_project("memo", &["a", "f"], false);
    let why = |host: &str| format!("no project with messaging on holds both this host and {host}");
    for (selector, host) in [("atem:e", "e"), ("atem:f/r", "f")] {
        assert_eq!(
            plan(&log.log, ME, &to(&[selector])),
            Err(why(host)),
            "{selector}"
        );
    }
    let p = plan(&log.log, ME, &to(&["project:memo"])).unwrap();
    assert_eq!(
        p,
        Plan {
            local: Some(32),
            remote: vec![],
            skipped: vec![],
        }
    );
    // c's `quiet` has messaging off, but `build` holds both with it on.
    assert_eq!(
        remote(&plan(&log.log, ME, &to(&["atem:c"])).unwrap()),
        [("c", vec!["atem:c"], 32)]
    );
    // Messaging turned on reaches f; the project removed, no longer.
    log.set_project("memo", &["a", "f"], true);
    assert_eq!(
        remote(&plan(&log.log, ME, &to(&["atem:f/r"])).unwrap()),
        [("f", vec!["atem:f/r"], 32)]
    );
    log.remove_project("memo");
    assert_eq!(plan(&log.log, ME, &to(&["atem:f/r"])), Err(why("f")));
}

/// A send that reaches this host's agents and others' at once: one budget
/// of 32 across every part, the local part first.
#[test]
fn a_mixed_send_splits_one_budget() {
    let log = list();
    let p = plan(&log.log, ME, &to(&["tag:auth", "atem:b", "atem:c"])).unwrap();
    assert_eq!(p.local, Some(11));
    assert_eq!(
        remote(&p),
        [("b", vec!["atem:b"], 11), ("c", vec!["atem:c"], 10),]
    );
    let total: u32 = p.local.unwrap() + p.remote.iter().map(|t| t.budget).sum::<u32>();
    assert_eq!(total, 32);
    let p = plan(&log.log, ME, &to(&["atem:b", "atem:c"])).unwrap();
    assert_eq!(p.local, None);
    assert_eq!(p.remote.iter().map(|t| t.budget).sum::<u32>(), 32);
}

/// More hosts than agents: each part needs one.
#[test]
fn more_than_32_parts_are_refused() {
    let mut log = list();
    let mut hosts = vec!["a".to_string()];
    for n in 0..32 {
        let host = format!("h{n}");
        log.add_host(&host, 1, &secret(&host));
        add_enc(&mut log, &host);
        hosts.push(host);
    }
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    log.set_project("wide", &hosts, true);
    assert_eq!(
        plan(&log.log, ME, &to(&["atem:h0", "atem:h1"])).map(|p| p.remote.len()),
        Ok(2)
    );
    assert_eq!(
        plan(&log.log, ME, &to(&["project:wide"])),
        Err("a message reaches the agents of at most 32 hosts; this one plans 33".into())
    );
}

/// This host signs only as a current host at its own generation; a
/// local-only send needs neither.
#[test]
fn this_host_must_be_a_current_host_to_send_to_others() {
    let mut log = list();
    let stale = Me {
        host_trust_gen: 2,
        ..ME
    };
    const NOT_CURRENT: &str = "this host isn't a current host of its device list at trust generation 2; it can't send to other hosts";
    assert_eq!(
        plan(&log.log, stale, &to(&["atem:b"])),
        Err(NOT_CURRENT.into())
    );
    assert!(plan(&log.log, stale, &to(&["tag:auth"])).is_ok());
    // Removed from the list: no generation of it sends.
    log.append(
        MAC,
        atem_client::membership::Action::RemoveHost {
            host_id: "a".into(),
        },
    );
    assert!(plan(&log.log, ME, &to(&["atem:b"])).is_err());
    assert!(plan(&log.log, ME, &to(&["tag:auth"])).is_ok());
}
