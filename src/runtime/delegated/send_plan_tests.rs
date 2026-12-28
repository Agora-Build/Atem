// Where an address leads from this host `a` (designs/messages-and-tasks.md
// §3): project `build` holds a, `box-1`, `box-2` and `cli`, each with a key;
// `docs` a and `d`, which has none; `notes` a and `cli`; `solo` a alone;
// `quiet` a and `cli` with messaging off; `far` not a.
use super::*;
use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
use atem_client::membership::{host_enc_key, sign_host_enc_key};
use atem_client::project_repos::ReposDocument;
use atem_client::session::items::Address;
use atem_client::{KeyId, KeyProvider, PublicKey, SoftwareKeys};

const ME: Me<'static> = Me {
    host_id: "a",
    host_trust_gen: 1,
};
const REPOS: [&str; 3] = [
    "github.com/acme/api",
    "github.com/acme/web",
    "gitlab.com/acme/web",
];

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

/// The list, and the repos document of `build`.
fn list() -> (TestLog, ProjectRepos) {
    let mut log = TestLog::genesis("acct", &secret("plan astation"));
    for host in ["a", "box-1", "box-2", "cli", "d"] {
        log.add_host(host, 1, &secret(host));
    }
    for host in ["a", "box-1", "box-2", "cli"] {
        add_enc(&mut log, host);
    }
    let build = ReposDocument::build(&project_id("build"), &REPOS).unwrap();
    let hosts = ["a", "box-1", "box-2", "cli"];
    log.set_project_repos("build", &hosts, true, Some(build.repos_hash()));
    for (address, hosts, messaging) in [
        ("docs", &["a", "d"][..], true),
        ("notes", &["a", "cli"], true),
        ("solo", &["a"], true),
        ("quiet", &["a", "cli"], false),
        ("far", &["box-1", "cli"], true),
    ] {
        log.set_project(address, hosts, messaging);
    }
    (log, [build].into_iter().collect())
}

/// Where an item of `kind` to `to` leads.
fn planned(
    log: &TestLog,
    repos: &ProjectRepos,
    me: Me,
    to: &str,
    kind: Kind,
) -> Result<Plan, String> {
    let Ok(Address::Project(address)) = Address::parse(to) else {
        panic!("not a project's address: {to}");
    };
    plan(&log.log, repos, me, &address, kind)
}

/// Where a task to `to` leads: (project, host, repo, session).
type Led = (String, String, Option<String>, Option<String>);
fn led(log: &TestLog, repos: &ProjectRepos, me: Me, to: &str) -> Result<Led, String> {
    let plan = planned(log, repos, me, to, Kind::Task)?;
    let [host] = plan.hosts.as_slice() else {
        panic!("one host: {:?}", plan.hosts);
    };
    assert_eq!((host.host_trust_gen, plan.left_out.len()), (1, 0));
    Ok((
        plan.project_id,
        host.host_id.clone(),
        plan.repo,
        plan.session,
    ))
}

/// The project by its address in any case, a host by its id or by a start
/// only one host of the project has, no host as the project's one other, this
/// host by its name, a repo by its short name or its full key, a session by
/// its form.
#[test]
fn an_address_leads_to_one_host() {
    let (log, repos) = list();
    let goes = |to: &str, project: &str, host: &str, repo: Option<&str>, session: Option<&str>| {
        assert_eq!(
            led(&log, &repos, ME, to),
            Ok((
                project_id(project),
                host.into(),
                repo.map(Into::into),
                session.map(Into::into)
            )),
            "{to}"
        );
    };
    goes("build/box-1", "build", "box-1", None, None);
    goes("BUILD/c", "build", "cli", None, None);
    goes("notes", "notes", "cli", None, None);
    goes("solo/a", "solo", "a", None, None);
    goes("build/cli/api", "build", "cli", Some("api"), None);
    let full = "gitlab.com/acme/web";
    let to = format!("build/cli/{full}");
    goes(&to, "build", "cli", Some(full), None);
    // As Git spells it, which is how `atem message directory` shows it.
    goes("build/cli/API", "build", "cli", Some("API"), None);
    let spelled = "gitlab.com/Acme/Web";
    let to = format!("build/cli/{spelled}");
    goes(&to, "build", "cli", Some(spelled), None);
    let session = "ses-ab23cd45ef67";
    let to = format!("build/cli/{session}");
    goes(&to, "build", "cli", None, Some(session));
    let to = format!("build/cli/api/{session}");
    goes(&to, "build", "cli", Some("api"), Some(session));
}

/// A part that matches nothing, or several, refuses the send with the
/// choices; so do a project with messaging off, one that doesn't hold this
/// host, and a host with no key.
#[test]
fn what_leads_nowhere_or_to_several_is_refused_with_the_choices() {
    let (log, repos) = list();
    let projects = "its projects: build, docs, notes, quiet, solo";
    for (to, why) in [
        ("nope", format!("no project nope of this host; {projects}")),
        ("far/cli", format!("no project far of this host; {projects}")),
        ("quiet/cli", "messaging is off in project quiet".into()),
        (
            "build",
            "a task goes to one host; name one of project build's: box-1, box-2, cli".into(),
        ),
        (
            "build/box",
            "box is the start of several hosts of project build: box-1, box-2".into(),
        ),
        (
            "build/z",
            "no host z in project build; its hosts: a, box-1, box-2, cli".into(),
        ),
        (
            "solo",
            "project solo has no other host; name this one: solo/a".into(),
        ),
        (
            "docs",
            "host d has no encryption key in the device list yet; nothing can be sent there".into(),
        ),
        (
            "build/cli/web",
            "web names several repos of project build; use a full key: github.com/acme/web, gitlab.com/acme/web"
                .into(),
        ),
        (
            "build/cli/ops",
            format!("no repo ops in project build; its repos: {}", REPOS.join(", ")),
        ),
        ("notes/cli/api", "no repo api in project notes; its repos: none".into()),
    ] {
        assert_eq!(led(&log, &repos, ME, to), Err(why), "{to}");
    }
    // The project's document isn't here yet: which repo it is can't be said.
    assert_eq!(
        led(&log, &ProjectRepos::default(), ME, "build/cli/api"),
        Err(
            "the repos of project build aren't read on this host yet; `atem status` says why"
                .into()
        )
    );
}

/// designs/messages-and-tasks.md §3: with no host part a message goes to
/// every host of the project but the sender's own, one with no key left out
/// and named; else to the one its host part names, as a task does. With no
/// host that has a key nothing goes.
#[test]
fn a_message_goes_to_every_other_host_that_has_a_key() {
    let (mut log, repos) = list();
    let goes = |log: &TestLog, to: &str| {
        planned(log, &repos, ME, to, Kind::Message).map(|plan| {
            let hosts: Vec<String> = plan.hosts.into_iter().map(|h| h.host_id).collect();
            (hosts.join(" "), plan.left_out.join(" "))
        })
    };
    let to = |hosts: &str, left_out: &str| Ok((hosts.to_owned(), left_out.to_owned()));
    assert_eq!(goes(&log, "build"), to("box-1 box-2 cli", ""));
    assert_eq!(
        goes(&log, "build/api"),
        Err("no host api in project build; its hosts: a, box-1, box-2, cli".into())
    );
    assert_eq!(goes(&log, "build/cli"), to("cli", ""));
    assert_eq!(goes(&log, "build/a"), to("a", ""));
    assert!(goes(&log, "build/box").is_err());
    assert!(goes(&log, "solo").is_err());
    log.set_project("mixed", &["a", "cli", "d"], true);
    assert_eq!(goes(&log, "mixed"), to("cli", "d"));
    let none = "host d has no encryption key in the device list yet; nothing can be sent there";
    for address in ["mixed/d", "docs"] {
        assert_eq!(goes(&log, address), Err(none.into()));
    }
}

/// This host signs envelopes only as a current host at its own generation;
/// an address to itself needs neither.
#[test]
fn this_host_must_be_a_current_host_to_send_to_others() {
    let (mut log, repos) = list();
    let stale = Me {
        host_trust_gen: 2,
        ..ME
    };
    assert_eq!(
        led(&log, &repos, stale, "build/cli"),
        Err("this host isn't a current host of its device list at trust generation 2; it can't send to other hosts".into())
    );
    assert!(led(&log, &repos, stale, "build/a").is_ok());
    // Removed from the list: nothing goes, wherever it leads.
    log.append(
        MAC,
        atem_client::membership::Action::RemoveHost {
            host_id: "a".into(),
        },
    );
    assert!(led(&log, &repos, ME, "build/cli").is_err());
    assert!(led(&log, &repos, ME, "build/a").is_err());
}
