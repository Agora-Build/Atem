//! A credential's lookup on the host (designs/credentials.md "Lookup", "The
//! list of names"): the four scopes in order, a row kept to a session, the
//! list of names and this host's copy of it, what a service alone means, a
//! connection's fields, the scopes of a command and of a launch, and what
//! `atem cred list` and `atem cred default` print. The Station's answers are
//! `scenario::Books`' (the shared core's own writer, signed by the vectors'
//! manager), the cred agent the real one in process.
use std::path::Path;
use std::sync::Mutex;

use atem_client::credentials::{Change, Scope};

use super::cmd::{self, Here, Listed, Local};
use super::names::{self, HostDefault, Level, Target};
use super::place::{self, Told};
use super::read::{Failure, Found, KeyFamily, Listing, Reader, Server, Take};
use super::scenario::{
    self, Account, Books, entry, for_sessions, put_connection, put_names, put_value, reference,
};
use super::station::FileStation;
use super::tests::{Host, private, value};
use super::tools;
use crate::memory::cred_keys::OpenedContent;
use crate::runtime::session_group::{Caller, Place};
use crate::session_protocol::membership::r9log::{TestLog, group_id, secret};
use crate::token::TokenSpec;

const HOST: &str = "dev-1";
const GROUP: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
const REPO: &str = "github.com/agora-build/dialf";
const SESSION: &str = "ses-abcdefghij23";
const OTHER_SESSION: &str = "ses-zyxwvutsrq76";
/// The apps' app ids are 32 hex.
const APP_ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_APP_ID: &str = "00112233445566778899aabbccddeeff";

fn repo() -> Scope {
    Scope::repo(REPO).unwrap()
}

fn group() -> Scope {
    Scope::group(GROUP).unwrap()
}

fn host() -> Scope {
    Scope::host(HOST).unwrap()
}

/// A session of the group, in the repo.
fn in_session(id: &str) -> Place {
    Place {
        session: Some(id.into()),
        ..in_repo()
    }
}

/// The repo's folder, outside any session.
fn in_repo() -> Place {
    Place {
        session: None,
        repo: Some(REPO.into()),
        group: Some(GROUP.into()),
    }
}

/// This host and a manager's credentials.
struct Rig {
    host: Host,
    local: Local,
    books: Books,
    /// What the owner denied the session that looks.
    denied: Vec<String>,
}

impl Rig {
    fn new() -> Self {
        let host = Host::new();
        Self {
            local: host.local(),
            host,
            books: Books::new(Account::new()),
            denied: Vec::new(),
        }
    }

    fn station(&self) -> FileStation {
        FileStation::new(self.books.doc())
    }

    fn reader<'a>(&'a self, station: &'a FileStation, place: &'a Place) -> Reader<'a> {
        Reader {
            denied: &self.denied,
            ..self.local.reader(station, &self.host.agent, place)
        }
    }

    fn find(&self, place: &Place, word: &str) -> Result<Found, Failure> {
        self.find_from(&self.station(), place, word)
    }

    fn find_from(
        &self,
        station: &FileStation,
        place: &Place,
        word: &str,
    ) -> Result<Found, Failure> {
        self.reader(station, place).find(
            &place.order(HOST).unwrap(),
            word,
            &self.defaults(),
            &Take::Content,
        )
    }

    /// What `take` gives of the credential `word` at `place`, or the exit
    /// and the message.
    fn take(&self, place: &Place, word: &str, take: &Take) -> Result<Found, (u8, String)> {
        self.reader(&self.station(), place)
            .find(&place.order(HOST).unwrap(), word, &self.defaults(), take)
            .map_err(|failure| (failure.exit, cmd::message(&failure)))
    }

    /// The Agora connection with the App ID `app_id` at `place`.
    fn of_app_id(&self, place: &Place, app_id: &str) -> Result<String, (u8, String)> {
        self.reader(&self.station(), place)
            .of_app_id(Some(&place.order(HOST).unwrap()), app_id)
            .map(|found| found.reference.as_str().to_string())
            .map_err(|failure| (failure.exit, cmd::message(&failure)))
    }

    /// The value `word` gives, or the exit and the message.
    fn get(&self, place: &Place, word: &str) -> Result<String, (u8, String)> {
        self.find(place, word)
            .map(|found| value(&found).to_string())
            .map_err(|failure| (failure.exit, cmd::message(&failure)))
    }

    fn names(&self, place: &Place) -> Listing {
        let order = place.order(HOST).unwrap();
        self.reader(&self.station(), place)
            .names(&order, true)
            .unwrap()
    }

    /// What `atem cred request word` asks for at `place`.
    fn asked_as(&self, place: &Place, word: &str) -> Result<String, (u8, String)> {
        let list = self.names(place).list;
        let connection = || {
            let station = self.station();
            let found = self.reader(&station, place).of_app_id(None, word);
            found.ok().map(|found| found.reference)
        };
        cmd::asked_as(&list, &self.defaults(), word, place, connection)
            .map_err(|failure| (failure.exit, cmd::message(&failure)))
    }

    /// The upstream key of a launch from `place`.
    fn launch(&self, place: &Place) -> Result<String, (&'static str, Option<&'static str>)> {
        let order = place.order(HOST).unwrap();
        self.reader(&self.station(), place)
            .resolve_key(KeyFamily::Anthropic, &order)
            .map(|resolved| resolved.credential.to_string())
            .map_err(|refused| (refused.code, refused.detail))
    }

    fn defaults(&self) -> Vec<HostDefault> {
        names::defaults(&self.local.cred, "acct-1").unwrap()
    }

    /// What `atem cred list [word]` prints at `place`.
    fn listed(&self, place: &Place, word: Option<&str>) -> Result<Listed, Failure> {
        let (order, listing) = (place.order(HOST).unwrap(), self.names(place));
        let here = Here {
            words: self.local.words(place),
            order: &order,
            usable: Some(&listing.usable),
            denied: &self.denied,
        };
        cmd::listed(&listing.list, &self.defaults(), word, &here)
    }

    /// What `atem cred default word` prints at `place`.
    fn default(&self, place: &Place, word: &str) -> Result<String, Failure> {
        let (order, listing) = (place.order(HOST).unwrap(), self.names(place));
        if word.contains(':') || listing.list.has_name(word) {
            return cmd::set(&self.local, place, &listing.list, word);
        }
        let here = Here {
            words: self.local.words(place),
            order: &order,
            usable: Some(&listing.usable),
            denied: &self.denied,
        };
        cmd::choices(&listing.list, &self.defaults(), word, &here)
    }
}

/// A table's cells, line by line.
fn cells(table: &str) -> Vec<Vec<&str>> {
    let lines = table.lines().map(|line| line.split("  ").map(str::trim));
    lines
        .map(|cells| cells.filter(|cell| !cell.is_empty()).collect())
        .collect()
}

/// The four scopes are looked in in order, and the first that has the name
/// gives it: its row and the list's are the only ones read. With the name
/// deleted from one, the next one's is found; from all of them, exit 2.
#[test]
fn the_first_of_the_four_scopes_gives_it() {
    let mut rig = Rig::new();
    let scopes = [repo(), group(), host(), Scope::Global];
    assert_eq!(in_repo().order(HOST).unwrap(), scopes);
    let put = |scope: &Scope| put_value(scope, "KEY", scope.kind());
    rig.books.commit(scopes.iter().map(put).collect());
    for scope in &scopes {
        let station = rig.station();
        let found = rig.find_from(&station, &in_repo(), "key").unwrap();
        assert_eq!((value(&found), &found.scope), (scope.kind(), scope));
        let fetches = station.fetches();
        let rows = fetches.iter().filter(|f| f.starts_with("row "));
        assert_eq!(rows.count(), 2, "the list's and its own");
        rig.books.commit(vec![Change::Delete {
            scope: scope.clone(),
            reference: reference("KEY"),
        }]);
    }
    assert_eq!(
        rig.get(&in_repo(), "KEY"),
        Err((2, "No such credential: KEY".into()))
    );
}

/// Exit 2 for what the list doesn't have, whatever it is called; exit 3,
/// with the scopes the list names, for what is only elsewhere. Outside the
/// repo and the group their credentials are elsewhere too.
#[test]
fn not_in_the_list_and_not_here_are_told_apart() {
    let mut rig = Rig::new();
    let other = Scope::repo("github.com/agora-build/other").unwrap();
    let elsewhere = Scope::host("dev-2").unwrap();
    rig.books.commit(vec![
        put_value(&repo(), "MINE", "sk-mine"),
        put_value(&other, "THEIRS", "sk-theirs"),
        put_connection(&elsewhere, "Agora:prod", &[("app_id", APP_ID)], &[]),
        put_names(
            vec![
                entry("MINE", None, "", &[&repo()]),
                entry("THEIRS", None, "", &[&other]),
                entry("Agora:prod", None, "", &[&elsewhere]),
                entry("Agora:new", None, "", &[]),
            ],
            &[],
        ),
    ]);
    let refused = |place: &Place, word: &str| rig.get(place, word).unwrap_err();
    let at = in_repo();
    assert_eq!(rig.get(&at, "MINE").unwrap(), "sk-mine");
    for word in ["NOWHERE", "Agora:dev", "Stripe", "has space", "atem.names"] {
        let expected = (2, format!("No such credential: {word}"));
        assert_eq!(refused(&at, word), expected);
    }
    for (place, word, scopes) in [
        (&at, "THEIRS", "repo github.com/agora-build/other"),
        (&at, "Agora:prod", "host dev-2"),
        (&at, "Agora:new", "no host yet"),
        (
            &Place::default(),
            "MINE",
            "repo github.com/agora-build/dialf",
        ),
    ] {
        let expected = (3, format!("No access here: {word} is for {scopes}"));
        assert_eq!(refused(place, word), expected);
    }
}

/// A scope of the order that is in the directory, but whose key this host
/// hasn't been given, ends the lookup with exit 3, whatever a later scope
/// holds; one that isn't in the directory is passed over. What an earlier
/// scope has is still found.
#[test]
fn a_scope_without_its_key_ends_the_lookup() {
    let mut rig = Rig::new();
    rig.books.commit(vec![
        put_value(&repo(), "FIRST", "sk-first"),
        put_value(&Scope::Global, "LATER", "sk-later"),
    ]);
    assert_eq!(rig.get(&in_repo(), "LATER").unwrap(), "sk-later");
    rig.books.withhold(group());
    rig.books.commit(vec![put_value(&group(), "OTHER", "x")]);
    assert_eq!(
        rig.get(&in_repo(), "LATER").unwrap_err(),
        (
            3,
            format!(
                "No access here: LATER is for every host; the lookup stops at group {GROUP}, whose key this host hasn't been given"
            )
        )
    );
    assert_eq!(rig.get(&in_repo(), "FIRST").unwrap(), "sk-first");
    // Out of the group, nothing is in the way.
    assert_eq!(rig.get(&Place::default(), "LATER").unwrap(), "sk-later");
    // `list` says so too: only the repo's is usable here.
    let listing = rig.names(&in_repo());
    assert_eq!(listing.usable.scopes, [repo()]);
    let out = rig.listed(&in_repo(), None).unwrap().text;
    let there = format!("group {GROUP}");
    assert_eq!(
        cells(&out)[1..],
        [
            ["FIRST", "-", "this repo", "yes"],
            ["LATER", "-", "every host", "no key yet"],
            ["OTHER", "-", &there, "no key yet"],
        ]
    );
}

/// A row in this host's scope kept to sessions, which the list doesn't
/// name, is there for those only: any other session, and a terminal outside
/// any, look on as if it weren't, for a lookup and for a launch alike.
#[test]
fn a_row_kept_to_a_session_is_there_for_it_only() {
    let mut rig = Rig::new();
    let kept = |name: &str, value: &str| for_sessions(put_value(&host(), name, value), &[SESSION]);
    rig.books.commit(vec![
        kept("KEY", "sk-session"),
        kept("ONCE", "sk-once"),
        kept("ANTHROPIC_API_KEY", "sk-ant-session"),
        put_value(&Scope::Global, "KEY", "sk-global"),
        put_value(&Scope::Global, "ANTHROPIC_API_KEY", "sk-ant-global"),
        put_value(&Scope::host("dev-2").unwrap(), "ONCE", "sk-elsewhere"),
    ]);
    let (mine, other, outside) = (in_session(SESSION), in_session(OTHER_SESSION), in_repo());
    assert_eq!(rig.get(&mine, "KEY").unwrap(), "sk-session");
    assert_eq!(rig.get(&mine, "ONCE").unwrap(), "sk-once");
    assert_eq!(rig.launch(&mine).unwrap(), "sk-ant-session");
    for place in [&other, &outside] {
        assert_eq!(rig.get(place, "KEY").unwrap(), "sk-global");
        assert_eq!(
            rig.get(place, "ONCE").unwrap_err(),
            (3, "No access here: ONCE is for host dev-2".into())
        );
        assert_eq!(rig.launch(place).unwrap(), "sk-ant-global");
    }
}

/// `atem cred list` shows a credential kept to the session it runs in as
/// usable, though the list names it for another host only; to any other it
/// isn't, and from outside a session no such row is looked at.
#[test]
fn a_row_kept_to_a_session_is_listed_as_usable_in_it() {
    let mut rig = Rig::new();
    let there = Scope::host("dev-2").unwrap();
    rig.books.commit(vec![
        put_value(&there, "ONCE", "sk-elsewhere"),
        for_sessions(put_value(&host(), "ONCE", "sk-once"), &[SESSION]),
        put_names(vec![entry("ONCE", None, "", &[&there])], &[]),
    ]);
    for (place, usable) in [
        (in_session(SESSION), "yes"),
        (in_session(OTHER_SESSION), "no"),
        (in_repo(), "no"),
    ] {
        let out = rig.listed(&place, None).unwrap().text;
        assert_eq!(cells(&out)[1..], [["ONCE", "-", "host dev-2", usable]]);
    }
    let rows = |place: &Place, kept: bool| {
        let station = rig.station();
        let order = place.order(HOST).unwrap();
        rig.reader(&station, place).names(&order, kept).unwrap();
        let fetches = station.fetches();
        fetches.iter().filter(|f| f.starts_with("row ")).count()
    };
    assert_eq!(rows(&in_session(SESSION), true), 2);
    assert_eq!(rows(&in_repo(), true), 1);
    // The names alone need no other row.
    assert_eq!(rows(&in_session(SESSION), false), 1);
}

/// What the owner denied the session isn't given in it, whatever the scopes
/// hold and whatever word means it. `atem cred list` says so too.
#[test]
fn what_was_denied_isnt_given() {
    let mut rig = Rig::new();
    rig.books.commit(vec![
        put_value(&Scope::Global, "KEY", "sk-key"),
        put_value(&Scope::Global, "OPENAI_API_KEY", "sk-openai"),
        put_connection(&group(), "Agora:prod", &[("app_id", APP_ID)], &[]),
        put_names(
            vec![
                entry("KEY", None, "", &[&Scope::Global]),
                entry("OPENAI_API_KEY", Some("OpenAI"), "", &[&Scope::Global]),
                entry("Agora:prod", None, "", &[&group()]),
            ],
            &[],
        ),
    ]);
    let at = in_session(SESSION);
    let denied = |word: &str| {
        let detail = format!("Denied: the owner denied this session's request for {word}");
        (3, detail)
    };
    let usable = |rig: &Rig| -> Vec<String> {
        let out = rig.listed(&at, None).unwrap().text;
        let rows = cells(&out);
        rows[1..].iter().map(|row| row[3].to_string()).collect()
    };
    assert_eq!(rig.get(&at, "KEY").unwrap(), "sk-key");
    assert_eq!(usable(&rig), ["yes", "yes", "yes"]);

    rig.denied = vec!["key".into()];
    assert_eq!(rig.get(&at, "key"), Err(denied("key")));
    assert_eq!(usable(&rig), ["no", "yes", "yes"]);
    assert_eq!(rig.get(&at, "OpenAI").unwrap(), "sk-openai");

    rig.denied = vec!["OPENAI_API_KEY".into(), "Agora:prod".into()];
    assert_eq!(rig.get(&at, "openai"), Err(denied("OPENAI_API_KEY")));
    assert_eq!(rig.get(&at, "Agora"), Err(denied("Agora:prod")));
    assert_eq!(rig.of_app_id(&at, APP_ID), Err(denied("Agora:prod")));
    assert_eq!(usable(&rig), ["yes", "no", "no"]);
    assert_eq!(rig.of_app_id(&at, OTHER_APP_ID).unwrap_err().0, 3);
}

/// A request asks for the credential its word means there, as the list spells
/// it: a service's only one or its default (with neither, exit 1 with the
/// choices), and an App ID's connection when this host can read it, in the
/// session's scopes or not; else the App ID itself. Anything else is exit 2.
#[test]
fn a_request_names_what_the_word_means() {
    let mut rig = Rig::new();
    let (other, theirs) = (
        Scope::repo("github.com/agora-build/other").unwrap(),
        Scope::host("dev-2").unwrap(),
    );
    rig.books.withhold(theirs.clone());
    let agora = |scope: &Scope, name: &str, app_id: &str| {
        put_connection(scope, name, &[("app_id", app_id)], &[])
    };
    let openai = entry("OPENAI_API_KEY", Some("OpenAI"), "", &[&Scope::Global]);
    let prod = entry("Agora:prod", None, "", &[&other]);
    rig.books.commit(vec![
        put_value(&Scope::Global, "OPENAI_API_KEY", "sk-openai"),
        agora(&other, "Agora:prod", APP_ID),
        put_names(vec![openai.clone(), prod.clone()], &[]),
    ]);
    let at = in_session(SESSION);
    for (word, asked) in [
        ("openai_api_key", "OPENAI_API_KEY"),
        ("openai", "OPENAI_API_KEY"),
        ("AGORA:prod", "Agora:prod"),
        ("agora", "Agora:prod"),
        (APP_ID, "Agora:prod"),
        (OTHER_APP_ID, OTHER_APP_ID),
    ] {
        assert_eq!(rig.asked_as(&at, word).unwrap(), asked);
    }
    for word in ["STRIPE_KEY", "Stripe", "Agora:dev", "a b", "", &APP_ID[1..]] {
        let expected = (2, format!("No such credential: {word}"));
        assert_eq!(rig.asked_as(&at, word), Err(expected));
    }

    // A second one, whose scope's key this host hasn't been given: the
    // service needs a default, and its App ID can't be told.
    let put = agora(&theirs, "Agora:theirs", OTHER_APP_ID);
    let entries = vec![openai, prod, entry("Agora:theirs", None, "", &[&theirs])];
    rig.books.commit(vec![put, put_names(entries, &[])]);
    let choices = rig.asked_as(&at, "Agora").unwrap_err();
    assert_eq!(choices.0, 1);
    assert_eq!(Err(choices), rig.get(&at, "Agora"));
    rig.default(&at, "Agora:prod").unwrap();
    assert_eq!(rig.asked_as(&at, "Agora").unwrap(), "Agora:prod");
    assert_eq!(rig.asked_as(&at, OTHER_APP_ID).unwrap(), OTHER_APP_ID);

    // Given to one session on this host, it can be told there.
    let once = agora(&host(), "Agora:theirs", OTHER_APP_ID);
    rig.books.commit(vec![for_sessions(once, &[SESSION])]);
    assert_eq!(rig.asked_as(&at, OTHER_APP_ID).unwrap(), "Agora:theirs");
    let another = in_session(OTHER_SESSION);
    assert_eq!(rig.asked_as(&another, OTHER_APP_ID).unwrap(), OTHER_APP_ID);

    // Once approved, what was asked for is what is read.
    let station = rig.station();
    let reader = rig.reader(&station, &at);
    let order = at.order(HOST).unwrap();
    for (asked, found) in [
        ("OPENAI_API_KEY", "OPENAI_API_KEY"),
        (OTHER_APP_ID, "Agora:theirs"),
    ] {
        let read = cmd::asked_for(&reader, &order, asked).unwrap();
        assert_eq!(read.reference.as_str(), found);
    }

    // With no connection to Agora in the list, an App ID is nothing's.
    let mut rig = Rig::new();
    rig.books
        .commit(vec![put_value(&Scope::Global, "KEY", "sk-key")]);
    assert_eq!(rig.asked_as(&at, APP_ID).unwrap_err().0, 2);
}

/// The launch mode's key by the session's own scopes in the same order: the
/// repo's, the group's, this host's, then global's.
#[test]
fn a_launch_looks_in_the_sessions_scopes() {
    let mut rig = Rig::new();
    let scopes = [Scope::Global, host(), group(), repo()];
    for scope in scopes {
        let key = format!("sk-ant-{}", scope.kind());
        rig.books
            .commit(vec![put_value(&scope, "ANTHROPIC_API_KEY", &key)]);
        assert_eq!(rig.launch(&in_session(SESSION)).unwrap(), key);
    }
    assert_eq!(rig.launch(&Place::default()).unwrap(), "sk-ant-host");
    // Its base URL is that scope's own.
    rig.books.commit(vec![put_value(
        &repo(),
        "ANTHROPIC_AUTH_TOKEN",
        "sk-ant-token",
    )]);
    assert_eq!(
        rig.launch(&in_session(SESSION)),
        Err(("no_key", Some("both_kinds")))
    );
}

/// The list of names: no directory yet and no row are an empty list, exit 2
/// for any name; a row that isn't the list is exit 6, for a name and for the
/// list. This host keeps the last one it read, and an older one never
/// replaces it.
#[test]
fn the_list_of_names_and_the_copy_kept() {
    let mut rig = Rig::new();
    let at = Place::default();
    let kept = |rig: &Rig| names::kept(&rig.local.cred, "acct-1");
    assert_eq!(rig.names(&at).list.entries().len(), 0);
    assert_eq!(rig.get(&at, "KEY").unwrap_err().0, 2);
    assert_eq!(kept(&rig), None, "no directory, nothing to keep");
    // Only a row the list doesn't name yet.
    let one = for_sessions(put_value(&host(), "KEY", "sk-0"), &[SESSION]);
    rig.books.commit(vec![one]);
    assert_eq!(rig.get(&at, "KEY").unwrap_err().0, 2);
    assert_eq!(kept(&rig).unwrap().entries().len(), 0);

    rig.books
        .commit(vec![put_value(&Scope::Global, "KEY", "sk-1")]);
    let first = rig.names(&at).list;
    assert_eq!(first.entries().len(), 1);
    assert_eq!(kept(&rig), Some(first.clone()));
    assert_eq!(rig.get(&at, "KEY").unwrap(), "sk-1");
    // The copy is private and names its account and its directory's counter.
    use std::os::unix::fs::PermissionsExt;
    let path = &rig.local.cred.cred_names;
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(file["account"], "acct-1");
    assert_eq!(file["counter"], rig.books.counter());
    assert_eq!(file["list"]["kind"], "names");
    assert_eq!(names::kept(&rig.local.cred, "acct-2"), None);

    // An older read, and one of the same directory: the copy stays.
    let empty = atem_client::credentials::NamesList::empty();
    for counter in [1, rig.books.counter()] {
        names::keep(&rig.local.cred, "acct-1", counter, &empty).unwrap();
        assert_eq!(kept(&rig), Some(first.clone()), "{counter}");
    }
    // A newer one replaces it; so does any when the copy doesn't read.
    names::keep(&rig.local.cred, "acct-1", rig.books.counter() + 1, &empty).unwrap();
    assert_eq!(kept(&rig), Some(empty));
    private(
        path,
        "{\"account\":\"acct-1\",\"counter\":99,\"list\":{\"v\":9}}",
    );
    assert_eq!(kept(&rig), None);
    names::keep(&rig.local.cred, "acct-1", 1, &first).unwrap();
    assert_eq!(kept(&rig), Some(first));

    // A row under the list's name that isn't one.
    let host = Host::new();
    let account = Account::new();
    let doc = scenario::global_doc(&account, &[("atem.names", "no list"), ("KEY", "sk-1")]);
    let local = host.local();
    let station = FileStation::new(doc);
    let order = [Scope::Global];
    let reader = local.reader(&station, &host.agent, &at);
    let refused = [
        reader.names(&order, false).unwrap_err(),
        reader.find(&order, "KEY", &[], &Take::Content).unwrap_err(),
    ];
    for failure in refused {
        assert_eq!((failure.exit, &failure.scope), (6, &Some(Scope::Global)));
    }
    assert_eq!(names::kept(&local.cred, "acct-1"), None);
    // The core's strict reading of the list itself.
    for json in [
        r#"{"v":1,"kind":"names","entries":[],"defaults":[],"more":1}"#,
        r#"{"v":1,"kind":"value","value":"x"}"#,
    ] {
        assert_eq!(names::list_of(json).unwrap_err().exit(), 6, "{json}");
    }
}

/// The agent tools are read as any row is, and this host keeps the last copy
/// it verified: an older one never replaces it, nor does a row that is
/// refused. No row holds as much as an empty one, at version 0.
#[test]
fn the_agent_tools_and_the_copy_kept() {
    let mut rig = Rig::new();
    let at = Place::default();
    let cred = rig.local.cred.clone();
    let kept = || {
        let kept = tools::kept(&cred, "acct-1");
        let shown = kept.shown().into_iter();
        (
            kept.version,
            shown.map(|entry| entry.id).collect::<Vec<_>>(),
        )
    };
    let row = |id: &str| {
        let json = r#"{"v":1,"kind":"tools","tools":[{"id":"ID","name":"n","command":"sh","on":true,"scopes":[{"scope":"global"}],"text":"x"}],"rules":[]}"#;
        tools::row_of(&json.replace("ID", id)).unwrap()
    };
    let read = |rig: &Rig| rig.reader(&rig.station(), &at).tools();
    let built_in = ["review", "files", "memory"];
    read(&rig).unwrap();
    assert!(!cred.cred_tools.exists(), "no directory, nothing to keep");
    assert_eq!(kept(), (0, built_in.map(String::from).to_vec()));

    rig.books
        .commit(vec![put_value(&Scope::Global, "KEY", "sk-1")]);
    read(&rig).unwrap();
    assert!(cred.cred_tools.exists(), "no row is kept too");
    assert_eq!(kept(), (0, built_in.map(String::from).to_vec()));

    rig.books.commit(vec![Change::Tools(row("my-one"))]);
    read(&rig).unwrap();
    let one = [&built_in[..], &["my-one"]].concat();
    let one: Vec<String> = one.into_iter().map(String::from).collect();
    assert_eq!(kept(), (1, one.clone()));
    assert_eq!(tools::kept(&cred, "acct-2").version, 0);
    use std::os::unix::fs::MetadataExt;
    let file = || {
        let file = std::fs::metadata(&cred.cred_tools).unwrap();
        (file.ino(), file.mode() & 0o777)
    };
    let before = file();
    assert_eq!(before.1, 0o600);
    read(&rig).unwrap();
    assert_eq!(file(), before, "the same isn't written again");

    // An older read.
    tools::keep(&cred, "acct-1", 1, Some((9, row("my-old")))).unwrap();
    assert_eq!(kept(), (1, one));
    // Its text is read by nobody as a value.
    assert_eq!(rig.get(&at, "atem.tools").unwrap_err().0, 2);

    // A copy that was edited is replaced, whatever it says of its age; so is
    // one that doesn't read.
    let edited = std::fs::read(&cred.cred_tools).unwrap();
    let mut edited: serde_json::Value = serde_json::from_slice(&edited).unwrap();
    (edited["counter"], edited["version"]) = ((1u64 << 60).into(), 99.into());
    private(&cred.cred_tools, &edited.to_string());
    assert_eq!(kept().0, 99);
    read(&rig).unwrap();
    assert_eq!(kept().0, 1);
    private(&cred.cred_tools, "{}");
    assert_eq!(kept().0, 0);
    rig.books.commit(vec![Change::Tools(row("my-two"))]);
    read(&rig).unwrap();
    let two = kept();
    assert_eq!((two.0, two.1.last().unwrap().as_str()), (2, "my-two"));

    // A row under its name that isn't one, of a newer directory.
    let refused = scenario::global_doc(&Account::new(), &[("atem.tools", "no tools")]);
    let failure = (rig.reader(&FileStation::new(refused), &at).tools()).unwrap_err();
    assert_eq!((failure.exit, failure.scope), (6, Some(Scope::Global)));
    assert_eq!(kept(), two);
    names::forget(&cred).unwrap();
    assert!(!cred.cred_tools.exists());
}

/// A service alone means its default, the closest one: the session's, the
/// group's on this host, the list's for the group, this host's, the
/// list's for everywhere; then the service's one credential; else it is
/// refused with the choices. A default the list no longer has is exit 2,
/// never another credential.
#[test]
fn a_service_alone_means_its_closest_default() {
    let mut rig = Rig::new();
    let (global, at) = (Scope::Global, in_session(SESSION));
    let named = ["S", "PH", "P", "H", "E"];
    let delete = |name: &str| Change::Delete {
        scope: Scope::Global,
        reference: reference(name),
    };
    let put = |defaults: &[(&str, &str, Option<&str>)]| {
        let entries = named.map(|name| entry(name, Some("OpenAI"), "", &[&global]));
        put_names(entries.into(), defaults)
    };
    let mut changes: Vec<Change> = named.map(|n| put_value(&global, n, n)).into();
    changes.push(put(&[("OpenAI", "P", Some(GROUP)), ("OpenAI", "E", None)]));
    rig.books.commit(changes);
    let cred = rig.local.cred.clone();
    let set = |target: Target, name: Option<&str>| {
        let (service, reference) = (("openai", &target), name.map(reference));
        names::set_default(&cred, "acct-1", service, reference.as_ref(), |_| true).unwrap();
    };
    let session = || Target::Session(SESSION.into());
    let here = || Target::Group(GROUP.into());
    set(session(), Some("S"));
    set(here(), Some("PH"));
    set(Target::Host, Some("H"));
    let means = |place: &Place| {
        let list = names::kept(&cred, "acct-1").unwrap();
        let held = names::defaults(&cred, "acct-1").unwrap();
        names::service_alone(&list, &held, "OPENAI", place).unwrap()
    };
    assert_eq!(rig.get(&at, "openai").unwrap(), "S");
    assert_eq!(means(&at), (reference("S"), Level::Session));
    // Another session, and the folder outside any: the group's.
    for place in [in_session(OTHER_SESSION), in_repo()] {
        assert_eq!(rig.get(&place, "OpenAI").unwrap(), "PH");
        assert_eq!(means(&place).1, Level::GroupHere);
    }
    // Out of the group: this host's.
    assert_eq!(rig.get(&Place::default(), "OpenAI").unwrap(), "H");
    assert_eq!(means(&Place::default()).1, Level::Host);
    set(session(), None);
    set(here(), None);
    assert_eq!(rig.get(&at, "OpenAI").unwrap(), "P");
    assert_eq!(means(&at).1, Level::Group);
    set(Target::Host, None);
    assert_eq!(rig.get(&Place::default(), "OpenAI").unwrap(), "E");
    assert_eq!(means(&Place::default()).1, Level::Everywhere);

    // No default at all: refused with the choices, though each is here.
    rig.books.commit(vec![put(&[])]);
    assert_eq!(
        rig.get(&at, "OpenAI"),
        Err((
            1,
            "OpenAI has no default here; name one of S, PH, P, H, E, or set one with `atem cred default`"
                .into()
        ))
    );
    // Exactly one: that one, with no default. A name of the list isn't a
    // service, even one a service has.
    let two = vec![
        entry("E", Some("OpenAI"), "", &[&global]),
        entry("S", Some("E"), "", &[&global]),
    ];
    rig.books.commit(vec![
        delete("PH"),
        delete("P"),
        delete("H"),
        put_names(two, &[]),
    ]);
    assert_eq!(rig.get(&at, "OpenAI").unwrap(), "E");
    assert_eq!(means(&at).1, Level::Only);
    assert_eq!(rig.get(&at, "E").unwrap(), "E");
    // A default whose credential is gone from the list.
    set(Target::Host, Some("PH"));
    assert_eq!(
        rig.get(&at, "OpenAI"),
        Err((2, "No such credential: PH".into()))
    );
}

/// A connection gives its public fields, never that it has a secret one; it
/// is looked up as a named value is.
#[test]
fn a_connection_gives_its_public_fields_only() {
    let mut rig = Rig::new();
    let certificate = "fedcba9876543210fedcba9876543210";
    rig.books.commit(vec![
        put_connection(
            &group(),
            "Agora:dev",
            &[("app_id", APP_ID)],
            &[("certificate", certificate)],
        ),
        put_names(vec![entry("Agora:dev", None, "", &[&group()])], &[]),
    ]);
    for word in ["Agora:dev", "agora:DEV", "agora"] {
        let found = rig.find(&in_repo(), word).unwrap();
        let OpenedContent::Connection(public) = &found.content else {
            panic!("{found:?}")
        };
        let public: Vec<_> = public
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(public, [("app_id", APP_ID)]);
        assert_eq!(found.reference.as_str().to_lowercase(), "agora:dev");
    }
}

/// The MCP servers a session gets: those of the list that are for a scope of
/// its place, each once and with its members, from the closest scope that has
/// it. One that can't be had doesn't stop the others; one of another place
/// isn't spoken of. Nothing else gives a server's secret.
#[test]
fn the_mcp_servers_of_a_place() {
    let mut rig = Rig::new();
    let global = Scope::Global;
    let other = Scope::host("dev-2").unwrap();
    let url = [("url", "https://mcp.example.com/mcp")];
    let headers = r#"{"X-Key":"sk-\"1\"","X-Team":"a"}"#;
    let program = [
        ("command", "fetcher"),
        ("args", r#"["--name","a b"]"#),
        ("off", "1"),
    ];
    let secret = [("headers", headers), ("query", "key=sk-2")];
    rig.books.commit(vec![
        put_connection(&group(), "MCP:GitHub Copilot", &url, &secret),
        put_connection(&global, "MCP:GitHub Copilot", &url, &secret),
        put_connection(
            &global,
            "MCP:fetch",
            &program,
            &[("env", r#"{"TOKEN":"line 1\nline 2"}"#)],
        ),
        put_connection(&group(), "MCP:gone", &url, &[]),
        put_connection(&other, "MCP:elsewhere", &url, &[]),
        put_connection(&global, "Agora:dev", &[("app_id", APP_ID)], &[]),
        put_names(
            vec![
                entry("MCP:GitHub Copilot", None, "", &[&group()]),
                entry("MCP:GitHub Copilot", None, "", &[&global]),
                entry("MCP:gone", None, "Lost", &[&group()]),
                entry("MCP:fetch", None, "", &[&global]),
                entry("MCP:elsewhere", None, "", &[&other]),
                entry("Agora:dev", None, "", &[&global]),
            ],
            &[],
        ),
    ]);
    rig.books.lose(&group(), "MCP:gone");
    let servers = |place: &Place| {
        let order = place.order(HOST).unwrap();
        let (servers, later) = (Mutex::default(), Failure::unavailable("later"));
        let station = rig.station();
        let read = rig
            .reader(&station, place)
            .servers(&order, &servers, &later);
        read.unwrap();
        servers.into_inner().unwrap()
    };
    let found = servers(&in_repo());
    let names: Vec<&str> = found.iter().map(|s| s.reference.as_str()).collect();
    assert_eq!(names, ["MCP:GitHub Copilot", "MCP:gone", "MCP:fetch"]);
    let copilot = found[0].members.as_ref().unwrap();
    assert_eq!(copilot.url(), Some(url[0].1));
    assert_eq!(copilot.query().unwrap().as_str(), "key=sk-2");
    let sent = copilot.headers();
    assert_eq!(sent["X-Key"].as_str(), "sk-\"1\"");
    assert_eq!(sent["X-Team"].as_str(), "a");
    let gone = found[1].members.as_ref().unwrap_err();
    assert_eq!(
        (gone.exit, cmd::message(gone)),
        (
            1,
            format!("group {GROUP}: the row of a listed name didn't come")
        )
    );
    let fetch = found[2].members.as_ref().unwrap();
    assert!(fetch.off() && fetch.url().is_none());
    assert_eq!(fetch.command(), Some("fetcher"));
    assert_eq!(fetch.args(), ["--name", "a b"]);
    assert_eq!(fetch.env()["TOKEN"].as_str(), "line 1\nline 2");
    for server in &found {
        let shown = format!("{server:?}");
        assert!(!shown.contains("sk-") && !shown.contains("line 1"));
    }

    // Outside the group, those for every host.
    let found = servers(&Place::default());
    let names: Vec<&str> = found.iter().map(|s| s.reference.as_str()).collect();
    assert_eq!(names, ["MCP:GitHub Copilot", "MCP:fetch"]);
    assert_eq!(found[0].members.as_ref().unwrap(), copilot);

    // Its secret comes by that lookup alone, and no other row by it.
    let found = rig.find(&in_repo(), "MCP:fetch").unwrap();
    assert!(matches!(found.content, OpenedContent::Connection(_)));
    let (exit, text) = rig.take(&in_repo(), "MCP:fetch", &Take::Key).unwrap_err();
    assert!(exit == 1 && text.ends_with("has no api_key"), "{text}");
    let (exit, text) = rig
        .take(&in_repo(), "Agora:dev", &Take::Server)
        .unwrap_err();
    assert!(exit == 1 && text.ends_with("has no MCP server"), "{text}");

    // It is listed and asked for as any connection.
    let listed = rig.listed(&in_repo(), Some("MCP:gone")).unwrap();
    assert!(listed.text.contains("Lost"), "{}", listed.text);
    let asked = rig.asked_as(&in_repo(), "mcp:FETCH");
    assert_eq!(asked.unwrap(), "MCP:fetch");

    // When nothing could be read, the list as last read says which are left
    // out: those of the place, or, when it can't be told, all that may be.
    let list = rig.names(&in_repo()).list;
    let failure = Failure::unavailable("the Station took too long");
    let left_out = |place: Option<&Place>| {
        let servers = cmd::servers_not_read(&list, HOST, place, &failure);
        let named = |s: Server| {
            let why = s.members.unwrap_err();
            assert_eq!(why.detail, failure.detail);
            s.reference.as_str().to_owned()
        };
        servers.into_iter().map(named).collect::<Vec<_>>()
    };
    let here = ["MCP:GitHub Copilot", "MCP:gone", "MCP:fetch"];
    assert_eq!(left_out(Some(&in_repo())), here);
    assert_eq!(left_out(None), here);
    let outside = left_out(Some(&Place::default()));
    assert_eq!(outside, ["MCP:GitHub Copilot", "MCP:fetch"]);
}

/// What a launch's environment gets of the credentials it names, in the
/// scopes of its place: a named value, an Agora connection's App ID. One
/// that gives none fails them all, naming its variable.
#[test]
fn a_launchs_environment_gets_values() {
    let mut rig = Rig::new();
    rig.books.commit(vec![
        put_value(&repo(), "KEY", "sk-repo"),
        put_value(&Scope::Global, "KEY", "sk-global"),
        put_connection(
            &group(),
            "Agora:dev",
            &[("app_id", APP_ID)],
            &[("certificate", APP_ID)],
        ),
        put_connection(
            &Scope::Global,
            "Slack:bot",
            &[("base_url", "https://slack.com")],
            &[("api_key", "xoxb-1")],
        ),
        put_names(
            vec![
                entry("KEY", None, "", &[&repo()]),
                entry("KEY", None, "", &[&Scope::Global]),
                entry("Agora:dev", None, "", &[&group()]),
                entry("Slack:bot", None, "", &[&Scope::Global]),
            ],
            &[],
        ),
    ]);
    let values = |place: &Place, named: &[(&str, &str)]| {
        let of = |(var, word): &(&str, &str)| (var.to_string(), word.to_string());
        let named = named.iter().map(of).collect();
        let order = place.order(HOST).unwrap();
        cmd::values(
            &rig.reader(&rig.station(), place),
            &order,
            &rig.defaults(),
            &named,
        )
        .map(|values| {
            let of =
                |(var, value): (String, zeroize::Zeroizing<String>)| format!("{var}={}", *value);
            values.into_iter().map(of).collect::<Vec<_>>().join(" ")
        })
        .map_err(|failure| crate::runtime::cred_launch::CredRefused::named(failure).detail())
    };
    let app = format!("A={APP_ID} K=sk-repo");
    assert_eq!(values(&in_repo(), &[("K", "key"), ("A", "Agora")]), Ok(app));
    let anywhere = Place::default();
    assert_eq!(values(&anywhere, &[("K", "KEY")]), Ok("K=sk-global".into()));
    for (word, code, why) in [
        ("NOT_THERE", "no_key", "No such credential: NOT_THERE"),
        ("Slack:bot", "no_key", "a connection has no value to give"),
        (
            "Agora:dev",
            "cred_no_grant",
            "No access here: Agora:dev is for ",
        ),
    ] {
        let refused = values(&anywhere, &[("K", "KEY"), ("V", word)]).unwrap_err();
        let words = format!(
            "the account's credential wasn't resolved ({code}): V=credential:{word}: {why}"
        );
        assert!(refused.starts_with(&words), "{refused}");
    }
}

/// What Atem's own code takes of a credential: a token its Agora connection
/// signed, with the App ID and never the certificate; and what a start
/// request carries in place of a reference. A row kept to another session
/// gives neither.
#[test]
fn a_token_and_a_start_requests_values() {
    let mut rig = Rig::new();
    let global = Scope::Global;
    let certificate = "fedcba9876543210fedcba9876543210";
    let app_id = [("app_id", APP_ID)];
    let secret = [("certificate", certificate)];
    let openai = put_connection(&global, "OpenAI:work", &[], &[("api_key", "sk-1")]);
    rig.books.commit(vec![
        put_connection(&group(), "Agora:dev", &app_id, &secret),
        put_connection(&global, "Agora:bare", &[("app_id", OTHER_APP_ID)], &[]),
        for_sessions(
            put_connection(&host(), "Agora:mine", &app_id, &secret),
            &[SESSION],
        ),
        openai,
        put_connection(&global, "Slack:bot", &[], &[("token", "xoxb-1")]),
        put_value(&global, "KEY", "line 1\nline 2"),
        put_names(
            vec![
                entry("Agora:dev", None, "", &[&group()]),
                entry("Agora:bare", None, "", &[&global]),
                entry("Agora:mine", None, "", &[]),
                entry("OpenAI:work", None, "", &[&global]),
                entry("Slack:bot", None, "", &[&global]),
                entry("KEY", None, "", &[&global]),
            ],
            &[],
        ),
    ]);
    let token = Take::Token(TokenSpec::Rtm {
        user: "alice".into(),
        expire_secs: 600,
        issued_at: 0,
    });
    let signed = |place: &Place, word: &str| {
        rig.take(place, word, &token).map(|found| {
            assert!(!format!("{found:?}").contains(certificate));
            let OpenedContent::Token { token, app_id } = found.content else {
                panic!("not a token")
            };
            assert!(atem_core::token::verify_token_signature(&token, certificate).unwrap());
            app_id
        })
    };
    assert_eq!(signed(&in_repo(), "Agora:dev").unwrap(), APP_ID);
    assert_eq!(signed(&in_session(SESSION), "Agora:mine").unwrap(), APP_ID);
    let kept = signed(&in_session(OTHER_SESSION), "Agora:mine").unwrap_err();
    assert_eq!(kept.0, 3, "{kept:?}");
    for word in ["Agora:bare", "OpenAI:work", "KEY"] {
        let (exit, text) = signed(&in_repo(), word).unwrap_err();
        assert_eq!(exit, 1);
        assert!(
            text.ends_with(&format!("{word} has no certificate")),
            "{text}"
        );
    }

    let key = |word: &str| {
        let found = rig.take(&in_repo(), word, &Take::Key)?;
        Ok::<_, (u8, String)>(value(&found).to_string())
    };
    assert_eq!(key("KEY").unwrap(), "line 1\nline 2");
    assert_eq!(key("OpenAI").unwrap(), "sk-1");
    assert_eq!(key("Agora:dev").unwrap(), APP_ID);
    let (exit, text) = key("Slack:bot").unwrap_err();
    assert!(
        exit == 1 && text.ends_with("Slack:bot has no api_key"),
        "{text}"
    );

    // By the App ID: among those of the place, a session's own included.
    assert_eq!(rig.of_app_id(&in_repo(), APP_ID).unwrap(), "Agora:dev");
    let nowhere = Place::default();
    assert_eq!(rig.of_app_id(&nowhere, OTHER_APP_ID).unwrap(), "Agora:bare");
    assert_eq!(
        rig.of_app_id(&nowhere, APP_ID).unwrap_err(),
        (
            3,
            format!("No access here: no Agora connection has the App ID {APP_ID}")
        )
    );
    let session = Place {
        session: Some(SESSION.into()),
        ..nowhere
    };
    assert_eq!(rig.of_app_id(&session, APP_ID).unwrap(), "Agora:mine");
}

/// `atem cred default`: set for the session, the group or this host, by
/// where it runs; shown with the choices; cleared; a session's entry dropped
/// once a write finds the session gone; all of it gone with the pairing.
#[test]
fn defaults_set_shown_and_cleared() {
    let mut rig = Rig::new();
    let global = Scope::Global;
    let names = ["Agora:dev", "Agora:prod"];
    let mut changes: Vec<Change> = names
        .map(|name| put_connection(&global, name, &[("app_id", APP_ID)], &[]))
        .into();
    changes.push(put_value(&global, "PLAIN", "x"));
    changes.push(put_value(&global, "OPENAI_API_KEY", "sk-1"));
    changes.push(put_names(
        vec![
            entry("Agora:dev", None, "For tests", &[&global]),
            entry("Agora:prod", None, "", &[&global]),
            entry("PLAIN", None, "", &[&global]),
            entry("OPENAI_API_KEY", Some("OpenAI"), "", &[&global]),
        ],
        &[("Agora", "Agora:prod", None)],
    ));
    rig.books.commit(changes);
    let (session, folder, nowhere) = (in_session(SESSION), in_repo(), Place::default());
    let state = crate::runtime::state_dir(rig.local.cred.profile_dir());
    let record = |id: &str| crate::runtime::worker::record_path(&state, id);
    private(&record(SESSION), "{}");
    let shown = |place: &Place| {
        let out = rig.default(place, "agora").unwrap();
        out.lines().last().unwrap().to_string()
    };

    let out = rig.default(&nowhere, "Agora").unwrap();
    assert_eq!(
        out,
        "NAME        SERVICE  WHERE       HERE  DESCRIPTION\n\
         Agora:dev   Agora    every host  yes   For tests\n\
         Agora:prod  Agora    every host  yes\n\
         Default: Agora:prod (set for every host in Astation)\n"
    );
    for (place, whose, says) in [
        (&nowhere, "this host", "set for this host"),
        (
            &folder,
            "group 3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3 on this host",
            "set for this group on this host",
        ),
        (&session, "this session", "set for this session"),
    ] {
        assert_eq!(
            rig.default(place, "agora:DEV").unwrap(),
            format!("Agora now means Agora:dev for {whose}\n")
        );
        assert_eq!(shown(place), format!("Default: Agora:dev ({says})"));
    }
    assert_eq!(rig.defaults().len(), 3);
    // `list` shows each but another session's, then the list's.
    let out = rig.listed(&folder, Some("Agora")).unwrap().text;
    let lines: Vec<&str> = out.lines().skip(3).collect();
    assert_eq!(
        lines,
        [
            "Default for Agora: Agora:dev (this host)",
            "Default for Agora: Agora:dev (group 3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3 on this host)",
            "Default for Agora: Agora:prod (every host, set in Astation)",
        ]
    );
    let out = rig.listed(&session, None).unwrap().text;
    assert!(out.contains("Default for Agora: Agora:dev (this session)\n"));

    // Replaced, not added to; cleared by the service or by a credential of it.
    rig.default(&nowhere, "Agora:prod").unwrap();
    assert_eq!(rig.defaults().len(), 3);
    assert_eq!(
        cmd::cleared(&rig.local, &nowhere, "agora").unwrap(),
        "Agora no longer means Agora:prod for this host\n"
    );
    assert_eq!(
        cmd::cleared(&rig.local, &nowhere, "Agora:dev").unwrap(),
        "No default for Agora was set for this host\n"
    );
    // A named value can be its service's default, and clears by its name.
    rig.default(&nowhere, "openai_api_key").unwrap();
    assert_eq!(
        cmd::cleared(&rig.local, &nowhere, "OPENAI_API_KEY").unwrap(),
        "OpenAI no longer means OPENAI_API_KEY for this host\n"
    );
    for (word, exit, text) in [
        ("PLAIN", 1, "PLAIN has no service, so it can't be a default"),
        ("Agora:none", 2, "No such credential: Agora:none"),
        ("Stripe", 2, "No such credential: Stripe"),
    ] {
        let failure = rig.default(&nowhere, word).unwrap_err();
        assert_eq!(
            (failure.exit, cmd::message(&failure).as_str()),
            (exit, text)
        );
    }

    // The next write once the session's worker is gone drops its entry.
    assert_eq!(rig.defaults().len(), 2);
    std::fs::remove_file(record(SESSION)).unwrap();
    cmd::cleared(&rig.local, &nowhere, "Agora").unwrap();
    let left = rig.defaults();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].target(), Target::Group(GROUP.into()));
    // Unreadable is said, never taken for none.
    let path = &rig.local.cred.cred_defaults;
    let text = std::fs::read_to_string(path).unwrap();
    private(path, "{");
    let failure = cmd::cleared(&rig.local, &nowhere, "Agora").unwrap_err();
    assert_eq!(failure.exit, 1);
    assert!(failure.detail.contains("cred_defaults.json"), "{failure:?}");
    private(path, &text);

    // Another account's count for nothing; unpairing removes both files.
    assert!(
        names::defaults(&rig.local.cred, "acct-2")
            .unwrap()
            .is_empty()
    );
    names::forget(&rig.local.cred).unwrap();
    names::forget(&rig.local.cred).unwrap();
    assert!(rig.defaults().is_empty());
    assert!(!rig.local.cred.cred_names.exists() && !path.exists());
}

/// Credentials of every host, of a repo, of a group and another host, and
/// of none.
fn listing_rig() -> Rig {
    let mut rig = Rig::new();
    let there = Scope::host("dev-2").unwrap();
    rig.books.commit(vec![
        put_value(&repo(), "OPENAI_API_KEY", "sk-1"),
        put_value(&Scope::Global, "OPENAI_API_KEY", "sk-2"),
        put_connection(&there, "Agora:prod", &[("app_id", APP_ID)], &[]),
        put_connection(&group(), "Agora:prod", &[("app_id", APP_ID)], &[]),
        put_names(
            vec![
                entry("OPENAI_API_KEY", Some("OpenAI"), "The repo's", &[&repo()]),
                entry("OPENAI_API_KEY", Some("OpenAI"), "", &[&Scope::Global]),
                entry("Agora:prod", None, "Live", &[&there, &group()]),
                entry("Slack:bot", None, "", &[]),
            ],
            &[("Agora", "Agora:prod", None)],
        ),
    ]);
    rig
}

/// What `atem cred list` prints of them outside any repo, for the `atem`
/// screen's tests (`tui::credentials`).
pub(crate) fn a_listing() -> Listed {
    listing_rig().listed(&Place::default(), None).unwrap()
}

/// `atem cred list`: the reference, service, scopes, whether it can be used
/// from here and the description; all of them, or a name's or a service's;
/// from the copy kept, which scopes are granted isn't known.
#[test]
fn a_listing_says_where_each_can_be_used() {
    let rig = listing_rig();
    let listed = a_listing();
    let agora = format!("host dev-2, group {GROUP}");
    assert_eq!(
        cells(&listed.text),
        [
            &["NAME", "SERVICE", "WHERE", "HERE", "DESCRIPTION"][..],
            &[
                "OPENAI_API_KEY",
                "OpenAI",
                "repo github.com/agora-build/dialf",
                "no",
                "The repo's"
            ],
            &["OPENAI_API_KEY", "OpenAI", "every host", "yes"],
            &["Agora:prod", "Agora", &agora, "no", "Live"],
            &["Slack:bot", "Slack", "no host yet", "no"],
            &["Default for Agora: Agora:prod (every host, set in Astation)"],
        ]
    );
    let usable = [
        ("OPENAI_API_KEY", false),
        ("OPENAI_API_KEY", true),
        ("Agora:prod", false),
        ("Slack:bot", false),
    ];
    assert_eq!(
        listed.credentials,
        usable.map(|(name, here)| (name.to_string(), here))
    );
    let narrowed = |word: &str| -> Vec<String> {
        let listed = rig.listed(&in_repo(), Some(word)).unwrap();
        let rows = listed.text.lines().skip(1).zip(listed.credentials);
        rows.map(|(line, (name, _))| {
            assert_eq!(line.split_whitespace().next(), Some(name.as_str()));
            name
        })
        .collect()
    };
    assert_eq!(narrowed("openai"), ["OPENAI_API_KEY", "OPENAI_API_KEY"]);
    assert_eq!(
        narrowed("openai_api_key"),
        ["OPENAI_API_KEY", "OPENAI_API_KEY"]
    );
    assert_eq!(narrowed("agora:PROD"), ["Agora:prod"]);
    let failure = rig.listed(&in_repo(), Some("Stripe")).unwrap_err();
    assert_eq!(cmd::message(&failure), "No such credential: Stripe");

    // Not granted: said when it is known, `yes` from the kept copy.
    let (place, listing) = (in_repo(), rig.names(&in_repo()));
    let order = place.order(HOST).unwrap();
    let here = Here {
        words: rig.local.words(&place),
        order: &order,
        usable: None,
        denied: &[],
    };
    let out = cmd::listed(&listing.list, &[], Some("Agora"), &here)
        .unwrap()
        .text;
    assert!(out.contains("  yes   Live"), "{out}");
}

/// A host `dev-1` of a device list with groups, and the folder `dir` a
/// command runs in.
struct Folders {
    _root: tempfile::TempDir,
    local: Local,
    log: TestLog,
}

impl Folders {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut log = TestLog::genesis("acct", &secret("place astation"));
        log.add_host(HOST, 1, &secret("place host"));
        log.add_host("dev-2", 1, &secret("place other"));
        let paths = crate::paths::ProfilePaths::in_dir(&root.path().join("atem"));
        Self {
            local: Local {
                list: log.log.clone(),
                device: scenario::device(),
                cred: paths.cred,
            },
            log,
            _root: root,
        }
    }

    /// A group at `address` on `host` that holds `repos`, its document
    /// kept here when `held`.
    fn group(&mut self, address: &str, host: &str, repos: &[&str], held: bool) {
        use atem_client::group_repos::ReposDocument;
        let document = ReposDocument::build(&group_id(address), repos).unwrap();
        let hash = document.repos_hash();
        self.log
            .set_group_repos(address, &[host], false, Some(hash));
        self.local.list = self.log.log.clone();
        if held {
            let dir = self.state().join(crate::runtime::group_documents::DIR);
            let text = std::str::from_utf8(document.bytes()).unwrap();
            private(&dir.join(hash.to_hex()), text);
        }
    }

    fn state(&self) -> std::path::PathBuf {
        crate::runtime::state_dir(self.local.cred.profile_dir())
    }

    /// The place and the scopes, as `<kind>` words, of a command told `told`
    /// in `cwd`; or its exit and message.
    fn told(&self, told: &Told, cwd: Option<&Path>) -> Result<(Place, Vec<Scope>), (u8, String)> {
        place::of_command(Caller::default(), told, &self.local, &self.state(), cwd)
            .map(|lookup| (lookup.place, lookup.order))
            .map_err(|failure| (failure.exit, cmd::message(&failure)))
    }
}

fn git_repo(dir: &Path, remote: &str) {
    std::fs::create_dir_all(dir).unwrap();
    for args in [&["init", "-q"][..], &["remote", "add", "origin", remote]] {
        let mut git = std::process::Command::new("git");
        assert!(
            git.arg("-C")
                .arg(dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}

/// A command outside a session looks from the current folder's repo and its
/// group; `--repo` and `--group` put another in their place, `--global`
/// looks in `global` only. A repo no live group of this host holds gives
/// no repo scope.
#[test]
fn a_commands_scopes() {
    const ATEM: &str = "github.com/agora-build/atem";
    const STATION: &str = "github.com/agora-build/station";
    let mut at = Folders::new();
    let folder = tempfile::tempdir().unwrap();
    git_repo(folder.path(), "git@github.com:Agora-Build/Atem.git");
    let cwd = Some(folder.path());
    at.group("atem", HOST, &[ATEM], true);
    at.group("station", HOST, &[STATION], true);
    at.group("there", "dev-2", &[STATION], true);
    let group = |address: &str| Scope::group(&group_id(address)).unwrap();
    let repo = |key: &str| Scope::repo(key).unwrap();
    let last = [host(), Scope::Global];
    let order = |told: Told, cwd| at.told(&told, cwd).unwrap().1;
    let to_repo = |repo: &str| Told {
        repo: Some(repo.into()),
        ..Told::default()
    };
    let to_group = |group: &str| Told {
        group: Some(group.into()),
        ..Told::default()
    };

    let atem = [&[repo(ATEM), group("atem")][..], &last].concat();
    assert_eq!(order(Told::default(), cwd), atem);
    assert_eq!(order(Told::default(), None), last);
    let station = [&[repo(STATION), group("station")][..], &last].concat();
    for remote in [
        STATION,
        "https://github.com/Agora-Build/Station.git",
        "git@github.com:agora-build/station.git",
    ] {
        assert_eq!(order(to_repo(remote), cwd), station, "{remote}");
        assert_eq!(order(to_repo(remote), None), station, "{remote}");
    }
    assert_eq!(order(to_repo("github.com/agora-build/unknown"), cwd), last);
    // The folder's repo stays when only the group is named.
    let named = [&[repo(ATEM), group("station")][..], &last].concat();
    assert_eq!(order(to_group("STATION"), cwd), named);
    let both = Told {
        repo: Some(STATION.into()),
        group: Some("atem".into()),
        global: false,
    };
    let named = [&[repo(STATION), group("atem")][..], &last].concat();
    assert_eq!(order(both, cwd), named);
    let global = Told {
        global: true,
        ..Told::default()
    };
    assert_eq!(
        at.told(&global, cwd).unwrap(),
        (Place::default(), vec![Scope::Global])
    );
    // A group this host isn't in, and one there isn't.
    for address in ["there", "none"] {
        assert_eq!(
            at.told(&to_group(address), cwd),
            Err((
                3,
                format!("No access here: this host is in no group {address}")
            ))
        );
    }
    let (exit, words) = at.told(&to_repo("not a repo"), cwd).unwrap_err();
    assert_eq!(
        (exit, words.contains("isn't a remote")),
        (1, true),
        "{words}"
    );
}

/// Which group the folder is in can't be told while no group holds its
/// repo and the repos of a live group of this host aren't read: refused
/// (exit 1), never a guess. Once one holds it, the group is that one. A
/// folder with no remote, and `--global`, need neither.
#[test]
fn a_place_that_cant_be_told_is_refused() {
    const ATEM: &str = "github.com/agora-build/atem";
    let mut at = Folders::new();
    let folder = tempfile::tempdir().unwrap();
    git_repo(folder.path(), "https://github.com/agora-build/atem");
    let cwd = Some(folder.path());
    at.group("unread", HOST, &[ATEM], false);
    at.group("other", HOST, &["github.com/agora-build/other"], true);
    let named = |address: &str| Told {
        group: Some(address.into()),
        ..Told::default()
    };
    let untold = "the repos of group unread aren't read on this host yet, so the group here can't be told; `atem status` says why";
    // Whichever group is named, the repo's scope can't be told.
    for told in [Told::default(), named("other"), named("unread")] {
        assert_eq!(at.told(&told, cwd), Err((1, untold.into())), "{told:?}");
    }
    assert!(at.told(&Told::default(), None).is_ok());
    let bare = tempfile::tempdir().unwrap();
    git_repo(bare.path(), "/srv/atem");
    assert!(at.told(&Told::default(), Some(bare.path())).is_ok());
    let global = Told {
        global: true,
        ..Told::default()
    };
    assert!(at.told(&global, cwd).is_ok());

    at.group("atem", HOST, &[ATEM], true);
    let group = |told: &Told| at.told(told, cwd).unwrap().0;
    for (told, address) in [
        (Told::default(), "atem"),
        (named("other"), "other"),
        (named("unread"), "unread"),
    ] {
        let place = group(&told);
        assert_eq!(place.repo.as_deref(), Some(ATEM), "{told:?}");
        assert_eq!(place.group, Some(group_id(address)), "{told:?}");
    }
    // Another host's group says nothing about this one's.
    let mut at = Folders::new();
    at.group("there", "dev-2", &[ATEM], false);
    let (place, _) = at.told(&Told::default(), cwd).unwrap();
    assert_eq!(place, Place::default());
}

/// Inside a session the scopes are the session's, whatever the folder, and
/// a flag that names others is refused. While its place can't be told, its
/// id is, which its own defaults need.
#[test]
fn a_session_looks_in_its_own_scopes() {
    let at = Folders::new();
    let caller = Caller::in_session(SESSION, Ok(in_repo()));
    let of = |caller: &Caller, told: &Told| {
        place::of_command(caller.clone(), told, &at.local, &at.state(), None)
    };
    let lookup = of(&caller, &Told::default()).unwrap();
    assert_eq!(lookup.place, in_session(SESSION));
    assert_eq!(lookup.order, [repo(), group(), host(), Scope::Global]);
    for told in [
        Told {
            repo: Some("github.com/agora-build/other".into()),
            ..Told::default()
        },
        Told {
            group: Some("other".into()),
            ..Told::default()
        },
        Told {
            global: true,
            ..Told::default()
        },
    ] {
        let failure = of(&caller, &told).unwrap_err();
        assert_eq!(failure.exit, 1);
        assert!(
            failure.detail.contains("outside any session"),
            "{failure:?}"
        );
    }
    let caller = Caller::in_session(SESSION, Err("why".into()));
    let failure = of(&caller, &Told::default()).unwrap_err();
    assert_eq!(failure, Failure::new(1, place::UNTOLD, "why"));
    let place = caller.place.unwrap();
    assert_eq!(Target::at(&place), Target::Session(SESSION.into()));
}

/// A server's lookups ask who their caller is until its place can be told,
/// then never again.
#[tokio::test]
async fn a_caller_that_cant_be_told_is_asked_for_again() {
    let lookups = super::cmd::Lookups::default();
    let untold = Caller::in_session(SESSION, Err("not read yet".into()));
    let told = Caller::in_session(SESSION, Ok(in_repo()));
    let refused = lookups.caller(async { Err(Failure::new(1, place::UNTOLD, "no runtime")) });
    assert!(refused.await.is_err());
    for caller in [&untold, &told] {
        let got = lookups.caller(async { Ok(caller.clone()) }).await.unwrap();
        assert_eq!(&got, caller);
    }
    let kept = lookups.caller(async { panic!("asked again") });
    assert_eq!(kept.await.unwrap(), told);
}
