//! The host's read path against the vectors
//! (`designs/protocol/fixtures/credentials/credentials-v1.json`): the 13
//! whole reads, the 11 `cred_get` cases, the 39 `resolve_anthropic` cases
//! and the 17 `resolve_openai` cases (Codex's key), each through `Reader` with the real in-process cred agent (its
//! credential ops, the device key of 32 × 11) and the Station's answers
//! made by `scenario` with the shared core's builders; and what the cases
//! leave to the host (fetches, the floor in `cred/state.json`, refusals of
//! the agent, the command's choices).
use std::sync::{Arc, Mutex};

use atem_client::credentials::{Floor, Scope};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::cmd::{self, Choice, Local};
use super::fake_http::{Answer, FakeHttp, Length};
use super::read::{Failure, Reader};
use super::scenario::{self, Account};
use super::station::{CredStation, FileStation, HttpStation};
use crate::memory::cred_agent::{CredAgent, CredAgentApi, Reply, Request};
use crate::memory::cred_keys::{CredNameRow, CredScope};
use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;
use crate::paths::ProfilePaths;

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

/// A host: a temp profile with the vectors' device list pinned for `dev-1`,
/// and an in-process cred agent unlocked with `dev-1`'s keys.
struct Host {
    _dir: tempfile::TempDir,
    paths: ProfilePaths,
    list: Membership,
    agent: Arc<Mutex<CredAgent>>,
}

fn private(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProfilePaths::in_dir(&dir.path().join("atem"));
        let list = scenario::device_list();
        private(
            &paths.pairing.membership,
            &scenario::membership_json(&list).to_string(),
        );
        let agent = Arc::new(Mutex::new(CredAgent::new(paths.cred.clone()).unwrap()));
        let reply = agent
            .call(Request::LoadUnlocked {
                device_id: "dev-1".into(),
                device: Zeroizing::new(STANDARD.encode(scenario::device_secret())),
                device_sign: Zeroizing::new(STANDARD.encode([0x21; 32])),
                unlock_auth: Zeroizing::new(STANDARD.encode([0x22; 32])),
                storage_kid: "0a1b2c3d".into(),
                storage_key: Zeroizing::new(STANDARD.encode([0x23; 32])),
            })
            .unwrap();
        assert!(matches!(reply, Reply::Done));
        Self {
            _dir: dir,
            paths,
            list,
            agent,
        }
    }

    fn reader<'a>(
        &'a self,
        station: &'a dyn CredStation,
        device: &'a atem_client::credentials::Device,
    ) -> Reader<'a> {
        Reader {
            list: &self.list,
            device,
            cred: &self.paths.cred,
            station,
            agent: &self.agent,
        }
    }

    fn floor(&self) -> Floor {
        super::floors::kept(&self.paths.cred, "acct-1")
            .unwrap()
            .unwrap()
    }

    fn set_floor(&self, floor: &Value) {
        let floor = Floor::new(
            floor["counter"].as_u64().unwrap(),
            floor["hash"].as_str().map(|h| Hash32::from_hex(h).unwrap()),
        )
        .unwrap();
        super::floors::advance(&self.paths.cred, "acct-1", |_| (floor, ()))
            .unwrap()
            .unwrap();
    }

    fn local(&self) -> Local {
        Local {
            list: self.list.clone(),
            device: scenario::device(),
            cred: self.paths.cred.clone(),
        }
    }
}

fn floor_json(f: Floor) -> Value {
    json!({"counter": f.counter(), "hash": f.hash().map(|h| h.to_hex())})
}

/// "repo" or "global", as the vectors name a scope.
fn scope_name(scope: &Scope) -> &'static str {
    scope.kind()
}

/// The read order of a case's `repo` (a key, a `local:` key, or none).
fn case_order(case: &Value) -> Vec<Scope> {
    Scope::read_order(case["repo"].as_str(), None, None).unwrap()
}

/// The vectors' 13 whole reads of the repo's `ANTHROPIC_API_KEY`,
/// through the host: the Station answers with each read's statements, the
/// floor starts at each read's, and the exit, the refusal's class and
/// reason and the floor after (in `cred/state.json`) are the vectors'.
#[test]
fn the_vectors_whole_reads_through_the_host() {
    let v = scenario::vectors();
    let reads = v["reads"].as_array().unwrap();
    assert_eq!(reads.len(), 13);
    let device = scenario::device();
    for case in reads {
        let name = s(&case["case"]);
        let host = Host::new();
        host.set_floor(&case["floor"]);
        let station = FileStation::new(scenario::read_case_doc(&v, case));
        let order = Scope::read_order(Some(s(&v["inputs"]["repo_key"])), None, None).unwrap();
        let got = host
            .reader(&station, &device)
            .get(&order, "ANTHROPIC_API_KEY");
        let expect = &case["expect"];
        match got {
            Ok(found) => {
                assert_eq!(expect["exit"], 0, "{name}");
                assert_eq!(&*found.value, "sk-ant-test-dialf", "{name}");
                assert_eq!(scope_name(&found.scope), "repo", "{name}");
            }
            Err(failure) => {
                assert_eq!(
                    u64::from(failure.exit),
                    expect["exit"].as_u64().unwrap(),
                    "{name}: {failure:?}"
                );
                assert_eq!(failure.code, s(&expect["class"]), "{name}");
                assert_eq!(failure.detail, s(&expect["reason"]), "{name}");
            }
        }
        assert_eq!(floor_json(host.floor()), expect["floor_after"], "{name}");
        // Read again: the floor kept, nothing lowered.
        let again = FileStation::new(scenario::read_case_doc(&v, case));
        let _ = host
            .reader(&again, &device)
            .get(&order, "ANTHROPIC_API_KEY");
        assert_eq!(
            floor_json(host.floor()),
            expect["floor_after"],
            "{name}, again"
        );
    }
}

/// The vectors' 11 `atem cred get` cases (no `--project`, no `--global`):
/// the exit code and the scope, the value when found, and no value fetched
/// but the one returned.
#[test]
fn the_vectors_cred_get_cases() {
    let v = scenario::vectors();
    let cases = v["cred_get"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    let account = Account::new();
    for case in cases {
        let name = s(&case["case"]);
        let host = Host::new();
        let station = FileStation::new(scenario::case_doc(&account, &v, case));
        let got = host
            .reader(&station, &account.device)
            .get(&case_order(case), s(&case["name"]));
        let expect = &case["expect"];
        match &got {
            Ok(found) => {
                assert_eq!(expect["exit"], 0, "{name}");
                assert_eq!(scope_name(&found.scope), s(&expect["scope"]), "{name}");
                let entries = &case["scopes"][scope_name(&found.scope)]["entries"];
                let want = entries
                    .as_object()
                    .unwrap()
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(s(&case["name"])))
                    .unwrap()
                    .1;
                assert_eq!(&*found.value, s(want), "{name}");
                assert_eq!(found.version, 1);
            }
            Err(failure) => {
                assert_eq!(
                    u64::from(failure.exit),
                    expect["exit"].as_u64().unwrap(),
                    "{name}: {failure:?}"
                );
                assert_eq!(
                    failure.scope.as_ref().map(scope_name),
                    expect["scope"].as_str(),
                    "{name}: {failure:?}"
                );
            }
        }
        // A value is fetched only for the name and scope returned.
        let rows: Vec<String> = station
            .fetches()
            .into_iter()
            .filter(|f| f.starts_with("row "))
            .collect();
        let rows_served =
            case["scopes"][expect["scope"].as_str().unwrap_or("global")]["rows_served"]
                .as_bool()
                .unwrap_or(true);
        // A listed name's row that doesn't come is asked again after one
        // `GET device` again (a delete may have landed in between).
        let fetched = match expect["exit"].as_u64() {
            Some(0) => 1,
            Some(1) if !rows_served => 2,
            _ => 0,
        };
        assert_eq!(rows.len(), fetched, "{name}: {rows:?}");
    }
}

/// The vectors' 39 `resolve_anthropic` cases: the scope, key and header
/// and upstream of a resolution, or the refusal's code, detail and scope;
/// the credential itself is the scope's. The preview (manifests only)
/// agrees with every case it can decide without a value, and fetches no
/// value.
#[test]
fn the_vectors_resolve_anthropic_cases() {
    let v = scenario::vectors();
    let cases = v["resolve_anthropic"].as_array().unwrap();
    assert_eq!(cases.len(), 39);
    let account = Account::new();
    for case in cases {
        let name = s(&case["case"]);
        let host = Host::new();
        let doc = scenario::case_doc(&account, &v, case);
        let station = FileStation::new(doc.clone());
        let reader = host.reader(&station, &account.device);
        let expect = &case["expect"];
        match reader.resolve_anthropic(&case_order(case)) {
            Ok(resolved) => {
                assert!(expect.get("refused").is_none(), "{name}: {resolved:?}");
                assert_eq!(scope_name(&resolved.scope), s(&expect["scope"]), "{name}");
                assert_eq!(resolved.kind.name(), s(&expect["key"]), "{name}");
                assert_eq!(resolved.kind.header(), s(&expect["header"]), "{name}");
                assert_eq!(resolved.upstream, s(&expect["upstream"]), "{name}");
                let entries = case["scopes"][s(&expect["scope"])]["entries"]
                    .as_object()
                    .unwrap();
                let key = entries
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(resolved.kind.name()))
                    .unwrap()
                    .1;
                assert_eq!(&*resolved.credential, s(key), "{name}");
            }
            Err(refused) => {
                assert_eq!(refused.code, s(&expect["refused"]), "{name}: {refused:?}");
                assert_eq!(
                    refused.detail,
                    expect["detail"].as_str(),
                    "{name}: {refused:?}"
                );
                assert_eq!(
                    refused.scope.as_ref().map(scope_name),
                    expect["scope"].as_str(),
                    "{name}: {refused:?}"
                );
            }
        }
        // The preview: the same scope and kind, no value fetched (the same
        // directory: another one at the floor's counter would be refused).
        let preview_station = FileStation::new(doc);
        let preview = host
            .reader(&preview_station, &account.device)
            .preview_anthropic(&case_order(case));
        assert!(
            preview_station
                .fetches()
                .iter()
                .all(|f| !f.starts_with("row ")),
            "{name}"
        );
        match (
            preview,
            expect.get("refused").and_then(Value::as_str),
            expect["detail"].as_str(),
        ) {
            (Ok(p), None, _) => {
                assert_eq!(scope_name(&p.scope), s(&expect["scope"]), "{name}");
                assert_eq!(p.kind.name(), s(&expect["key"]), "{name}");
            }
            // Only a value tells these (or a row that doesn't come).
            (Ok(_), Some("no_key"), Some("key_invalid" | "base_url_invalid")) => {}
            (Ok(_), Some("cred_unavailable"), _) => {}
            (Err(p), Some(code), detail) => {
                assert_eq!(p.code, code, "{name}");
                assert_eq!(p.detail, detail, "{name}");
            }
            (got, want, _) => panic!("{name}: preview {got:?}, expected {want:?}"),
        }
    }
}

/// The vectors' 17 `resolve_openai` cases (Codex's `credentials` launch):
/// the scope, `OPENAI_API_KEY` sent as a bearer token and the upstream
/// (the scope's `OPENAI_BASE_URL`, else `https://api.openai.com/v1`), or the
/// refusal's code, detail and scope; an Anthropic key counts for nothing.
/// The preview agrees as `resolve_anthropic`'s does, fetching no value;
/// a refresh with the rows kept gives the same.
#[test]
fn the_vectors_resolve_openai_cases() {
    use super::read::KeyFamily;
    let v = scenario::vectors();
    let cases = v["resolve_openai"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    let account = Account::new();
    for case in cases {
        let name = s(&case["case"]);
        let host = Host::new();
        let doc = scenario::case_doc(&account, &v, case);
        let station = FileStation::new(doc.clone());
        let reader = host.reader(&station, &account.device);
        let expect = &case["expect"];
        match reader.resolve_openai(&case_order(case)) {
            Ok(resolved) => {
                assert!(expect.get("refused").is_none(), "{name}: {resolved:?}");
                assert_eq!(scope_name(&resolved.scope), s(&expect["scope"]), "{name}");
                assert_eq!(resolved.kind.name(), s(&expect["key"]), "{name}");
                assert_eq!(resolved.kind.header(), s(&expect["header"]), "{name}");
                assert_eq!(resolved.upstream, s(&expect["upstream"]), "{name}");
                let entries = case["scopes"][s(&expect["scope"])]["entries"]
                    .as_object()
                    .unwrap();
                let key = entries
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("OPENAI_API_KEY"))
                    .unwrap()
                    .1;
                assert_eq!(&*resolved.credential, s(key), "{name}");
                // A refresh with nothing kept reads the same.
                let again = FileStation::new(doc.clone());
                let mut kept = super::read::KeptRows::default();
                let refreshed = host
                    .reader(&again, &account.device)
                    .refresh_key(KeyFamily::OpenAi, &case_order(case), &mut kept)
                    .unwrap();
                assert_eq!(&*refreshed.credential, s(key), "{name}");
                assert_eq!(refreshed.upstream, resolved.upstream, "{name}");
            }
            Err(refused) => {
                assert_eq!(refused.code, s(&expect["refused"]), "{name}: {refused:?}");
                assert_eq!(
                    refused.detail,
                    expect["detail"].as_str(),
                    "{name}: {refused:?}"
                );
                assert_eq!(
                    refused.scope.as_ref().map(scope_name),
                    expect["scope"].as_str(),
                    "{name}: {refused:?}"
                );
                assert!(!refused.text.contains("ANTHROPIC"), "{name}: {refused:?}");
            }
        }
        let preview_station = FileStation::new(doc);
        let preview = host
            .reader(&preview_station, &account.device)
            .preview_key(KeyFamily::OpenAi, &case_order(case));
        assert!(
            preview_station
                .fetches()
                .iter()
                .all(|f| !f.starts_with("row ")),
            "{name}"
        );
        match (
            preview,
            expect.get("refused").and_then(Value::as_str),
            expect["detail"].as_str(),
        ) {
            (Ok(p), None, _) => {
                assert_eq!(scope_name(&p.scope), s(&expect["scope"]), "{name}");
                assert_eq!(p.kind.name(), s(&expect["key"]), "{name}");
            }
            (Ok(_), Some("no_key"), Some("key_invalid" | "base_url_invalid")) => {}
            (Ok(_), Some("cred_unavailable"), _) => {}
            (Err(p), Some(code), detail) => {
                assert_eq!(p.code, code, "{name}");
                assert_eq!(p.detail, detail, "{name}");
            }
            (got, want, _) => panic!("{name}: preview {got:?}, expected {want:?}"),
        }
    }
}

/// A `credentials` session's refresh (`Reader::refresh_anthropic`): the
/// first reads both of its scope's rows (the key and the base URL) and
/// keeps them; the next one, with the same manifest, reads the directory,
/// the grants and the manifest again but no row (no fetch logged), and
/// gives the same credential; a manifest whose entries changed (a new
/// value) has their rows read again.
#[test]
fn a_refresh_reads_a_row_again_only_when_its_entry_changed() {
    let v = scenario::vectors();
    let account = Account::new();
    let case = &v["resolve_anthropic"][0];
    assert_eq!(s(&case["case"]), "repo key and base URL");
    let doc = scenario::case_doc(&account, &v, case);
    let order = case_order(case);
    let host = Host::new();
    let mut kept = super::read::KeptRows::default();
    let rows = |station: &FileStation| {
        station
            .fetches()
            .into_iter()
            .filter(|f| f.starts_with("row "))
            .count()
    };
    let station = FileStation::new(doc.clone());
    let first = host
        .reader(&station, &account.device)
        .refresh_anthropic(&order, &mut kept)
        .unwrap();
    assert_eq!(&*first.credential, "sk-ant-test-dialf");
    assert_eq!(first.upstream, "https://gateway.example.com/anthropic");
    assert_eq!((rows(&station), kept.len()), (2, 2));
    // The same state: no row fetched, the same credential.
    let station = FileStation::new(doc.clone());
    let again = host
        .reader(&station, &account.device)
        .refresh_anthropic(&order, &mut kept)
        .unwrap();
    assert_eq!(&*again.credential, "sk-ant-test-dialf");
    assert_eq!(again.upstream, first.upstream);
    assert_eq!(rows(&station), 0, "{:?}", station.fetches());
    assert!(station.fetches().iter().any(|f| f == "device"));
    assert!(
        station
            .fetches()
            .iter()
            .any(|f| f.starts_with("manifests "))
    );
    // A new value for the key (a fresh host: a new directory at the same
    // counter is another's; the scenario seals every value afresh, so the
    // base URL's entry changed too): both rows read again.
    let mut changed = case.clone();
    changed["scopes"]["repo"]["entries"]["ANTHROPIC_API_KEY"] = json!("sk-ant-test-rotated");
    let changed_doc = scenario::case_doc(&account, &v, &changed);
    let host = Host::new();
    let station = FileStation::new(changed_doc.clone());
    let rotated = host
        .reader(&station, &account.device)
        .refresh_anthropic(&order, &mut kept)
        .unwrap();
    assert_eq!(&*rotated.credential, "sk-ant-test-rotated");
    assert_eq!(rows(&station), 2, "{:?}", station.fetches());
    assert_eq!(kept.len(), 2);
    // Then kept again: the next refresh reads none.
    let station = FileStation::new(changed_doc);
    let kept_again = host
        .reader(&station, &account.device)
        .refresh_anthropic(&order, &mut kept)
        .unwrap();
    assert_eq!(&*kept_again.credential, "sk-ant-test-rotated");
    assert_eq!(rows(&station), 0, "{:?}", station.fetches());
}

/// The vectors' floor sequence through `cred/state.json`: each grant and
/// directory step taken under its lock, the floor after each the vectors'.
#[test]
fn the_vectors_floor_sequence_through_the_state_file() {
    let v = scenario::vectors();
    let host = Host::new();
    for step in v["floor"]["steps"].as_array().unwrap() {
        let accepted = super::floors::advance(&host.paths.cred, "acct-1", |f| {
            if let Some(dc) = step.get("grant_dir_counter") {
                return (f.after_grant(dc.as_u64().unwrap()).unwrap(), true);
            }
            let hash = Hash32::from_hex(s(&step["directory_hash"])).unwrap();
            match f.accept_directory(step["directory_counter"].as_u64().unwrap(), hash) {
                Ok(next) => (next, true),
                Err(r) => {
                    assert_eq!(r.reason, s(&step["refused"]));
                    (f, false)
                }
            }
        })
        .unwrap()
        .unwrap();
        if let Some(a) = step.get("accepted") {
            assert_eq!(accepted, a.as_bool().unwrap(), "{step}");
        }
        assert_eq!(floor_json(host.floor()), step["floor_after"], "{step}");
    }
}

/// The scenario of the vectors' first `cred_get` case ("found in the
/// repo scope"): both scopes hold `OPENAI_API_KEY`.
fn found_in_repo(account: &Account) -> Value {
    let v = scenario::vectors();
    scenario::case_doc(account, &v, &v["cred_get"][0])
}

/// What a read fetches: `GET device`, the manifests of the order in one
/// manifest-only request, and only the row it returns; a list fetches
/// display names, never a value.
#[test]
fn a_read_fetches_only_the_value_it_returns() {
    let account = Account::new();
    let doc = found_in_repo(&account);
    let host = Host::new();
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    let repo = account.index.scope_hmac(&order[0]).to_hex();
    let global = account.index.scope_hmac(&Scope::Global).to_hex();
    let name = account
        .index
        .name_hmac(&Hash32::from_hex(&repo).unwrap(), "OPENAI_API_KEY")
        .unwrap()
        .to_hex();
    let station = FileStation::new(doc.clone());
    let found = host
        .reader(&station, &account.device)
        .get(&order, "openai_api_key")
        .unwrap();
    assert_eq!(&*found.value, "sk-o");
    assert_eq!(
        station.fetches(),
        [
            "device".to_string(),
            format!("manifests {repo},{global}"),
            format!("row {repo} {name}"),
        ]
    );
    // `--global`: the global value only.
    let station = FileStation::new(doc.clone());
    let found = host
        .reader(&station, &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap();
    assert_eq!(found.scope, Scope::Global);
    assert_eq!(station.fetches()[1], format!("manifests {global}"));
    // A list: names and versions, no value.
    let station = FileStation::new(doc);
    let listed = host.reader(&station, &account.device).list(&order).unwrap();
    assert!(
        station.fetches().iter().all(|f| !f.starts_with("row ")),
        "{:?}",
        station.fetches()
    );
    assert_eq!(listed.len(), 2);
    for scope in &listed {
        let names = scope.names.as_ref().unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(
            (names[0].name.as_str(), names[0].version),
            ("OPENAI_API_KEY", 1)
        );
    }
    assert_eq!(listed[0].scope, Some(order[0].clone()));
    assert_eq!(listed[1].scope, Some(Scope::Global));
}

/// `atem cred list`'s rules: a scope not in the directory is left out; one
/// in it but not granted stops the listing (exit 3), as it stops `get`;
/// `--all` lists every scope, naming the ones this host knows, and goes on
/// past one not granted.
#[test]
fn a_listing_follows_the_read_order() {
    let account = Account::new();
    let v = scenario::vectors();
    let host = Host::new();
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    // "repo scope not granted: exit 3, no fallback".
    let doc = scenario::case_doc(&account, &v, &v["cred_get"][2]);
    let station = FileStation::new(doc.clone());
    let refused = host
        .reader(&station, &account.device)
        .list(&order)
        .unwrap_err();
    assert_eq!(
        (refused.exit, refused.scope.clone()),
        (3, Some(order[0].clone()))
    );
    let station = FileStation::new(doc);
    let all = host
        .reader(&station, &account.device)
        .list_all(&[Scope::Global])
        .unwrap();
    assert_eq!(all.len(), 2);
    let unnamed = all.iter().find(|l| l.scope.is_none()).unwrap();
    assert_eq!(unnamed.names, None);
    let global = all.iter().find(|l| l.scope == Some(Scope::Global)).unwrap();
    assert_eq!(global.names.as_ref().unwrap()[0].name, "OPENAI_API_KEY");
    // "repo has no scope: global": the repo left out (another host:
    // another directory at the same counter is refused by this one's floor).
    let host = Host::new();
    let station = FileStation::new(scenario::case_doc(&account, &v, &v["cred_get"][6]));
    let listed = host.reader(&station, &account.device).list(&order).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].scope, Some(Scope::Global));
}

/// A display name served for a listing is its row's, exactly its manifest
/// entry's: another row's display name is refused (exit 6), never shown.
#[test]
fn a_listing_refuses_a_name_row_that_isnt_its_entry() {
    let account = Account::new();
    let mut doc = found_in_repo(&account);
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    let repo = account.index.scope_hmac(&order[0]).to_hex();
    let global = account.index.scope_hmac(&Scope::Global).to_hex();
    let rows = doc["rows"].as_object_mut().unwrap();
    let global_row = rows[&global]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    for row in rows[&repo].as_object_mut().unwrap().values_mut() {
        row["name"] = global_row["name"].clone();
    }
    let host = Host::new();
    let station = FileStation::new(doc);
    let refused = host
        .reader(&station, &account.device)
        .list(&order)
        .unwrap_err();
    assert_eq!(refused.exit, 6);
    assert_eq!(
        refused.detail,
        "the display name's c1. kid isn't the row's kid"
    );
}

/// The Station unreachable or refusing is exit 1 (`cred_unavailable`),
/// whatever was asked; a grant that doesn't decode or verify is ignored;
/// no directory at all is "no credentials grant yet" (exit 3).
#[test]
fn the_station_failing_and_what_it_omits() {
    let account = Account::new();
    let host = Host::new();
    let order = Scope::read_order(None, None, None).unwrap();
    let mut doc = found_in_repo(&account);
    doc["unreachable"] = json!("connection refused");
    let station = FileStation::new(doc);
    let failure = host
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.code.as_str()),
        (1, "cred_unavailable")
    );
    assert_eq!(failure.detail, "the Station: connection refused");
    assert_eq!(failure.launch_code(), "cred_unavailable");

    // A grant that doesn't decode, and one for another device: ignored.
    let v = scenario::vectors();
    let mut doc = found_in_repo(&account);
    let bad = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "grant for another device_id")
        .unwrap();
    let grants = doc["device"][0]["grants"].as_array_mut().unwrap();
    grants.push(json!({"signed": {"statement": "not base64!", "signature": ""}, "encapped_key": "", "ciphertext": ""}));
    grants.push(json!({
        "signed": {
            "statement": STANDARD.encode(scenario::unhex(s(&bad["statement"]))),
            "signature": STANDARD.encode(scenario::unhex(s(&bad["signature"]))),
        },
        "encapped_key": STANDARD.encode([0; 32]),
        "ciphertext": "",
    }));
    let station = FileStation::new(doc);
    let found = host
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap();
    assert_eq!(&*found.value, "sk-o");

    // No directory, while this host's floor shows one existed: withheld,
    // exit 1 (never "no grant yet").
    let none = json!({"device": [{"v": 1, "directory": null, "grants": []}]});
    let station = FileStation::new(none.clone());
    let failure = host
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.code.as_str()),
        (1, "cred_unavailable")
    );
    assert!(failure.detail.contains("withholds"), "{}", failure.detail);
    // So too on a fresh host when a verified grant shows one existed.
    let fresh = Host::new();
    let mut withheld = found_in_repo(&account);
    withheld["device"][0]["directory"] = Value::Null;
    let station = FileStation::new(withheld);
    let failure = fresh
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(failure.exit, 1, "{failure:?}");
    // A fresh host, no grant, no directory: exit 3, nothing else asked.
    let fresh = Host::new();
    let station = FileStation::new(none);
    let failure = fresh
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(failure.exit, 3);
    assert_eq!(station.fetches(), ["device"]);
    let refused = fresh
        .reader(&station, &account.device)
        .resolve_anthropic(&order)
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.detail),
        ("cred_no_grant", Some("no_index_grant"))
    );
}

/// The cred agent's credential ops against the vectors: the hmacs under
/// the index grant, a value and a display name under a scope grant, each
/// grant judged by the agent itself (the committed list, this device);
/// keys kept by statement until a lock; a locked agent `cred_locked`; no
/// committed list `list_unavailable`.
#[test]
fn the_agents_credential_ops() {
    let v = scenario::vectors();
    let host = Host::new();
    let agent: &dyn CredAgentApi = &host.agent;
    let capacities = host.agent.lock().unwrap().creds_capacities();
    assert!(capacities.0 > 256 && capacities.1 > 256, "{capacities:?}");
    let status = agent.status().unwrap();
    assert!(status.creds && status.unlocked);
    let wire = |g: &Value| -> GrantWire {
        serde_json::from_value(json!({
            "signed": {"statement": STANDARD.encode(scenario::unhex(s(&g["statement"]))),
                       "signature": STANDARD.encode(scenario::unhex(s(&g["signature"])))},
            "encapped_key": STANDARD.encode(scenario::unhex(s(&g["encapped_key"]))),
            "ciphertext": STANDARD.encode(scenario::unhex(s(&g["ciphertext"]))),
        }))
        .unwrap()
    };
    let signed = |x: &Value| SignedWire {
        statement: STANDARD.encode(scenario::unhex(s(&x["statement"]))),
        signature: STANDARD.encode(scenario::unhex(s(&x["signature"]))),
    };
    let index = wire(&v["grants"][0]);
    let repo = wire(&v["grants"][2]);
    let repo_scope = Scope::repo("github.com/agora-build/dialf").unwrap();
    let global_scope = || CredScope::from(&Scope::Global);
    let hmacs = agent
        .cred_hmacs(
            &index,
            vec![CredScope::from(&repo_scope), global_scope()],
            vec!["OPENAI_API_KEY".into(), "openai_api_key".into()],
        )
        .unwrap();
    assert_eq!(hmacs[0].scope_hmac, s(&v["derived"]["scope_hmac_repo"]));
    assert_eq!(hmacs[1].scope_hmac, s(&v["derived"]["scope_hmac_global"]));
    assert_eq!(
        hmacs[0].name_hmacs,
        vec![s(&v["names"]["per_scope"]["repo"]).to_string(); 2]
    );
    assert_eq!(
        hmacs[1].name_hmacs[0],
        s(&v["names"]["per_scope"]["global"])
    );
    let row = &v["rows"][2];
    assert_eq!(s(&row["scope"]), "repo");
    let open = |grant: &GrantWire, text: &str, name: &str, scope: &Scope| {
        agent.cred_open(grant, &signed(row), text, name, scope.into())
    };
    let value = open(&repo, s(&row["value_c1"]), s(&row["name"]), &repo_scope).unwrap();
    assert_eq!(&*value, s(&row["value"]));
    // The row's value is a named value's sealed JSON: asked as a
    // connection's, it is refused.
    let refused =
        Failure::agent(open(&repo, s(&row["value_c1"]), "Agora:dev", &repo_scope).unwrap_err());
    assert_eq!((refused.exit, refused.code.as_str()), (6, "mismatch"));
    let names = agent
        .cred_names(
            &repo,
            vec![CredNameRow {
                row: signed(row),
                name: s(&row["name_c1"]).into(),
            }],
        )
        .unwrap();
    assert_eq!(names, [s(&row["name"])]);
    assert_eq!(host.agent.lock().unwrap().creds_opened(), 2);
    // Allocated for the bound up front: opening keys grew nothing.
    assert_eq!(host.agent.lock().unwrap().creds_capacities(), capacities);
    let code = |e: anyhow::Error| Failure::agent(e);
    // The index grant is no scope grant; the global grant opens no repo row.
    let refused =
        code(open(&index, s(&row["value_c1"]), s(&row["name"]), &repo_scope).unwrap_err());
    assert_eq!(
        (refused.exit, refused.detail.as_str()),
        (6, "not a credentials scope grant")
    );
    let global = wire(&v["grants"][1]);
    let refused =
        code(open(&global, s(&row["value_c1"]), s(&row["name"]), &repo_scope).unwrap_err());
    assert_eq!(
        (refused.exit, refused.detail.as_str()),
        (6, "the row isn't in the grant's scope at its kid")
    );
    // Another value's text: the row's ct_hash refuses it.
    let other = &v["rows"][3];
    let refused =
        code(open(&repo, s(&other["value_c1"]), s(&row["name"]), &repo_scope).unwrap_err());
    assert_eq!(refused.exit, 6);
    // A grant for another device: the agent's own verification refuses it.
    let bad = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "grant for another device_id")
        .unwrap();
    let mut other_device = repo.clone();
    other_device.signed = signed(bad);
    let refused = code(
        agent
            .cred_hmacs(&other_device, vec![global_scope()], vec![])
            .unwrap_err(),
    );
    assert_eq!((refused.exit, refused.code.as_str()), (6, "mismatch"));
    // A `local:` key, or a label, is no scope.
    let refused = code(
        agent
            .cred_hmacs(
                &index,
                vec![CredScope {
                    kind: "repo".into(),
                    id: Some("local:scratch".into()),
                }],
                vec![],
            )
            .unwrap_err(),
    );
    assert_eq!((refused.exit, refused.code.as_str()), (6, "malformed"));
    // No committed list: list_unavailable, exit 5.
    std::fs::rename(
        &host.paths.pairing.membership,
        host.paths.pairing.membership.with_extension("aside"),
    )
    .unwrap();
    let refused = code(
        agent
            .cred_hmacs(&index, vec![global_scope()], vec![])
            .unwrap_err(),
    );
    assert_eq!(
        (refused.exit, refused.code.as_str()),
        (5, "list_unavailable")
    );
    // Locked: cred_locked, exit 4, and every opened key gone.
    agent.call(Request::Lock { stop: false }).unwrap();
    assert_eq!(host.agent.lock().unwrap().creds_opened(), 0);
    let refused = code(
        agent
            .cred_hmacs(&index, vec![global_scope()], vec![])
            .unwrap_err(),
    );
    assert_eq!((refused.exit, refused.code.as_str()), (4, "cred_locked"));
    assert_eq!(refused.launch_code(), "cred_locked");
}

/// The agent a read uses (`cmd::ready`): none running or locked is exit 4,
/// an agent of a build without the credential ops exit 1 with what to do.
#[test]
fn the_agent_a_read_uses() {
    let (_dir, _scope) = crate::test_profile::temp();
    let locked = Arc::new(Mutex::new(
        CredAgent::new(crate::paths::CredPaths::default_paths()).unwrap(),
    ));
    let _agent = crate::test_profile::use_agent(locked.clone());
    let refused = cmd::ready(None).err().unwrap();
    assert_eq!((refused.exit, refused.code.as_str()), (4, "cred_locked"));
    let refused = cmd::ready(Some(locked)).err().unwrap();
    assert_eq!(refused.exit, 4);
    assert_eq!(
        refused.detail,
        "this device's keys are locked; run `atem cred unlock`"
    );

    /// An unlocked agent of a build before the credential ops.
    struct Older;
    impl CredAgentApi for Older {
        fn call(&self, request: Request) -> anyhow::Result<Reply> {
            match request {
                Request::Status => Ok(Reply::Status {
                    unlocked: true,
                    storage_kid: None,
                    custodian_held: true,
                    build: "0.0.0+older".into(),
                    frames: None,
                    creds: None,
                    custody: None,
                }),
                _ => anyhow::bail!("cred agent request is malformed: unknown variant `cred_hmacs`"),
            }
        }
    }
    let refused = cmd::ready(Some(Arc::new(Older))).err().unwrap();
    assert_eq!(refused.exit, 1);
    assert!(
        refused.detail.contains("atem cred lock"),
        "{}",
        refused.detail
    );
}

/// The exit a cred agent's refusal gives: its code's (`cred_locked` 4,
/// `list_unavailable` 5, a refusal class as the core decides it), and 1 for
/// any failure without one.
#[test]
fn an_agent_refusal_keeps_its_class() {
    use crate::memory::cred_keys::Coded;
    for (code, exit) in [
        ("cred_locked", 4),
        ("list_unavailable", 5),
        ("list_frozen", 5),
        ("signer_unknown", 1),
        ("mismatch", 6),
        ("malformed", 6),
        ("no_grant", 3),
        ("something_new", 1),
    ] {
        assert_eq!(
            Failure::agent(Coded::error(code, "why")).exit,
            exit,
            "{code}"
        );
    }
    assert_eq!(Failure::agent(anyhow::anyhow!("closed")).exit, 1);
    // A refusal's code crosses the socket's encoding; one without a code
    // (an older agent's) is exit 1.
    let error = crate::memory::agent_socket::decode_response(
        r#"{"v":2,"ok":false,"error":"this device's keys are locked","code":"cred_locked"}"#,
    )
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "this device's keys are locked");
    assert_eq!(Failure::agent(error).exit, 4);
    let error = crate::memory::agent_socket::decode_response(
        r#"{"v":2,"ok":false,"error":"this device's keys are locked"}"#,
    )
    .err()
    .unwrap();
    assert_eq!(Failure::agent(error).exit, 1);
}

/// The committed device list a read judges signers with
/// (`committed_list`): none pinned, damaged, frozen or held fails closed
/// (exit 5), each named; a pending carriage is no refusal.
#[test]
fn the_committed_list_fails_closed() {
    use crate::session_protocol::membership::committed_list;
    let host = Host::new();
    let pairing = &host.paths.pairing;
    assert_eq!(committed_list(pairing).unwrap().account_id(), "acct-1");
    private(&pairing.carriage, "{}");
    assert!(committed_list(pairing).is_ok());
    std::fs::remove_file(&pairing.carriage).unwrap();
    private(&pairing.fault, "{}");
    assert_eq!(committed_list(pairing).unwrap_err().state, "held");
    std::fs::remove_file(&pairing.fault).unwrap();
    private(&pairing.freeze, "{}");
    assert_eq!(committed_list(pairing).unwrap_err().state, "frozen");
    std::fs::remove_file(&pairing.freeze).unwrap();
    private(&pairing.membership, "{\"v\":1}");
    assert_eq!(committed_list(pairing).unwrap_err().state, "failed");
    std::fs::remove_file(&pairing.membership).unwrap();
    let refused = committed_list(pairing).unwrap_err();
    assert_eq!(refused.state, "not_pinned");
    assert!(refused.text.contains("`atem pair` pins one"));
}

/// `--project` names a project by its key, a remote or a short name this
/// host knows; only the lowercase canonical key is ever read.
#[test]
fn a_project_is_named_by_its_key_a_remote_or_a_short_name() {
    let host = Host::new();
    let local = host.local();
    let key = |raw: &str| cmd::project_key(raw, &local, None);
    for raw in [
        "github.com/agora-build/dialf",
        "github.com/Agora-Build/DialF",
        "git@github.com:Agora-Build/DialF.git",
        "https://github.com/agora-build/dialf",
    ] {
        assert_eq!(key(raw).unwrap(), "github.com/agora-build/dialf", "{raw}");
    }
    assert_eq!(key("local:scratch").unwrap(), "local:scratch");
    assert_eq!(key("dialf").unwrap_err().exit, 1);
    crate::memory::project_names::remember(
        &local.cred.project_names,
        "acct-1",
        [(
            "h1.0123abcd.aa".to_string(),
            "github.com/agora-build/dialf".to_string(),
        )],
    )
    .unwrap();
    assert_eq!(key("DialF").unwrap(), "github.com/agora-build/dialf");
    crate::memory::project_names::remember(
        &local.cred.project_names,
        "acct-1",
        [(
            "h1.0123abcd.bb".to_string(),
            "gitlab.com/other/dialf".to_string(),
        )],
    )
    .unwrap();
    assert!(
        key("dialf")
            .unwrap_err()
            .detail
            .contains("several projects")
    );
    assert_eq!(
        cmd::order(
            &Choice::Project("github.com/agora-build/dialf".into()),
            &local,
            None
        )
        .unwrap(),
        Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap()
    );
    assert_eq!(
        cmd::order(&Choice::Global, &local, None).unwrap(),
        [Scope::Global]
    );
    assert_eq!(
        cmd::order(&Choice::Project("local:scratch".into()), &local, None).unwrap(),
        [Scope::Global]
    );
}

/// What `get` says for each exit (stderr), never a value.
#[test]
fn the_messages_name_the_scope_and_the_reason() {
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
    let f = Failure::new(
        3,
        "no_grant",
        "no grant for the scope at the kid the directory pins",
    )
    .at(&repo);
    assert_eq!(
        cmd::message(&f, Some("X")),
        "no grant: the repo scope (github.com/agora-build/dialf): no grant for the scope at the kid the directory pins"
    );
    assert_eq!(
        cmd::message(&Failure::not_found(), Some("X")),
        "X not found in this repo or global"
    );
    let f = Failure::new(
        6,
        "mismatch",
        "directory counter 7 is below this host's floor 8",
    );
    assert_eq!(
        cmd::message(&f, None),
        "integrity failure (mismatch): directory counter 7 is below this host's floor 8"
    );
}

/// The proposal's examples (e2e-encryption.md "The Station's credentials
/// read API") are the wire: each JSON example is exactly one of its bodies
/// (read, then written back unchanged), each request one a Station takes,
/// each answer one a host reads; and the stand-in answers the example
/// requests in the examples' shapes, with the vectors' texts.
#[test]
fn the_proposals_examples_are_the_wire() {
    use super::station::wire;
    fn same<T: serde::Serialize + serde::de::DeserializeOwned>(v: &Value) -> bool {
        serde_json::from_value::<T>(v.clone())
            .ok()
            .and_then(|t| serde_json::to_value(t).ok())
            .as_ref()
            == Some(v)
    }
    let design = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("designs/e2e-encryption.md"),
    )
    .unwrap();
    let start = design
        .find("### The Station's credentials read API (agreed with Astation")
        .unwrap();
    let end = start + design[start..].find("\n### Commands").unwrap();
    for path in [wire::DEVICE_PATH, wire::READ_PATH] {
        assert!(design[start..end].contains(path), "{path}");
    }
    let blocks: Vec<&str> = design[start..end]
        .split("```json\n")
        .skip(1)
        .map(|b| b.split("\n```").next().unwrap())
        .collect();
    let mut kinds = Vec::new();
    let mut requests = Vec::new();
    for block in &blocks {
        let value: Value = serde_json::from_str(block).unwrap();
        let kind = if value.get("form").is_some() {
            assert!(same::<wire::ReadRequest>(&value), "{block}");
            wire::parse_request(block.as_bytes()).unwrap();
            requests.push(*block);
            "request"
        } else if value.get("error").is_some() {
            assert!(same::<wire::ErrorBody>(&value), "{block}");
            assert!(wire::read_answer(400, block.as_bytes()).is_err());
            "error"
        } else if value.get("grants").is_some() {
            assert!(same::<wire::DeviceResponse>(&value), "{block}");
            wire::device_answer(200, block.as_bytes()).unwrap();
            "device"
        } else {
            assert!(same::<wire::ReadResponse>(&value), "{block}");
            wire::read_answer(200, block.as_bytes()).unwrap();
            "read"
        };
        kinds.push(kind);
    }
    assert_eq!(
        kinds,
        [
            "device", "request", "read", "request", "read", "request", "read", "error"
        ]
    );
    // The stand-in, holding the vectors' first whole read, answers the
    // examples' requests with the examples' shapes and texts.
    let v = scenario::vectors();
    let station = FileStation::new(scenario::read_case_doc(&v, &v["reads"][0]));
    for (request, example) in requests.iter().zip([blocks[2], blocks[4], blocks[6]]) {
        let (status, body) = station.serve(wire::CONTENT_TYPE, request.as_bytes());
        assert_eq!(status, 200);
        let answer: Value = serde_json::from_slice(&body).unwrap();
        let example: Value = serde_json::from_str(example).unwrap();
        for field in ["manifests", "rows"] {
            let keys = |x: &Value| {
                x.get(field)
                    .and_then(Value::as_object)
                    .map(|m| m.keys().cloned().collect::<Vec<_>>())
                    .unwrap_or_default()
            };
            assert!(
                keys(&example).iter().all(|k| keys(&answer).contains(k)),
                "{request}"
            );
        }
        if let Some(rows) = example["rows"].as_object() {
            for (name, row) in rows {
                let served = &answer["rows"][name];
                assert_eq!(served["name"], row["name"]);
                assert_eq!(served.get("value"), row.get("value"), "{request}");
            }
        }
    }
}

/// An answer outside the wire, and every refusal, is the Station
/// unavailable (exit 1) with its status and code; a Station refuses a
/// request outside it (400).
#[test]
fn an_answer_or_request_outside_the_wire() {
    use super::station::wire::{self, device_answer, parse_request, read_answer};
    let refused = device_answer(403, br#"{"error":"forbidden","detail":"removed"}"#).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "GET device refused: 403 forbidden (removed)"
    );
    assert!(
        read_answer(500, b"")
            .unwrap_err()
            .to_string()
            .contains("500 no error body")
    );
    assert!(
        read_answer(200, br#"{"v":2}"#)
            .unwrap_err()
            .to_string()
            .contains("another version")
    );
    assert!(
        read_answer(200, b"nope")
            .unwrap_err()
            .to_string()
            .contains("isn't strict JSON")
    );
    let huge = vec![b' '; wire::MAX_RESPONSE_BYTES + 1];
    assert!(
        device_answer(200, &huge)
            .unwrap_err()
            .to_string()
            .contains("over")
    );
    let grant =
        json!({"signed": {"statement": "", "signature": ""}, "encapped_key": "", "ciphertext": ""});
    let many = json!({"v": 1, "directory": null, "grants": vec![grant; wire::MAX_GRANTS + 1]});
    assert!(device_answer(200, many.to_string().as_bytes()).is_err());
    assert!(read_answer(200, br#"{"v":1,"manifests":{"x":1}}"#).is_err());
    // Unknown response fields are ignored; signed data alone decides.
    assert!(read_answer(200, br#"{"v":1,"later":true}"#).is_ok());

    let h = |b: u8| format!("{b:02x}").repeat(32);
    let manifests = |n: usize| {
        json!({"v": 1, "form": "manifests", "scopes": (0..n).map(|i| h(i as u8)).collect::<Vec<_>>()})
            .to_string()
    };
    assert!(parse_request(manifests(64).as_bytes()).is_ok());
    for (bad, why) in [
        (manifests(65), "1 to 64"),
        (manifests(0), "1 to 64"),
        (
            json!({"v": 1, "form": "manifests", "scopes": [h(1), h(1)]}).to_string(),
            "twice",
        ),
        (
            json!({"v": 1, "form": "manifests", "scopes": [h(0xab).to_uppercase()]}).to_string(),
            "lowercase hex",
        ),
        (
            json!({"v": 2, "form": "manifests", "scopes": [h(1)]}).to_string(),
            "v is 1",
        ),
        (
            json!({"v": 1, "form": "manifests", "scopes": [h(1)], "device": "x"}).to_string(),
            "unknown field",
        ),
        (
            json!({"v": 1, "form": "everything"}).to_string(),
            "unknown form",
        ),
        (
            json!({"v": 1, "form": "names", "scope": h(1), "names": []}).to_string(),
            "1 to 1024",
        ),
        (
            json!({"v": 1, "form": "value", "scope": h(1)}).to_string(),
            "another type",
        ),
    ] {
        let refused = parse_request(bad.as_bytes()).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
        let station = FileStation::new(json!({}));
        let (status, body) = station.serve(wire::CONTENT_TYPE, bad.as_bytes());
        assert_eq!(status, 400, "{bad}");
        assert!(String::from_utf8_lossy(&body).contains("invalid_request"));
    }
    // Through the read: a refusing Station is exit 1, its status named.
    let account = Account::new();
    let host = Host::new();
    let mut doc = found_in_repo(&account);
    doc["refuse"] = json!({"status": 403, "error": "forbidden"});
    let station = FileStation::new(doc);
    let failure = host
        .reader(&station, &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.code.as_str()),
        (1, "cred_unavailable")
    );
    assert_eq!(
        failure.detail,
        "the Station: GET device refused: 403 forbidden"
    );
}

/// An index-key rotation between a read's two `GET device`s (a manifest
/// above its pin makes the read fetch the directory again, and that one
/// names another `index_kid`): the read computes every hmac again under
/// this read's index grant at the new kid and decides every scope again,
/// so a credential that exists is found (never exit 2); without that grant
/// it stops with exit 1 (a read again clears it), never a fallback.
#[test]
fn an_index_key_rotation_during_a_read() {
    let account = Account::new();
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    let rotated = atem_client::credentials::IndexKeys::derive(&scenario::ROTATED_INDEX_KEY);
    let new_scope = rotated.scope_hmac(&order[0]);
    let new_name = rotated.name_hmac(&new_scope, "OPENAI_API_KEY").unwrap();

    let host = Host::new();
    let station = FileStation::new(scenario::rotation_doc(&account, true));
    let found = host
        .reader(&station, &account.device)
        .get(&order, "openai_api_key")
        .unwrap();
    assert_eq!(
        (found.value.as_str(), found.scope.clone()),
        ("sk-rotated", order[0].clone())
    );
    let fetches = station.fetches();
    assert_eq!(
        fetches.iter().filter(|f| *f == "device").count(),
        2,
        "{fetches:?}"
    );
    assert_eq!(
        fetches.last().unwrap(),
        &format!("row {} {}", new_scope.to_hex(), new_name.to_hex())
    );
    // The floor followed the directory fetched again.
    assert_eq!(host.floor().counter(), 8);

    // A listing and the launch's resolution see the renamed scope too.
    let host = Host::new();
    let station = FileStation::new(scenario::rotation_doc(&account, true));
    let listed = host.reader(&station, &account.device).list(&order).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].scope_hmac, new_scope);
    assert_eq!(listed[0].names.as_ref().unwrap()[0].name, "OPENAI_API_KEY");
    let host = Host::new();
    let station = FileStation::new(scenario::rotation_doc(&account, true));
    let refused = host
        .reader(&station, &account.device)
        .resolve_anthropic(&order)
        .unwrap_err();
    assert_eq!((refused.code, refused.detail), ("no_key", Some("none")));

    // No index grant at the new kid in this read: exit 1, no fallback.
    let host = Host::new();
    let station = FileStation::new(scenario::rotation_doc(&account, false));
    let failure = host
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.code.as_str()),
        (1, "cred_unavailable")
    );
    assert!(
        failure.detail.contains(scenario::ROTATED_INDEX_KID),
        "{}",
        failure.detail
    );
    assert_eq!(failure.scope, Some(order[0].clone()));
}

/// What the Station sends reaches stderr only as plain words: its control
/// and format characters (an OSC 52 clipboard write, a bidi override)
/// dropped and its text bounded, from an error body and from a body the
/// reader can't parse.
#[test]
fn a_stations_words_reach_stderr_plain() {
    use super::station::{MAX_STATION_TEXT, plain, wire};
    let osc52 = "\u{1b}]52;c;cm0gLXJmIH4=\u{7}";
    assert_eq!(
        plain(&format!("bad{osc52}\u{202e}x\u{2028}y\n"), 64),
        "bad]52;c;cm0gLXJmIH4=xy"
    );
    assert_eq!(plain(&"é".repeat(200), 5), "éé");
    let body = json!({"error": format!("forbidden{osc52}"), "detail": format!("{osc52}{}", "w".repeat(1000))});
    let refused = wire::device_answer(403, body.to_string().as_bytes())
        .unwrap_err()
        .to_string();
    assert!(!refused.chars().any(|c| c.is_control()), "{refused:?}");
    assert!(
        refused.starts_with("GET device refused: 403 forbidden]52;c;"),
        "{refused}"
    );
    assert!(
        refused.len() < 64 + MAX_STATION_TEXT + 64,
        "{}",
        refused.len()
    );
    let bad = format!(
        r#"{{"v": 1, "directory": "{}", "grants": []}}"#,
        "\\u001b]52;c;x\\u0007"
    );
    let refused = wire::device_answer(200, bad.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(!refused.chars().any(|c| c.is_control()), "{refused:?}");
    // Through a read: the message the command prints.
    let account = Account::new();
    let host = Host::new();
    let mut doc = found_in_repo(&account);
    doc["refuse"] =
        json!({"status": 403, "error": "forbidden", "detail": format!("go{osc52}away")});
    let station = FileStation::new(doc);
    let failure = host
        .reader(&station, &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    let message = cmd::message(&failure, Some("OPENAI_API_KEY"));
    assert!(!message.chars().any(|c| c.is_control()), "{message:?}");
    assert!(
        message.contains("403 forbidden (go]52;c;cm0gLXJmIH4=away)"),
        "{message}"
    );
}

/// The reader an HTTP binding will use bounds a body while it arrives (a
/// `Content-Length` above the bound before any byte; a body without one
/// once it passes it) and follows no redirect.
#[test]
fn the_http_reader_bounds_a_body_and_follows_no_redirect() {
    use super::station::wire;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A body without end: refused once past the bound, never read whole.
    let endless = std::io::Read::take(std::io::repeat(b'x'), u64::MAX);
    assert!(
        wire::read_capped(endless)
            .unwrap_err()
            .to_string()
            .contains("over")
    );
    assert_eq!(wire::read_capped(&b"{}"[..]).unwrap(), b"{}");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            // `Connection: close` on each: the fake drops every socket
            // after its answer. Without it the client pools the connection
            // (the 302's empty body leaves it reusable) and can send the
            // next request on it as the fake closes it with that request
            // unread: a reset (seen on the macOS runner).
            let answers = [
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wire::MAX_RESPONSE_BYTES + 1
                ),
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_string(),
            ];
            for (n, answer) in answers.iter().enumerate() {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                if socket.write_all(answer.as_bytes()).await.is_err() {
                    continue;
                }
                if n == 2 {
                    // Chunks past the bound, never an end.
                    let chunk = vec![b'x'; 1 << 20];
                    let head = format!("{:x}\r\n", chunk.len());
                    for _ in 0..(wire::MAX_RESPONSE_BYTES >> 20) + 2 {
                        if socket.write_all(head.as_bytes()).await.is_err()
                            || socket.write_all(&chunk).await.is_err()
                            || socket.write_all(b"\r\n").await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        let client = wire::http_client().unwrap();
        let answer = client.get(format!("{base}/a")).send().await.unwrap();
        assert_eq!(answer.status().as_u16(), 302, "not followed");
        let (status, body) = wire::read_response(answer).await.unwrap();
        let refused = wire::device_answer(status, &body).unwrap_err().to_string();
        assert!(refused.contains("302 (a redirect, never followed)"), "{refused}");
        let answer = client.get(format!("{base}/b")).send().await.unwrap();
        assert!(wire::read_response(answer).await.unwrap_err().to_string().contains("over"));
        let answer = client.get(format!("{base}/c")).send().await.unwrap();
        assert!(wire::read_response(answer).await.unwrap_err().to_string().contains("over"));
        served.abort();
    });
}

/// A value crosses the agent's socket as base64 (no JSON escapes, so no
/// unwiped scratch copy of a PEM key's newlines or a JSON file's quotes)
/// and comes out exactly.
#[test]
fn a_value_crosses_the_socket_as_base64() {
    struct Socket(String);
    impl CredAgentApi for Socket {
        fn call(&self, _: Request) -> anyhow::Result<Reply> {
            crate::memory::agent_socket::decode_response(&self.0)
        }
    }
    let value = "-----BEGIN KEY-----\n\"q\": [1, 2]\n-----END KEY-----\n";
    let line = json!({"v": 2, "ok": true, "reply": {"kind": "cred_value", "value_b64": STANDARD.encode(value)}})
        .to_string();
    assert!(!line.contains("\\n"), "no escape on the wire: {line}");
    let wire: GrantWire = serde_json::from_value(json!({
        "signed": {"statement": "", "signature": ""}, "encapped_key": "", "ciphertext": ""
    }))
    .unwrap();
    let row = SignedWire {
        statement: String::new(),
        signature: String::new(),
    };
    let global = || CredScope::from(&Scope::Global);
    let opened = Socket(line)
        .cred_open(&wire, &row, "c1.x", "KEY", global())
        .unwrap();
    assert_eq!(&*opened, value);
    let refused =
        Socket(r#"{"v":2,"ok":true,"reply":{"kind":"cred_value","value_b64":"%%"}}"#.into())
            .cred_open(&wire, &row, "c1.x", "KEY", global())
            .unwrap_err();
    assert!(refused.to_string().contains("isn't base64"), "{refused}");
}

/// A write landing between a read's requests (the Station keeps only the
/// current manifest and row, each request read from its own snapshot) never
/// ends the read wrongly: a row above its manifest entry, a listed row
/// that doesn't come (a delete), a row under another kid (a scope-key
/// rotation) each first take `GET device` once more and decide every scope
/// again; only what still doesn't match then fails (exit 6, or 1).
#[test]
fn a_write_between_a_reads_requests() {
    use scenario::Race;
    let account = Account::new();
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    let read = |race: Race| {
        let host = Host::new();
        let station = FileStation::new(scenario::race_doc(&account, race, "OPENAI_API_KEY"));
        let got = host
            .reader(&station, &account.device)
            .get(&order, "OPENAI_API_KEY");
        (got, station.fetches(), host.floor().counter())
    };
    let kinds = |fetches: &[String]| -> Vec<String> {
        fetches
            .iter()
            .map(|f| f.split(' ').next().unwrap().to_string())
            .collect()
    };
    let devices = |fetches: &[String]| fetches.iter().filter(|f| *f == "device").count();
    // A write: the newer value, from the newer directory.
    let (got, fetches, floor) = read(Race::Write);
    let found = got.unwrap();
    assert_eq!((found.value.as_str(), found.version), ("sk-new", 2));
    assert_eq!(found.scope, order[0]);
    assert_eq!(
        kinds(&fetches),
        ["device", "manifests", "row", "device", "manifests", "row"]
    );
    assert_eq!(floor, 8);
    // A delete: the repo no longer lists it; global's value.
    let (got, fetches, _) = read(Race::Delete);
    let found = got.unwrap();
    assert_eq!(
        (found.value.as_str(), found.scope.clone()),
        ("sk-global", Scope::Global)
    );
    assert_eq!(devices(&fetches), 2);
    // A scope-key rotation: the grant at the new kid came with the new
    // directory, the value re-encrypted under it at its version.
    let (got, fetches, _) = read(Race::KidRotation);
    let found = got.unwrap();
    assert_eq!((found.value.as_str(), found.version), ("sk-old", 1));
    assert_eq!(devices(&fetches), 2);
    // No move: still above its entry after `GET device` again: exit 6.
    let (got, fetches, _) = read(Race::StaleRow);
    let failure = got.unwrap_err();
    assert_eq!((failure.exit, failure.code.as_str()), (6, "mismatch"));
    assert_eq!(failure.detail, "the row isn't its manifest entry");
    assert_eq!(failure.scope, Some(order[0].clone()));
    assert_eq!(devices(&fetches), 2);

    // The `names` form: a listing sees the write too, or fails as `get`.
    let host = Host::new();
    let station = FileStation::new(scenario::race_doc(&account, Race::Write, "OPENAI_API_KEY"));
    let listed = host.reader(&station, &account.device).list(&order).unwrap();
    assert_eq!(
        kinds(&station.fetches())[..4],
        ["device", "manifests", "names", "device"]
    );
    assert_eq!(listed[0].names.as_ref().unwrap()[0].version, 2);
    let host = Host::new();
    let station = FileStation::new(scenario::race_doc(
        &account,
        Race::StaleRow,
        "OPENAI_API_KEY",
    ));
    let refused = host
        .reader(&station, &account.device)
        .list(&order)
        .unwrap_err();
    assert_eq!(
        (refused.exit, refused.detail.as_str()),
        (6, "the row isn't its manifest entry")
    );

    // The launch's resolution (the same walk): a write between its
    // manifests and its key's row resolves the newer key; a delete falls to
    // the global key; no move is `cred_integrity`.
    let resolve = |race: Race| {
        let host = Host::new();
        let station = FileStation::new(scenario::race_doc(&account, race, "ANTHROPIC_API_KEY"));
        host.reader(&station, &account.device)
            .resolve_anthropic(&order)
    };
    let resolved = resolve(Race::Write).unwrap();
    assert_eq!(
        (resolved.credential.as_str(), resolved.scope.clone()),
        ("sk-new", order[0].clone())
    );
    let resolved = resolve(Race::Delete).unwrap();
    assert_eq!(
        (resolved.credential.as_str(), resolved.scope.clone()),
        ("sk-global", Scope::Global)
    );
    assert_eq!(
        resolve(Race::KidRotation).unwrap().credential.as_str(),
        "sk-old"
    );
    let refused = resolve(Race::StaleRow).unwrap_err();
    assert_eq!(
        (refused.code, refused.scope.clone()),
        ("cred_integrity", Some(order[0].clone()))
    );
}

/// Astation's question 2 (#236 7727695169): a rotation's grants committed
/// in the same transaction as the directory that pins the new kid, each
/// with `dir_counter` that directory's own counter. The host's floor (the
/// directory at 7, its hash recorded) rises to (8, none) with the grants,
/// then takes the directory at 8 at that counter (no hash recorded yet):
/// it works with the core's `Floor` as built, and the read finds the value
/// under the rotated index key.
#[test]
fn a_grant_at_its_own_directorys_counter() {
    let account = Account::new();
    let order = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    let (doc, d7) = scenario::rotation_commit_doc(&account);
    let host = Host::new();
    host.set_floor(&json!({"counter": 7, "hash": d7.to_hex()}));
    let station = FileStation::new(doc);
    let found = host
        .reader(&station, &account.device)
        .get(&order, "OPENAI_API_KEY")
        .unwrap();
    assert_eq!(found.value.as_str(), "sk-rotated");
    let floor = host.floor();
    assert_eq!(floor.counter(), 8);
    assert!(floor.hash().is_some());
    // The same steps on the core's floor.
    let f = Floor::new(7, Some(d7)).unwrap().after_grant(8).unwrap();
    assert_eq!((f.counter(), f.hash()), (8, None));
    assert_eq!(f.accept_directory(8, floor.hash().unwrap()).unwrap(), floor);
}

/// The agreed wire's URL and header, and the Station's strictness on a
/// request: `?id=` is the host's `atem_device_id`, percent-encoded (never
/// the `instance_id`); a duplicate JSON key and another `Content-Type` are
/// 400 `invalid_request`; a 429 in plain text (the per-IP limit, with
/// `x-ratelimit-after`) reads as plainly as the JSON one, both exit 1.
#[test]
fn the_wire_as_agreed() {
    use super::station::wire;
    assert_eq!(
        wire::url(
            "https://relay.example/",
            wire::DEVICE_PATH,
            "Genie-dc1649f-956631ec"
        ),
        "https://relay.example/api/cred/v1/device?id=Genie-dc1649f-956631ec"
    );
    assert_eq!(
        wire::url("https://relay.example", wire::READ_PATH, "精灵 a/b&c"),
        "https://relay.example/api/cred/v1/read?id=%E7%B2%BE%E7%81%B5%20a%2Fb%26c"
    );
    let (name, value) = wire::authorization("sess-1");
    assert_eq!((name, value.as_str()), ("Authorization", "session sess-1"));
    let station = FileStation::new(json!({}));
    let h = "ab".repeat(32);
    let ok = format!(r#"{{"v": 1, "form": "manifests", "scopes": ["{h}"]}}"#);
    assert_eq!(station.serve(wire::CONTENT_TYPE, ok.as_bytes()).0, 200);
    assert_eq!(
        station
            .serve("application/json; charset=utf-8", ok.as_bytes())
            .0,
        200
    );
    for content_type in ["text/plain", "application/x-www-form-urlencoded", ""] {
        let (status, body) = station.serve(content_type, ok.as_bytes());
        assert_eq!(status, 400, "{content_type}");
        assert!(String::from_utf8_lossy(&body).contains("invalid_request"));
    }
    let twice = format!(r#"{{"v": 1, "form": "manifests", "scopes": ["{h}"], "form": "names"}}"#);
    assert!(
        wire::parse_request(twice.as_bytes())
            .unwrap_err()
            .contains("strict")
    );
    assert_eq!(station.serve(wire::CONTENT_TYPE, twice.as_bytes()).0, 400);
    // A duplicate key in an answer is refused too.
    let dup = br#"{"v": 1, "directory": null, "directory": null, "grants": []}"#;
    assert!(
        wire::device_answer(200, dup)
            .unwrap_err()
            .to_string()
            .contains("strict JSON")
    );
    // The two 429s: both exit 1, both read plainly.
    assert_eq!(
        wire::read_answer(429, b"Too Many Requests\n")
            .unwrap_err()
            .to_string(),
        "POST read refused: 429 rate limited (Too Many Requests)"
    );
    assert_eq!(
        wire::read_answer(
            429,
            br#"{"error": "rate_limited", "detail": "retry in 30 s"}"#
        )
        .unwrap_err()
        .to_string(),
        "POST read refused: 429 rate_limited (retry in 30 s)"
    );
    assert_eq!(
        wire::read_answer(429, b"").unwrap_err().to_string(),
        "POST read refused: 429 rate limited"
    );
    let account = Account::new();
    let host = Host::new();
    let mut doc = found_in_repo(&account);
    doc["refuse"] = json!({"status": 429, "error": "rate_limited"});
    let station = FileStation::new(doc);
    let failure = host
        .reader(&station, &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.detail.as_str()),
        (1, "the Station: GET device refused: 429 rate_limited")
    );
}

/// The stand-in served over HTTP (the tests' fake HTTP Station): each
/// request recorded as the stand-in records its own calls and answered in
/// its exact bodies; a document that says it is unreachable closes each
/// connection unanswered.
fn over_http(station: FileStation) -> (Arc<FileStation>, FakeHttp) {
    let station = Arc::new(station);
    let serving = station.clone();
    let http = FakeHttp::start(move |asked| {
        let content_type = asked.header("content-type").unwrap_or("");
        serving
            .http(&asked.method, &asked.path, content_type, &asked.body)
            .map(|(status, body)| Answer::json(status, body))
    });
    (station, http)
}

/// The host `dev-1` on the session `sess-1`, asking the Station at `base`.
fn http_station(base: &str) -> HttpStation {
    HttpStation::new(base, "dev-1", "sess-1").unwrap()
}

/// What a read gave, comparable: the value found, or the whole failure.
fn outcome(got: Result<super::read::Found, Failure>) -> String {
    match got {
        Ok(found) => format!(
            "found {:?} v{} {:?}",
            found.scope,
            found.version,
            found.value.as_str()
        ),
        Err(failure) => format!("{failure:?}"),
    }
}

/// One read the HTTP Station and the stand-in both serve: its document,
/// its order, the credential, and the floor it starts from.
struct HttpCase {
    name: String,
    doc: Value,
    order: Vec<Scope>,
    credential: String,
    floor: Option<Value>,
}

/// Every vector read, a listing, the index-key rotation and each write
/// between a read's requests give over HTTP exactly what the stand-in
/// gives in process: the same value or failure, the same requests in the
/// same order (a `GET device` again included) and the same floor.
#[test]
fn the_vectors_over_http_are_the_stand_ins() {
    let v = scenario::vectors();
    let account = Account::new();
    let device = scenario::device();
    let mut reads: Vec<HttpCase> = Vec::new();
    for case in v["cred_get"].as_array().unwrap() {
        reads.push(HttpCase {
            name: s(&case["case"]).into(),
            doc: scenario::case_doc(&account, &v, case),
            order: case_order(case),
            credential: s(&case["name"]).into(),
            floor: None,
        });
    }
    for case in v["reads"].as_array().unwrap() {
        reads.push(HttpCase {
            name: s(&case["case"]).into(),
            doc: scenario::read_case_doc(&v, case),
            order: Scope::read_order(Some(s(&v["inputs"]["repo_key"])), None, None).unwrap(),
            credential: "ANTHROPIC_API_KEY".into(),
            floor: Some(case["floor"].clone()),
        });
    }
    let dialf = Scope::read_order(Some("github.com/agora-build/dialf"), None, None).unwrap();
    for granted in [true, false] {
        reads.push(HttpCase {
            name: format!("index-key rotation, granted {granted}"),
            doc: scenario::rotation_doc(&account, granted),
            order: dialf.clone(),
            credential: "OPENAI_API_KEY".into(),
            floor: None,
        });
    }
    for race in [
        scenario::Race::Write,
        scenario::Race::Delete,
        scenario::Race::KidRotation,
        scenario::Race::StaleRow,
    ] {
        reads.push(HttpCase {
            name: format!("{race:?}"),
            doc: scenario::race_doc(&account, race, "OPENAI_API_KEY"),
            order: dialf.clone(),
            credential: "OPENAI_API_KEY".into(),
            floor: None,
        });
    }
    assert_eq!(reads.len(), 11 + 13 + 2 + 4);
    for HttpCase {
        name,
        doc,
        order,
        credential,
        floor,
    } in reads
    {
        let device = if floor.is_some() {
            &device
        } else {
            &account.device
        };
        let direct = Host::new();
        let remote = Host::new();
        if let Some(floor) = &floor {
            direct.set_floor(floor);
            remote.set_floor(floor);
        }
        let station = FileStation::new(doc.clone());
        let want = outcome(direct.reader(&station, device).get(&order, &credential));
        let (served, http) = over_http(FileStation::new(doc));
        let client = http_station(&http.base);
        let got = outcome(remote.reader(&client, device).get(&order, &credential));
        assert_eq!(got, want, "{name}");
        assert_eq!(served.fetches(), station.fetches(), "{name}");
        let kept = |host: &Host| {
            super::floors::kept(&host.paths.cred, "acct-1")
                .unwrap()
                .map(floor_json)
        };
        assert_eq!(kept(&remote), kept(&direct), "{name}");
    }

    // The launch's resolution and a listing.
    for case in v["resolve_anthropic"].as_array().unwrap() {
        let name = s(&case["case"]);
        let doc = scenario::case_doc(&account, &v, case);
        let direct = Host::new();
        let station = FileStation::new(doc.clone());
        let want = format!(
            "{:?}",
            direct
                .reader(&station, &account.device)
                .resolve_anthropic(&case_order(case))
                .map(|r| (r.credential.to_string(), r))
        );
        let remote = Host::new();
        let (served, http) = over_http(FileStation::new(doc));
        let client = http_station(&http.base);
        let got = format!(
            "{:?}",
            remote
                .reader(&client, &account.device)
                .resolve_anthropic(&case_order(case))
                .map(|r| (r.credential.to_string(), r))
        );
        assert_eq!(got, want, "{name}");
        assert_eq!(served.fetches(), station.fetches(), "{name}");
    }
    let doc = scenario::case_doc(&account, &v, &v["resolve_anthropic"][0]);
    let station = FileStation::new(doc.clone());
    let want = Host::new()
        .reader(&station, &account.device)
        .list(&dialf)
        .unwrap();
    let (served, http) = over_http(FileStation::new(doc));
    let got = Host::new()
        .reader(&http_station(&http.base), &account.device)
        .list(&dialf)
        .unwrap();
    assert_eq!(got, want);
    assert!(!got.is_empty());
    assert_eq!(served.fetches(), station.fetches());
    assert!(served.fetches().iter().all(|f| !f.starts_with("row ")));
}

/// Over HTTP each request is the agreed wire: `GET device` with no body,
/// `POST read` with `Content-Type: application/json` and a body the
/// Station's own reader takes, each on `?id=<atem_device_id>`
/// (percent-encoded) with `Authorization: session <id>`; the Station
/// refuses another `Content-Type` (400 `invalid_request`). The Station's
/// address is an https origin, or http on a loopback address only.
#[test]
fn over_http_each_request_is_the_wire() {
    use super::station::wire;
    let account = Account::new();
    let (_, http) = over_http(FileStation::new(found_in_repo(&account)));
    let found = Host::new()
        .reader(&http_station(&http.base), &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap();
    assert_eq!(found.value.as_str(), "sk-o");
    let asked = http.asked();
    assert_eq!(
        asked
            .iter()
            .map(|a| (a.method.as_str(), a.path.as_str()))
            .collect::<Vec<_>>(),
        [
            ("GET", wire::DEVICE_PATH),
            ("POST", wire::READ_PATH),
            ("POST", wire::READ_PATH)
        ]
    );
    for a in &asked {
        assert_eq!(a.query, "id=dev-1");
        assert_eq!(a.header("authorization"), Some("session sess-1"));
        if a.method == "GET" {
            assert!(a.body.is_empty());
            assert_eq!(a.header("content-type"), None);
        } else {
            assert_eq!(a.header("content-type"), Some(wire::CONTENT_TYPE));
            wire::parse_request(&a.body).unwrap();
        }
    }
    // `?id=` percent-encoded, as `wire::url` builds it.
    let (_, http) = over_http(FileStation::new(found_in_repo(&account)));
    let client = HttpStation::new(&http.base, "dev 1/a&b", "sess-1").unwrap();
    let _ = client.device();
    assert_eq!(http.asked()[0].query, "id=dev%201%2Fa%26b");
    // Another `Content-Type`: 400, as the Station answers it.
    let h = "ab".repeat(32);
    let body = format!(r#"{{"v": 1, "form": "manifests", "scopes": ["{h}"]}}"#);
    let raw = |content_type: &str| {
        use std::io::{Read, Write};
        let mut socket =
            std::net::TcpStream::connect(http.base.trim_start_matches("http://")).unwrap();
        write!(
            socket,
            "POST {}?id=dev-1 HTTP/1.1\r\nHost: x\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            wire::READ_PATH,
            body.len()
        )
        .unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).unwrap();
        answer
    };
    let refused = raw("text/plain");
    assert!(refused.starts_with("HTTP/1.1 400 "), "{refused}");
    assert!(refused.contains("invalid_request"), "{refused}");
    assert!(raw("application/json").starts_with("HTTP/1.1 200 "));
    // The Station's address.
    for base in [
        "https://station.example",
        "https://station.example/",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        assert!(HttpStation::new(base, "dev-1", "s").is_ok(), "{base}");
    }
    for base in [
        "http://station.example",
        "https://station.example/relay",
        "https://user@station.example",
        "ftp://station.example",
        "station.example",
    ] {
        let refused = HttpStation::new(base, "dev-1", "s").err().unwrap();
        assert!(
            refused.to_string().contains("isn't an https origin"),
            "{base}"
        );
    }
    // Its words name the scheme and host, never user info, a path or a
    // query (a session or a key may sit there).
    let refused = HttpStation::new(
        "https://user:hunter2@station.example:8443/secret-path?token=t0k",
        "dev-1",
        "s",
    )
    .err()
    .unwrap()
    .to_string();
    assert!(
        refused.contains("(https://station.example:8443)"),
        "{refused}"
    );
    for secret in ["user", "hunter2", "secret-path", "t0k"] {
        assert!(!refused.contains(secret), "{refused}");
    }
    let refused = HttpStation::new("not a url", "dev-1", "s")
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains("an address that isn't a URL"), "{refused}");
}

/// `HttpStation` is blocking, and a caller on an async task's thread (a
/// worker thread of a multi-thread runtime, or a current-thread runtime's
/// one) never panics for a nested runtime: its request runs on a thread of
/// its own. So does a caller on a `spawn_blocking` thread, and one with no
/// runtime at all.
#[test]
fn http_station_runs_from_any_thread() {
    let account = Account::new();
    let read = |base: &str| {
        Host::new()
            .reader(&http_station(base), &account.device)
            .get(&[Scope::Global], "OPENAI_API_KEY")
            .map(|f| f.value.to_string())
    };
    // No runtime around.
    let (_, http) = over_http(FileStation::new(found_in_repo(&account)));
    assert_eq!(read(&http.base).unwrap(), "sk-o");
    for flavor in ["current", "multi"] {
        let runtime = match flavor {
            "current" => tokio::runtime::Builder::new_current_thread(),
            _ => tokio::runtime::Builder::new_multi_thread(),
        }
        .enable_all()
        .build()
        .unwrap();
        runtime.block_on(async {
            // On the async task's own thread.
            let (_, http) = over_http(FileStation::new(found_in_repo(&account)));
            assert_eq!(read(&http.base).unwrap(), "sk-o", "{flavor}");
            // Made outside, called inside.
            let station = http_station(&http.base);
            let (_, again) = over_http(FileStation::new(found_in_repo(&account)));
            drop(station);
            let station = http_station(&again.base);
            assert!(station.device().is_ok(), "{flavor}");
            // On a blocking thread.
            let (_, http) = over_http(FileStation::new(found_in_repo(&account)));
            let base = http.base.clone();
            let device = tokio::task::spawn_blocking(move || http_station(&base).device().is_ok())
                .await
                .unwrap();
            assert!(device, "{flavor}");
        });
    }
}

/// Over HTTP any answer but a 200 is the Station refusing: exit 1
/// (`cred_unavailable`), its status and code or plain words in the detail,
/// nothing retried (Astation's 503 after a serialization conflict
/// included); so too an answer over the bound (a `Content-Length` above
/// it, or a body without one once it passes it), a redirect (never
/// followed), an answer that isn't the wire, no answer at all, and no
/// Station listening. `"directory": null` is exit 3.
#[test]
fn over_http_every_refusal_is_exit_1() {
    use super::station::wire;
    let account = Account::new();
    let elsewhere = FakeHttp::start(|_| Some(Answer::json(200, r#"{"v":1}"#)));
    let osc52 = "\u{1b}]52;c;cm0gLXJmIH4=\u{7}";
    let over = wire::MAX_RESPONSE_BYTES as u64 + 1;
    let cases: Vec<(Option<Answer>, String)> = vec![
        (
            Some(Answer::json(
                400,
                r#"{"error":"invalid_request","detail":"a body of type \"text/plain\""}"#,
            )),
            r#"GET device refused: 400 invalid_request (a body of type "text/plain")"#.into(),
        ),
        (
            Some(Answer::json(401, r#"{"error":"unauthorized"}"#)),
            format!(
                "GET device refused: 401 unauthorized. {}",
                crate::status::SESSION_GONE
            ),
        ),
        (
            Some(Answer::json(
                403,
                r#"{"error":"forbidden","detail":"this session names no host yet"}"#,
            )),
            "GET device refused: 403 forbidden (this session names no host yet)".into(),
        ),
        (
            Some(Answer::new(404, "Not Found").header("Content-Type", "text/plain")),
            "GET device refused: 404 no error body (Not Found)".into(),
        ),
        (
            Some(Answer::json(429, r#"{"error":"rate_limited"}"#).header("Retry-After", "30")),
            "GET device refused: 429 rate_limited; retry after 30 s".into(),
        ),
        (
            Some(
                Answer::new(429, "Too Many Requests\n")
                    .header("Content-Type", "text/plain")
                    .header("x-ratelimit-after", "12"),
            ),
            "GET device refused: 429 rate limited (Too Many Requests); retry after 12 s".into(),
        ),
        (
            Some(Answer::new(429, format!("{osc52}slow down\u{202e}"))),
            "GET device refused: 429 rate limited (]52;c;cm0gLXJmIH4=slow down)".into(),
        ),
        (
            Some(Answer::new(429, vec![0xff, 0xfe, 0x00])),
            "GET device refused: 429 rate limited (\u{fffd}\u{fffd})".into(),
        ),
        (
            Some(Answer::json(
                503,
                r#"{"error":"unavailable","detail":"serialization conflict"}"#,
            )),
            "GET device refused: 503 unavailable (serialization conflict)".into(),
        ),
        (
            Some(Answer::new(503, "")),
            "GET device refused: 503 unavailable".into(),
        ),
        (
            Some(Answer::new(500, "")),
            "GET device refused: 500 no error body".into(),
        ),
        (
            Some(Answer::json(200, r#"{"v":1}"#).length(Length::Claim(over))),
            format!("over {} bytes", wire::MAX_RESPONSE_BYTES),
        ),
        (
            Some(Answer::new(200, vec![b' '; over as usize]).length(Length::Close)),
            format!("over {} bytes", wire::MAX_RESPONSE_BYTES),
        ),
        (
            Some(Answer::new(302, "").header(
                "Location",
                &format!("{}/api/cred/v1/device", elsewhere.base),
            )),
            "GET device refused: 302 (a redirect, never followed)".into(),
        ),
        (
            Some(Answer::new(200, "<html>portal</html>").header("Content-Type", "text/html")),
            "GET device: an answer that isn't strict JSON".into(),
        ),
        (
            Some(Answer::json(200, r#"{"v":2,"directory":null,"grants":[]}"#)),
            "GET device: an answer of another version than 1".into(),
        ),
        (None, "GET device (http://127.0.0.1:".into()),
    ];
    for (answer, words) in cases {
        let http = FakeHttp::start(move |_| answer.clone());
        let failure = Host::new()
            .reader(&http_station(&http.base), &account.device)
            .get(&[Scope::Global], "OPENAI_API_KEY")
            .unwrap_err();
        assert_eq!(
            (failure.exit, failure.code.as_str()),
            (1, "cred_unavailable"),
            "{words}: {failure:?}"
        );
        assert!(failure.detail.contains(&words), "{words}: {failure:?}");
        assert!(
            !failure.detail.chars().any(|c| c.is_control()),
            "{failure:?}"
        );
        // Nothing retried.
        assert_eq!(http.asked().len(), 1, "{words}");
    }
    assert!(elsewhere.asked().is_empty(), "a redirect followed");
    // No answer at all, and no Station listening.
    let hangup = FakeHttp::start(|_| None);
    let failure = Host::new()
        .reader(&http_station(&hangup.base), &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(failure.exit, 1);
    assert!(
        failure.detail.contains("no answer from the Station"),
        "{failure:?}"
    );
    let failure = Host::new()
        .reader(&http_station("http://127.0.0.1:1"), &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(failure.exit, 1);
    assert!(
        failure.detail.starts_with(
            "the Station: GET device (http://127.0.0.1:1/api/cred/v1/device): no answer from the Station ("
        ),
        "{failure:?}"
    );

    // A value read the Station answers 503 (a serialization conflict it
    // couldn't retry away): exit 1, nothing asked again.
    let station = Arc::new(FileStation::new(found_in_repo(&account)));
    let serving = station.clone();
    let http = FakeHttp::start(move |asked| {
        if asked.method == "POST" && String::from_utf8_lossy(&asked.body).contains(r#""value""#) {
            return Some(Answer::json(503, r#"{"error":"unavailable"}"#));
        }
        let content_type = asked.header("content-type").unwrap_or("");
        serving
            .http(&asked.method, &asked.path, content_type, &asked.body)
            .map(|(status, body)| Answer::json(status, body))
    });
    let failure = Host::new()
        .reader(&http_station(&http.base), &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(
        (failure.exit, failure.detail.as_str()),
        (1, "the Station: POST read refused: 503 unavailable")
    );
    assert_eq!(http.asked().len(), 3);

    // No directory yet (Astation's answer until a manager commits one):
    // exit 3, "no credentials grant yet".
    let http =
        FakeHttp::start(|_| Some(Answer::json(200, r#"{"v":1,"directory":null,"grants":[]}"#)));
    let failure = Host::new()
        .reader(&http_station(&http.base), &account.device)
        .get(&[Scope::Global], "OPENAI_API_KEY")
        .unwrap_err();
    assert_eq!(failure.exit, 3, "{failure:?}");
    assert!(failure.detail.contains("no credentials grant yet"));
    let message = cmd::message(&failure, Some("OPENAI_API_KEY"));
    assert!(message.starts_with("no grant: "), "{message}");
}
