//! `designs/protocol/fixtures/credentials/credentials-v1.json` through the
//! bindings (`atem_client_ffi::credentials`): the four scopes and the
//! references, the sealed values of each kind, the list of names, the agent
//! tools and the MCP servers, the `c1.` seals, the four statements built and verified against a
//! `MembershipLog` of `credentials/device-list-v1.json`, the grants' seals,
//! every refusal as `AtemError::Credential{code, detail}`, the values at
//! the cap, the whole reads, the floor sequence, the base-URL and key
//! rules, a manager's `CredStatementRequest` and synchronous signer
//! (purpose `Credentials`, a fresh confirmation every time), a whole
//! commit through `CredCommit` (purpose `CredentialsRoutine`, no
//! confirmation, exactly for the commits the core finds routine), a
//! commit's keys granted to hosts, and who holds which key.
// The provider-taking calls are the UniFFI layer's (default feature).
#![cfg(feature = "uniffi")]

use std::sync::{Arc, Mutex};

use atem_client::KeyProvider as _;
use atem_client::encoding::dec;
use atem_client::provider::KeyId;
use atem_client::{SignLabel, SigningInput, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::credentials::*;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::service::repo_key_of_remote;
use atem_client_ffi::types::{HostClock, PublicKeyData, SignRequest, SigningPurpose};
use serde_json::Value;

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/credentials/credentials-v1.json"
    ))
    .unwrap()
}

fn list_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/credentials/device-list-v1.json"
    ))
    .unwrap()
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    atem_client::encoding::hex(bytes)
}

/// The committed device list, as an app verifies it.
fn log() -> Arc<MembershipLog> {
    let f = list_file();
    MembershipLog::verify(
        s(&f["account_id"]),
        s(&f["genesis_hash"]),
        f["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect(),
        HostClock {
            wall_ms: u(&f["now"]["wall_ms"]),
            mono_ms: u(&f["now"]["mono_ms"]),
            boot_id: s(&f["now"]["boot_id"]),
        },
    )
    .unwrap()
}

fn device(v: &Value) -> CredDevice {
    CredDevice {
        device_id: s(&v["inputs"]["device_id"]),
        device_pub: unhex(&s(&v["derived"]["device_pub"])),
    }
}

fn signed(v: &Value) -> CredSigned {
    CredSigned {
        statement: unhex(&s(&v["statement"])),
        signature: unhex(&s(&v["signature"])),
    }
}

fn cred_code(e: &AtemError) -> (String, String) {
    match e {
        AtemError::Credential { code, detail } => (code.clone(), detail.clone()),
        other => panic!("not a credential refusal: {other:?}"),
    }
}

fn scope_kind(kind: &str) -> Option<CredScopeKind> {
    Some(match kind {
        "global" => CredScopeKind::Global,
        "host" => CredScopeKind::Host,
        "group" => CredScopeKind::Group,
        "repo" => CredScopeKind::Repo,
        _ => return None,
    })
}

/// A scope as the vectors show one: `{scope, id?}`.
fn scope_from(json: &Value) -> CredScope {
    CredScope {
        kind: scope_kind(json["scope"].as_str().unwrap())
            .unwrap_or_else(|| panic!("no such scope: {json}")),
        id: json["id"].as_str().map(str::to_owned),
    }
}

fn scopes_from(json: &Value) -> Vec<CredScope> {
    json.as_array().unwrap().iter().map(scope_from).collect()
}

/// The scope a vector names by its kind alone: the inputs' id for it.
fn scope_named(v: &Value, kind: &str) -> CredScope {
    let id = match kind {
        "global" => None,
        "host" => Some(s(&v["inputs"]["host_id"])),
        "group" => Some(s(&v["inputs"]["group_id"])),
        "repo" => Some(s(&v["inputs"]["repo_key"])),
        other => panic!("no such scope: {other}"),
    };
    CredScope {
        kind: scope_kind(kind).unwrap(),
        id,
    }
}

fn global() -> CredScope {
    CredScope {
        kind: CredScopeKind::Global,
        id: None,
    }
}

fn strings(json: &Value) -> Vec<String> {
    json.as_array()
        .map(|a| a.iter().map(s).collect())
        .unwrap_or_default()
}

/// A names list as the vectors show one.
fn list_from(json: &Value) -> CredNamesList {
    CredNamesList {
        entries: json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| CredListEntry {
                reference: s(&e["ref"]),
                service: e["service"].as_str().map(str::to_owned),
                description: s(&e["description"]),
                scopes: scopes_from(&e["scopes"]),
            })
            .collect(),
        defaults: json["defaults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| CredListDefault {
                service: s(&d["service"]),
                reference: s(&d["ref"]),
                group_id: d["group_id"].as_str().map(str::to_owned),
            })
            .collect(),
    }
}

/// The agent tools as the vectors show them.
fn tools_from(json: &Value) -> CredAgentTools {
    let entries = |part: &str| {
        let word = |e: &Value, name: &str| e[name].as_str().map(str::to_owned);
        let entries = json[part].as_array().unwrap().iter();
        entries
            .map(|e| CredToolsEntry {
                id: s(&e["id"]),
                on: e["on"].as_bool().unwrap(),
                scopes: scopes_from(&e["scopes"]),
                name: word(e, "name"),
                command: word(e, "command"),
                text: word(e, "text"),
            })
            .collect()
    };
    CredAgentTools {
        tools: entries("tools"),
        rules: entries("rules"),
    }
}

/// A connection's fields as the vectors show them, by name.
fn fields_from(json: &Value) -> Vec<CredField> {
    let mut fields: Vec<CredField> = json
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| CredField {
            name: name.clone(),
            value: s(value),
        })
        .collect();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    fields
}

/// A content as the vectors show one.
fn content_from(json: &Value) -> CredContent {
    let sessions = strings(&json["sessions"]);
    match json["kind"].as_str().unwrap() {
        "value" => CredContent::Value {
            value: s(&json["value"]),
            sessions,
        },
        "connection" => CredContent::Connection {
            public_fields: fields_from(&json["public"]),
            secret_fields: fields_from(&json["secret"]),
            sessions,
        },
        "names" => CredContent::Names {
            list: list_from(json),
        },
        "tools" => CredContent::Tools {
            tools: tools_from(json),
        },
        other => panic!("no such kind: {other}"),
    }
}

/// A key as the vectors show one: `{kid, key}`.
fn key_from(json: &Value) -> CredKey {
    CredKey {
        kid: s(&json["kid"]),
        key: unhex(&s(&json["key"])),
    }
}

fn start_floor() -> CredFloor {
    CredFloor {
        counter: 0,
        hash: None,
    }
}

fn refused(
    result: Result<impl Sized, AtemError>,
    what: &dyn std::fmt::Display,
) -> (String, String) {
    match result {
        Ok(_) => panic!("not refused: {what}"),
        Err(e) => cred_code(&e),
    }
}

/// The device list's keys as the app's provider, recording each request.
struct Keys {
    keys: SoftwareKeys,
    requests: Mutex<Vec<SignRequest>>,
}

impl Keys {
    fn new(v: &Value) -> Arc<Self> {
        let mut keys = SoftwareKeys::new();
        for m in v["inputs"]["device_list"].as_array().unwrap() {
            let id = KeyId::new(s(&m["device_id"]));
            let secret: [u8; 32] = unhex(&s(&m["secret"])).try_into().unwrap();
            match m["alg"].as_str().unwrap() {
                "p256" => keys.insert_p256(id, &secret).unwrap(),
                _ => keys.insert_ed25519(id, &secret),
            }
        }
        Arc::new(Keys {
            keys,
            requests: Mutex::new(Vec::new()),
        })
    }
}

/// A credential statement's signing input from its bytes.
fn input_of(statement: &[u8]) -> SigningInput {
    let fields = dec(statement).unwrap();
    let label = [
        SignLabel::CredRow,
        SignLabel::CredManifest,
        SignLabel::ScopeDirectory,
        SignLabel::CredGrant,
    ]
    .into_iter()
    .find(|l| l.as_str().as_bytes() == fields[0])
    .unwrap();
    SigningInput::fields(label, &fields[1..])
}

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let key = self
            .keys
            .public_key(&KeyId::new(key_id))
            .map_err(|_| ProviderError::UnknownKey)?;
        Ok((&key).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        self.keys
            .sign(&KeyId::new(request.key_id), &input_of(&request.input))
            .map_err(|_| ProviderError::UnknownKey)
    }

    fn x25519(&self, _: String, _: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }

    fn hpke_open(
        &self,
        _: String,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }
}

#[test]
fn derivations_and_names() {
    let v = file();
    let index_key = unhex(&s(&v["inputs"]["index_key"]));
    let d = &v["derived"];
    for kind in ["global", "host", "group", "repo"] {
        assert_eq!(
            cred_scope_hmac(index_key.clone(), scope_named(&v, kind)).unwrap(),
            s(&d[format!("scope_hmac_{kind}")]),
            "{kind}"
        );
    }
    let repo = |key: String| CredScope {
        kind: CredScopeKind::Repo,
        id: Some(key),
    };
    for c in v["remotes"]["same_scope"].as_array().unwrap() {
        let key = repo_key_of_remote(s(&c["remote"])).unwrap();
        assert_eq!(key, s(&c["repo_key"]));
        assert_eq!(
            cred_scope_hmac(index_key.clone(), repo(key)).unwrap(),
            s(&c["scope_hmac"])
        );
    }
    let label = s(&v["remotes"]["label_is_never_hashed"]["label"]);
    let e = cred_scope_hmac(index_key.clone(), repo(label)).unwrap_err();
    assert_eq!(cred_code(&e).0, "malformed");
    for key in v["remotes"]["no_scope"].as_array().unwrap() {
        assert!(cred_scope_hmac(index_key.clone(), repo(s(key))).is_err());
        // A `local:` key is no repo: the lookup has no repo scope.
        assert_eq!(
            cred_read_order(Some(s(key)), None, None).unwrap(),
            [global()]
        );
    }
    for name in v["names"]["valid"].as_array().unwrap() {
        assert!(cred_name_valid(s(name)));
    }
    for name in v["names"]["invalid"].as_array().unwrap() {
        assert!(!cred_name_valid(s(name)));
    }
    let same = &v["names"]["same_hmac"];
    assert_eq!(same["scope"], "repo");
    for spelling in same["spellings"].as_array().unwrap() {
        assert_eq!(
            cred_name_hmac(index_key.clone(), s(&d["scope_hmac_repo"]), s(spelling)).unwrap(),
            s(&same["name_hmac"])
        );
    }
    let per = &v["names"]["per_scope"];
    for scope in ["global", "repo"] {
        assert_eq!(
            cred_name_hmac(
                index_key.clone(),
                s(&d[format!("scope_hmac_{scope}")]),
                s(&per["name"])
            )
            .unwrap(),
            s(&per[scope])
        );
    }
    assert!(cred_name_hmac(index_key, s(&d["scope_hmac_global"]), "has space".into()).is_err());
    assert!(cred_scope_hmac(vec![0; 31], global()).is_err());
    for (service, ok) in [
        ("Agora", true),
        ("Fish Audio", true),
        ("a", true),
        ("", false),
        (" Agora", false),
        ("Agora:", false),
        ("123456789012345678901234567890123", false),
    ] {
        assert_eq!(cred_service_valid(service.into()), ok, "{service:?}");
    }
}

#[test]
fn scopes_and_references() {
    let v = file();
    let index_key = unhex(&s(&v["inputs"]["index_key"]));
    // A scope takes its own id (the two kinds no binding can write are the
    // core's own vectors).
    let invalid = v["scopes"]["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 21);
    let mut typed = 0;
    for c in invalid {
        if scope_kind(c["scope"].as_str().unwrap()).is_none() {
            continue;
        }
        typed += 1;
        let e = cred_scope_hmac(index_key.clone(), scope_from(c)).unwrap_err();
        assert_eq!(cred_code(&e).0, "malformed", "{c}");
    }
    assert_eq!(typed, 19);
    let orders = v["scopes"]["order"].as_array().unwrap();
    assert_eq!(orders.len(), 6);
    for c in orders {
        let order = cred_read_order(
            c["repo"].as_str().map(str::to_owned),
            c["group"].as_str().map(str::to_owned),
            c["host"].as_str().map(str::to_owned),
        )
        .unwrap();
        assert_eq!(order, scopes_from(&c["order"]), "{c}");
    }
    assert_eq!(
        cred_code(&cred_read_order(None, Some("not-a-uuid".into()), None).unwrap_err()).0,
        "malformed"
    );

    let repo = s(&v["derived"]["scope_hmac_repo"]);
    let name_hmac =
        |reference: &Value| cred_name_hmac(index_key.clone(), repo.clone(), s(reference));
    let r = &v["references"];
    let valid = r["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 18);
    for c in valid {
        let reference = cred_reference(s(&c["ref"])).unwrap();
        let kind = match reference.kind {
            CredRefKind::Value => "value",
            CredRefKind::Connection => "connection",
            CredRefKind::Names => "names",
            CredRefKind::Tools => "tools",
        };
        assert_eq!(kind, s(&c["kind"]), "{c}");
        assert_eq!(reference.key, s(&c["lower"]), "{c}");
        assert_eq!(reference.service.as_deref(), c["service"].as_str(), "{c}");
        assert_eq!(name_hmac(&c["ref"]).unwrap(), s(&c["name_hmac"]), "{c}");
    }
    let invalid = r["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 21);
    for c in invalid {
        let expect = ("malformed".to_owned(), s(&c["reason"]));
        assert_eq!(refused(cred_reference(s(&c["ref"])), c), expect, "{c}");
        assert_eq!(refused(name_hmac(&c["ref"]), c), expect, "{c}");
    }
    for spelling in r["same_hmac"]["spellings"].as_array().unwrap() {
        assert_eq!(
            name_hmac(spelling).unwrap(),
            s(&r["same_hmac"]["name_hmac"])
        );
    }
    let other = &r["not_the_same"];
    for (reference, hmac) in other["refs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(other["name_hmacs"].as_array().unwrap())
    {
        assert_eq!(name_hmac(reference).unwrap(), s(hmac));
    }
}

/// A row's sealed value: its JSON written and read strictly, per kind.
#[test]
fn sealed_values_are_written_and_read_strictly() {
    let v = file();
    let sealed = &v["sealed_values"];
    let valid = sealed["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 15);
    for c in valid {
        let content = content_from(&c["content"]);
        assert_eq!(
            cred_content_json(s(&c["ref"]), scope_from(&c["scope"]), content.clone()).unwrap(),
            s(&c["json"]),
            "{c}"
        );
        assert!(cred_content_parse(s(&c["json"])).unwrap() == content, "{c}");
    }
    let reads_as = sealed["reads_as"].as_array().unwrap();
    assert_eq!(reads_as.len(), 5);
    for c in reads_as {
        assert!(
            cred_content_parse(s(&c["json"])).unwrap() == content_from(&c["content"]),
            "{c}"
        );
    }
    let invalid = sealed["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 56);
    for c in invalid {
        assert_eq!(
            refused(cred_content_parse(s(&c["json"])), c),
            ("malformed".to_owned(), s(&c["reason"])),
            "{c}"
        );
    }
    let refused_for = sealed["refused_for"].as_array().unwrap();
    assert_eq!(refused_for.len(), 19);
    for c in refused_for {
        let content = cred_content_parse(s(&c["json"])).unwrap();
        assert_eq!(
            refused(
                cred_content_json(s(&c["ref"]), scope_from(&c["scope"]), content),
                c
            ),
            ("malformed".to_owned(), s(&c["reason"])),
            "{c}"
        );
    }
    // The bound is on the JSON as written.
    let bound = usize::try_from(u(&sealed["bound"]["bytes"])).unwrap();
    let fits = usize::try_from(u(&sealed["bound"]["value_bytes_that_fit"])).unwrap();
    let value = |bytes: usize| CredContent::Value {
        value: "x".repeat(bytes),
        sessions: vec![],
    };
    assert_eq!(
        cred_content_json("NAME".into(), global(), value(fits))
            .unwrap()
            .len(),
        bound
    );
    assert_eq!(
        refused(
            cred_content_json("NAME".into(), global(), value(fits + 1)),
            &"over the bound"
        ),
        (
            "malformed".to_owned(),
            "a sealed value is at most 65,536 bytes".to_owned()
        )
    );
}

/// The binding a sealed row of the vectors is under.
fn row_binding(v: &Value, r: &Value) -> CredTextBinding {
    let index_key = unhex(&s(&v["inputs"]["index_key"]));
    let scope_hmac = cred_scope_hmac(index_key.clone(), scope_from(&r["scope"])).unwrap();
    let name_hmac = cred_name_hmac(index_key, scope_hmac.clone(), s(&r["ref"])).unwrap();
    assert_eq!(name_hmac, s(&r["name_hmac"]));
    CredTextBinding {
        account: s(&v["inputs"]["account"]),
        scope_hmac,
        kid: s(&r["kid"]),
        name_hmac,
        version: u(&r["version"]),
    }
}

#[test]
fn sealed_rows_of_each_kind_open() {
    let v = file();
    let rows = v["sealed_values"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for r in rows {
        let key = unhex(&s(&r["key"]));
        let binding = row_binding(&v, r);
        let content = content_from(&r["content"]);
        let scope = scope_from(&r["scope"]);
        let opened = cred_open_value(
            key.clone(),
            binding.clone(),
            s(&r["ref"]),
            scope.clone(),
            s(&r["value_c1"]),
        )
        .unwrap();
        assert!(opened == content, "{}", r["ref"]);
        assert_eq!(
            cred_open_name(key.clone(), binding.clone(), s(&r["name_c1"])).unwrap(),
            s(&r["ref"])
        );
        // A fresh seal opens to the same and isn't the vector's.
        let fresh = cred_seal_value(
            key.clone(),
            binding.clone(),
            s(&r["ref"]),
            scope.clone(),
            content.clone(),
        )
        .unwrap();
        assert_ne!(fresh, s(&r["value_c1"]));
        assert!(
            cred_open_value(
                key.clone(),
                binding.clone(),
                s(&r["ref"]),
                scope.clone(),
                fresh
            )
            .unwrap()
                == content
        );
        let fresh = cred_seal_name(key.clone(), binding.clone(), s(&r["ref"])).unwrap();
        assert_ne!(fresh, s(&r["name_c1"]));
        assert_eq!(
            cred_open_name(key.clone(), binding.clone(), fresh).unwrap(),
            s(&r["ref"])
        );
        // Under another reference of its kind the value doesn't open: the
        // binding names the row.
        let other = if s(&r["ref"]).contains(':') {
            "Other:name"
        } else {
            "atem.names"
        };
        if other != s(&r["ref"]) {
            let mut moved = binding.clone();
            moved.name_hmac = cred_name_hmac(
                unhex(&s(&v["inputs"]["index_key"])),
                binding.scope_hmac.clone(),
                other.into(),
            )
            .unwrap();
            let e = cred_open_value(key, moved, other.into(), scope, s(&r["value_c1"]));
            assert_eq!(refused(e, &"another row").0, "mismatch");
        }
    }
    // A row whose value isn't a sealed value's JSON: an integrity failure.
    let bare = &v["sealed_values"]["not_sealed_json"];
    let e = cred_open_value(
        unhex(&s(&bare["key"])),
        row_binding(&v, bare),
        s(&bare["ref"]),
        scope_from(&bare["scope"]),
        s(&bare["value_c1"]),
    );
    assert_eq!(
        refused(e, &"a bare value"),
        (s(&bare["class"]), s(&bare["reason"]))
    );
    assert_eq!(cred_refusal_exit(s(&bare["class"])), Some(6));
}

#[test]
fn the_list_of_names() {
    let v = file();
    let names = &v["names_list"];
    let list_json =
        |content: CredContent| cred_content_json("atem.names".into(), global(), content);
    let valid = names["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 3);
    for c in valid {
        let content = content_from(&c["content"]);
        assert_eq!(list_json(content.clone()).unwrap(), s(&c["json"]));
        assert!(cred_content_parse(s(&c["json"])).unwrap() == content);
    }
    let invalid = names["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 48);
    for c in invalid {
        assert_eq!(
            refused(cred_content_parse(s(&c["json"])), c),
            ("malformed".to_owned(), s(&c["reason"])),
            "{c}"
        );
    }
    // The counts' bounds.
    let bounds = names["bounds"].as_array().unwrap();
    assert_eq!(bounds.len(), 4);
    for c in bounds {
        let count = usize::try_from(u(&c["count"])).unwrap();
        let entry = |reference: String| CredListEntry {
            reference,
            service: None,
            description: String::new(),
            scopes: vec![global()],
        };
        let list = match c["what"].as_str().unwrap() {
            "entries" => CredNamesList {
                entries: (0..count).map(|i| entry(format!("N{i:04}"))).collect(),
                defaults: vec![],
            },
            "defaults" => CredNamesList {
                entries: vec![entry("Agora:dev".into())],
                defaults: (0..count)
                    .map(|i| CredListDefault {
                        service: "Agora".into(),
                        reference: "Agora:dev".into(),
                        group_id: Some(format!("{i:08x}-0000-4000-8000-000000000000")),
                    })
                    .collect(),
            },
            other => panic!("no such bound: {other}"),
        };
        match c["reason"].as_str() {
            None => {
                let text = list_json(CredContent::Names { list }).unwrap();
                assert_eq!(u(&c["bytes"]), text.len() as u64);
                assert_eq!(cred_statement_hash(text.into_bytes()), s(&c["sha256"]));
            }
            Some(reason) => assert_eq!(
                refused(cred_names_has_name(list, "N0000".into()), c),
                ("malformed".to_owned(), reason.to_owned())
            ),
        }
    }
    // What a service alone means, and which word is a named value.
    let lookup = &names["lookup"];
    let CredContent::Names { list } = cred_content_parse(s(&lookup["json"])).unwrap() else {
        panic!("not a names list");
    };
    let text = |x: &Value| x.as_str().map(str::to_owned);
    let cases = lookup["service_alone"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let alone =
            cred_names_service_alone(list.clone(), s(&c["service"]), text(&c["group_id"])).unwrap();
        assert_eq!(alone.group_default, text(&c["group_default"]), "{c}");
        assert_eq!(alone.default_everywhere, text(&c["default"]), "{c}");
        assert_eq!(alone.credentials, strings(&c["credentials"]), "{c}");
        assert_eq!(alone.only, text(&c["only"]), "{c}");
    }
    let words = lookup["has_name"].as_array().unwrap();
    assert_eq!(words.len(), 9);
    for c in words {
        assert_eq!(
            cred_names_has_name(list.clone(), s(&c["word"])).unwrap(),
            c["named_value"].as_bool().unwrap(),
            "{c}"
        );
    }
    // An entry is found by its reference (in any ASCII case of its
    // service) in a scope it lists, and in no other.
    for entry in &list.entries {
        for scope in &entry.scopes {
            assert_eq!(
                cred_names_entry(list.clone(), entry.reference.clone(), scope.clone()).unwrap(),
                Some(entry.clone())
            );
        }
    }
    let elsewhere = CredScope {
        kind: CredScopeKind::Host,
        id: Some("host-elsewhere".into()),
    };
    assert_eq!(
        cred_names_entry(list.clone(), list.entries[0].reference.clone(), elsewhere).unwrap(),
        None
    );
}

/// A code as the vectors name it: `UnknownId` is `unknown_id`.
fn snake(code: impl std::fmt::Debug) -> String {
    let mut name = String::new();
    for c in format!("{code:?}").chars() {
        if c.is_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

#[test]
fn the_agent_tools() {
    let v = file();
    let tools = &v["agent_tools"];
    let text = |x: &Value| x.as_str().map(str::to_owned);
    let kind = |x: &Value| match x.as_str().unwrap() {
        "tool" => CredToolsKind::Tool,
        "rule" => CredToolsKind::Rule,
        other => panic!("no such kind: {other}"),
    };
    let built_in: Vec<CredBuiltInTool> = tools["built_in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| CredBuiltInTool {
            id: s(&b["id"]),
            kind: kind(&b["kind"]),
            name: s(&b["name"]),
            command: text(&b["command"]),
            text: text(&b["text"]),
            on: b["on"].as_bool().unwrap(),
        })
        .collect();
    assert_eq!(cred_tools_built_in(), built_in);

    let read = |json: &Value| match cred_content_parse(s(json)).unwrap() {
        CredContent::Tools { tools } => tools,
        other => panic!("not the agent tools: {other:?}"),
    };
    let rows = tools["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for c in rows {
        let row = read(&c["json"]);
        let effective: Vec<CredShownTool> = c["effective"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| CredShownTool {
                id: s(&e["id"]),
                kind: kind(&e["kind"]),
                built_in: e["built_in"].as_bool().unwrap(),
                text_changed: e["text_changed"].as_bool().unwrap(),
                on: e["on"].as_bool().unwrap(),
                scopes: scopes_from(&e["scopes"]),
                name: s(&e["name"]),
                command: text(&e["command"]),
                text: text(&e["text"]),
            })
            .collect();
        assert_eq!(cred_tools_effective(Some(row.clone())).unwrap(), effective);
        let total = cred_tools_total(Some(row.clone())).unwrap();
        assert_eq!(u64::from(total), u(&c["bytes"]));
        assert_eq!(cred_tools_check(row.clone()), None);
        if row.tools.is_empty() && row.rules.is_empty() {
            // No row says the same as an empty one.
            assert_eq!(cred_tools_effective(None).unwrap(), effective);
            assert_eq!(cred_tools_total(None).unwrap(), total);
        }
    }

    let refusals = tools["refused"].as_array().unwrap();
    assert_eq!(refusals.len(), 33);
    for c in refusals {
        let row = tools_from(&serde_json::from_str(&s(&c["json"])).unwrap());
        let why = cred_tools_check(row.clone()).unwrap();
        assert_eq!(snake(why.code), s(&c["code"]), "{c}");
        assert_eq!(why.kind, c["kind"].as_str().map(|_| kind(&c["kind"])));
        assert_eq!(why.index.map(u64::from), c["index"].as_u64(), "{c}");
        let expect = ("malformed".to_owned(), s(&c["reason"]));
        assert_eq!(refused(cred_content_parse(s(&c["json"])), c), expect);
        assert_eq!(refused(cred_tools_effective(Some(row.clone())), c), expect);
        assert_eq!(refused(cred_tools_total(Some(row)), c), expect);
    }
    // A scope only a record can hold is the entry's `scopes`.
    let mut row = read(&rows[0]["json"]);
    row.tools[0].scopes[0].id = Some("dev-1".into());
    let why = |row: &CredAgentTools| {
        let why = cred_tools_check(row.clone()).unwrap();
        (why.code, why.kind, why.index)
    };
    let tool = Some(CredToolsKind::Tool);
    assert_eq!(why(&row), (CredToolsCode::Scopes, tool, Some(0)));
    // It has its turn: an earlier rule, or the count, is named first.
    let mut earlier = row.clone();
    earlier.tools[0].id = "Not an id".into();
    assert_eq!(why(&earlier), (CredToolsCode::Id, tool, Some(0)));
    row.tools = vec![row.tools[0].clone(); 33];
    assert_eq!(why(&row), (CredToolsCode::Count, tool, None));

    // Over the limit a row is read, but not saved.
    for c in tools["limit"]["rows"].as_array().unwrap() {
        let row = read(&c["json"]);
        let total = cred_tools_total(Some(row.clone())).unwrap();
        assert_eq!(u64::from(total), u(&c["bytes"]));
        let why = cred_tools_check(row);
        assert_eq!(why.map(|why| snake(why.code)), text(&c["code"]));
    }
    let invalid = tools["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 14);
    for c in invalid {
        let expect = ("malformed".to_owned(), s(&c["reason"]));
        assert_eq!(refused(cred_content_parse(s(&c["json"])), c), expect);
    }
}

#[test]
fn mcp_servers() {
    let v = file();
    let servers = &v["mcp_servers"];
    for c in servers["agent_names"].as_array().unwrap() {
        assert_eq!(cred_mcp_agent_name(s(&c["name"])), s(&c["agent_name"]));
    }
    let text = |x: &Value| x.as_str().map(str::to_owned);
    let member = |c: &Value| text(&c["member"]);
    let check = |name: &str, c: &Value| {
        let (public, secret) = (fields_from(&c["public"]), fields_from(&c["secret"]));
        cred_mcp_check(name.into(), public, secret)
    };
    let valid = servers["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 9);
    for c in valid {
        assert_eq!(check("work", c), None, "{c}");
    }
    let refusals = servers["refused"].as_array().unwrap();
    assert_eq!(refusals.len(), 54);
    for c in refusals {
        let why = check(&s(&c["name"]), c).unwrap();
        assert_eq!(snake(why.code), s(&c["code"]), "{c}");
        assert_eq!(why.member, member(c), "{c}");
    }
    let addresses = servers["addresses"].as_array().unwrap();
    assert_eq!(addresses.len(), 12);
    for c in addresses {
        let split = cred_mcp_split_address(s(&c["address"]));
        assert_eq!(split.url, text(&c["url"]), "{c}");
        assert_eq!(split.query, text(&c["query"]), "{c}");
        let refusal = split.refusal.map(|why| (snake(why.code), why.member));
        assert_eq!(refusal, text(&c["code"]).map(|code| (code, member(c))));
    }
    let pasted = servers["pasted"].as_array().unwrap();
    assert_eq!(pasted.len(), 24);
    let sorted = |mut fields: Vec<CredField>| {
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        fields
    };
    for c in pasted {
        let read = cred_mcp_read_pasted(s(&c["text"]));
        let expect = c["servers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        assert_eq!(
            read.refusal.map(|why| snake(why.code)),
            c["code"].as_str().map(str::to_owned),
            "{c}"
        );
        assert_eq!(read.servers.len(), expect.len(), "{c}");
        for (server, expect) in read.servers.into_iter().zip(expect) {
            assert_eq!(server.name, s(&expect["name"]));
            let name_code = server.name_refusal.map(snake);
            assert_eq!(name_code, text(&expect["name_code"]), "{expect}");
            let (public, secret) = match server.refusal {
                Some(why) => {
                    assert_eq!(snake(why.code), s(&expect["code"]), "{expect}");
                    assert_eq!(why.member, member(expect), "{expect}");
                    assert_eq!(why.name, text(&expect["in_member"]), "{expect}");
                    (vec![], vec![])
                }
                None => (
                    fields_from(&expect["public"]),
                    fields_from(&expect["secret"]),
                ),
            };
            assert!(sorted(server.public_fields) == public, "{expect}");
            assert!(sorted(server.secret_fields) == secret, "{expect}");
        }
    }
}

#[test]
fn rows_manifests_directory_and_grants() {
    let v = file();
    let log = log();
    let account = s(&v["inputs"]["account"]);
    let signer = s(&v["inputs"]["signer"]);
    let scope_of = |scope: &str| s(&v["derived"][format!("scope_hmac_{scope}")]);
    for r in v["rows"].as_array().unwrap() {
        let scope = s(&r["scope"]);
        let key = &v["inputs"]["scope_keys"][&scope];
        let binding = CredTextBinding {
            account: account.clone(),
            scope_hmac: scope_of(&scope),
            kid: s(&key["kid"]),
            name_hmac: s(&r["name_hmac"]),
            version: u(&r["version"]),
        };
        let scope_key = unhex(&s(&key["key"]));
        assert_eq!(
            hex(&cred_associated_data(CredTextKind::Value, binding.clone()).unwrap()),
            s(&r["value_aad"])
        );
        assert_eq!(
            hex(&cred_associated_data(CredTextKind::DisplayName, binding.clone()).unwrap()),
            s(&r["name_aad"])
        );
        let value_c1 = s(&r["value_c1"]);
        let name_c1 = s(&r["name_c1"]);
        assert_eq!(cred_ct_hash(value_c1.clone()), s(&r["ct_hash"]));
        assert_eq!(cred_ct_hash(name_c1.clone()), s(&r["name_ct_hash"]));
        // The row's value is the sealed JSON of a named value.
        let row_scope = scope_named(&v, &scope);
        let content = CredContent::Value {
            value: s(&r["value"]),
            sessions: vec![],
        };
        assert_eq!(
            cred_content_json(s(&r["name"]), row_scope.clone(), content.clone()).unwrap(),
            s(&r["sealed"])
        );
        let open = |text: String| {
            cred_open_value(
                scope_key.clone(),
                binding.clone(),
                s(&r["name"]),
                row_scope.clone(),
                text,
            )
            .unwrap()
        };
        assert!(open(value_c1.clone()) == content);
        assert_eq!(
            cred_open_name(scope_key.clone(), binding.clone(), name_c1).unwrap(),
            s(&r["name"])
        );
        // A fresh seal opens too, and isn't the vector's.
        let fresh = cred_seal_value(
            scope_key.clone(),
            binding.clone(),
            s(&r["name"]),
            row_scope.clone(),
            content.clone(),
        )
        .unwrap();
        assert_ne!(fresh, value_c1);
        assert!(open(fresh) == content);
        let row = CredStatement::Row {
            row: CredRow {
                account: account.clone(),
                signer: signer.clone(),
                scope_hmac: binding.scope_hmac.clone(),
                kid: binding.kid.clone(),
                name_hmac: binding.name_hmac.clone(),
                version: binding.version,
                ct_hash: s(&r["ct_hash"]),
                name_ct_hash: s(&r["name_ct_hash"]),
            },
        };
        let bytes = cred_statement_encode(row.clone()).unwrap();
        assert_eq!(hex(&bytes), s(&r["statement"]));
        assert_eq!(
            cred_statement_parse(CredStatementKind::Row, bytes.clone()).unwrap(),
            row
        );
        let verified = verify_cred_statement(
            log.clone(),
            CredStatementKind::Row,
            bytes,
            unhex(&s(&r["signature"])),
            None,
            Some(value_c1),
        )
        .unwrap();
        assert_eq!(verified, row);
    }
    for m in v["manifests"].as_array().unwrap() {
        let manifest = CredStatement::Manifest {
            manifest: CredManifest {
                account: account.clone(),
                signer: signer.clone(),
                scope_hmac: scope_of(&s(&m["scope"])),
                kid: s(&m["kid"]),
                counter: u(&m["counter"]),
                entries: m["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rev()
                    .map(|e| CredManifestEntry {
                        name_hmac: s(&e["name_hmac"]),
                        version: u(&e["version"]),
                        ct_hash: s(&e["ct_hash"]),
                    })
                    .collect(),
            },
        };
        let bytes = cred_statement_encode(manifest).unwrap();
        assert_eq!(hex(&bytes), s(&m["statement"]));
        assert_eq!(cred_statement_hash(bytes.clone()), s(&m["manifest_hash"]));
        verify_cred_statement(
            log.clone(),
            CredStatementKind::Manifest,
            bytes,
            unhex(&s(&m["signature"])),
            None,
            None,
        )
        .unwrap();
    }
    let d = &v["directory"];
    let directory = CredStatement::Directory {
        directory: CredDirectory {
            account: account.clone(),
            signer: signer.clone(),
            counter: u(&d["counter"]),
            index_kid: s(&d["index_kid"]),
            entries: d["entries"]
                .as_array()
                .unwrap()
                .iter()
                .rev()
                .map(|e| CredDirectoryPin {
                    scope_hmac: s(&e["scope_hmac"]),
                    manifest_counter: u(&e["manifest_counter"]),
                    manifest_hash: s(&e["manifest_hash"]),
                    kid: s(&e["kid"]),
                })
                .collect(),
        },
    };
    let bytes = cred_statement_encode(directory).unwrap();
    assert_eq!(hex(&bytes), s(&d["statement"]));
    verify_cred_statement(
        log.clone(),
        CredStatementKind::Directory,
        bytes,
        unhex(&s(&d["signature"])),
        None,
        None,
    )
    .unwrap();
    let dev = device(&v);
    for g in v["grants"].as_array().unwrap() {
        let grant_type = if g["type"] == "index" {
            CredGrantType::Index
        } else {
            CredGrantType::Scope
        };
        let scope_hmac = Some(s(&g["scope_hmac"])).filter(|h| !h.is_empty());
        assert_eq!(
            hex(&cred_grant_info(
                account.clone(),
                grant_type,
                dev.clone(),
                s(&g["kid"]),
                scope_hmac.clone()
            )
            .unwrap()),
            s(&g["info"])
        );
        let fresh = cred_seal_grant(
            account.clone(),
            grant_type,
            dev.clone(),
            s(&g["kid"]),
            scope_hmac.clone(),
            unhex(&s(&g["key"])),
        )
        .unwrap();
        assert_ne!(hex(&fresh.encapped_key), s(&g["encapped_key"]));
        assert_eq!(
            fresh.sealed_hash,
            atem_client::encoding::Hash32::of_enc(&[&fresh.encapped_key, &fresh.ciphertext])
                .to_hex()
        );
        let grant = CredStatement::Grant {
            grant: CredGrant {
                account: account.clone(),
                signer: signer.clone(),
                grant_type,
                device_id: dev.device_id.clone(),
                device_pub: dev.device_pub.clone(),
                kid: s(&g["kid"]),
                scope_hmac,
                dir_counter: u(&g["dir_counter"]),
                sealed_hash: s(&g["sealed_hash"]),
            },
        };
        let bytes = cred_statement_encode(grant.clone()).unwrap();
        assert_eq!(hex(&bytes), s(&g["statement"]));
        let verified = verify_cred_statement(
            log.clone(),
            CredStatementKind::Grant,
            bytes,
            unhex(&s(&g["signature"])),
            Some(dev.clone()),
            None,
        )
        .unwrap();
        assert_eq!(verified, grant);
    }
}

#[test]
fn every_refusal_and_the_cap() {
    let v = file();
    let log = log();
    let dev = device(&v);
    for c in v["refusals"].as_array().unwrap() {
        let kind = match c["kind"].as_str().unwrap() {
            "row" => CredStatementKind::Row,
            "manifest" => CredStatementKind::Manifest,
            "directory" => CredStatementKind::Directory,
            _ => CredStatementKind::Grant,
        };
        let e = verify_cred_statement(
            log.clone(),
            kind,
            unhex(&s(&c["statement"])),
            unhex(&s(&c["signature"])),
            Some(dev.clone()),
            c.get("context").map(|x| s(&x["value_c1"])),
        )
        .unwrap_err();
        let (code, detail) = cred_code(&e);
        let expect = &c["expect"];
        assert_eq!(code, s(&expect["class"]), "{}", s(&c["name"]));
        assert_eq!(detail, s(&expect["reason"]), "{}", s(&c["name"]));
        if let Some(exit) = expect.get("exit") {
            assert_eq!(u64::from(cred_refusal_exit(code).unwrap()), u(exit));
        }
    }
    for c in v["at_cap"].as_array().unwrap() {
        let kind = match c["kind"].as_str().unwrap() {
            "manifest" => CredStatementKind::Manifest,
            "directory" => CredStatementKind::Directory,
            _ => CredStatementKind::Grant,
        };
        verify_cred_statement(
            log.clone(),
            kind,
            unhex(&s(&c["statement"])),
            unhex(&s(&c["signature"])),
            Some(dev.clone()),
            None,
        )
        .unwrap();
    }
    assert_eq!(cred_refusal_exit("no_grant".into()), Some(3));
    assert_eq!(cred_refusal_exit("K".into()), None);
}

fn floor_of(f: &Value) -> CredFloor {
    CredFloor {
        counter: u(&f["counter"]),
        hash: f["hash"].as_str().map(str::to_owned),
    }
}

#[test]
fn reads_and_the_floor() {
    let v = file();
    let log = log();
    let grants: Vec<CredSigned> = v["grants"].as_array().unwrap().iter().map(signed).collect();
    let reads = v["reads"].as_array().unwrap();
    assert_eq!(reads.len(), 15);
    for c in reads {
        let outcome = cred_check_read(
            log.clone(),
            CredReadInput {
                device: device(&v),
                floor: floor_of(&c["floor"]),
                grants: c["grant_refs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| grants[u(i) as usize].clone())
                    .collect(),
                directory: signed(&c["directory"]),
                refetch: c.get("refetch").map(signed),
                scope_hmac: s(&c["scope_hmac"]),
                name_hmac: s(&c["name_hmac"]),
                manifest: signed(&c["manifest"]),
                row: signed(&c["row"]),
                value_c1: s(&c["value_c1"]),
                name_c1: s(&c["name_c1"]),
            },
        )
        .unwrap();
        let e = &c["expect"];
        let name = s(&c["case"]);
        assert_eq!(u64::from(outcome.exit), u(&e["exit"]), "{name}");
        assert_eq!(outcome.code.as_deref(), e["class"].as_str(), "{name}");
        assert_eq!(outcome.reason.as_deref(), e["reason"].as_str(), "{name}");
        assert_eq!(outcome.row.is_some(), outcome.exit == 0);
        assert_eq!(outcome.floor, floor_of(&e["floor_after"]), "{name}");
    }
    let mut floor = floor_of(&v["floor"]["start"]);
    for step in v["floor"]["steps"].as_array().unwrap() {
        if let Some(dc) = step.get("grant_dir_counter") {
            floor = cred_floor_after_grant(floor, u(dc)).unwrap();
        } else {
            match cred_floor_accept_directory(
                floor.clone(),
                u(&step["directory_counter"]),
                s(&step["directory_hash"]),
            ) {
                Ok(next) => {
                    assert!(step["accepted"].as_bool().unwrap());
                    floor = next;
                }
                Err(e) => {
                    assert!(!step["accepted"].as_bool().unwrap());
                    assert_eq!(cred_code(&e), ("mismatch".into(), s(&step["refused"])));
                }
            }
        }
        assert_eq!(floor, floor_of(&step["floor_after"]));
    }
}

/// A manager's own checks of what the Station offers, step by step: the
/// directory against its floor, the manifest as its pin, the row as its
/// entry.
#[test]
fn a_managers_steps() {
    let v = file();
    let log = log();
    let read = &v["reads"][0];
    let checked = cred_check_directory(
        log.clone(),
        floor_of(&read["floor"]),
        signed(&read["directory"]),
    )
    .unwrap();
    assert_eq!(checked.directory.counter, 7);
    assert_eq!(
        checked.floor.hash.as_deref(),
        Some(cred_statement_hash(unhex(&s(&read["directory"]["statement"]))).as_str())
    );
    let too_low = cred_check_directory(
        log.clone(),
        CredFloor {
            counter: 8,
            hash: None,
        },
        signed(&read["directory"]),
    )
    .unwrap_err();
    assert_eq!(
        cred_code(&too_low),
        (
            "mismatch".into(),
            "directory counter 7 is below this host's floor 8".into()
        )
    );
    // The directory is verified again inside, against the floor recorded
    // when it was accepted: never raw bytes.
    let floor = checked.floor.clone();
    let pin = cred_check_manifest(
        log.clone(),
        floor.clone(),
        signed(&read["directory"]),
        s(&read["scope_hmac"]),
        signed(&read["manifest"]),
    )
    .unwrap();
    let CredManifestPin::Pinned { manifest } = pin else {
        panic!("pinned");
    };
    assert_eq!(manifest.counter, 5);
    // A directory whose signature doesn't verify gives no pin.
    let mut forged = signed(&read["directory"]);
    forged.signature[5] ^= 1;
    let e = cred_check_manifest(
        log.clone(),
        floor.clone(),
        forged.clone(),
        s(&read["scope_hmac"]),
        signed(&read["manifest"]),
    )
    .unwrap_err();
    assert_eq!(cred_code(&e).0, "bad_signature");
    // Nor one below the app's floor.
    let higher = CredFloor {
        counter: 8,
        hash: None,
    };
    let e = cred_check_manifest(
        log.clone(),
        higher.clone(),
        signed(&read["directory"]),
        s(&read["scope_hmac"]),
        signed(&read["manifest"]),
    )
    .unwrap_err();
    assert_eq!(cred_code(&e).0, "mismatch");
    let above = v["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c.get("refetch").is_some())
        .unwrap();
    assert!(matches!(
        cred_check_manifest(
            log.clone(),
            floor.clone(),
            signed(&above["directory"]),
            s(&above["scope_hmac"]),
            signed(&above["manifest"]),
        )
        .unwrap(),
        CredManifestPin::AbovePin { .. }
    ));
    let row = cred_check_row(
        log.clone(),
        floor.clone(),
        signed(&read["directory"]),
        s(&read["scope_hmac"]),
        signed(&read["manifest"]),
        s(&read["name_hmac"]),
        signed(&read["row"]),
        s(&read["value_c1"]),
        s(&read["name_c1"]),
    )
    .unwrap();
    assert_eq!(row.version, 3);
    // The row's manifest is pinned by its verified directory: one above the
    // pin is no row's manifest, and a forged directory none either.
    let e = cred_check_row(
        log.clone(),
        floor.clone(),
        signed(&above["directory"]),
        s(&above["scope_hmac"]),
        signed(&above["manifest"]),
        s(&above["name_hmac"]),
        signed(&above["row"]),
        s(&above["value_c1"]),
        s(&above["name_c1"]),
    )
    .unwrap_err();
    assert_eq!(
        cred_code(&e),
        (
            "mismatch".into(),
            "the manifest counter isn't the directory's pin".into()
        )
    );
    let e = cred_check_row(
        log.clone(),
        floor,
        forged,
        s(&read["scope_hmac"]),
        signed(&read["manifest"]),
        s(&read["name_hmac"]),
        signed(&read["row"]),
        s(&read["value_c1"]),
        s(&read["name_c1"]),
    )
    .unwrap_err();
    assert_eq!(cred_code(&e).0, "bad_signature");
}

/// A frozen (forked) list verifies and signs nothing (`list_frozen`, exit
/// 5); a host or the recovery key is never a signer; a grant is verified
/// only for a device, the Station's any-device check apart; no floor
/// passes 2^62.
#[test]
fn the_reviews_refusals() {
    let v = file();
    let log = log();
    let fork = list_file()["fork"].to_string();
    let frozen = log.snapshot();
    frozen
        .extend(
            vec![fork],
            HostClock {
                wall_ms: u(&list_file()["now"]["wall_ms"]),
                mono_ms: u(&list_file()["now"]["mono_ms"]),
                boot_id: s(&list_file()["now"]["boot_id"]),
            },
        )
        .unwrap();
    assert!(frozen.frozen().is_some());
    let row = &v["rows"][2];
    let statement = unhex(&s(&row["statement"]));
    let signature = unhex(&s(&row["signature"]));
    verify_cred_statement(
        log.clone(),
        CredStatementKind::Row,
        statement.clone(),
        signature.clone(),
        None,
        None,
    )
    .unwrap();
    let e = verify_cred_statement(
        frozen.clone(),
        CredStatementKind::Row,
        statement.clone(),
        signature,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(cred_code(&e).0, "list_frozen");
    assert_eq!(cred_refusal_exit("list_frozen".into()), Some(5));
    let e = CredStatementRequest::new(
        frozen,
        CredStatementKind::Row,
        statement.clone(),
        "mgr-1".into(),
        "mgr-1".into(),
    )
    .err()
    .unwrap();
    assert_eq!(cred_code(&e).0, "list_frozen");

    let CredStatement::Row { row: fields } =
        cred_statement_parse(CredStatementKind::Row, statement).unwrap()
    else {
        panic!("a row");
    };
    for signer in ["dev-1", "host-old", "recovery"] {
        let bytes = cred_statement_encode(CredStatement::Row {
            row: CredRow {
                signer: signer.into(),
                ..fields.clone()
            },
        })
        .unwrap();
        let e = verify_cred_statement(
            log.clone(),
            CredStatementKind::Row,
            bytes,
            vec![0; 64],
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(cred_code(&e).0, "signer_not_manager", "{signer}");
    }

    let g = &v["grants"][1];
    let e = verify_cred_statement(
        log.clone(),
        CredStatementKind::Grant,
        unhex(&s(&g["statement"])),
        unhex(&s(&g["signature"])),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(cred_code(&e).0, "mismatch");
    let any = verify_cred_grant_any_device(
        log.clone(),
        unhex(&s(&g["statement"])),
        unhex(&s(&g["signature"])),
    )
    .unwrap();
    assert_eq!(any.kid, s(&g["kid"]));

    let top = CredFloor {
        counter: u64::MAX,
        hash: None,
    };
    assert_eq!(
        cred_code(&cred_floor_after_grant(top.clone(), 1).unwrap_err()).0,
        "malformed"
    );
    assert_eq!(
        cred_code(
            &cred_floor_after_grant(
                CredFloor {
                    counter: 0,
                    hash: None
                },
                u64::MAX
            )
            .unwrap_err()
        )
        .0,
        "malformed"
    );
    assert!(cred_check_directory(log, top, signed(&v["reads"][0]["directory"])).is_err());
}

#[test]
fn the_launch_modes_rules() {
    let v = file();
    let (mut ok, mut bad) = (0, 0);
    for c in v["resolve_anthropic"].as_array().unwrap() {
        let e = &c["expect"];
        let Some(scope) = e["scope"].as_str() else {
            continue;
        };
        let entries = c["scopes"][scope]["entries"].as_object().unwrap();
        let get = |n: &str| {
            entries
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, x)| s(x))
        };
        match e["detail"].as_str() {
            Some("base_url_invalid") => {
                assert!(!cred_base_url_valid(get("ANTHROPIC_BASE_URL").unwrap()));
                bad += 1;
            }
            Some("key_invalid") => {
                let key = get("ANTHROPIC_API_KEY").or(get("ANTHROPIC_AUTH_TOKEN"));
                assert!(!cred_key_valid(key.unwrap()));
                bad += 1;
            }
            None if e.get("upstream").is_some() => {
                let key = get("ANTHROPIC_API_KEY").or(get("ANTHROPIC_AUTH_TOKEN"));
                assert!(cred_key_valid(key.unwrap()));
                match get("ANTHROPIC_BASE_URL") {
                    Some(url) => assert!(cred_base_url_valid(url)),
                    None => assert_eq!(s(&e["upstream"]), cred_default_upstream()),
                }
                ok += 1;
            }
            _ => {}
        }
    }
    assert_eq!((ok, bad), (9, 20));
    // Codex's (`resolve_openai`): the same rules on `OPENAI_API_KEY` and
    // `OPENAI_BASE_URL`.
    let (mut ok, mut bad) = (0, 0);
    for c in v["resolve_openai"].as_array().unwrap() {
        let e = &c["expect"];
        let Some(scope) = e["scope"].as_str() else {
            continue;
        };
        let entries = c["scopes"][scope]["entries"].as_object().unwrap();
        let get = |n: &str| {
            entries
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, x)| s(x))
        };
        match e["detail"].as_str() {
            Some("base_url_invalid") => {
                assert!(!cred_base_url_valid(get("OPENAI_BASE_URL").unwrap()));
                bad += 1;
            }
            Some("key_invalid") => {
                assert!(!cred_key_valid(get("OPENAI_API_KEY").unwrap()));
                bad += 1;
            }
            None if e.get("upstream").is_some() => {
                assert!(cred_key_valid(get("OPENAI_API_KEY").unwrap()));
                match get("OPENAI_BASE_URL") {
                    Some(url) => assert!(cred_base_url_valid(url)),
                    None => assert_eq!(s(&e["upstream"]), cred_default_openai_base_url()),
                }
                ok += 1;
            }
            _ => {}
        }
    }
    assert_eq!((ok, bad), (6, 5));
    assert_eq!(cred_default_openai_base_url(), "https://api.openai.com/v1");
}

#[test]
fn a_manager_signs_through_the_request_and_the_provider() {
    let v = file();
    let log = log();
    let keys = Keys::new(&v);
    for (kind, vector) in [
        (CredStatementKind::Row, &v["rows"][2]),
        (CredStatementKind::Manifest, &v["manifests"][1]),
        (CredStatementKind::Directory, &v["directory"]),
        (CredStatementKind::Grant, &v["grants"][0]),
    ] {
        let statement = unhex(&s(&vector["statement"]));
        let request = CredStatementRequest::new(
            log.clone(),
            kind,
            statement.clone(),
            "mgr-1".into(),
            "mgr-1".into(),
        )
        .unwrap();
        let sr = request.sign_request();
        assert_eq!(sr.purpose, SigningPurpose::Credentials);
        assert!(sr.fresh_confirmation);
        assert_eq!(sr.input, statement);
        assert_eq!(sr.body_json, None);
        assert_eq!(sr.key_id, "mgr-1");
        assert_eq!(request.statement_bytes(), statement);
        assert_eq!(
            request.statement(),
            cred_statement_parse(kind, statement.clone()).unwrap()
        );
        let signature = unhex(&s(&vector["signature"]));
        assert_eq!(request.finish(signature.clone()).unwrap(), signature);
        let synced = sign_cred_statement(
            keys.clone(),
            log.clone(),
            kind,
            statement.clone(),
            "mgr-1".into(),
            "mgr-1".into(),
        )
        .unwrap();
        // RFC 6979: the vector's signature, byte for byte.
        assert_eq!(synced, signature);
        // Another key in the store, not the signer's: refused.
        let e = sign_cred_statement(
            keys.clone(),
            log.clone(),
            kind,
            statement,
            "mgr-1".into(),
            "viewer-1".into(),
        )
        .unwrap_err();
        assert_eq!(cred_code(&e).0, "bad_signature");
    }
    let requests = keys.requests.lock().unwrap();
    assert_eq!(requests.len(), 8);
    assert!(
        requests
            .iter()
            .all(|r| r.purpose == SigningPurpose::Credentials
                && r.fresh_confirmation
                && r.label.starts_with("atem-"))
    );
    drop(requests);
    // Signers a reader refuses are refused before any request.
    let row = unhex(&s(&v["rows"][2]["statement"]));
    let e = CredStatementRequest::new(
        log.clone(),
        CredStatementKind::Row,
        row,
        "mgr-ed".into(),
        "mgr-ed".into(),
    )
    .err()
    .unwrap();
    assert_eq!(cred_code(&e).0, "signer_mismatch");
    for c in v["refusals"].as_array().unwrap() {
        let name = s(&c["name"]);
        if !s(&c["expect"]["class"]).starts_with("signer_") || !name.starts_with("row signed by ") {
            continue;
        }
        let signer = name["row signed by ".len()..].split(',').next().unwrap();
        let e = CredStatementRequest::new(
            log.clone(),
            CredStatementKind::Row,
            unhex(&s(&c["statement"])),
            signer.into(),
            signer.into(),
        )
        .err()
        .unwrap();
        assert_eq!(cred_code(&e).0, s(&c["expect"]["class"]), "{name}");
    }
    assert_eq!(keys.requests.lock().unwrap().len(), 8);
    // The counter rules.
    assert_eq!(cred_takeover_counter(7).unwrap(), 7 + (1 << 32));
    assert!(cred_check_counter(7, 8).is_ok());
    assert_eq!(
        cred_code(&cred_check_counter(7, 7).unwrap_err()).0,
        "counter_refused"
    );
}

/// The seals of the vectors, byte for byte (their nonces and ephemerals
/// fixed): only with `test-vectors`, which no app's package has.
#[cfg(feature = "test-vectors")]
#[test]
fn the_vectors_seals_reproduce() {
    let v = file();
    let account = s(&v["inputs"]["account"]);
    for r in v["rows"].as_array().unwrap() {
        let scope = s(&r["scope"]);
        let key = &v["inputs"]["scope_keys"][&scope];
        let binding = CredTextBinding {
            account: account.clone(),
            scope_hmac: s(&v["derived"][format!("scope_hmac_{scope}")]),
            kid: s(&key["kid"]),
            name_hmac: s(&r["name_hmac"]),
            version: u(&r["version"]),
        };
        let sealed = cred_seal_value_with_nonce(
            unhex(&s(&key["key"])),
            binding.clone(),
            s(&r["name"]),
            scope_named(&v, &scope),
            CredContent::Value {
                value: s(&r["value"]),
                sessions: vec![],
            },
            unhex(&s(&r["value_nonce"])),
        )
        .unwrap();
        assert_eq!(sealed, s(&r["value_c1"]));
        let sealed = cred_seal_name_with_nonce(
            unhex(&s(&key["key"])),
            binding,
            s(&r["name"]),
            unhex(&s(&r["name_nonce"])),
        )
        .unwrap();
        assert_eq!(sealed, s(&r["name_c1"]));
    }
    // A connection, one for a session, and the list of names.
    for r in v["sealed_values"]["rows"].as_array().unwrap() {
        let binding = row_binding(&v, r);
        let sealed = cred_seal_value_with_nonce(
            unhex(&s(&r["key"])),
            binding.clone(),
            s(&r["ref"]),
            scope_from(&r["scope"]),
            content_from(&r["content"]),
            unhex(&s(&r["value_nonce"])),
        )
        .unwrap();
        assert_eq!(sealed, s(&r["value_c1"]));
        let sealed = cred_seal_name_with_nonce(
            unhex(&s(&r["key"])),
            binding,
            s(&r["ref"]),
            unhex(&s(&r["name_nonce"])),
        )
        .unwrap();
        assert_eq!(sealed, s(&r["name_c1"]));
    }
    let dev = device(&v);
    for g in v["grants"].as_array().unwrap() {
        let sealed = cred_seal_grant_with_ikm(
            account.clone(),
            if g["type"] == "index" {
                CredGrantType::Index
            } else {
                CredGrantType::Scope
            },
            dev.clone(),
            s(&g["kid"]),
            Some(s(&g["scope_hmac"])).filter(|h| !h.is_empty()),
            unhex(&s(&g["key"])),
            unhex(&s(&g["ikm_e"])),
        )
        .unwrap();
        assert_eq!(hex(&sealed.encapped_key), s(&g["encapped_key"]));
        assert_eq!(hex(&sealed.ciphertext), s(&g["ciphertext"]));
        assert_eq!(sealed.sealed_hash, s(&g["sealed_hash"]));
    }
}

// ------------------------------------------------------------- a commit

/// A commit case's input: the directory and each scope's state as the
/// Station gave them, the app's floor at its start.
fn commit_input(v: &Value, case: &Value) -> CredCommitInput {
    CredCommitInput {
        signer: s(&case["signer"]),
        index: key_from(&v["commits"]["index"]),
        floor: start_floor(),
        directory: (!case["directory"].is_null()).then(|| signed(&case["directory"])),
        scopes: case["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|json| CredScopeState {
                scope: scope_from(&json["scope"]),
                key: key_from(json),
                manifest: signed(&json["manifest"]),
                rows: json["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| CredStoredRow {
                        row: signed(r),
                        value_c1: s(&r["value_c1"]),
                        name_c1: s(&r["name_c1"]),
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn change_from(json: &Value) -> CredChange {
    let scope = || scope_from(&json["scope"]);
    let reference = || s(&json["ref"]);
    match json["change"].as_str().unwrap() {
        "put" => CredChange::Put {
            scope: scope(),
            reference: reference(),
            content: content_from(&json["content"]),
        },
        "delete" => CredChange::Delete {
            scope: scope(),
            reference: reference(),
        },
        "add_scope" => CredChange::AddScope {
            scope: scope(),
            key: key_from(json),
        },
        "delete_scope" => CredChange::DeleteScope { scope: scope() },
        "new_key" => CredChange::NewKey {
            scope: scope(),
            key: key_from(json),
        },
        "new_index_key" => CredChange::NewIndexKey {
            key: key_from(json),
        },
        "names" => CredChange::Names {
            list: list_from(&json["content"]),
        },
        "tools" => CredChange::Tools {
            tools: tools_from(&json["content"]),
        },
        "remove_sessions" => CredChange::RemoveSessions {
            scope: scope(),
            reference: reference(),
            sessions: strings(&json["sessions"]),
        },
        other => panic!("no such change: {other}"),
    }
}

fn changes_from(case: &Value) -> Vec<CredChange> {
    case["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(change_from)
        .collect()
}

/// A commit case built with fresh nonces.
fn build_case(v: &Value, case: &Value) -> Result<Arc<CredCommit>, AtemError> {
    CredCommit::new(
        log(),
        commit_input(v, case),
        changes_from(case),
        s(&case["signer"]),
    )
}

fn key_to_grant_from(json: &Value) -> CredKeyToGrant {
    CredKeyToGrant {
        grant_type: if json["type"] == "index" {
            CredGrantType::Index
        } else {
            CredGrantType::Scope
        },
        scope: (!json["scope"].is_null()).then(|| scope_from(&json["scope"])),
        scope_hmac: json["scope_hmac"].as_str().map(str::to_owned),
        kid: s(&json["kid"]),
        dir_counter: u(&json["dir_counter"]),
    }
}

fn row_of(statement: &[u8]) -> CredRow {
    match cred_statement_parse(CredStatementKind::Row, statement.to_vec()).unwrap() {
        CredStatement::Row { row } => row,
        other => panic!("not a row: {other:?}"),
    }
}

fn manifest_of(statement: &[u8]) -> CredManifest {
    match cred_statement_parse(CredStatementKind::Manifest, statement.to_vec()).unwrap() {
        CredStatement::Manifest { manifest } => manifest,
        other => panic!("not a manifest: {other:?}"),
    }
}

fn directory_of(statement: &[u8]) -> CredDirectory {
    match cred_statement_parse(CredStatementKind::Directory, statement.to_vec()).unwrap() {
        CredStatement::Directory { directory } => directory,
        other => panic!("not a directory: {other:?}"),
    }
}

/// Every commit of the vectors built with fresh nonces: which
/// confirmation it asks, what it writes and deletes, every counter, and
/// the keys to grant are the vectors'; signed at once through the provider
/// (the routine purpose exactly for the routine commits), a reader takes
/// it.
#[test]
fn a_commit_is_built_whole_and_says_its_confirmation() {
    let v = file();
    let log = log();
    let keys = Keys::new(&v);
    let cases = v["commits"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 37);
    let mut routine = Vec::new();
    for case in cases {
        let name = s(&case["name"]);
        let expect = &case["expect"];
        let commit = build_case(&v, case).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let confirmation = commit.confirmation();
        assert_eq!(
            match confirmation {
                CredConfirmation::Routine => "routine",
                CredConfirmation::Fresh => "fresh",
            },
            s(&expect["confirmation"]),
            "{name}"
        );
        if confirmation == CredConfirmation::Routine {
            routine.push(name.clone());
        }
        // The rows: their place, their version and their kid are the
        // vectors'; their seals are fresh.
        let rows = commit.rows();
        let expect_rows = expect["rows"].as_array().unwrap();
        assert_eq!(rows.len(), expect_rows.len(), "{name}");
        for (row, e) in rows.iter().zip(expect_rows) {
            assert_eq!(row.scope, scope_from(&e["scope"]), "{name}");
            assert_eq!(row.scope_hmac, s(&e["scope_hmac"]), "{name}");
            assert_eq!(row.name_hmac, s(&e["name_hmac"]), "{name}");
            assert_ne!(row.value_c1, s(&e["value_c1"]), "{name}");
            let statement = row_of(&row.statement);
            let vector = row_of(&unhex(&s(&e["statement"])));
            assert_eq!(statement.version, u(&e["version"]), "{name}");
            assert_eq!(statement.ct_hash, cred_ct_hash(row.value_c1.clone()));
            assert_eq!(statement.name_ct_hash, cred_ct_hash(row.name_c1.clone()));
            assert_eq!(
                CredRow {
                    ct_hash: vector.ct_hash.clone(),
                    name_ct_hash: vector.name_ct_hash.clone(),
                    ..statement
                },
                vector,
                "{name}"
            );
        }
        let deleted: Vec<CredDeletedRow> = expect["deleted_rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| CredDeletedRow {
                scope_hmac: s(&e["scope_hmac"]),
                name_hmac: s(&e["name_hmac"]),
            })
            .collect();
        assert_eq!(commit.deleted_rows(), deleted, "{name}");
        // Each touched manifest once: its counter, its kid and its entries'
        // versions the vectors'.
        let manifests = commit.manifests();
        let expect_manifests = expect["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), expect_manifests.len(), "{name}");
        for (manifest, e) in manifests.iter().zip(expect_manifests) {
            let mut manifest = manifest_of(manifest);
            let vector = manifest_of(&unhex(&s(&e["statement"])));
            assert_eq!(manifest.entries.len(), vector.entries.len(), "{name}");
            for (entry, e) in manifest.entries.iter_mut().zip(&vector.entries) {
                entry.ct_hash = e.ct_hash.clone();
            }
            assert_eq!(manifest, vector, "{name}");
        }
        assert_eq!(
            commit.deleted_scopes(),
            strings(&expect["deleted_scopes"]),
            "{name}"
        );
        let mut directory = directory_of(&commit.directory());
        let vector = directory_of(&unhex(&s(&expect["directory"]["statement"])));
        assert_eq!(directory.entries.len(), vector.entries.len(), "{name}");
        for (pin, e) in directory.entries.iter_mut().zip(&vector.entries) {
            pin.manifest_hash = e.manifest_hash.clone();
        }
        assert_eq!(directory, vector, "{name}");
        let grants: Vec<CredKeyToGrant> = expect["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(key_to_grant_from)
            .collect();
        assert_eq!(commit.grants(), grants, "{name}");
        assert_eq!(u64::from(commit.size()), u(&expect["size"]), "{name}");

        // What the signer's key is asked: one request per statement, in the
        // commit's order, its purpose the commit's confirmation.
        let mut statements: Vec<Vec<u8>> = rows.iter().map(|row| row.statement.clone()).collect();
        statements.extend(manifests.iter().cloned());
        statements.push(commit.directory());
        assert_eq!(commit.statements(), statements, "{name}");
        let purpose = match confirmation {
            CredConfirmation::Routine => SigningPurpose::CredentialsRoutine,
            CredConfirmation::Fresh => SigningPurpose::Credentials,
        };
        let requests = commit.sign_requests();
        assert_eq!(requests.len(), statements.len(), "{name}");
        for (request, statement) in requests.iter().zip(&statements) {
            assert_eq!(request.purpose, purpose, "{name}");
            assert_eq!(
                request.fresh_confirmation,
                confirmation == CredConfirmation::Fresh,
                "{name}"
            );
            assert_eq!(request.key_id, "mgr-1");
            assert_eq!(&request.input, statement);
            assert_eq!(request.body_json, None);
            assert!(request.label.starts_with("atem-"), "{}", request.label);
        }

        // Signed at once: the provider is asked exactly those requests.
        let before = keys.requests.lock().unwrap().len();
        let signed_all = sign_cred_commit(keys.clone(), commit.clone()).unwrap();
        assert_eq!(
            keys.requests.lock().unwrap()[before..],
            requests[..],
            "{name}"
        );
        assert_eq!(signed_all.len(), statements.len());
        // The same through `finish`, and a signature of another statement
        // or another number of them is refused.
        let signatures: Vec<Vec<u8>> = signed_all.iter().map(|x| x.signature.clone()).collect();
        assert_eq!(commit.finish(signatures.clone()).unwrap(), signed_all);
        assert_eq!(
            cred_code(&commit.finish(signatures[1..].to_vec()).unwrap_err()),
            (
                "malformed".to_owned(),
                "a commit takes one signature for each of its statements".to_owned()
            )
        );
        let mut wrong = signatures.clone();
        wrong.rotate_left(1);
        assert_eq!(
            cred_code(&commit.finish(wrong).unwrap_err()).0,
            "bad_signature",
            "{name}"
        );

        // A reader takes it: the directory above the one before, each
        // manifest its pin, each row its manifest's entry.
        let floor = if case["directory"].is_null() {
            start_floor()
        } else {
            cred_check_directory(log.clone(), start_floor(), signed(&case["directory"]))
                .unwrap()
                .floor
        };
        let signed_directory = signed_all.last().unwrap().clone();
        let checked = cred_check_directory(log.clone(), floor.clone(), signed_directory.clone())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(checked.floor.counter, floor.counter + 1, "{name}");
        for signed_manifest in &signed_all[rows.len()..rows.len() + manifests.len()] {
            let scope_hmac = manifest_of(&signed_manifest.statement).scope_hmac;
            let pin = cred_check_manifest(
                log.clone(),
                checked.floor.clone(),
                signed_directory.clone(),
                scope_hmac.clone(),
                signed_manifest.clone(),
            )
            .unwrap();
            assert!(matches!(pin, CredManifestPin::Pinned { .. }), "{name}");
            for (row, signed_row) in rows.iter().zip(&signed_all) {
                if row.scope_hmac != scope_hmac {
                    continue;
                }
                cred_check_row(
                    log.clone(),
                    checked.floor.clone(),
                    signed_directory.clone(),
                    scope_hmac.clone(),
                    signed_manifest.clone(),
                    row.name_hmac.clone(),
                    signed_row.clone(),
                    row.value_c1.clone(),
                    row.name_c1.clone(),
                )
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            }
        }
    }
    assert_eq!(
        routine,
        [
            "a_new_key_from_the_service",
            "a_session_ended",
            "a_new_key_with_its_sessions_row",
            "the_last_session_ended",
            "a_connection_ticked_as_a_whole",
            "another_connection_ticked",
            "only_the_secret_changed",
            "built_in_tools_ticked",
            "agent_tools_ticked_moved_and_removed",
            "a_built_in_tools_text_put_back",
            "an_mcp_server_off"
        ]
    );
    // The provider was asked the routine purpose for those commits'
    // statements and for no other.
    let requests = keys.requests.lock().unwrap();
    let asked_routine = requests
        .iter()
        .filter(|r| r.purpose == SigningPurpose::CredentialsRoutine)
        .count();
    let routine_statements: usize = cases
        .iter()
        .filter(|case| case["expect"]["confirmation"] == "routine")
        .map(|case| {
            case["expect"]["rows"].as_array().unwrap().len()
                + case["expect"]["manifests"].as_array().unwrap().len()
                + 1
        })
        .sum();
    assert_eq!(asked_routine, routine_statements);
    assert!(
        requests
            .iter()
            .all(|r| r.fresh_confirmation == (r.purpose == SigningPurpose::Credentials))
    );
}

#[test]
fn a_commit_that_breaks_a_rule_is_refused() {
    let v = file();
    let refusals = v["commits"]["refused"].as_array().unwrap();
    assert_eq!(refusals.len(), 48);
    for case in refusals {
        let name = s(&case["name"]);
        let (code, detail) = refused(build_case(&v, case), &name);
        assert_eq!(code, s(&case["class"]), "{name}");
        // A manifest that isn't the directory's pin, or isn't its scope's,
        // is refused here by the binding's own check of the state, in the
        // reader's words.
        let reason = match name.as_str() {
            "a_stale_manifest" => "the manifest counter isn't the directory's pin".to_owned(),
            "a_manifest_of_another_scope" => {
                "the manifest's scope_hmac isn't the scope asked for (not in the directory)"
                    .to_owned()
            }
            _ => s(&case["reason"]),
        };
        assert_eq!(detail, reason, "{name}");
    }
}

/// A commit's size: the vectors' commit at the bound is built and says its
/// count, the one over it is refused `too_large`.
#[test]
fn a_commit_over_its_size_is_refused() {
    let v = file();
    let size = &v["commits"]["size"];
    let scope = scope_from(&size["scope"]);
    let input = CredCommitInput {
        signer: s(&v["inputs"]["signer"]),
        index: key_from(&v["commits"]["index"]),
        floor: floor_of(&v["floor"]["start"]),
        directory: None,
        scopes: vec![],
    };
    let put = |i: u64, length: u64| CredChange::Put {
        scope: scope.clone(),
        reference: format!("LARGE_{i:03}"),
        content: CredContent::Value {
            value: "x".repeat(length as usize),
            sessions: vec![s(&size["session"])],
        },
    };
    let rows = u(&size["rows"]);
    let cases = size["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let mut changes = vec![CredChange::AddScope {
            scope: scope.clone(),
            key: key_from(size),
        }];
        changes.extend((0..rows - 1).map(|i| put(i, u(&size["largest"]))));
        changes.push(put(rows - 1, u(&case["last"])));
        let signer = s(&v["inputs"]["signer"]);
        match CredCommit::new(log(), input.clone(), changes, signer) {
            Ok(commit) => assert_eq!(u64::from(commit.size()), u(&case["size"])),
            Err(e) => assert_eq!(cred_code(&e), (s(&case["class"]), s(&case["reason"]))),
        }
    }
}

/// What the binding checks itself before the core builds: the directory
/// against the app's floor, each manifest as the directory's pin, and a
/// first commit only on a floor that saw no directory.
#[test]
fn a_commit_is_built_only_on_a_verified_state() {
    let v = file();
    let log = log();
    let case = v["commits"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "a_new_key_from_the_service")
        .unwrap();
    let build = |input: CredCommitInput| {
        CredCommit::new(log.clone(), input, changes_from(case), "mgr-1".into())
    };
    assert!(build(commit_input(&v, case)).is_ok());
    // A directory whose signature doesn't verify.
    let mut input = commit_input(&v, case);
    input.directory.as_mut().unwrap().signature[7] ^= 1;
    assert_eq!(
        refused(build(input), &"a forged directory").0,
        "bad_signature"
    );
    // A directory below the app's floor.
    let mut input = commit_input(&v, case);
    input.floor = CredFloor {
        counter: 1 << 40,
        hash: None,
    };
    assert_eq!(refused(build(input), &"below the floor").0, "mismatch");
    // A manifest whose signature doesn't verify.
    let mut input = commit_input(&v, case);
    input.scopes[0].manifest.signature[7] ^= 1;
    assert_eq!(
        refused(build(input), &"a forged manifest").0,
        "bad_signature"
    );
    // A state with no directory to pin it.
    let mut input = commit_input(&v, case);
    input.directory = None;
    assert_eq!(
        refused(build(input), &"no directory"),
        (
            "mismatch".to_owned(),
            "a scope's manifest isn't the directory's pin".to_owned()
        )
    );
    // The account's first commit, on a floor that saw a directory.
    let first = &v["commits"]["cases"][0];
    assert!(first["directory"].is_null());
    let mut input = commit_input(&v, first);
    input.floor = CredFloor {
        counter: 3,
        hash: None,
    };
    let e = CredCommit::new(log.clone(), input, changes_from(first), "mgr-1".into());
    assert_eq!(
        refused(e, &"a first commit above a floor").0,
        "counter_refused"
    );
    // A key that isn't 32 bytes.
    let mut input = commit_input(&v, first);
    input.index.key.pop();
    let e = CredCommit::new(log.clone(), input, changes_from(first), "mgr-1".into());
    assert_eq!(refused(e, &"a short index key").0, "malformed");
}

/// The owner declines the confirmation: nothing is signed after it.
struct Declines {
    keys: Arc<Keys>,
    after: usize,
}

impl AppKeyProvider for Declines {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        self.keys.public_key(key_id)
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        if self.keys.requests.lock().unwrap().len() >= self.after {
            return Err(ProviderError::Cancelled {
                reason: "declined".into(),
            });
        }
        self.keys.sign(request)
    }

    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        self.keys.x25519(key_id, peer)
    }

    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        self.keys.hpke_open(key_id, enc, info, aad, ciphertext)
    }
}

#[test]
fn a_declined_commit_signs_nothing_more() {
    let v = file();
    let first = &v["commits"]["cases"][0];
    let commit = build_case(&v, first).unwrap();
    let keys = Keys::new(&v);
    let provider = Arc::new(Declines {
        keys: keys.clone(),
        after: 2,
    });
    let e = sign_cred_commit(provider, commit).unwrap_err();
    assert_eq!(
        cred_code(&e),
        (
            "signing_failed".to_owned(),
            "cancelled: declined".to_owned()
        )
    );
    assert_eq!(keys.requests.lock().unwrap().len(), 2);
}

/// A record that carries a secret never prints it.
#[test]
fn a_secret_never_prints() {
    let key = CredKey {
        kid: "1d2e3f40".into(),
        key: vec![0x5a; 32],
    };
    assert_eq!(format!("{key:?}"), "CredKey(1d2e3f40)");
    let field = CredField {
        name: "api_key".into(),
        value: "sk-or-v1-secret".into(),
    };
    assert_eq!(format!("{field:?}"), "CredField(api_key)");
    let content = CredContent::Connection {
        public_fields: vec![],
        secret_fields: vec![field],
        sessions: vec![],
    };
    let change = CredChange::Put {
        scope: global(),
        reference: "OpenRouter:work".into(),
        content,
    };
    let printed = format!("{change:?}");
    assert!(printed.contains("OpenRouter:work"), "{printed}");
    assert!(!printed.contains("sk-or-v1-secret"), "{printed}");
    let change = CredChange::AddScope {
        scope: global(),
        key,
    };
    assert!(!format!("{change:?}").contains("90"), "0x5a is 90");
    let value = CredContent::Value {
        value: "fa-key-1".into(),
        sessions: vec![],
    };
    assert_eq!(format!("{value:?}"), "CredContent::Value");
}

/// A record that carries a secret in wipes it: what a function holds in
/// `Zeroizing` from its first line, so a refusal leaves no secret behind.
#[test]
fn a_record_that_carries_a_secret_wipes_it() {
    use zeroize::Zeroize;
    let field = |name: &str, value: &str| CredField {
        name: name.into(),
        value: value.into(),
    };
    let key = || CredKey {
        kid: "0a1b2c3d".into(),
        key: vec![7; 32],
    };
    let scope = || CredScope {
        kind: CredScopeKind::Global,
        id: None,
    };
    let mut value = CredContent::Value {
        value: "v-1".into(),
        sessions: vec![],
    };
    value.zeroize();
    assert!(
        value
            == CredContent::Value {
                value: String::new(),
                sessions: vec![]
            }
    );
    let connection = || CredContent::Connection {
        public_fields: vec![field("base_url", "https://example.com")],
        secret_fields: vec![field("api_key", "sk-1")],
        sessions: vec![],
    };
    let mut wiped = connection();
    wiped.zeroize();
    // The secret field's value is gone; the public one is as it was.
    assert!(
        wiped
            == CredContent::Connection {
                public_fields: vec![field("base_url", "https://example.com")],
                secret_fields: vec![field("api_key", "")],
                sessions: vec![],
            }
    );
    for mut change in [
        CredChange::Put {
            scope: scope(),
            reference: "Svc:one".into(),
            content: connection(),
        },
        CredChange::AddScope {
            scope: scope(),
            key: key(),
        },
        CredChange::NewKey {
            scope: scope(),
            key: key(),
        },
    ] {
        change.zeroize();
        match change {
            CredChange::Put { content, .. } => assert!(content == wiped),
            CredChange::AddScope { key, .. } | CredChange::NewKey { key, .. } => {
                assert!(key.key.is_empty())
            }
            _ => unreachable!(),
        }
    }
    let v = file();
    let case = v["commits"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "a_new_key_with_its_sessions_row")
        .unwrap();
    let mut input = commit_input(&v, case);
    assert_eq!(input.scopes.len(), 3);
    input.zeroize();
    assert!(input.index.key.is_empty());
    assert!(input.scopes.iter().all(|state| state.key.key.is_empty()));

    // A refusal that comes before the secrets are read is the same refusal
    // as before: a binding outside its rule, a directory below the floor.
    let binding = CredTextBinding {
        account: "acct-1".into(),
        scope_hmac: "not hex".into(),
        kid: "0a1b2c3d".into(),
        name_hmac: "00".repeat(32),
        version: 1,
    };
    let e = cred_seal_value(
        vec![7; 32],
        binding,
        "Svc:one".into(),
        scope(),
        connection(),
    );
    assert_eq!(refused(e, &"a binding outside its rule").0, "malformed");
    let mut below = commit_input(&v, case);
    below.floor = CredFloor {
        counter: 1 << 40,
        hash: None,
    };
    let e = CredCommit::new(log(), below, changes_from(case), "mgr-1".into());
    assert_eq!(refused(e, &"below the floor").0, "mismatch");
}

// ------------------------------------------------- a commit's keys granted

#[test]
fn a_commits_keys_are_granted_to_current_hosts() {
    let v = file();
    let log = log();
    let keys = Keys::new(&v);
    let dev = device(&v);
    let grants = v["commits"]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 4);
    for g in grants {
        assert_eq!(s(&g["device_id"]), dev.device_id);
        let to_grant = key_to_grant_from(&g["grant"]);
        let made = cred_grant_request(
            log.clone(),
            "mgr-1".into(),
            to_grant.clone(),
            key_from(g),
            dev.clone(),
        )
        .unwrap();
        // A fresh ephemeral: not the vector's seal, and the statement
        // names it.
        assert_ne!(hex(&made.sealed.encapped_key), s(&g["encapped_key"]));
        let CredStatement::Grant { grant } =
            cred_statement_parse(CredStatementKind::Grant, made.statement.clone()).unwrap()
        else {
            panic!("a grant");
        };
        assert_eq!(grant.sealed_hash, made.sealed.sealed_hash);
        assert_eq!(grant.kid, to_grant.kid);
        assert_eq!(grant.scope_hmac, to_grant.scope_hmac);
        assert_eq!(grant.dir_counter, to_grant.dir_counter);
        assert_eq!(grant.grant_type, to_grant.grant_type);
        assert_eq!(
            (grant.device_id.clone(), grant.device_pub.clone()),
            (dev.device_id.clone(), dev.device_pub.clone())
        );
        // Signed as any one statement: a fresh confirmation.
        let request = CredStatementRequest::new(
            log.clone(),
            CredStatementKind::Grant,
            made.statement.clone(),
            "mgr-1".into(),
            "mgr-1".into(),
        )
        .unwrap();
        assert_eq!(request.sign_request().purpose, SigningPurpose::Credentials);
        let signature = sign_cred_statement(
            keys.clone(),
            log.clone(),
            CredStatementKind::Grant,
            made.statement.clone(),
            "mgr-1".into(),
            "mgr-1".into(),
        )
        .unwrap();
        // The host takes it.
        verify_cred_statement(
            log.clone(),
            CredStatementKind::Grant,
            made.statement,
            signature,
            Some(dev.clone()),
            None,
        )
        .unwrap();
    }
    let refusals = v["commits"]["grants_refused"].as_array().unwrap();
    assert_eq!(refusals.len(), 4);
    // The last: a host scope's key, for another host than its own.
    assert_eq!(
        s(&refusals[3]["reason"]),
        "a host scope's key is granted only to that host"
    );
    for g in refusals {
        let to = CredDevice {
            device_id: s(&g["device_id"]),
            device_pub: unhex(&s(&g["device_pub"])),
        };
        let e = cred_grant_request(
            log.clone(),
            "mgr-1".into(),
            key_to_grant_from(&g["grant"]),
            key_from(g),
            to,
        );
        assert_eq!(refused(e, g), (s(&g["class"]), s(&g["reason"])), "{g}");
    }
    // A signer a reader refuses signs no grant.
    let e = cred_grant_request(
        log.clone(),
        "viewer-1".into(),
        key_to_grant_from(&grants[0]["grant"]),
        key_from(&grants[0]),
        dev.clone(),
    );
    assert_eq!(refused(e, &"a viewer").0, "signer_not_manager");

    // The keys a committed directory pins.
    let held = &v["commits"]["held"];
    let index = key_from(&v["commits"]["index"]);
    let held_keys = held["keys"].as_array().unwrap();
    assert_eq!(held_keys.len(), 5);
    for k in held_keys {
        let got = if k["scope"].is_null() {
            cred_key_to_grant_index(log.clone(), start_floor(), signed(&held["directory"]))
        } else {
            cred_key_to_grant_scope(
                log.clone(),
                start_floor(),
                signed(&held["directory"]),
                index.clone(),
                scope_from(&k["scope"]),
            )
        };
        match k.get("expect") {
            Some(expect) => assert_eq!(got.unwrap(), key_to_grant_from(expect), "{k}"),
            None => assert_eq!(refused(got, k), (s(&k["class"]), s(&k["reason"])), "{k}"),
        }
    }
    // Never from a directory the app didn't verify.
    let mut forged = signed(&held["directory"]);
    forged.signature[9] ^= 1;
    let e = cred_key_to_grant_index(log, start_floor(), forged);
    assert_eq!(refused(e, &"a forged directory").0, "bad_signature");
}

// --------------------------------------------------- who holds which key

fn view_from(json: &Value) -> CredListView {
    CredListView {
        hosts: strings(&json["hosts"]),
        groups: json["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| CredLiveGroup {
                group_id: s(&p["group_id"]),
                hosts: strings(&p["hosts"]),
                repos: strings(&p["repos"]),
            })
            .collect(),
    }
}

#[test]
fn a_list_says_who_holds_which_key_and_what_a_change_calls_for() {
    let v = file();
    let holders = &v["holders"];
    let invalid = holders["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 10);
    for case in invalid {
        let expect = ("malformed".to_owned(), s(&case["reason"]));
        assert_eq!(
            refused(cred_keys_called_for(view_from(case), vec![]), case),
            expect,
            "{case}"
        );
        // As either side of a change, too.
        let good = view_from(&holders["called_for"][0]["view"]);
        assert_eq!(
            refused(
                cred_change_calls_for(good.clone(), view_from(case), vec![]),
                case
            ),
            expect
        );
        assert_eq!(
            refused(cred_change_calls_for(view_from(case), good, vec![]), case),
            expect
        );
    }
    let called = holders["called_for"].as_array().unwrap();
    assert_eq!(called.len(), 4);
    for case in called {
        let got =
            cred_keys_called_for(view_from(&case["view"]), scopes_from(&case["scopes"])).unwrap();
        let expect: Vec<CredHostKeys> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| CredHostKeys {
                host_id: s(&e["host_id"]),
                scopes: scopes_from(&e["scopes"]),
            })
            .collect();
        assert_eq!(got, expect, "{case}");
    }
    let changes = holders["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 6);
    for case in changes {
        let got = cred_change_calls_for(
            view_from(&case["before"]),
            view_from(&case["after"]),
            scopes_from(&case["scopes"]),
        )
        .unwrap();
        let expect = CredKeyChanges {
            index_key: case["expect"]["index_key"].as_bool().unwrap(),
            new_keys: scopes_from(&case["expect"]["new_keys"]),
            deleted: scopes_from(&case["expect"]["deleted"]),
        };
        assert_eq!(got, expect, "{}", case["name"]);
    }
}

/// The commits and the grants of the vectors, byte for byte (their nonces
/// and ephemerals fixed), finished with the vectors' own signatures: only
/// with `test-vectors`, which no app's package has.
#[cfg(feature = "test-vectors")]
#[test]
fn the_vectors_commits_reproduce() {
    let v = file();
    let log = log();
    let keys = Keys::new(&v);
    for case in v["commits"]["cases"].as_array().unwrap() {
        let name = s(&case["name"]);
        let expect = &case["expect"];
        let nonces: Vec<Vec<u8>> = strings(&case["nonces"]).iter().map(|n| unhex(n)).collect();
        let build = |nonces: Vec<Vec<u8>>| {
            CredCommit::with_nonces(
                log.clone(),
                commit_input(&v, case),
                changes_from(case),
                "mgr-1".into(),
                nonces,
            )
        };
        let commit = build(nonces.clone()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let mut statements = Vec::new();
        let mut signatures = Vec::new();
        let mut take = |e: &Value| {
            statements.push(unhex(&s(&e["statement"])));
            signatures.push(unhex(&s(&e["signature"])));
        };
        let rows = expect["rows"].as_array().unwrap();
        assert_eq!(commit.rows().len(), rows.len(), "{name}");
        for (row, e) in commit.rows().iter().zip(rows) {
            assert_eq!(row.value_c1, s(&e["value_c1"]), "{name}");
            assert_eq!(row.name_c1, s(&e["name_c1"]), "{name}");
            take(e);
        }
        expect["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .for_each(&mut take);
        take(&expect["directory"]);
        assert_eq!(commit.statements(), statements, "{name}");
        // RFC 6979: the vectors' signatures, byte for byte, either way.
        let finished = commit.finish(signatures.clone()).unwrap();
        assert_eq!(
            finished
                .iter()
                .map(|x| x.signature.clone())
                .collect::<Vec<_>>(),
            signatures,
            "{name}"
        );
        assert_eq!(sign_cred_commit(keys.clone(), commit).unwrap(), finished);
        // Two nonces for every row it seals, no more and no fewer.
        let mut more = nonces.clone();
        more.push(vec![0; 24]);
        let mut fewer = nonces;
        for nonces in [Some(more), fewer.pop().map(|_| fewer)]
            .into_iter()
            .flatten()
        {
            assert_eq!(
                refused(build(nonces), &name),
                (
                    "malformed".to_owned(),
                    "a commit takes two nonces for every row it seals".to_owned()
                ),
                "{name}"
            );
        }
    }
    let dev = device(&v);
    for g in v["commits"]["grants"].as_array().unwrap() {
        let made = cred_grant_request_with_ikm(
            log.clone(),
            "mgr-1".into(),
            key_to_grant_from(&g["grant"]),
            key_from(g),
            dev.clone(),
            unhex(&s(&g["ikm_e"])),
        )
        .unwrap();
        assert_eq!(hex(&made.sealed.encapped_key), s(&g["encapped_key"]));
        assert_eq!(hex(&made.sealed.ciphertext), s(&g["ciphertext"]));
        assert_eq!(hex(&made.statement), s(&g["statement"]));
        let signature = sign_cred_statement(
            keys.clone(),
            log.clone(),
            CredStatementKind::Grant,
            made.statement,
            "mgr-1".into(),
            "mgr-1".into(),
        )
        .unwrap();
        assert_eq!(hex(&signature), s(&g["signature"]));
    }
}
