//! `designs/protocol/fixtures/credentials/credentials-v1.json` through the
//! bindings (`atem_client_ffi::credentials`): the derivations, the `c1.`
//! seals, the four statements built and verified against a
//! `MembershipLog` of `credentials/device-list-v1.json`, the grants' seals,
//! every refusal as `AtemError::Credential{code, detail}`, the values at
//! the cap, the whole reads, the floor sequence, the base-URL and key
//! rules, and a manager's `CredStatementRequest` and synchronous signer
//! (purpose `Credentials`, a fresh confirmation every time).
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
use atem_client_ffi::service::project_key_of_remote;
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
    assert_eq!(
        cred_scope_hmac(index_key.clone(), None).unwrap(),
        s(&d["scope_hmac_global"])
    );
    assert_eq!(
        cred_scope_hmac(index_key.clone(), Some(s(&v["inputs"]["project_key"]))).unwrap(),
        s(&d["scope_hmac_project"])
    );
    for c in v["remotes"]["same_scope"].as_array().unwrap() {
        let key = project_key_of_remote(s(&c["remote"])).unwrap();
        assert_eq!(
            cred_scope_hmac(index_key.clone(), Some(key)).unwrap(),
            s(&c["scope_hmac"])
        );
    }
    let label = s(&v["remotes"]["label_is_never_hashed"]["label"]);
    let e = cred_scope_hmac(index_key.clone(), Some(label)).unwrap_err();
    assert_eq!(cred_code(&e).0, "malformed");
    for key in v["remotes"]["no_scope"].as_array().unwrap() {
        assert!(cred_scope_hmac(index_key.clone(), Some(s(key))).is_err());
    }
    for name in v["names"]["valid"].as_array().unwrap() {
        assert!(cred_name_valid(s(name)));
    }
    for name in v["names"]["invalid"].as_array().unwrap() {
        assert!(!cred_name_valid(s(name)));
    }
    let same = &v["names"]["same_hmac"];
    for spelling in same["spellings"].as_array().unwrap() {
        assert_eq!(
            cred_name_hmac(index_key.clone(), s(&d["scope_hmac_project"]), s(spelling)).unwrap(),
            s(&same["name_hmac"])
        );
    }
    let per = &v["names"]["per_scope"];
    assert_eq!(
        cred_name_hmac(
            index_key.clone(),
            s(&d["scope_hmac_global"]),
            s(&per["name"])
        )
        .unwrap(),
        s(&per["global"])
    );
    assert!(cred_name_hmac(index_key, s(&d["scope_hmac_global"]), "has space".into()).is_err());
    assert!(cred_scope_hmac(vec![0; 31], None).is_err());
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
        assert_eq!(
            cred_open(
                CredTextKind::Value,
                scope_key.clone(),
                binding.clone(),
                value_c1.clone()
            )
            .unwrap(),
            s(&r["value"])
        );
        assert_eq!(
            cred_open(
                CredTextKind::DisplayName,
                scope_key.clone(),
                binding.clone(),
                name_c1
            )
            .unwrap(),
            s(&r["name"])
        );
        // A fresh seal opens too, and isn't the vector's.
        let fresh = cred_seal(
            CredTextKind::Value,
            scope_key.clone(),
            binding.clone(),
            s(&r["value"]),
        )
        .unwrap();
        assert_ne!(fresh, value_c1);
        assert_eq!(
            cred_open(CredTextKind::Value, scope_key, binding.clone(), fresh).unwrap(),
            s(&r["value"])
        );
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
    for c in v["reads"].as_array().unwrap() {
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
        for (kind, text, nonce, c1) in [
            (CredTextKind::Value, "value", "value_nonce", "value_c1"),
            (CredTextKind::DisplayName, "name", "name_nonce", "name_c1"),
        ] {
            let sealed = cred_seal_with_nonce(
                kind,
                unhex(&s(&key["key"])),
                binding.clone(),
                s(&r[text]),
                unhex(&s(&r[nonce])),
            )
            .unwrap();
            assert_eq!(sealed, s(&r[c1]));
        }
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
