//! The Station's credentials API as the host's read path calls it
//! (e2e-encryption.md "Reading" steps 2, 5 and 6; Astation's
//! `/api/cred/v1`, Atem #236): `GET device` (the directory and this
//! device's credential grants) and `POST read` in its three forms
//! (manifests only, one row with its value, display names only). The API
//! is Astation's; a host calls it with its pairing session, as its other
//! relay calls (`Authorization: session <id>`, `?id=<instance_id>`).
//!
//! **No HTTP binding yet.** #236 names the two host endpoints but not their
//! wire (paths beyond `/api/cred/v1`, request bodies, response fields, how
//! `POST read` asks for its manifest-only and display-name-only forms, the
//! status codes of a refusal), so atem doesn't call them: [`unavailable`]
//! says so, exit 1 (`cred_unavailable`). Everything above this trait is
//! built and runs against [`FileStation`], the debug builds' stand-in
//! (`ATEM_TEST_CRED_STATION`), which the vectors' reads, `cred_get` and
//! `resolve_anthropic` cases drive end to end.
//!
//! What the trait carries is the design's: statements as `SignedWire`
//! (base64 of the exact bytes and of `r ‖ s`), grants as `GrantWire`, a
//! `c1.` value as its text, hmacs keyed as the reader asked. A Station
//! labels each answer with what it was asked for (a manifest by its
//! scope, a row by its scope and name), and the reader checks the
//! statement's own fields against what it asked: a manifest of another
//! scope served for this one is the shared core's refusal, not a missing
//! manifest.
use std::collections::BTreeMap;

use atem_client::encoding::Hash32;

use crate::memory::grant::GrantWire;
use crate::memory::statements::SignedWire;

/// `GET device`: the account's newest directory the Station holds (none
/// before its first) and every credential grant it holds for this device.
#[derive(Debug, Clone, Default)]
pub struct DeviceView {
    pub directory: Option<SignedWire>,
    pub grants: Vec<GrantWire>,
}

/// `POST read`, one row: the signed row, its value's `c1.` text and its
/// display name's.
#[derive(Debug, Clone)]
pub struct RowView {
    pub row: SignedWire,
    pub value: String,
    pub name: String,
}

/// `POST read`, display names only: the signed row and its display name's
/// `c1.` text (no value).
#[derive(Debug, Clone)]
pub struct NameView {
    pub row: SignedWire,
    pub name: String,
}

/// The Station unreachable or refusing: exit 1 (`cred_unavailable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationError(pub String);

impl std::fmt::Display for StationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the read path asks of the Station.
pub trait CredStation {
    /// `GET device`.
    fn device(&self) -> Result<DeviceView, StationError>;
    /// `POST read`, manifests only, of `scopes`: each manifest served,
    /// keyed by the scope it was served for. The Station serves one only
    /// for a scope this device is granted at its current kid, and logs no
    /// fetch.
    fn manifests(&self, scopes: &[Hash32]) -> Result<BTreeMap<[u8; 32], SignedWire>, StationError>;
    /// `POST read`, the one row of `name` in `scope`, its value included
    /// (the Station logs this fetch); `None` when it doesn't come.
    fn row(&self, scope: &Hash32, name: &Hash32) -> Result<Option<RowView>, StationError>;
    /// `POST read`, display names only, of `names` in `scope`: each served,
    /// keyed by the name it was served for (no value; no fetch logged).
    fn names(
        &self,
        scope: &Hash32,
        names: &[Hash32],
    ) -> Result<BTreeMap<[u8; 32], NameView>, StationError>;
}

/// Why a host can't fetch credentials until the Station's credentials API
/// has a wire both sides agreed (this module's docs).
pub const API_PENDING: &str = "the Station's credentials API (/api/cred/v1: GET device, POST read) has no agreed wire yet, so atem can't fetch credentials from it (Atem #236)";

/// The Station's answers from a JSON document, every request recorded: the
/// debug builds' stand-in for the API (`ATEM_TEST_CRED_STATION=<file>`,
/// the file read once when a command starts, its requests appended to
/// `<file>.fetches`), and the unit tests'. The document:
///
/// ```text
/// {"unreachable"?: "<why>",
///  "device": [{"directory": SignedWire | null, "grants": [GrantWire]}, …],
///  "manifests": {"<scope_hmac hex>": SignedWire},
///  "rows": {"<scope_hmac hex>": {"<name_hmac hex>": {"row": SignedWire, "value": "c1.…", "name": "c1.…"}}}}
/// ```
///
/// The n-th `GET device` of a process answers `device[n]` (the last one
/// again past the end); a manifest or row the document doesn't hold
/// doesn't come; `unreachable` fails every request with its text. Each
/// request is recorded as a line: `device`, `manifests <hex>,…`,
/// `row <scope hex> <name hex>` (a value fetched), `names <scope hex> <n>`.
#[cfg(any(test, debug_assertions))]
pub struct FileStation {
    doc: serde_json::Value,
    log: Option<std::path::PathBuf>,
    devices: std::sync::atomic::AtomicUsize,
    fetches: std::sync::Mutex<Vec<String>>,
}

#[cfg(any(test, debug_assertions))]
impl FileStation {
    pub fn new(doc: serde_json::Value) -> Self {
        Self {
            doc,
            log: None,
            devices: std::sync::atomic::AtomicUsize::new(0),
            fetches: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The document at `path`; requests appended to `<path>.fetches`.
    pub fn open(path: &std::path::Path) -> Result<Self, StationError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| StationError(format!("the test Station {}: {e}", path.display())))?;
        let doc = serde_json::from_str(&text)
            .map_err(|e| StationError(format!("the test Station {}: {e}", path.display())))?;
        let mut log = path.as_os_str().to_owned();
        log.push(".fetches");
        Ok(Self {
            log: Some(log.into()),
            ..Self::new(doc)
        })
    }

    /// The requests so far, as recorded.
    #[cfg(test)]
    pub fn fetches(&self) -> Vec<String> {
        self.fetches.lock().map(|f| f.clone()).unwrap_or_default()
    }

    fn record(&self, line: String) -> Result<(), StationError> {
        if let Some(path) = &self.log {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| StationError(format!("the test Station's log: {e}")))?;
            writeln!(file, "{line}")
                .map_err(|e| StationError(format!("the test Station's log: {e}")))?;
        }
        if let Ok(mut fetches) = self.fetches.lock() {
            fetches.push(line);
        }
        if let Some(why) = self.doc.get("unreachable").and_then(|w| w.as_str()) {
            return Err(StationError(why.into()));
        }
        Ok(())
    }

    fn parse<T: serde::de::DeserializeOwned>(value: &serde_json::Value) -> Result<T, StationError> {
        serde_json::from_value(value.clone())
            .map_err(|e| StationError(format!("the test Station's document: {e}")))
    }
}

#[cfg(any(test, debug_assertions))]
impl CredStation for FileStation {
    fn device(&self) -> Result<DeviceView, StationError> {
        self.record("device".into())?;
        let n = self
            .devices
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answers = self.doc["device"].as_array().cloned().unwrap_or_default();
        let Some(answer) = answers.get(n).or(answers.last()) else {
            return Err(StationError(
                "the test Station has no GET device answer".into(),
            ));
        };
        Ok(DeviceView {
            directory: match &answer["directory"] {
                serde_json::Value::Null => None,
                d => Some(Self::parse(d)?),
            },
            grants: Self::parse(&answer["grants"])?,
        })
    }

    fn manifests(&self, scopes: &[Hash32]) -> Result<BTreeMap<[u8; 32], SignedWire>, StationError> {
        let asked: Vec<String> = scopes.iter().map(Hash32::to_hex).collect();
        self.record(format!("manifests {}", asked.join(",")))?;
        let mut out = BTreeMap::new();
        for scope in scopes {
            if let Some(m) = self.doc["manifests"].get(scope.to_hex()) {
                out.insert(scope.0, Self::parse(m)?);
            }
        }
        Ok(out)
    }

    fn row(&self, scope: &Hash32, name: &Hash32) -> Result<Option<RowView>, StationError> {
        self.record(format!("row {} {}", scope.to_hex(), name.to_hex()))?;
        let Some(row) = self.doc["rows"]
            .get(scope.to_hex())
            .and_then(|rows| rows.get(name.to_hex()))
        else {
            return Ok(None);
        };
        Ok(Some(RowView {
            row: Self::parse(&row["row"])?,
            value: Self::parse(&row["value"])?,
            name: Self::parse(&row["name"])?,
        }))
    }

    fn names(
        &self,
        scope: &Hash32,
        names: &[Hash32],
    ) -> Result<BTreeMap<[u8; 32], NameView>, StationError> {
        self.record(format!("names {} {}", scope.to_hex(), names.len()))?;
        let mut out = BTreeMap::new();
        for name in names {
            if let Some(row) = self.doc["rows"]
                .get(scope.to_hex())
                .and_then(|rows| rows.get(name.to_hex()))
            {
                out.insert(
                    name.0,
                    NameView {
                        row: Self::parse(&row["row"])?,
                        name: Self::parse(&row["name"])?,
                    },
                );
            }
        }
        Ok(out)
    }
}
