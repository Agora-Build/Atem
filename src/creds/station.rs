//! The Station's credentials API as the host's read path calls it
//! (e2e-encryption.md "Reading" steps 2, 5 and 6, and "The Station's
//! credentials read API", agreed with Astation, #236 7727695169):
//! `GET /api/cred/v1/device` (the directory and this device's credential
//! grants at current kids) and `POST /api/cred/v1/read` in its three forms
//! (manifests only, one row with its value, display names only), with the
//! host's pairing session (`Authorization: session <id>`) and, as `?id=`,
//! the host's `atem_device_id`, percent-encoded (the Station compares it
//! with the session's bound host).
//!
//! [`wire`] is the agreed wire: its request and response bodies, its
//! bounds, its URL and header, and the reader of an answer
//! ([`wire::device_answer`], [`wire::read_answer`]: the status, the size,
//! the version, the fields, strictly). **No HTTP binding yet:** the Station
//! doesn't serve the API yet, so a release build calls nothing and a read
//! stops at the fetch with exit 1 ([`API_PENDING`]). Debug builds and the
//! tests answer through [`FileStation`], which serves every request in the
//! wire's exact bodies, refuses one as the Station does, and reads every
//! answer with the same reader an HTTP binding will use: the reference for
//! the shapes, which Astation's tests take as golden answers.
//!
//! A Station labels each answer with what it was asked for (a manifest by
//! its scope, a row by its name), and the reader checks the statement's own
//! fields against what it asked: a manifest of another scope served for
//! this one is the shared core's refusal, not a missing manifest.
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

/// The Station unreachable, refusing, or answering outside the wire:
/// exit 1 (`cred_unavailable`). Its words are always [`plain`]: whatever
/// part of them came from the Station can't reach a terminal as an escape
/// sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationError(String);

impl StationError {
    pub fn new(text: impl AsRef<str>) -> Self {
        Self(plain(text.as_ref(), MAX_ERROR_TEXT))
    }
}

impl std::fmt::Display for StationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The most bytes of a Station-provided text (an error code, a detail, a
/// parser's words about an answer) a message carries.
pub const MAX_STATION_TEXT: usize = 256;
/// The most bytes of a whole Station error's words.
const MAX_ERROR_TEXT: usize = 1024;

/// `text` without its control (Cc), format (Cf) and line or paragraph
/// separator characters, cut at `cap` bytes on a character boundary: what
/// a Station sent can reach stderr only as plain words (no ESC, no OSC 52
/// clipboard write, no bidi override).
pub fn plain(text: &str, cap: usize) -> String {
    let mut out = String::with_capacity(text.len().min(cap));
    for c in text.chars().filter(|&c| {
        !c.is_control()
            && !atem_client::session::framing::is_format(c)
            && !matches!(c, '\u{2028}' | '\u{2029}')
    }) {
        if out.len() + c.len_utf8() > cap {
            break;
        }
        out.push(c);
    }
    out
}

/// What the read path asks of the Station.
pub trait CredStation {
    /// `GET device`.
    fn device(&self) -> Result<DeviceView, StationError>;
    /// `POST read`, manifests only, of `scopes` (at most
    /// [`wire::MAX_SCOPES`]): each manifest served, keyed by the scope it
    /// was served for. The Station serves one only for a scope this device
    /// is granted at its current kid, and logs no fetch.
    fn manifests(&self, scopes: &[Hash32]) -> Result<BTreeMap<[u8; 32], SignedWire>, StationError>;
    /// `POST read`, the one row of `name` in `scope`, its value included
    /// (the Station logs this fetch); `None` when it doesn't come.
    fn row(&self, scope: &Hash32, name: &Hash32) -> Result<Option<RowView>, StationError>;
    /// `POST read`, display names only, of `names` in `scope` (at most
    /// [`wire::MAX_NAMES`]): each served, keyed by the name it was served
    /// for (no value; no fetch logged).
    fn names(
        &self,
        scope: &Hash32,
        names: &[Hash32],
    ) -> Result<BTreeMap<[u8; 32], NameView>, StationError>;
}

/// Why a host can't fetch credentials until the Station serves its
/// credentials API (this module's docs).
pub const API_PENDING: &str = "the Station's credentials API (/api/cred/v1: GET device, POST read) isn't served yet (agreed with Astation, #236 7727695169), so atem can't fetch credentials from it";

/// The Station's credentials read API as agreed (e2e-encryption.md
/// "The Station's credentials read API"): bodies, bounds and the reader of
/// an answer. Statements travel as `SignedWire` and grants as `GrantWire`
/// (the shared core's `Signed` and `SealedGrant`, RFC 4648 standard base64
/// with padding, as steps 0–2a); hmacs as 64 lowercase hex characters; a
/// `c1.` text as itself.
#[cfg_attr(
    not(debug_assertions),
    allow(
        dead_code,
        reason = "release builds have no binding of the API yet: only the stand-in reads it"
    )
)]
pub mod wire {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use super::{DeviceView, MAX_STATION_TEXT, StationError, plain};
    use crate::memory::grant::GrantWire;
    use crate::memory::statements::SignedWire;

    /// The wire's version, in every body.
    pub const VERSION: u64 = 1;
    /// `GET`, the directory and this device's grants.
    #[allow(dead_code, reason = "the HTTP binding calls it once the API is agreed")]
    pub const DEVICE_PATH: &str = "/api/cred/v1/device";
    /// `POST`, manifests, a value or display names.
    #[allow(dead_code, reason = "the HTTP binding calls it once the API is agreed")]
    pub const READ_PATH: &str = "/api/cred/v1/read";
    /// Every request's body type (a Station refuses any other with 400
    /// `invalid_request`).
    pub const CONTENT_TYPE: &str = "application/json";

    /// Whether a request's `Content-Type` is [`CONTENT_TYPE`] (its media
    /// type, any case; parameters such as `charset=utf-8` allowed).
    pub fn content_type_ok(content_type: &str) -> bool {
        content_type
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case(CONTENT_TYPE))
    }

    /// The URL of `path` (`DEVICE_PATH`, `READ_PATH`) on the relay `base`
    /// for the host `atem_device_id` (its `?id=`, percent-encoded: the
    /// Station compares it byte for byte with the session's bound host,
    /// 403 otherwise). Not the `instance_id` `/api/vault` and `/api/memory`
    /// take.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the HTTP binding calls it once the API is built")
    )]
    pub fn url(base: &str, path: &str, atem_device_id: &str) -> String {
        format!(
            "{}{path}?id={}",
            base.trim_end_matches('/'),
            urlencoding::encode(atem_device_id)
        )
    }

    /// The session header every request carries, as the relay's other
    /// APIs: `Authorization: session <session_id>`.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the HTTP binding calls it once the API is built")
    )]
    pub fn authorization(session_id: &str) -> (&'static str, String) {
        ("Authorization", format!("session {session_id}"))
    }

    /// The most scopes one manifest-only read names.
    pub const MAX_SCOPES: usize = 64;
    /// The most names one display-name-only read names (a manifest's most).
    pub const MAX_NAMES: usize = 1024;
    /// The most grants a `GET device` carries.
    pub const MAX_GRANTS: usize = 2048;
    /// The largest request body a Station takes (413 above it).
    pub const MAX_REQUEST_BYTES: usize = 256 << 10;
    /// The largest response body a host reads (it refuses a larger one
    /// unread: exit 1). A statement is at most 256 KiB
    /// (`statements::MAX_STATEMENT_BYTES`), refused by the core before its
    /// fields are decoded.
    pub const MAX_RESPONSE_BYTES: usize = 16 << 20;

    /// `GET device`'s 200 body.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DeviceResponse {
        pub v: u64,
        /// `null` before the account's first directory.
        pub directory: Option<SignedWire>,
        pub grants: Vec<GrantWire>,
    }

    /// `POST read`'s body: the version and one form.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ReadRequest {
        pub v: u64,
        #[serde(flatten)]
        pub form: ReadForm,
    }

    /// What a `POST read` asks for.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "form", rename_all = "snake_case")]
    pub enum ReadForm {
        /// Manifests only, of 1 to 64 scopes (no fetch logged).
        Manifests { scopes: Vec<String> },
        /// Display names only, of 1 to 1,024 names in one scope (no fetch
        /// logged).
        Names { scope: String, names: Vec<String> },
        /// One name's row with its value (one fetch logged per row served).
        Value { scope: String, name: String },
    }

    /// One row as `POST read` serves it: the signed row, its display name's
    /// `c1.` text, and (the `value` form only) its value's.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RowWire {
        pub row: SignedWire,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        pub name: String,
    }

    /// `POST read`'s 200 body: `manifests` keyed by `scope_hmac` (the
    /// `manifests` form), or `rows` keyed by `name_hmac` (the `names` and
    /// `value` forms); what isn't served is left out.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ReadResponse {
        pub v: u64,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pub manifests: BTreeMap<String, SignedWire>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pub rows: BTreeMap<String, RowWire>,
    }

    /// Every refusal's body.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ErrorBody {
        pub error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
    }

    /// 64 lowercase hex characters (an hmac on the wire).
    pub fn hmac_ok(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    impl ReadRequest {
        /// What a Station refuses with 400 `invalid_request`: another
        /// version, an hmac that isn't 64 lowercase hex characters, none or
        /// too many asked, one asked twice.
        pub fn check(&self) -> Result<(), String> {
            if self.v != VERSION {
                return Err(format!("v is {VERSION}"));
            }
            let (asked, most): (Vec<&String>, usize) = match &self.form {
                ReadForm::Manifests { scopes } => (scopes.iter().collect(), MAX_SCOPES),
                ReadForm::Names { scope, names } => {
                    if !hmac_ok(scope) {
                        return Err("scope isn't 64 lowercase hex characters".into());
                    }
                    (names.iter().collect(), MAX_NAMES)
                }
                ReadForm::Value { scope, name } => (vec![scope, name], 2),
            };
            if asked.is_empty() || asked.len() > most {
                return Err(format!("1 to {most} hmacs a request"));
            }
            if let Some(bad) = asked.iter().find(|h| !hmac_ok(h)) {
                return Err(format!("{bad:?} isn't 64 lowercase hex characters"));
            }
            let mut sorted = asked.clone();
            sorted.sort();
            sorted.dedup();
            if sorted.len() != asked.len() && !matches!(self.form, ReadForm::Value { .. }) {
                return Err("an hmac asked twice".into());
            }
            Ok(())
        }
    }

    /// A `POST read` body as a Station reads it: strict JSON (the core's
    /// reader: a duplicate key refused), an object of exactly its form's
    /// fields (`v`, `form`, then `scopes`, `scope` and `names`, or `scope`
    /// and `name`), then [`ReadRequest::check`]; the reason for a 400
    /// `invalid_request` otherwise.
    pub fn parse_request(body: &[u8]) -> Result<ReadRequest, String> {
        // The core's strict reader, as the Station's: no duplicate key, no
        // lone surrogate, integers only.
        let value = atem_client::canonical::StrictValue::parse(body, MAX_REQUEST_BYTES)
            .map_err(|e| format!("not strict JSON ({e:?})"))?
            .into_value();
        let object = value.as_object().ok_or("not a JSON object")?;
        let fields: &[&str] = match object.get("form").and_then(|f| f.as_str()) {
            Some("manifests") => &["v", "form", "scopes"],
            Some("names") => &["v", "form", "scope", "names"],
            Some("value") => &["v", "form", "scope", "name"],
            _ => return Err("an unknown form".into()),
        };
        if let Some(unknown) = object.keys().find(|k| !fields.contains(&k.as_str())) {
            return Err(format!("an unknown field {unknown:?}"));
        }
        let request: ReadRequest =
            serde_json::from_value(value).map_err(|e| format!("a field of another type ({e})"))?;
        request.check()?;
        Ok(request)
    }

    /// An answer's body, once its status and size are checked: a 200's, or
    /// the Station's refusal in words (`<status> <error>[: <detail>]`).
    fn answer_body(
        what: &str,
        status: u16,
        body: &[u8],
    ) -> Result<serde_json::Value, StationError> {
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(StationError::new(format!(
                "{what}: an answer over {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        if (300..400).contains(&status) {
            return Err(StationError::new(format!(
                "{what} refused: {status} (a redirect, never followed)"
            )));
        }
        if status != 200 {
            // The code and the words are the Station's: plain, bounded. A
            // refusal may come as plain text too (the Station's per-IP rate
            // limit answers 429 before any route, with `x-ratelimit-after`
            // and no JSON body): its words as they are.
            let refused = match serde_json::from_slice::<ErrorBody>(body) {
                Ok(e) => {
                    let error = plain(&e.error, 64);
                    match e.detail {
                        Some(detail) => format!("{error} ({})", plain(&detail, MAX_STATION_TEXT)),
                        None => error,
                    }
                }
                Err(_) => {
                    let words = plain(String::from_utf8_lossy(body).trim(), MAX_STATION_TEXT);
                    let what = match status {
                        429 => "rate limited",
                        _ => "no error body",
                    };
                    if words.is_empty() {
                        what.to_string()
                    } else {
                        format!("{what} ({words})")
                    }
                }
            };
            return Err(StationError::new(format!(
                "{what} refused: {status} {refused}"
            )));
        }
        // Strict, as the Station reads a request: a duplicate key refused.
        let value = atem_client::canonical::parse_strict(
            body,
            MAX_RESPONSE_BYTES,
            atem_client::canonical::Numbers::AllowFractions,
        )
        .map_err(|_| StationError::new(format!("{what}: an answer that isn't strict JSON")))?;
        if value.get("v").and_then(serde_json::Value::as_u64) != Some(VERSION) {
            return Err(StationError::new(format!(
                "{what}: an answer of another version than {VERSION}"
            )));
        }
        Ok(value)
    }

    /// `GET device`'s answer (`status`, `body`) as the read takes it.
    pub fn device_answer(status: u16, body: &[u8]) -> Result<DeviceView, StationError> {
        let value = answer_body("GET device", status, body)?;
        let answer: DeviceResponse = serde_json::from_value(value).map_err(|e| {
            StationError::new(format!(
                "GET device: an answer outside the wire ({})",
                plain(&e.to_string(), MAX_STATION_TEXT)
            ))
        })?;
        if answer.grants.len() > MAX_GRANTS {
            return Err(StationError::new(format!(
                "GET device: more than {MAX_GRANTS} grants"
            )));
        }
        Ok(DeviceView {
            directory: answer.directory,
            grants: answer.grants,
        })
    }

    /// An answer's body as it arrives, never read past
    /// [`MAX_RESPONSE_BYTES`]: a body one byte over is refused there, the
    /// rest left unread (the stand-in reads its answers with it).
    pub fn read_capped(body: impl std::io::Read) -> Result<Vec<u8>, StationError> {
        use std::io::Read;
        let mut out = Vec::new();
        body.take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| StationError::new(format!("an answer that didn't arrive whole ({e})")))?;
        if out.len() > MAX_RESPONSE_BYTES {
            return Err(StationError::new(format!(
                "an answer over {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        Ok(out)
    }

    /// The HTTP client of the Station's credentials API: no redirect is
    /// followed (a 3xx is a refusal, `answer_body`), bounded in time.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the HTTP binding calls it once the API is agreed")
    )]
    pub fn http_client() -> reqwest::Result<reqwest::Client> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .build()
    }

    /// An HTTP answer's status and body, the body read as it arrives and
    /// refused once it passes [`MAX_RESPONSE_BYTES`] (a `Content-Length`
    /// above it before any byte): never buffered whole first.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the HTTP binding calls it once the API is agreed")
    )]
    pub async fn read_response(
        mut response: reqwest::Response,
    ) -> Result<(u16, Vec<u8>), StationError> {
        let status = response.status().as_u16();
        let over = || StationError::new(format!("an answer over {MAX_RESPONSE_BYTES} bytes"));
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
        {
            return Err(over());
        }
        let mut out = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| StationError::new(format!("an answer that didn't arrive whole ({e})")))?
        {
            if out.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(over());
            }
            out.extend_from_slice(&chunk);
        }
        Ok((status, out))
    }

    /// `POST read`'s answer (`status`, `body`) as the read takes it.
    pub fn read_answer(status: u16, body: &[u8]) -> Result<ReadResponse, StationError> {
        let value = answer_body("POST read", status, body)?;
        serde_json::from_value(value).map_err(|e| {
            StationError::new(format!(
                "POST read: an answer outside the wire ({})",
                plain(&e.to_string(), MAX_STATION_TEXT)
            ))
        })
    }
}

/// The Station's side of the proposal over a JSON document of what it
/// holds, every request served in the wire's exact bodies and every answer
/// read back with the wire's reader: the debug builds' stand-in for the API
/// (`ATEM_TEST_CRED_STATION=<file>`, the file read once when a command
/// starts, each request appended to `<file>.fetches`), and the unit
/// tests'. The document is made of the wire's own objects:
///
/// ```text
/// {"unreachable"?: "<why>",
///  "refuse"?: {"status": 403, "error": "forbidden", "detail"?: "…"},
///  "device": [<GET device's 200 body>, …],
///  "manifests": {"<scope_hmac>": SignedWire},
///  "rows": {"<scope_hmac>": {"<name_hmac>": {"row": SignedWire, "value": "c1.…", "name": "c1.…"}}}}
/// ```
///
/// The n-th `GET device` of a process answers `device[n]` (the last one
/// again past the end); a manifest or row the document doesn't hold isn't
/// served; `unreachable` fails every request with its text (no answer),
/// `refuse` answers every one with its status and error body. Each request
/// is recorded as a line: `device`, `manifests <hex>,…`, `row <scope hex>
/// <name hex>` (a value fetched), `names <scope hex> <n>`.
///
/// A Station whose state moves on while a read runs (a manager's write, a
/// delete, a kid rotation between two of its requests) is a document with
/// `"states": [{"device": <GET device's 200 body>, "manifests", "rows"},
/// …]` and `"moves": [n, …]`: it serves `states[k]`, `k` the number of
/// `moves` at or below the request's number (the first request is 1).
#[cfg(any(test, debug_assertions))]
pub struct FileStation {
    doc: serde_json::Value,
    log: Option<std::path::PathBuf>,
    devices: std::sync::atomic::AtomicUsize,
    /// The requests so far (the number of the one being served).
    requests: std::sync::atomic::AtomicUsize,
    fetches: std::sync::Mutex<Vec<String>>,
}

#[cfg(any(test, debug_assertions))]
impl FileStation {
    pub fn new(doc: serde_json::Value) -> Self {
        Self {
            doc,
            log: None,
            devices: std::sync::atomic::AtomicUsize::new(0),
            requests: std::sync::atomic::AtomicUsize::new(0),
            fetches: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The document at `path`; requests appended to `<path>.fetches`.
    pub fn open(path: &std::path::Path) -> Result<Self, StationError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| StationError::new(format!("the test Station {}: {e}", path.display())))?;
        let doc = serde_json::from_str(&text)
            .map_err(|e| StationError::new(format!("the test Station {}: {e}", path.display())))?;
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

    /// Records `line`; fails as an unreachable Station when the document
    /// says so.
    fn record(&self, line: String) -> Result<(), StationError> {
        if let Some(path) = &self.log {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| StationError::new(format!("the test Station's log: {e}")))?;
            writeln!(file, "{line}")
                .map_err(|e| StationError::new(format!("the test Station's log: {e}")))?;
        }
        if let Ok(mut fetches) = self.fetches.lock() {
            fetches.push(line);
        }
        self.requests
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(why) = self.doc.get("unreachable").and_then(|w| w.as_str()) {
            return Err(StationError::new(why));
        }
        Ok(())
    }

    /// What the Station holds while it serves the current request: the
    /// document itself, or its `states[k]` (`moves`).
    fn state(&self) -> &serde_json::Value {
        let Some(states) = self.doc.get("states").and_then(|s| s.as_array()) else {
            return &self.doc;
        };
        let n = self.requests.load(std::sync::atomic::Ordering::SeqCst) as u64;
        let k = self.doc["moves"]
            .as_array()
            .map(|moves| {
                moves
                    .iter()
                    .filter(|m| m.as_u64().is_some_and(|m| m <= n))
                    .count()
            })
            .unwrap_or(0);
        states.get(k).or(states.last()).unwrap_or(&self.doc)
    }

    /// The document's refusal, as its status and body.
    fn refusal(&self) -> Option<(u16, Vec<u8>)> {
        let refuse = self.doc.get("refuse")?;
        let status = refuse["status"].as_u64().unwrap_or(403) as u16;
        let body = wire::ErrorBody {
            error: refuse["error"].as_str().unwrap_or("forbidden").into(),
            detail: refuse["detail"].as_str().map(str::to_string),
        };
        Some((status, serde_json::to_vec(&body).unwrap_or_default()))
    }

    /// `GET device` served: its status and body.
    fn serve_device(&self) -> (u16, Vec<u8>) {
        if let Some(refused) = self.refusal() {
            return refused;
        }
        if self.doc.get("states").is_some() {
            return match self.state().get("device") {
                Some(answer) => (200, answer.to_string().into_bytes()),
                None => error(503, "unavailable"),
            };
        }
        let n = self
            .devices
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answers = self.doc["device"].as_array().cloned().unwrap_or_default();
        match answers.get(n).or(answers.last()) {
            Some(answer) => (200, answer.to_string().into_bytes()),
            None => error(503, "unavailable"),
        }
    }

    /// `POST read` served from its `Content-Type` and exact body: its
    /// status and body.
    fn serve_read(&self, content_type: &str, request: &[u8]) -> (u16, Vec<u8>) {
        if let Some(refused) = self.refusal() {
            return refused;
        }
        if request.len() > wire::MAX_REQUEST_BYTES {
            return error(413, "too_large");
        }
        if !wire::content_type_ok(content_type) {
            return error_with(
                400,
                "invalid_request",
                Some(format!("a body of type {content_type:?}")),
            );
        }
        let request = match wire::parse_request(request) {
            Ok(request) => request,
            Err(why) => return error_with(400, "invalid_request", Some(why)),
        };
        let mut answer = wire::ReadResponse {
            v: wire::VERSION,
            ..Default::default()
        };
        let row = |scope: &str, name: &str| -> Option<wire::RowWire> {
            serde_json::from_value(self.state()["rows"].get(scope)?.get(name)?.clone()).ok()
        };
        match request.form {
            wire::ReadForm::Manifests { scopes } => {
                for scope in scopes {
                    if let Some(Ok(m)) = self.state()["manifests"]
                        .get(&scope)
                        .map(|m| serde_json::from_value(m.clone()))
                    {
                        answer.manifests.insert(scope, m);
                    }
                }
            }
            wire::ReadForm::Names { scope, names } => {
                for name in names {
                    if let Some(mut served) = row(&scope, &name) {
                        served.value = None;
                        answer.rows.insert(name, served);
                    }
                }
            }
            wire::ReadForm::Value { scope, name } => {
                if let Some(served) = row(&scope, &name) {
                    answer.rows.insert(name, served);
                }
            }
        }
        (
            200,
            serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec()),
        )
    }

    /// `POST read` of `form`: the body sent, served, and its answer read.
    fn read(&self, form: wire::ReadForm) -> Result<wire::ReadResponse, StationError> {
        let request = wire::ReadRequest {
            v: wire::VERSION,
            form,
        };
        let body = serde_json::to_vec(&request)
            .map_err(|e| StationError::new(format!("POST read: {e}")))?;
        let (status, answer) = self.serve_read(wire::CONTENT_TYPE, &body);
        wire::read_answer(status, &wire::read_capped(&answer[..])?)
    }
}

/// A refusal's status and body.
#[cfg(any(test, debug_assertions))]
fn error(status: u16, code: &str) -> (u16, Vec<u8>) {
    error_with(status, code, None)
}

#[cfg(any(test, debug_assertions))]
fn error_with(status: u16, code: &str, detail: Option<String>) -> (u16, Vec<u8>) {
    let body = wire::ErrorBody {
        error: code.into(),
        detail,
    };
    (status, serde_json::to_vec(&body).unwrap_or_default())
}

/// The stand-in's `POST read`, for the tests: the status and body it
/// answers `request` (its exact bytes) with.
#[cfg(test)]
impl FileStation {
    pub fn serve(&self, content_type: &str, request: &[u8]) -> (u16, Vec<u8>) {
        self.serve_read(content_type, request)
    }
}

#[cfg(any(test, debug_assertions))]
impl CredStation for FileStation {
    fn device(&self) -> Result<DeviceView, StationError> {
        self.record("device".into())?;
        let (status, body) = self.serve_device();
        wire::device_answer(status, &wire::read_capped(&body[..])?)
    }

    fn manifests(&self, scopes: &[Hash32]) -> Result<BTreeMap<[u8; 32], SignedWire>, StationError> {
        let asked: Vec<String> = scopes.iter().map(Hash32::to_hex).collect();
        self.record(format!("manifests {}", asked.join(",")))?;
        let answer = self.read(wire::ReadForm::Manifests { scopes: asked })?;
        Ok(scopes
            .iter()
            .filter_map(|s| Some((s.0, answer.manifests.get(&s.to_hex())?.clone())))
            .collect())
    }

    fn row(&self, scope: &Hash32, name: &Hash32) -> Result<Option<RowView>, StationError> {
        self.record(format!("row {} {}", scope.to_hex(), name.to_hex()))?;
        let answer = self.read(wire::ReadForm::Value {
            scope: scope.to_hex(),
            name: name.to_hex(),
        })?;
        let Some(served) = answer.rows.get(&name.to_hex()) else {
            return Ok(None);
        };
        let value = served
            .value
            .clone()
            .ok_or_else(|| StationError::new("POST read: a value form's row without its value"))?;
        Ok(Some(RowView {
            row: served.row.clone(),
            value,
            name: served.name.clone(),
        }))
    }

    fn names(
        &self,
        scope: &Hash32,
        names: &[Hash32],
    ) -> Result<BTreeMap<[u8; 32], NameView>, StationError> {
        self.record(format!("names {} {}", scope.to_hex(), names.len()))?;
        let answer = self.read(wire::ReadForm::Names {
            scope: scope.to_hex(),
            names: names.iter().map(Hash32::to_hex).collect(),
        })?;
        Ok(names
            .iter()
            .filter_map(|n| {
                let served = answer.rows.get(&n.to_hex())?;
                Some((
                    n.0,
                    NameView {
                        row: served.row.clone(),
                        name: served.name.clone(),
                    },
                ))
            })
            .collect())
    }
}
