use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use crate::memory::crypto::EncryptionContext;

/// A vault HTTP request, fully built but not yet sent. Pure + testable.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultRequest {
    pub method: &'static str, // "GET" | "POST"
    pub url: String,
    pub body: Option<Value>,
}

/// One entry row as returned by the relay (see designs/vault.md §Data model).
#[derive(Debug, Clone, Deserialize)]
pub struct VaultEntry {
    /// Global write order; becomes the `--since` cursor when `watch` (v1.5) lands.
    #[allow(dead_code)]
    pub seq: u64,
    pub entry_no: u32,
    pub version: u32,
    /// 'content' | 'summary' — kept for wire-contract completeness.
    #[allow(dead_code)]
    pub kind: String,
    pub writer_id: String,
    pub content: String,
    /// ISO-8601 timestamp — kept for wire-contract completeness.
    #[allow(dead_code)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreatedVault {
    pub vault_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultListItem {
    pub vault_id: String,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WriteResult {
    pub entry_no: u32,
    pub version: u32,
    pub seq: u64,
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

fn base_trim(base: &str) -> &str {
    base.trim_end_matches('/')
}

pub fn create_vault_request(base: &str, client_id: &str, summary: &str) -> VaultRequest {
    VaultRequest {
        method: "POST",
        url: format!("{}/api/vault?id={}", base_trim(base), enc(client_id)),
        body: Some(json!({ "summary": summary })),
    }
}

pub fn list_vaults_request(base: &str, client_id: &str) -> VaultRequest {
    VaultRequest {
        method: "GET",
        url: format!("{}/api/vault?id={}", base_trim(base), enc(client_id)),
        body: None,
    }
}

pub fn read_vault_request(
    base: &str,
    client_id: &str,
    vault_id: &str,
    since: Option<u64>,
    history: bool,
) -> VaultRequest {
    let mut url = format!(
        "{}/api/vault/{}?id={}",
        base_trim(base),
        enc(vault_id),
        enc(client_id)
    );
    if let Some(s) = since {
        url.push_str(&format!("&since={}", s));
    }
    if history {
        url.push_str("&history=true");
    }
    VaultRequest { method: "GET", url, body: None }
}

pub fn write_vault_request(
    base: &str,
    client_id: &str,
    vault_id: &str,
    text: &str,
    entry_id: Option<u32>,
) -> VaultRequest {
    let mut body = json!({ "text": text });
    if let Some(e) = entry_id {
        body["entry_id"] = json!(e);
    }
    VaultRequest {
        method: "POST",
        url: format!("{}/api/vault/{}?id={}", base_trim(base), enc(vault_id), enc(client_id)),
        body: Some(body),
    }
}

pub fn set_summary_request(base: &str, client_id: &str, vault_id: &str, text: &str) -> VaultRequest {
    VaultRequest {
        method: "POST",
        url: format!(
            "{}/api/vault/{}/summary?id={}",
            base_trim(base),
            enc(vault_id),
            enc(client_id)
        ),
        body: Some(json!({ "text": text })),
    }
}

#[derive(Debug, Clone, Copy)]
pub enum OutFormat {
    Human,
    Plain,
}

pub fn parse_format(s: &str) -> OutFormat {
    match s {
        "plain" => OutFormat::Plain,
        _ => OutFormat::Human,
    }
}

/// Current view: summary header + one line per entry (server already collapsed
/// to the latest version per entry_no, ordered by entry_no).
pub fn render_current(summary: &str, entries: &[VaultEntry], fmt: OutFormat) -> String {
    match fmt {
        OutFormat::Plain => entries
            .iter()
            .map(|e| e.content.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        OutFormat::Human => {
            let mut out = String::new();
            out.push_str(&format!("summary: {}\n", summary));
            for e in entries {
                out.push_str(&format!("  e{}: {}\n", e.entry_no, e.content));
            }
            out
        }
    }
}

/// History: every row by seq, labeled `eN vM`.
pub fn render_history(entries: &[VaultEntry], fmt: OutFormat) -> String {
    match fmt {
        OutFormat::Plain => entries
            .iter()
            .map(|e| e.content.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        OutFormat::Human => {
            let mut out = String::new();
            for e in entries {
                out.push_str(&format!(
                    "  e{} v{} [{}] {}\n",
                    e.entry_no, e.version, e.writer_id, e.content
                ));
            }
            out
        }
    }
}

pub struct VaultClient {
    base: String,
    client_id: String,
    session_id: String,
    astation_id: String,
    http: reqwest::Client,
    encryption_with: Option<(crate::paths::CredPaths, std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>)>,
    /// Reads refuse unless the account's signed mode is `on`
    /// (`encryption_on_only`).
    encryption_on_only: bool,
}

impl VaultClient {
    pub fn new(base: String, client_id: String, session_id: String, astation_id: String) -> Self {
        Self {
            base,
            client_id,
            session_id,
            astation_id,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            encryption_with: None,
            encryption_on_only: false,
        }
    }

    /// Every read refuses unless the account's signed encryption mode is
    /// `on`, checked with the context that opens the entries (so each entry
    /// must be sealed): vault text that becomes another agent's context must
    /// not come from the relay (`collab_context`).
    pub(crate) fn encryption_on_only(mut self) -> Self {
        self.encryption_on_only = true;
        self
    }

    
    pub(crate) fn with_encryption(mut self, paths: crate::paths::CredPaths, agent: std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>) -> Self {
        self.encryption_with = Some((paths, agent));
        self
    }

    /// The account's encryption state now (through the per-process memo of
    /// what counts), built off the async thread (the agent's socket).
    async fn encryption(&self) -> Result<EncryptionContext> {
        let astation_id = self.astation_id.clone();
        let with = self.encryption_with.clone();
        crate::memory::cred_agent::blocking(move || match with {
            Some((paths, agent)) => {
                EncryptionContext::for_astation_with(&astation_id, &paths, agent)
            }
            None => EncryptionContext::for_astation(&astation_id),
        })
        .await
    }

    async fn send(&self, req: VaultRequest) -> Result<reqwest::Response> {
        let mut rb = match req.method {
            "POST" => self.http.post(&req.url),
            _ => self.http.get(&req.url),
        };
        rb = rb.header("Authorization", format!("session {}", self.session_id));
        if let Some(body) = req.body {
            rb = rb.json(&body);
        }
        let resp = rb.send().await.map_err(|e| anyhow!("vault request failed: {}", e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("vault returned {}: {}", status, text));
        }
        Ok(resp)
    }

    pub async fn create(&self, summary: &str) -> Result<CreatedVault> {
        let encryption = self.encryption().await?;
        let initial = if encryption.should_encrypt() { "" } else { summary };
        let req = create_vault_request(&self.base, &self.client_id, initial);
        let created: CreatedVault = self.send(req).await?.json().await?;
        if encryption.should_encrypt() && !summary.is_empty() {
            self.set_summary(&created.vault_id, summary).await?;
        }
        Ok(created)
    }

    pub async fn list(&self) -> Result<Vec<VaultListItem>> {
        let req = list_vaults_request(&self.base, &self.client_id);
        let encryption = self.encryption().await?;
        let items: Vec<VaultListItem> = self.send(req).await?.json().await?;
        encryption.blocking(move |encryption| open_summaries(encryption, items)).await
    }

    pub async fn read(&self, vault_id: &str, since: Option<u64>, history: bool) -> Result<Vec<VaultEntry>> {
        let req = read_vault_request(&self.base, &self.client_id, vault_id, since, history);
        let encryption = self.encryption().await?;
        if self.encryption_on_only && !encryption.counting_on() {
            return Err(anyhow!(crate::runtime::collab_context::VAULT_NEEDS_E2E));
        }
        let entries: Vec<VaultEntry> = self.send(req).await?.json().await?;
        let vault_id = vault_id.to_string();
        encryption.blocking(move |encryption| open_entries(encryption, &vault_id, entries)).await
    }

    pub async fn read_back(&self, vault_id: &str, entry_no: u32, version: u32, seq: u64) -> Result<String> {
        let rows = self.read(vault_id, Some(seq.saturating_sub(1)), true).await?;
        rows.into_iter().find(|e| e.kind == "content" && e.entry_no == entry_no && e.version == version && e.seq == seq)
            .map(|e| e.content).ok_or_else(|| anyhow::anyhow!("published vault version not readable"))
    }

    pub async fn write(&self, vault_id: &str, text: &str, entry_id: Option<u32>) -> Result<WriteResult> {
        let encryption = self.encryption().await?;
        let text = if encryption.should_encrypt() {
            let (id, plain) = (vault_id.to_string(), text.to_string());
            encryption.blocking(move |encryption| encryption.seal(&id, "content", plain.as_bytes())).await?
        } else { text.to_string() };
        let req = write_vault_request(&self.base, &self.client_id, vault_id, &text, entry_id);
        Ok(self.send(req).await?.json().await?)
    }

    pub async fn set_summary(&self, vault_id: &str, text: &str) -> Result<()> {
        let encryption = self.encryption().await?;
        let text = if encryption.should_encrypt() {
            let (id, plain) = (vault_id.to_string(), text.to_string());
            encryption.blocking(move |encryption| encryption.seal(&id, "summary", plain.as_bytes())).await?
        } else { text.to_string() };
        let req = set_summary_request(&self.base, &self.client_id, vault_id, &text);
        self.send(req).await?;
        Ok(())
    }

    /// A vault's whole history (every version of every entry).
    async fn history(&self, vault_id: &str) -> Result<Vec<VaultEntry>> {
        Ok(self.send(read_vault_request(&self.base, &self.client_id, vault_id, None, true)).await?.json().await?)
    }

    /// Reads every vault's history back and checks its migrated fields,
    /// each vault checked while the next one's history is fetched.
    pub async fn verify_encryption_migration(&self) -> Result<()> {
        self.verify_encryption_migration_as(None).await
    }

    /// [`VaultClient::verify_encryption_migration`] skipping exactly the
    /// vaults the pass left `waiting` (re-review 2 of PR B, N-2): a plain
    /// summary anywhere else fails it, so a summary the relay plants again
    /// after the pass emptied it leaves no entry unchecked. `None` skips
    /// every vault whose summary is plain (a read-back of its own).
    pub async fn verify_encryption_migration_as(&self, waiting: Option<&[String]>) -> Result<()> {
        let encryption = self.encryption().await?;
        let kid = encryption.kid.clone().ok_or_else(|| anyhow!("migration key is missing"))?;
        let list: Vec<VaultListItem> = self.send(list_vaults_request(&self.base, &self.client_id)).await?.json().await?;
        let waiting: Option<Vec<String>> = waiting.map(<[String]>::to_vec);
        let check = |item: VaultListItem, entries: Vec<VaultEntry>| {
            let kid = kid.clone();
            let waiting = waiting.clone();
            encryption.blocking(move |context| {
                // What a rotation's migration held (C1) isn't read back: a
                // vault whose summary waits (`migrate_encryption`), and
                // each plain entry.
                let waits = match &waiting {
                    Some(waiting) => waiting.contains(&item.vault_id),
                    None => context.holds_vault_field(&item.summary),
                };
                if waits {
                    return Ok(());
                }
                let entries: Vec<VaultEntry> = entries
                    .into_iter()
                    .filter(|entry| !context.holds_vault_field(&entry.content))
                    .collect();
                crate::memory::migration::verify_field(&item.summary, "e1", context.mode, &kid)?;
                for entry in &entries {
                    crate::memory::migration::verify_field(&entry.content, "e1", context.mode, &kid)?;
                }
                open_summaries(context, vec![item.clone()])?;
                open_entries(context, &item.vault_id, entries)?;
                Ok(())
            })
        };
        let mut list = list.into_iter();
        let Some(mut item) = list.next() else { return Ok(()) };
        let mut entries = self.history(&item.vault_id).await?;
        loop {
            let Some(next) = list.next() else { return check(item, entries).await };
            let (checked, fetched) = tokio::join!(check(item, entries), self.history(&next.vault_id));
            checked?;
            (item, entries) = (next, fetched?);
        }
    }

    /// Every vault's sealed fields moved under the counting `enabling`
    /// state's kid: what it held (C1) and the vault list's digest.
    pub async fn migrate_encryption(&self) -> Result<VaultPass> {
        self.migrate_encryption_as(None).await
    }

    /// [`VaultClient::migrate_encryption`] judged on the pass's one reading
    /// of the history (`expected`, re-review 2 of PR B, M-2): what a plain
    /// summary does is decided on it, and a context that reads another
    /// fails the pass, to be tried again.
    pub async fn migrate_encryption_as(
        &self,
        expected: Option<crate::memory::cred_agent::KeyHistory>,
    ) -> Result<VaultPass> {
        use crate::memory::crypto::EncryptionMode;
        let encryption = self.encryption().await?;
        if encryption.mode != EncryptionMode::Enabling {
            return Ok(VaultPass::default());
        }
        if expected.is_some_and(|expected| expected != encryption.history) {
            anyhow::bail!(crate::memory::crypto::HISTORY_CHANGED);
        }

        let list: Vec<VaultListItem> = self
            .send(list_vaults_request(&self.base, &self.client_id))
            .await?
            .json()
            .await?;
        let list_digest = digest_of(&list);
        let mut snapshot = Vec::with_capacity(list.len());
        for item in list {
            let entries = self.history(&item.vault_id).await?;
            snapshot.push((item, entries));
        }
        // C1: in a rotation, a field in plain text is held, never sealed,
        // so planted text can't be laundered under the new kid; the vault's
        // sealed fields still move (re-review of PR B, M-3), so none is left
        // under a key `on` retires. A plain entry is left out of the
        // rewrite (the relay keeps it as it is). The summary can't be (the
        // relay's rewrite sets it): on evidence the account was encrypted
        // before, a plain one is the relay's and goes empty; without it the
        // vault waits whole, for the owner (the pass keeps no report then).
        // A field already under the counting kid is left out too, and a
        // vault with nothing else to move isn't rewritten (re-review 2 of
        // PR B, I-1 (a)); the read-back still checks it.
        let kid = encryption.kid.clone().unwrap_or_default();
        let under = |value: &str| crate::memory::crypto::under_kid(value, "e1", &kid);
        let mut held = 0;
        let mut waiting = Vec::new();
        let mut waiting_sealed = 0;
        let snapshot: Vec<(VaultListItem, Vec<VaultEntry>)> = snapshot
            .into_iter()
            .filter_map(|(mut item, entries)| {
                let total = entries.len();
                let entries: Vec<VaultEntry> = entries
                    .into_iter()
                    .filter(|entry| !encryption.holds_vault_field(&entry.content))
                    .collect();
                held += total - entries.len();
                let entries: Vec<VaultEntry> = entries
                    .into_iter()
                    .filter(|entry| !under(&entry.content))
                    .collect();
                if encryption.holds_vault_field(&item.summary) {
                    held += 1;
                    if encryption.history != crate::memory::cred_agent::KeyHistory::Encrypted {
                        // Its sealed entries stay under their key meanwhile
                        // (re-review 2 of PR B, M-3: counted and said).
                        waiting_sealed += entries.len();
                        waiting.push(item.vault_id);
                        return None;
                    }
                    item.summary = String::new();
                } else if under(&item.summary) && entries.is_empty() {
                    return None;
                }
                Some((item, entries))
            })
            .collect();
        if held > 0 {
            eprintln!(
                "atem: the key rotation's migration held {held} vault field(s) the relay served in plain text (never sealed, never applied){}",
                if waiting.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; waiting whole for its plain summary: {}",
                        waiting.join(", ")
                    )
                }
            );
        }

        // Each vault is opened and sealed again while the one before it is
        // POSTed; a vault prepared that way is POSTed only while the cred
        // agent is still unlocked (a lock stops the migration within one
        // POST, as when each vault was prepared just before its POST).
        let prepare = |(item, entries): (VaultListItem, Vec<VaultEntry>)| {
            let vault_id = item.vault_id.clone();
            let body = encryption.blocking(move |encryption| migrated_vault(encryption, &item, &entries));
            async move { Ok::<_, anyhow::Error>((vault_id, body.await?)) }
        };
        let post = |vault_id: String, body: Value| self.send(VaultRequest {
            method: "POST",
            url: format!(
                "{}/api/vault/{}/encryption?id={}",
                base_trim(&self.base),
                enc(&vault_id),
                enc(&self.client_id),
            ),
            body: Some(body),
        });
        let done = VaultPass {
            held_fields: held,
            waiting,
            waiting_sealed,
            list: list_digest,
        };
        let mut snapshot = snapshot.into_iter();
        let Some(first) = snapshot.next() else {
            return Ok(done);
        };
        let (mut vault_id, mut body) = prepare(first).await?;
        let mut prepared_ahead = false;
        loop {
            if prepared_ahead {
                encryption
                    .blocking(|encryption| encryption.confirm_current())
                    .await?;
            }
            let Some(next) = snapshot.next() else {
                post(vault_id, body).await?;
                return Ok(done);
            };
            let (posted, prepared) = tokio::join!(post(vault_id, body), prepare(next));
            posted?;
            (vault_id, body) = prepared?;
            prepared_ahead = true;
        }
    }
}

/// What a vault migration did: the fields it held, the vaults left waiting
/// whole for a plain summary, and the vault list's digest (`digest_of`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultPass {
    pub held_fields: usize,
    pub waiting: Vec<String>,
    /// The sealed entries of the waiting vaults not yet under the counting
    /// kid: they stay under their key until the owner decides.
    pub waiting_sealed: usize,
    pub list: [u8; 32],
}

/// SHA-256 over the vault list, each vault's id and summary as
/// length-prefixed fields in id order: what moves when a vault is made,
/// removed or its summary rewritten (a read-only check after a held pass,
/// re-review 2 of PR B, I-1 (b)).
fn digest_of(list: &[VaultListItem]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut items: Vec<&VaultListItem> = list.iter().collect();
    items.sort_by(|a, b| a.vault_id.cmp(&b.vault_id));
    let mut hash = Sha256::new();
    for item in items {
        for field in [&item.vault_id, &item.summary] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
    }
    hash.finalize().into()
}

impl VaultClient {
    /// The vault list's digest now (`digest_of`), read only.
    pub(crate) async fn list_digest(&self) -> Result<[u8; 32]> {
        let list: Vec<VaultListItem> = self
            .send(list_vaults_request(&self.base, &self.client_id))
            .await?
            .json()
            .await?;
        Ok(digest_of(&list))
    }
}

/// Opens every sealed summary in one cred-agent round trip; plain text is
/// refused while encryption is on.
fn open_summaries(encryption: &EncryptionContext, mut items: Vec<VaultListItem>) -> Result<Vec<VaultListItem>> {
    for item in &items {
        encryption.require_sealed(&item.summary, "e1.", "vault summary")?;
    }
    let opened = {
        let sealed: Vec<(&str, &str, &str)> = items.iter()
            .filter(|item| item.summary.starts_with("e1."))
            .map(|item| (item.vault_id.as_str(), "summary", item.summary.as_str()))
            .collect();
        encryption.open_many(&sealed)?
    };
    let mut opened = opened.into_iter();
    for item in &mut items {
        if item.summary.starts_with("e1.") {
            let plain = opened.next().ok_or_else(|| anyhow!("a vault summary was not opened"))?;
            item.summary = String::from_utf8(plain).context("vault summary is not UTF-8")?;
        }
    }
    Ok(items)
}

/// Opens every sealed entry of `vault_id` in one cred-agent round trip.
fn open_entries(encryption: &EncryptionContext, vault_id: &str, mut entries: Vec<VaultEntry>) -> Result<Vec<VaultEntry>> {
    for entry in &entries {
        encryption.require_sealed(&entry.content, "e1.", "vault entry")?;
    }
    let opened = {
        let sealed: Vec<(&str, &str, &str)> = entries.iter()
            .filter(|entry| entry.content.starts_with("e1."))
            .map(|entry| (vault_id, "content", entry.content.as_str()))
            .collect();
        encryption.open_many(&sealed)?
    };
    let mut opened = opened.into_iter();
    for entry in &mut entries {
        if entry.content.starts_with("e1.") {
            let plain = opened.next().ok_or_else(|| anyhow!("a vault entry was not opened"))?;
            entry.content = String::from_utf8(plain).context("vault entry is not UTF-8")?;
        }
    }
    Ok(entries)
}

/// One vault's summary and every entry version, re-sealed under the current
/// key (`enabling`) or opened to plain text (`disabling`): the body of
/// `POST /api/vault/{id}/encryption`, in one or two cred-agent round trips.
fn migrated_vault(encryption: &EncryptionContext, item: &VaultListItem, entries: &[VaultEntry]) -> Result<Value> {
    use crate::memory::crypto::EncryptionMode;
    let id = item.vault_id.as_str();
    let mut sealed: Vec<(&str, &str, &str)> = Vec::new();
    if item.summary.starts_with("e1.") {
        sealed.push((id, "summary", item.summary.as_str()));
    }
    sealed.extend(entries.iter()
        .filter(|entry| entry.content.starts_with("e1."))
        .map(|entry| (id, "content", entry.content.as_str())));
    let mut opened = encryption.open_many(&sealed)?.into_iter();
    let mut plain = |value: &str, what: &'static str| -> Result<String> {
        if !value.starts_with("e1.") {
            return Ok(value.to_string());
        }
        let bytes = opened.next().ok_or_else(|| anyhow!("a vault field was not opened"))?;
        String::from_utf8(bytes).context(what)
    };
    let summary = plain(&item.summary, "vault summary is not UTF-8")?;
    let contents = entries.iter()
        .map(|entry| plain(&entry.content, "vault entry is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    let (summary, contents) = if encryption.mode == EncryptionMode::Enabling {
        let mut fields: Vec<(&str, &str, &[u8])> = vec![(id, "summary", summary.as_bytes())];
        fields.extend(contents.iter().map(|content| (id, "content", content.as_bytes())));
        let mut resealed = encryption.seal_many(&fields)?.into_iter();
        let summary = resealed.next().unwrap_or_default();
        (summary, resealed.collect::<Vec<_>>())
    } else {
        (summary, contents)
    };
    let rewritten: Vec<Value> = entries.iter().zip(contents)
        .map(|(entry, content)| json!({
            "entry_no": entry.entry_no,
            "version": entry.version,
            "content": content,
        }))
        .collect();
    Ok(json!({"summary": summary, "entries": rewritten}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_request_shape() {
        let r = create_vault_request("https://relay.example/", "inst-1", "my summary");
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://relay.example/api/vault?id=inst-1");
        assert_eq!(r.body, Some(json!({"summary": "my summary"})));
    }

    #[test]
    fn read_request_with_since_and_history() {
        let r = read_vault_request("https://relay.example", "inst-1", "v-7Kf3qD", Some(42), true);
        assert_eq!(r.method, "GET");
        assert_eq!(
            r.url,
            "https://relay.example/api/vault/v-7Kf3qD?id=inst-1&since=42&history=true"
        );
        assert!(r.body.is_none());
    }

    #[test]
    fn read_request_current_view() {
        let r = read_vault_request("https://relay.example", "inst-1", "v-7Kf3qD", None, false);
        assert_eq!(r.url, "https://relay.example/api/vault/v-7Kf3qD?id=inst-1");
    }

    #[test]
    fn write_request_append_omits_entry_id() {
        let r = write_vault_request("https://relay.example", "inst-1", "v-1", "hello", None);
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://relay.example/api/vault/v-1?id=inst-1");
        assert_eq!(r.body, Some(json!({"text": "hello"})));
    }

    #[test]
    fn write_request_override_includes_entry_id() {
        let r = write_vault_request("https://relay.example", "inst-1", "v-1", "edit", Some(3));
        assert_eq!(r.body, Some(json!({"text": "edit", "entry_id": 3})));
    }

    #[test]
    fn set_summary_request_shape() {
        let r = set_summary_request("https://relay.example", "inst-1", "v-1", "new sum");
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://relay.example/api/vault/v-1/summary?id=inst-1");
        assert_eq!(r.body, Some(json!({"text": "new sum"})));
    }

    #[test]
    fn client_id_is_percent_encoded() {
        let r = list_vaults_request("https://relay.example", "a b/c");
        assert_eq!(r.url, "https://relay.example/api/vault?id=a%20b%2Fc");
    }

    #[test]
    fn parse_format_defaults_to_human() {
        assert!(matches!(parse_format("human"), OutFormat::Human));
        assert!(matches!(parse_format("plain"), OutFormat::Plain));
        assert!(matches!(parse_format("anything-else"), OutFormat::Human));
    }

    #[test]
    fn render_current_human_shows_summary_and_entries() {
        let entries = vec![
            VaultEntry { seq: 1, entry_no: 1, version: 1, kind: "content".into(),
                writer_id: "a".into(), content: "first".into(), created_at: "t1".into() },
            VaultEntry { seq: 3, entry_no: 2, version: 2, kind: "content".into(),
                writer_id: "b".into(), content: "second-edited".into(), created_at: "t3".into() },
        ];
        let out = render_current("the summary", &entries, OutFormat::Human);
        assert!(out.contains("the summary"));
        assert!(out.contains("e1"));
        assert!(out.contains("first"));
        assert!(out.contains("e2"));
        assert!(out.contains("second-edited"));
    }

    #[test]
    fn render_plain_is_bare_content_only() {
        let entries = vec![VaultEntry { seq: 1, entry_no: 1, version: 1, kind: "content".into(),
            writer_id: "a".into(), content: "just text".into(), created_at: "t1".into() }];
        let out = render_current("sum", &entries, OutFormat::Plain);
        assert!(out.contains("just text"));
        assert!(!out.contains("e1")); // plain = pipe-friendly, no decoration
    }

    #[test]
    fn render_history_labels_versions() {
        let entries = vec![
            VaultEntry { seq: 1, entry_no: 1, version: 1, kind: "content".into(),
                writer_id: "a".into(), content: "v1 text".into(), created_at: "t1".into() },
            VaultEntry { seq: 2, entry_no: 1, version: 2, kind: "content".into(),
                writer_id: "b".into(), content: "v2 text".into(), created_at: "t2".into() },
        ];
        let out = render_history(&entries, OutFormat::Human);
        assert!(out.contains("e1 v1"));
        assert!(out.contains("e1 v2"));
    }

    #[test]
    fn render_current_human_exact_output() {
        let entries = vec![
            VaultEntry { seq: 1, entry_no: 1, version: 1, kind: "content".into(),
                writer_id: "a".into(), content: "first".into(), created_at: "t1".into() },
            VaultEntry { seq: 3, entry_no: 2, version: 2, kind: "content".into(),
                writer_id: "b".into(), content: "second".into(), created_at: "t3".into() },
        ];
        let out = render_current("the summary", &entries, OutFormat::Human);
        assert_eq!(out, "summary: the summary\n  e1: first\n  e2: second\n");
    }

    #[test]
    fn render_history_human_exact_output_includes_writer() {
        let entries = vec![
            VaultEntry { seq: 1, entry_no: 1, version: 1, kind: "content".into(),
                writer_id: "alice".into(), content: "v1 text".into(), created_at: "t1".into() },
            VaultEntry { seq: 2, entry_no: 1, version: 2, kind: "content".into(),
                writer_id: "bob".into(), content: "v2 text".into(), created_at: "t2".into() },
        ];
        let out = render_history(&entries, OutFormat::Human);
        assert_eq!(out, "  e1 v1 [alice] v1 text\n  e1 v2 [bob] v2 text\n");
    }

    #[test]
    fn render_empty_entries_is_stable() {
        let none: Vec<VaultEntry> = vec![];
        assert_eq!(render_current("s", &none, OutFormat::Human), "summary: s\n");
        assert_eq!(render_current("s", &none, OutFormat::Plain), "");
        assert_eq!(render_history(&none, OutFormat::Human), "");
        assert_eq!(render_history(&none, OutFormat::Plain), "");
    }
}
