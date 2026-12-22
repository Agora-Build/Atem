use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use crate::memory::crypto::{EncryptionContext, Unreadable};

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
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self::with_http(base, client_id, session_id, astation_id, http)
    }

    /// [`VaultClient::new`] over an HTTP client already built (a sync's,
    /// for the project-name directory: building one costs tens of
    /// milliseconds, its root certificates loaded).
    pub(crate) fn with_http(
        base: String,
        client_id: String,
        session_id: String,
        astation_id: String,
        http: reqwest::Client,
    ) -> Self {
        Self {
            base,
            client_id,
            session_id,
            astation_id,
            http,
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

    /// The account's encryption state now, as this client's reads and
    /// writes see it (the project-name directory opens its entries with it).
    pub(crate) async fn context(&self) -> Result<EncryptionContext> {
        self.encryption().await
    }

    /// The current entries of `vault_id` as the relay keeps them, not
    /// opened (the project-name directory opens them entry by entry when
    /// one doesn't open).
    pub(crate) async fn sealed_entries(&self, vault_id: &str) -> Result<Vec<VaultEntry>> {
        let req = read_vault_request(&self.base, &self.client_id, vault_id, None, false);
        Ok(self.send(req).await?.json().await?)
    }

    /// The opened summary of `vault_id` alone (`None`: not listed, or a
    /// summary that isn't readable here): one list, no other vault's summary
    /// opened, so another's that doesn't open never stops it.
    pub(crate) async fn summary_of(&self, vault_id: &str) -> Result<Option<String>> {
        let req = list_vaults_request(&self.base, &self.client_id);
        let encryption = self.encryption().await?;
        let items: Vec<VaultListItem> = self.send(req).await?.json().await?;
        let Some(item) = items.into_iter().find(|item| item.vault_id == vault_id) else {
            return Ok(None);
        };
        if encryption.unreadable_vault_field(&item.summary).is_some() {
            return Ok(None);
        }
        encryption
            .blocking(move |encryption| match open_summaries(encryption, vec![item]) {
                Ok(mut opened) => Ok(opened.pop().map(|item| item.summary)),
                Err(error) if crate::memory::crypto::is_content_failure(&error) => Ok(None),
                Err(error) => Err(error),
            })
            .await
    }

    /// Posts `text`, an `e1.` field already sealed for `vault_id`'s
    /// `content` (the project-name directory seals its names in one batch).
    pub(crate) async fn write_sealed(&self, vault_id: &str, text: &str) -> Result<WriteResult> {
        let req = write_vault_request(&self.base, &self.client_id, vault_id, text, None);
        Ok(self.send(req).await?.json().await?)
    }

    /// Every vault the account can read, the project-name directory
    /// included (`atem vault list` hides it unless `--all`).
    pub async fn list(&self) -> Result<Vec<VaultListItem>> {
        let req = list_vaults_request(&self.base, &self.client_id);
        let encryption = self.encryption().await?;
        let items: Vec<VaultListItem> = self.send(req).await?.json().await?;
        encryption
            .blocking(move |encryption| open_summaries(encryption, items))
            .await
    }

    pub async fn read(&self, vault_id: &str, since: Option<u64>, history: bool) -> Result<Vec<VaultEntry>> {
        let req = read_vault_request(&self.base, &self.client_id, vault_id, since, history);
        let encryption = self.encryption().await?;
        if self.encryption_on_only && !encryption.counting_on() {
            return Err(anyhow!(crate::runtime::collab_context::VAULT_NEEDS_E2E));
        }
        let entries: Vec<VaultEntry> = self.send(req).await?.json().await?;
        let vault_id = vault_id.to_string();
        encryption
            .blocking(move |encryption| open_entries(encryption, &vault_id, entries))
            .await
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
    /// each vault checked while the next one's history is fetched. A field
    /// the relay served in plain text, or under a retired or unlisted kid,
    /// is never read (the migration dropped it): left out of the check.
    pub async fn verify_encryption_migration(&self) -> Result<()> {
        let encryption = self.encryption().await?;
        let kid = encryption.kid.clone().ok_or_else(|| anyhow!("migration key is missing"))?;
        let list: Vec<VaultListItem> = self.send(list_vaults_request(&self.base, &self.client_id)).await?.json().await?;
        let check = |item: VaultListItem, entries: Vec<VaultEntry>| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                let mut item = item;
                if context.skips_vault_field(&item.summary) {
                    item.summary = String::new();
                }
                let entries: Vec<VaultEntry> = entries
                    .into_iter()
                    .filter(|entry| !context.skips_vault_field(&entry.content))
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
    /// state's kid. A field the relay served in plain text, or under a
    /// retired or unlisted kid, is dropped, never read or sealed (encryption
    /// is the only mode): such an entry is left out of the rewrite (the
    /// relay keeps it, and nothing reads it), and such a summary, which the
    /// relay's rewrite always sets, goes empty. A
    /// field already under the counting kid is left out too, and a vault
    /// with nothing else to move isn't rewritten (re-review 2 of PR B, I-1
    /// (a)); the read-back checks the sealed ones.
    pub async fn migrate_encryption(&self) -> Result<()> {
        use crate::memory::crypto::EncryptionMode;
        let encryption = self.encryption().await?;
        if encryption.mode != EncryptionMode::Enabling {
            return Ok(());
        }

        let list: Vec<VaultListItem> = self
            .send(list_vaults_request(&self.base, &self.client_id))
            .await?
            .json()
            .await?;
        let mut snapshot = Vec::with_capacity(list.len());
        for item in list {
            let entries = self.history(&item.vault_id).await?;
            snapshot.push((item, entries));
        }
        let kid = encryption.kid.clone().unwrap_or_default();
        let under = |value: &str| crate::memory::crypto::under_kid(value, "e1", &kid);
        let snapshot: Vec<(VaultListItem, Vec<VaultEntry>)> = snapshot
            .into_iter()
            .filter_map(|(mut item, entries)| {
                let entries = encryption.without_unreadable(
                    entries,
                    "vault entries",
                    |context, entry: &VaultEntry| {
                        context.unreadable_vault_field(&entry.content)
                    },
                );
                let entries: Vec<VaultEntry> =
                    entries.into_iter().filter(|entry| !under(&entry.content)).collect();
                match encryption.unreadable_vault_field(&item.summary) {
                    // Plain: emptied, since the relay's rewrite always sets
                    // the summary, and plain text is never sealed.
                    Some(Unreadable::Plain) => item.summary = String::new(),
                    // Sealed under a kid the list doesn't name (a newer
                    // one, on a host whose list lags): the vault is left out
                    // of the rewrite, never blanked (review of the last
                    // round of PR B, I-1).
                    Some(Unreadable::Kid) => return None,
                    None if under(&item.summary) && entries.is_empty() => return None,
                    None => {}
                }
                Some((item, entries))
            })
            .collect();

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
        let mut snapshot = snapshot.into_iter();
        let Some(first) = snapshot.next() else {
            return Ok(());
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
                return Ok(());
            };
            let (posted, prepared) = tokio::join!(post(vault_id, body), prepare(next));
            posted?;
            (vault_id, body) = prepared?;
            prepared_ahead = true;
        }
    }
}

/// Opens every sealed summary in one cred-agent round trip; a summary the
/// relay served in plain text, or under a retired or unlisted kid, is never
/// read: it reads as empty.
fn open_summaries(
    encryption: &EncryptionContext,
    mut items: Vec<VaultListItem>,
) -> Result<Vec<VaultListItem>> {
    use crate::memory::crypto::skipped;
    let (mut plain, mut kid) = (0, 0);
    for item in &mut items {
        match encryption.unreadable_vault_field(&item.summary) {
            None => continue,
            Some(Unreadable::Plain) => plain += 1,
            Some(Unreadable::Kid) => kid += 1,
        }
        item.summary = String::new();
    }
    skipped("vault summaries", Unreadable::Plain, plain);
    skipped("vault summaries", Unreadable::Kid, kid);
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

/// Opens every sealed entry of `vault_id` in one cred-agent round trip; an
/// entry the relay served in plain text, or under a retired or unlisted
/// kid, is never read: it is dropped.
fn open_entries(encryption: &EncryptionContext, vault_id: &str, entries: Vec<VaultEntry>) -> Result<Vec<VaultEntry>> {
    let mut entries = encryption.without_unreadable(entries, "vault entries", |context, entry: &VaultEntry| {
        context.unreadable_vault_field(&entry.content)
    });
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

/// One vault's summary and every entry version, re-sealed under the counting
/// `enabling` state's kid: the body of `POST /api/vault/{id}/encryption`,
/// in two cred-agent round trips.
fn migrated_vault(encryption: &EncryptionContext, item: &VaultListItem, entries: &[VaultEntry]) -> Result<Value> {
    use crate::memory::crypto::EncryptionMode;
    anyhow::ensure!(
        encryption.mode == EncryptionMode::Enabling,
        "a migration seals only under `enabling`"
    );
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
    let mut fields: Vec<(&str, &str, &[u8])> = vec![(id, "summary", summary.as_bytes())];
    fields.extend(
        contents
            .iter()
            .map(|content| (id, "content", content.as_bytes())),
    );
    let mut resealed = encryption.seal_many(&fields)?.into_iter();
    let summary = resealed.next().unwrap_or_default();
    let contents = resealed.collect::<Vec<_>>();
    anyhow::ensure!(contents.len() == entries.len(), "a migration batch lost entries");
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
