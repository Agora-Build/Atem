use anyhow::{anyhow, Result};
use atem_client::rows::scope::RowScope;
use serde::Deserialize;
use serde_json::{json, Value};
use crate::memory::crypto::{EncryptionContext, Unreadable};
use crate::memory::model::Scope;
use crate::memory::row_ops::VaultField;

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
    #[serde(flatten)]
    pub scope: RowScope,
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

/// A vault with no summary yet: a summary is sealed for the vault's id,
/// which this answers.
pub fn create_vault_request(base: &str, client_id: &str, scope: &RowScope) -> VaultRequest {
    VaultRequest {
        method: "POST",
        url: format!("{}/api/vault?id={}", base_trim(base), enc(client_id)),
        body: Some(json!({
            "summary": "",
            "scope": scope.scope(),
            "host": scope.host(),
            "project": scope.project(),
            "repo": scope.repo(),
        })),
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

/// The relay's answer to a vault request when it isn't a success
/// (`VaultClient::send`).
#[derive(Debug)]
struct VaultStatus {
    status: reqwest::StatusCode,
    text: String,
}

impl VaultStatus {
    fn out_of_scope(&self) -> bool {
        self.status == reqwest::StatusCode::FORBIDDEN
            && serde_json::from_str::<Value>(&self.text)
                .is_ok_and(|body| body["error"] == crate::memory::api::OUT_OF_SCOPE)
    }
}

impl std::fmt::Display for VaultStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.out_of_scope() {
            return f.write_str(crate::memory::api::OUT_OF_SCOPE);
        }
        write!(f, "vault returned {}: {}", self.status, self.text)
    }
}

impl std::error::Error for VaultStatus {}

/// The most one call of a vault's migration rewrite (`POST
/// /api/vault/{id}/encryption`) carries, as JSON: under the Station's 1 MiB
/// proxy cap on the route today (Astation #402 raises it to 16 MiB). One
/// entry version larger than that goes alone.
pub(crate) const REWRITE_CALL_BYTES: usize = 768 << 10;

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
    /// for the directory of repo names: building one costs tens of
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
            return Err(VaultStatus { status, text }.into());
        }
        Ok(resp)
    }

    /// A new vault in `scope`.
    pub async fn create(&self, scope: &Scope, summary: &str) -> Result<CreatedVault> {
        let encryption = self.encryption().await?;
        let scope = vec![scope.clone()];
        let scope = encryption.blocking(move |encryption| encryption.row_scopes(scope)).await?;
        let [scope] = &scope[..] else { return Err(anyhow!("a vault has one scope")) };
        let req = create_vault_request(&self.base, &self.client_id, scope);
        let created: CreatedVault = self.send(req).await?.json().await?;
        if !summary.is_empty() {
            self.set_summary(&created.vault_id, summary).await?;
        }
        Ok(created)
    }

    /// The account's encryption state now, as this client's reads and
    /// writes see it (the directory of repo names opens its entries with it).
    pub(crate) async fn context(&self) -> Result<EncryptionContext> {
        self.encryption().await
    }

    /// The current entries of `vault_id` as the relay keeps them, not
    /// opened (the directory of repo names skips one that doesn't open).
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
        if item.summary.is_empty() || encryption.unreadable_text(&item.summary).is_some() {
            return Ok(None);
        }
        encryption
            .blocking(move |encryption| {
                let summary = (item.vault_id.as_str(), VaultField::Summary, item.summary.as_str());
                Ok(encryption.open_vault(&[summary])?.pop().flatten())
            })
            .await
    }

    /// Posts `text`, an `e1.` field already sealed for `vault_id`'s
    /// `content` (the directory of repo names seals its names in one batch).
    pub(crate) async fn write_sealed(&self, vault_id: &str, text: &str) -> Result<WriteResult> {
        let req = write_vault_request(&self.base, &self.client_id, vault_id, text, None);
        Ok(self.send(req).await?.json().await?)
    }

    /// Every vault this host is sent, the directory of repo names
    /// included.
    pub async fn list(&self) -> Result<Vec<VaultListItem>> {
        let req = list_vaults_request(&self.base, &self.client_id);
        let encryption = self.encryption().await?;
        let items: Vec<VaultListItem> = self.send(req).await?.json().await?;
        encryption
            .blocking(move |encryption| open_summaries(encryption, items))
            .await
    }

    /// The scope of each of `items`, a repo by its key when this host can
    /// name it: one it knows, or `repo`, the checkout's.
    pub async fn scopes(&self, items: &[VaultListItem], repo: Option<String>) -> Result<Vec<Scope>> {
        let rows: Vec<RowScope> = items.iter().map(|item| item.scope.clone()).collect();
        let encryption = self.encryption().await?;
        encryption
            .blocking(move |encryption| {
                let hashes = rows.iter().map(RowScope::repo).filter(|hash| !hash.is_empty());
                let names = encryption.learn_names(hashes, repo.as_slice())?;
                let name = |row: &RowScope| names.name(&encryption.data_account, row.repo());
                Ok(rows
                    .iter()
                    .map(|row| name(row).map_or_else(|| Scope::from(row), |key| Scope::Repo(key.into())))
                    .collect())
            })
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

    async fn sealed(&self, vault_id: &str, field: VaultField, text: &str) -> Result<String> {
        let (id, text) = (vault_id.to_string(), text.to_string());
        let sealed = self
            .encryption()
            .await?
            .blocking(move |encryption| encryption.seal_vault(&[(&id, field, &text)]))
            .await?;
        sealed.into_iter().next().ok_or_else(|| anyhow!("a vault text was not sealed"))
    }

    pub async fn write(&self, vault_id: &str, text: &str, entry_id: Option<u32>) -> Result<WriteResult> {
        let text = self.sealed(vault_id, VaultField::Entry, text).await?;
        let req = write_vault_request(&self.base, &self.client_id, vault_id, &text, entry_id);
        Ok(self.send(req).await?.json().await?)
    }

    pub async fn set_summary(&self, vault_id: &str, text: &str) -> Result<()> {
        let text = self.sealed(vault_id, VaultField::Summary, text).await?;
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
    /// is never read (the migration dropped it): left out of the check. So
    /// is a vault the migration left because this host can't name its repo;
    /// gives how many it left (the report's `remaining`).
    pub async fn verify_encryption_migration(&self) -> Result<u64> {
        let encryption = self.encryption().await?;
        let kid = encryption.kid.clone().ok_or_else(|| anyhow!("migration key is missing"))?;
        let list: Vec<VaultListItem> = self.send(list_vaults_request(&self.base, &self.client_id)).await?.json().await?;
        let check = |item: VaultListItem, entries: Vec<VaultEntry>| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                let mut item = item;
                if context.unreadable_text(&item.summary).is_some() {
                    item.summary = String::new();
                }
                let entries: Vec<VaultEntry> = entries
                    .into_iter()
                    .filter(|entry| context.unreadable_text(&entry.content).is_none())
                    .collect();
                let names = context.repo_names()?;
                if context.drops_repo(&names, &item.scope) {
                    return Ok(0);
                }
                if !vault_under_kid(&item, &entries, &kid) && context.leaves(&names, &item.scope) {
                    return Ok(1);
                }
                crate::memory::migration::verify_field(item.scope.repo(), "h1", context.mode, &kid)?;
                crate::memory::migration::verify_field(&item.summary, "e1", context.mode, &kid)?;
                for entry in &entries {
                    crate::memory::migration::verify_field(&entry.content, "e1", context.mode, &kid)?;
                }
                open_summaries(context, vec![item.clone()])?;
                open_entries(context, &item.vault_id, entries)?;
                Ok(0)
            })
        };
        let mut list = list.into_iter();
        let Some(mut item) = list.next() else { return Ok(0) };
        let mut entries = self.history(&item.vault_id).await?;
        let mut left = 0;
        loop {
            let Some(next) = list.next() else { return Ok(left + check(item, entries).await?) };
            let (checked, fetched) = tokio::join!(check(item, entries), self.history(&next.vault_id));
            left += checked?;
            (item, entries) = (next, fetched?);
        }
    }

    /// Every vault's sealed fields, and the hash of a `repo` vault's repo,
    /// moved under the counting `enabling` state's kid (`to_rewrite` says
    /// which; `known`: the repo keys of the directory of repo names). The
    /// read-back checks the moved ones and counts the vaults left.
    ///
    /// A vault is rewritten in calls of at most [`REWRITE_CALL_BYTES`]
    /// (`rewrite_calls`), in order, each its own transaction on the relay:
    /// a pass that stops partway leaves the calls before it applied, and
    /// the next pass leaves out what they moved (already under the kid).
    pub async fn migrate_encryption(&self, known: &[String]) -> Result<()> {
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
        let known = known.to_vec();
        let snapshot = encryption
            .blocking(move |encryption| to_rewrite(encryption, snapshot, &known))
            .await?;

        // Each vault is opened and sealed again, all its calls at once,
        // while the one before it is POSTed; a call prepared by an earlier
        // request (every call of a vault prepared that way, and each call
        // after a vault's first) is POSTed only while the cred agent is
        // still unlocked under this kid (a lock stops the migration within
        // one POST, as when each call was prepared just before its POST).
        let encryption = &encryption;
        let prepare = |(item, entries): (VaultListItem, Vec<VaultEntry>)| {
            let vault_id = item.vault_id.clone();
            let calls =
                encryption.blocking(move |encryption| migrated_vault(encryption, &item, &entries));
            async move { Ok::<_, anyhow::Error>((vault_id, calls.await?)) }
        };
        // A call the relay refuses as too large ends its vault only (`Ok(Some)`):
        // the other vaults go on, and the pass fails at the end with the
        // first such refusal. Any other failure stops the pass at once.
        let post = |vault_id: String, calls: Vec<Value>, prepared_ahead: bool| async move {
            let mut calls: std::collections::VecDeque<Value> = calls.into();
            let mut index = 0;
            while let Some(body) = calls.pop_front() {
                if prepared_ahead || index > 0 {
                    encryption
                        .blocking(|encryption| encryption.confirm_current())
                        .await?;
                }
                index += 1;
                if let Err(error) = self.rewrite_call(&vault_id, body.clone()).await {
                    let too_large = error.downcast_ref::<VaultStatus>().is_some_and(|answer| {
                        answer.status == reqwest::StatusCode::PAYLOAD_TOO_LARGE
                    });
                    let half = crate::memory::api::json_len(&body) / 2;
                    let (head, entries) = without_entries(body);
                    // The route takes less than the budget assumes: a call of
                    // several entry versions goes again in calls of half its
                    // bytes (as memory and skill POSTs do); one that can't be
                    // cut further ends its vault.
                    if too_large && entries.len() > 1 {
                        for call in rewrite_calls(&head, entries, half).into_iter().rev() {
                            calls.push_front(call);
                        }
                        continue;
                    }
                    return if too_large {
                        Ok(Some(error))
                    } else {
                        Err(error)
                    };
                }
            }
            Ok::<_, anyhow::Error>(None)
        };
        let mut snapshot = snapshot.into_iter();
        let Some(first) = snapshot.next() else {
            return Ok(());
        };
        let (mut vault_id, mut calls) = prepare(first).await?;
        let mut prepared_ahead = false;
        let mut refused = None;
        loop {
            let Some(next) = snapshot.next() else {
                let last = post(vault_id, calls, prepared_ahead).await?;
                return match refused.or(last) {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            };
            let (posted, prepared) =
                tokio::join!(post(vault_id, calls, prepared_ahead), prepare(next));
            if let Some(error) = posted? {
                refused.get_or_insert(error);
            }
            (vault_id, calls) = prepared?;
            prepared_ahead = true;
        }
    }

    /// One call of `vault_id`'s rewrite. A refusal names the vault and the
    /// entry versions the call carried; one the relay refuses as too large
    /// (`413`) while it carries one entry version (or none) says so: it
    /// can't be cut further: its vault stops there (the others go on) and
    /// the pass fails at it until the relay takes it. A summary that alone
    /// is over a call's budget is named instead (every call carries it).
    async fn rewrite_call(&self, vault_id: &str, body: Value) -> Result<()> {
        let (head, entries) = without_entries(body.clone());
        let summary_bytes = crate::memory::api::json_len(&head);
        let rows: Vec<(u64, u64)> = entries
            .iter()
            .map(|entry| {
                let field = |name: &str| entry[name].as_u64().unwrap_or_default();
                (field("entry_no"), field("version"))
            })
            .collect();
        let bytes = crate::memory::api::json_len(&body);
        let request = VaultRequest {
            method: "POST",
            url: format!(
                "{}/api/vault/{}/encryption?id={}",
                base_trim(&self.base),
                enc(vault_id),
                enc(&self.client_id),
            ),
            body: Some(body),
        };
        let Err(error) = self.send(request).await else {
            return Ok(());
        };
        let too_large = error
            .downcast_ref::<VaultStatus>()
            .is_some_and(|answer| answer.status == reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        let what = match rows.as_slice() {
            [] => "its summary".to_string(),
            [(entry_no, version)] => format!("entry {entry_no} version {version}"),
            [(first_no, first_version), .., (last_no, last_version)] => format!(
                "{} entry versions (entry {first_no} version {first_version} to entry {last_no} version {last_version})",
                rows.len()
            ),
        };
        Err(if too_large && summary_bytes > REWRITE_CALL_BYTES {
            error.context(format!(
                "vault {vault_id}: its summary is too large for the relay to re-seal ({summary_bytes} bytes in every call); the migration can't finish until the relay takes it"
            ))
        } else if too_large && rows.len() <= 1 {
            error.context(format!(
                "vault {vault_id}: {what} is too large for the relay to re-seal ({bytes} bytes alone in one call); the migration can't finish until the relay takes it"
            ))
        } else {
            error.context(format!("vault {vault_id}: re-sealing {what} failed"))
        })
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
        match encryption.unreadable_text(&item.summary) {
            None => continue,
            Some(Unreadable::Plain) => plain += 1,
            // A text has no repo: never `Repo`.
            Some(Unreadable::Kid | Unreadable::Repo) => kid += 1,
        }
        item.summary = String::new();
    }
    skipped("vault summaries", Unreadable::Plain, plain);
    skipped("vault summaries", Unreadable::Kid, kid);
    let texts = open_texts(encryption, items.iter()
        .map(|item| (item.vault_id.as_str(), VaultField::Summary, item.summary.as_str())))?;
    for (item, text) in items.iter_mut().zip(texts) {
        item.summary = text;
    }
    Ok(items)
}

/// Opens vault texts in one cred-agent round trip, in order; an empty one
/// (a vault with no summary) stays empty.
fn open_texts<'a>(
    encryption: &EncryptionContext,
    texts: impl Iterator<Item = (&'a str, VaultField, &'a str)> + Clone,
) -> Result<Vec<String>> {
    let sealed: Vec<_> = texts.clone().filter(|(.., text)| !text.is_empty()).collect();
    let mut opened = encryption.open_vault(&sealed)?.into_iter();
    texts
        .map(|(id, _, text)| match text {
            "" => Ok(String::new()),
            _ => opened.next().flatten().ok_or_else(|| anyhow!("a text of vault {id} doesn't open")),
        })
        .collect()
}

/// Opens every sealed entry of `vault_id` in one cred-agent round trip; an
/// entry the relay served in plain text, or under a retired or unlisted
/// kid, is never read: it is dropped.
fn open_entries(encryption: &EncryptionContext, vault_id: &str, entries: Vec<VaultEntry>) -> Result<Vec<VaultEntry>> {
    let mut entries = encryption.without_unreadable(entries, "vault entries", |context, entry: &VaultEntry| {
        context.unreadable_text(&entry.content)
    });
    let texts = open_texts(encryption, entries.iter()
        .map(|entry| (vault_id, VaultField::Entry, entry.content.as_str())))?;
    for (entry, text) in entries.iter_mut().zip(texts) {
        entry.content = text;
    }
    Ok(entries)
}

/// Whether everything of a vault that a migration moves is under `kid`: its
/// repo's hash, its summary and `entries`.
fn vault_under_kid(item: &VaultListItem, entries: &[VaultEntry], kid: &str) -> bool {
    use crate::memory::crypto::under_kid;
    under_kid(item.scope.repo(), "h1", kid)
        && under_kid(&item.summary, "e1", kid)
        && entries.iter().all(|entry| under_kid(&entry.content, "e1", kid))
}

/// The vaults of `snapshot` a migration rewrites, each with the entry
/// versions it moves: those not under the counting kid. A vault with
/// everything under it isn't rewritten (re-review 2 of PR B, I-1 (a)).
///
/// A field the relay served in plain text, or under a retired or unlisted
/// kid, is dropped, never read or sealed (encryption is the only mode): such
/// an entry is left out (the relay keeps it, and nothing reads it), and a
/// plain summary, which the relay's rewrite always sets, goes empty. A
/// summary sealed under a kid the list doesn't name (a newer one, on a host
/// whose list lags) leaves the whole vault out, never blanked (review of the
/// last round of PR B, I-1).
///
/// A vault under a repo this host can't name is left out as a memory row is
/// (`EncryptionContext::{leaves, drops_repo}`), after learning the names it
/// can (`learn_names`, with `known`).
fn to_rewrite(
    encryption: &EncryptionContext,
    snapshot: Vec<(VaultListItem, Vec<VaultEntry>)>,
    known: &[String],
) -> Result<Vec<(VaultListItem, Vec<VaultEntry>)>> {
    use crate::memory::crypto::under_kid;
    let kid = encryption.kid.clone().unwrap_or_default();
    let names = encryption.learn_names(snapshot.iter().map(|(item, _)| item.scope.repo()), known)?;
    let rewritten = snapshot.into_iter().filter_map(|(mut item, entries)| {
        let mut entries =
            encryption.without_unreadable(entries, "vault entries", |context, entry: &VaultEntry| {
                context.unreadable_text(&entry.content)
            });
        match encryption.unreadable_text(&item.summary) {
            Some(Unreadable::Plain) => item.summary = String::new(),
            // (A text has no repo: never `Repo`.)
            Some(Unreadable::Kid | Unreadable::Repo) => return None,
            None if vault_under_kid(&item, &entries, &kid) => return None,
            None => {}
        }
        if encryption.drops_repo(&names, &item.scope) || encryption.leaves(&names, &item.scope) {
            return None;
        }
        entries.retain(|entry| !under_kid(&entry.content, "e1", &kid));
        Some((item, entries))
    });
    Ok(rewritten.collect())
}

/// One vault's summary and every entry version, re-sealed under the counting
/// `enabling` state's kid in two batches of cred-agent requests, and its
/// repo's hash under that kid: the bodies of its
/// `POST /api/vault/{id}/encryption` calls, in order (`rewrite_calls`).
fn migrated_vault(
    encryption: &EncryptionContext,
    item: &VaultListItem,
    entries: &[VaultEntry],
) -> Result<Vec<Value>> {
    use crate::memory::crypto::EncryptionMode;
    anyhow::ensure!(
        encryption.mode == EncryptionMode::Enabling,
        "a migration seals only under `enabling`"
    );
    let id = item.vault_id.as_str();
    let texts = || std::iter::once((id, VaultField::Summary, item.summary.as_str()))
        .chain(entries.iter().map(|entry| (id, VaultField::Entry, entry.content.as_str())));
    let opened = open_texts(encryption, texts())?;
    let plain: Vec<_> = texts().zip(&opened).map(|((id, field, _), text)| (id, field, text.as_str())).collect();
    let mut resealed = encryption.seal_vault(&plain)?.into_iter();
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
    let mut scope = Scope::from(&item.scope);
    encryption.name_scopes([&mut scope])?;
    let scope = encryption.row_scopes(vec![scope])?;
    let head = rewrite_head(&summary, scope.first().map_or("", RowScope::repo));
    Ok(rewrite_calls(&head, rewritten, REWRITE_CALL_BYTES))
}

/// What every rewrite call of a vault carries: its sealed `summary` and, when
/// its scope is a repo, that repo's new hash.
fn rewrite_head(summary: &str, repo: &str) -> Value {
    let mut head = json!({"summary": summary, "entries": []});
    if !repo.is_empty() {
        head["repo"] = repo.into();
    }
    head
}

/// A rewrite call's head ([`rewrite_head`]) and its entry versions.
fn without_entries(mut call: Value) -> (Value, Vec<Value>) {
    let entries = std::mem::replace(&mut call["entries"], json!([]));
    (call, entries.as_array().cloned().unwrap_or_default())
}

/// A vault's re-sealed entry versions (`{entry_no, version, content}`)
/// cut into the bodies of its rewrite calls, in order: each at most
/// `budget` bytes of JSON, except one whose single entry version is larger
/// alone. The relay re-seals exactly the versions a call lists, in one
/// transaction (an unknown one refuses the whole call, `404`, changing
/// nothing), and keeps every other version as it is. Every call carries
/// `head`, whose sealed summary keeps the vault's: before Astation #402 a call
/// without one blanks it, after it a summary present replaces it. So a
/// summary another device sets between two calls of a vault is put back to
/// this pass's snapshot (once #402 is live, only a vault's first call
/// needs it). A vault with only its summary to move is one call with no
/// entries.
fn rewrite_calls(head: &Value, entries: Vec<Value>, budget: usize) -> Vec<Value> {
    let empty = crate::memory::api::json_len(head);
    let with = |entries: Vec<Value>| {
        let mut call = head.clone();
        call["entries"] = entries.into();
        call
    };
    let mut calls = Vec::new();
    let (mut call, mut bytes) = (Vec::new(), empty);
    for entry in entries {
        let size = crate::memory::api::json_len(&entry);
        if !call.is_empty() && bytes + 1 + size > budget {
            calls.push(with(std::mem::take(&mut call)));
            bytes = empty;
        }
        // A comma before every entry but a call's first.
        bytes += size + usize::from(!call.is_empty());
        call.push(entry);
    }
    if !call.is_empty() || calls.is_empty() {
        calls.push(with(call));
    }
    calls
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_request_shape() {
        let r = create_vault_request("https://relay.example/", "atem-1", &RowScope::for_host("atem-1").unwrap());
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://relay.example/api/vault?id=atem-1");
        assert_eq!(r.body, Some(json!({"summary": "", "scope": "host", "host": "atem-1", "project": "", "repo": ""})));
    }

    #[test]
    fn a_write_out_of_scope_says_just_that() {
        let answer = |status, text: &str| VaultStatus { status, text: text.into() }.to_string();
        let forbidden = reqwest::StatusCode::FORBIDDEN;
        assert_eq!(answer(forbidden, r#"{"error":"out of scope"}"#), "out of scope");
        assert_eq!(answer(forbidden, r#"{"error":"not current"}"#), r#"vault returned 403 Forbidden: {"error":"not current"}"#);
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
    fn rewrite_calls_fill_each_call_within_the_budget_in_order_with_the_summary() {
        use crate::memory::api::json_len;
        let entry =
            |n: u32, len: usize| json!({"entry_no": n, "version": 1, "content": "x".repeat(len)});
        let entries: Vec<Value> = (1..=10).map(|n| entry(n, 300)).collect();
        let budget = 1000;
        let calls = rewrite_calls(&rewrite_head("e1.summary", ""), entries.clone(), budget);
        assert_eq!(calls.len(), 5);
        for call in &calls {
            assert_eq!(call["summary"], "e1.summary");
            assert!(json_len(call) <= budget, "{}", json_len(call));
            assert_eq!(json_len(call), serde_json::to_vec(call).unwrap().len());
        }
        let sent: Vec<Value> = calls
            .iter()
            .flat_map(|c| c["entries"].as_array().unwrap().clone())
            .collect();
        assert_eq!(sent, entries);
        // As many as fit: a call taking the next call's first would be over.
        for pair in calls.windows(2) {
            let mut more = pair[0].clone();
            more["entries"]
                .as_array_mut()
                .unwrap()
                .push(pair[1]["entries"][0].clone());
            assert!(json_len(&more) > budget);
        }
        // One larger than the budget goes alone, in its place.
        let mut mixed = entries[..2].to_vec();
        mixed.push(entry(99, 2000));
        mixed.extend_from_slice(&entries[2..4]);
        let calls = rewrite_calls(&rewrite_head("s", ""), mixed, budget);
        let sizes: Vec<usize> = calls
            .iter()
            .map(|c| c["entries"].as_array().unwrap().len())
            .collect();
        assert_eq!(sizes, [2, 1, 2]);
        assert_eq!(calls[1]["entries"][0]["entry_no"], 99);
        // Only the summary to move: one call with no entries.
        assert_eq!(
            rewrite_calls(&rewrite_head("s", ""), Vec::new(), budget),
            vec![json!({"summary": "s", "entries": []})]
        );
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
