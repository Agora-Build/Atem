//! ConvoAI config: TOML → strongly-typed struct → Agora REST JSON payload.
//!
//! Mapping is mechanical; see designs/convo.md.
//! `params` sub-tables are passed through as `toml::Value` (converted to
//! `serde_json::Value` later) so atem does not need to know every vendor's shape.

use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Deserialize a user-id field that's either a TOML string or a TOML
/// integer. Both land as `Option<String>` because the same field
/// holds either int-uid (`42`) or string-account (`"alice"`) values
/// — atem's `RtcAccount::parse` classifies at use time.
///
/// Lets users write `rtc_user_id = 42` (no quotes) for the common
/// numeric case, while still accepting `"alice"` and the `"s/1232"`
/// escape-hatch for forced-string mode.
fn de_user_id<'de, D>(d: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IntOrString {
        Int(i64),
        Str(String),
    }
    let v = Option::<IntOrString>::deserialize(d)?;
    Ok(v.map(|x| match x {
        IntOrString::Int(n) => n.to_string(),
        IntOrString::Str(s) => s,
    }))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ConvoConfig {
    pub agent: Option<AgentConfig>,

    // ── Pass-through top-level properties ────────────────────────────
    //
    // Agora ConvoAI's /join body accepts several top-level keys that atem
    // has no opinion on (enable_string_uid, advanced_features, vad, sal,
    // parameters). Rather than type each one, we pass them through
    // verbatim so the user can set any Agora-supported field in
    // `convo.toml` without waiting for an atem release. Notably:
    //
    //   [advanced_features]
    //   enable_rtm = true      # required for word-by-word transcripts
    //   enable_sal = true
    //   [parameters]
    //   data_channel = "rtm"
    //   [parameters.transcript]
    //   enable_words = true
    //
    // Without `enable_rtm=true` + `data_channel=rtm` + `transcript
    // .enable_words=true` the agent runs but never streams transcripts.

    /// `properties.advanced_features` — pass-through sub-table.
    pub advanced_features: Option<BTreeMap<String, toml::Value>>,

    /// `properties.vad` — pass-through sub-table.
    pub vad: Option<BTreeMap<String, toml::Value>>,

    /// `properties.sal` — pass-through sub-table.
    pub sal: Option<BTreeMap<String, toml::Value>>,

    /// `properties.parameters` — pass-through sub-table. Can carry
    /// arbitrary nested tables like `[parameters.transcript]` and
    /// `[parameters.turn_detector]`.
    pub parameters: Option<BTreeMap<String, toml::Value>>,

    // ── atem-local controls ─────────────────────────────────────────
    //
    // Settings that atem reads and acts on locally, never forwarded
    // verbatim to ConvoAI's /join body. Grouped under [atem] so they
    // can't collide with future Agora pass-through keys.

    /// `[atem]` block — atem-local control surface (HIPAA routing,
    /// geofence, avatar opt-in, encryption). See `AtemSection`.
    pub atem: Option<AtemSection>,

    /// The file's `credential:` references (designs/credentials.md
    /// "Connections on the host"). Everything else here keeps them as the
    /// file writes them; a start request gets their values.
    #[serde(skip)]
    pub references: BTreeSet<String>,
}

/// One ConvoAI REST environment. The `/join` (etc.) URL is built as
/// `{host}/{prefix}/conversational-ai-agent/v2/projects/<app_id>/...`, with
/// `headers` added to every request. `force_*` let an environment pin UI
/// controls (HIPAA uses them). Defined by built-ins + `[[atem.environments]]`,
/// so new environments need no code change.
#[derive(Debug, Deserialize, Default, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EnvDef {
    /// Selector id, e.g. "ga" | "eap" | "hipaa" | custom. Matches `[atem].env`.
    pub name: String,
    /// Scheme + host, e.g. "https://api.agora.io" (no trailing slash).
    pub host: String,
    /// Path segment before `/conversational-ai-agent/...`, e.g. "api",
    /// "preview/api", "hipaa/api".
    pub prefix: String,
    /// Extra request headers sent on every ConvoAI call (e.g. EAP's
    /// `agora-feature = "live-models"`).
    pub headers: BTreeMap<String, String>,
    /// UI label; defaults to `name.to_uppercase()` when empty.
    pub label: Option<String>,
    /// When set, selecting this env forces + locks the geofence to this area
    /// (e.g. "NORTH_AMERICA"). HIPAA uses this.
    pub force_geofence: Option<String>,
    /// When set, selecting this env forces + locks the encryption mode
    /// (1..=8; e.g. 8 = AES_256_GCM2). HIPAA uses this.
    pub force_encryption_mode: Option<u8>,
}

impl EnvDef {
    fn new(name: &str, host: &str, prefix: &str) -> Self {
        EnvDef { name: name.into(), host: host.into(), prefix: prefix.into(), ..Default::default() }
    }}

/// Built-in environment defaults. `[[atem.environments]]` overrides by name.
pub fn default_environments() -> Vec<EnvDef> {
    let mut ga = EnvDef::new("ga", "https://api.agora.io", "api");
    ga.label = Some("GA".into());

    let mut eap = EnvDef::new("eap", "https://partner.ai.agora.io", "preview/api");
    eap.label = Some("EAP".into());
    eap.headers.insert("agora-feature".into(), "live-models".into());

    let mut hipaa = EnvDef::new("hipaa", "https://api.agora.io", "hipaa/api");
    hipaa.label = Some("HIPAA".into());
    hipaa.force_geofence = Some("NORTH_AMERICA".into());
    hipaa.force_encryption_mode = Some(8); // AES_256_GCM2

    vec![ga, eap, hipaa]
}

/// atem-local control fields that DO NOT pass through to Agora's
/// /join body. atem reads each and decides what to dispatch / build:
/// e.g. `env`/`hipaa` switch the `/join` URL; `[atem.encryption]`
/// gates whether `properties.rtc.encryption_*` is emitted at all.
#[derive(Debug, Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AtemSection {
    /// The Agora project the agents run in ([`ConvoConfig::app_id`]).
    pub app_id: Option<String>,

    /// RTC channel name. Auto-generated when omitted as
    /// `atem-convo-<app_id[..12]>-<ts>-<rand4>`. Overridable via
    /// `--channel`. Forwarded to ConvoAI's /join as `properties.channel`.
    pub channel: Option<String>,

    /// Human's RTC uid. "0" or omitted → server-assigned. Overridable
    /// via `--rtc-user-id`. Forwarded to ConvoAI's /join as
    /// `properties.remote_rtc_uids[0]`. TOML accepts either a string
    /// (`"alice"`) or a bare int (`42`); both land as `String` so a
    /// single field can hold either int-uid or string-account values.
    #[serde(deserialize_with = "de_user_id", default)]
    pub rtc_user_id: Option<String>,

    /// Which ConvoAI REST environment to use — must match an entry `name`
    /// (built-in `ga`/`eap`/`hipaa`, or a custom `[[atem.environments]]`).
    /// Default "ga". When unset, `hipaa = true` (below) still selects "hipaa".
    pub env: Option<String>,

    /// Allowlist of environment names to show in the UI, in this order.
    /// Empty / omitted → show all available. e.g. `envs = ["ga", "eap"]`
    /// shows only those two (hosts/prefixes still come from the built-in
    /// defaults unless overridden via `[[atem.environments]]`).
    pub envs: Vec<String>,

    /// Extra / overriding REST environments. Merged over the built-in
    /// defaults (`ga`, `eap`, `hipaa`) by `name`: a matching name overrides
    /// that built-in, a new name adds a selectable environment — no code
    /// change needed. Each entry becomes a radio option in the web UI
    /// (subject to `envs` above).
    pub environments: Vec<EnvDef>,

    /// Deprecated alias for `env = "hipaa"`. Route through Agora's
    /// HIPAA-compliant `/hipaa/api/...` endpoint. Default false.
    pub hipaa: Option<bool>,

    /// Geofence area: GLOBAL (default) | NORTH_AMERICA | EUROPE | ASIA |
    /// JAPAN | INDIA. None / "GLOBAL" → no geofence sent.
    pub geofence: Option<String>,

    /// `[atem.encryption]` block. When `mode > 0`, encryption is active.
    pub encryption: Option<EncryptionConfig>,

    /// Default state of the "Enable Avatar" checkbox in the web UI,
    /// AND the value used by `--background` mode (which has no UI).
    /// Defaults to `false` even when `[agent.avatar]` is configured —
    /// avatar is opt-in, not opt-out, so fleet launches don't burn
    /// avatar minutes by accident.
    pub enable_avatar: Option<bool>,

    /// Which agent pipeline is active in this file:
    ///   "cascaded" — use `[agent.asr]` + `[agent.llm]` + `[agent.tts]`
    ///   "mllm"     — use `[agent.mllm]` (replaces the cascaded trio)
    /// Lets both pipelines live in the same file as parked configs;
    /// `pipeline` selects which atem actually forwards to ConvoAI.
    /// When omitted, atem auto-detects from which blocks are present;
    /// if both are configured, an explicit value is required.
    /// Term matches Agora's API docs / industry usage.
    pub pipeline: Option<String>,

    /// Background-mode status poll cadence, in seconds. The daemon
    /// hits Agora's `GET /agents/{id}` every N seconds and writes the
    /// result back to its registry JSON so `atem serv list` can show
    /// STATUS without a network call. Default 60. Lower for faster
    /// fleet visibility (40 daemons at 20s ≈ 2 calls/sec).
    pub poll_interval_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct EncryptionConfig {
    /// 0 = off; 1..=8 per Agora's encryption_mode integer table.
    pub mode: u8,
    /// Encryption key. Required when `mode > 0`.
    pub key: String,
    /// Base64-encoded 32-byte salt. Required for gcm2 modes (7, 8);
    /// ignored otherwise.
    pub salt: String,
}

impl ConvoConfig {
    /// The Agora project of `[atem].app_id`: an App ID, or a reference to an
    /// Agora connection. Required: Atem never picks one the file doesn't
    /// name.
    pub fn app_id(&self) -> Result<&str> {
        self.atem
            .as_ref()
            .and_then(|atem| atem.app_id.as_deref())
            .filter(|app_id| !app_id.is_empty())
            .context(
                "convo.toml doesn't say which Agora project to use: set `app_id` under [atem] to an App ID, \
                 to \"credential:Agora:<name>\" (`atem cred list Agora` shows yours) \
                 or to \"credential:Agora\" for the default one",
            )
    }

    /// Refuses a reference where Atem reads the text itself and shows it: the
    /// channel, the users, the environments and the geofence are on the page,
    /// in the log and in `atem serv list`; and `page`, the page needs the
    /// encryption key itself to join.
    pub fn check_references(&self, page: bool) -> Result<()> {
        let atem = self.atem.as_ref();
        let encryption = atem.and_then(|a| a.encryption.as_ref()).filter(|_| page);
        let mut shown = vec![
            ("[atem].channel", atem.and_then(|a| a.channel.as_deref())),
            ("[atem].rtc_user_id", atem.and_then(|a| a.rtc_user_id.as_deref())),
            ("[atem].env", atem.and_then(|a| a.env.as_deref())),
            ("[atem].geofence", atem.and_then(|a| a.geofence.as_deref())),
            ("[agent].user_id", self.agent.as_ref().and_then(|a| a.user_id.as_deref())),
            ("[atem.encryption].key", encryption.map(|e| e.key.as_str())),
            ("[atem.encryption].salt", encryption.map(|e| e.salt.as_str())),
        ];
        if let Some(atem) = atem {
            shown.extend(atem.envs.iter().map(|name| ("[atem].envs", Some(name.as_str()))));
            for env in &atem.environments {
                shown.push(("[[atem.environments]].name", Some(env.name.as_str())));
                shown.push(("[[atem.environments]].force_geofence", env.force_geofence.as_deref()));
            }
        }
        for (name, value) in shown {
            if value.and_then(crate::creds::agora::reference).is_some() {
                anyhow::bail!("{name} in convo.toml is shown on the page, so it can't be a credential");
            }
        }
        Ok(())
    }

    /// The Agora project `[agent.avatar.params]` names for the avatar's
    /// token (akool and similar vendors run their video in their OWN Agora
    /// project, not the user's): `agora_appid`, and `agora_app_cert` when
    /// the file has it.
    pub fn avatar_project(&self) -> Option<(&str, Option<&str>)> {
        let params = &self.agent.as_ref()?.avatar.as_ref()?.params;
        let param = |name| params.get(name).and_then(|v| v.as_str()).filter(|v| !v.is_empty());
        Some((param("agora_appid")?, param("agora_app_cert")))
    }

    /// True iff `[agent.avatar.params]` already has an agora_token.
    /// When true, the caller should skip minting and let the pre-set
    /// token flow through verbatim.
    pub fn avatar_has_preset_token(&self) -> bool {
        self.agent.as_ref()
            .and_then(|a| a.avatar.as_ref())
            .and_then(|av| av.params.get("agora_token"))
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    }

    /// Split `[agent].preset` on `,` and trim each entry. Empty
    /// strings are filtered out so a trailing or doubled comma
    /// doesn't produce blank checkboxes.
    pub fn preset_list(&self) -> Vec<String> {
        self.agent
            .as_ref()
            .and_then(|a| a.preset.as_deref())
            .map(|s| s
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect())
            .unwrap_or_default()
    }

    /// The available REST environments: built-in defaults merged with
    /// `[[atem.environments]]` (config wins by `name`; a new name is added).
    /// The legacy `ATEM_CONVOAI_API_URL` env var, if set, overrides the host
    /// of the `ga` and `hipaa` built-ins (the ones on api.agora.io).
    pub fn environments(&self) -> Vec<EnvDef> {
        let api_override = std::env::var("ATEM_CONVOAI_API_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.environments_with(api_override.as_deref())
    }

    /// Same as [`environments`], but the `ATEM_CONVOAI_API_URL` override is
    /// passed in explicitly (keeps this pure + testable without touching the
    /// process environment).
    fn environments_with(&self, api_override: Option<&str>) -> Vec<EnvDef> {
        let mut envs = default_environments();
        if let Some(base) = api_override {
            for e in envs.iter_mut() {
                if e.name == "ga" || e.name == "hipaa" {
                    e.host = base.to_string();
                }
            }
        }
        if let Some(atem) = &self.atem {
            for cfg in &atem.environments {
                if cfg.name.is_empty() {
                    continue;
                }
                match envs.iter_mut().find(|e| e.name == cfg.name) {
                    Some(existing) => *existing = cfg.clone(),
                    None => envs.push(cfg.clone()),
                }
            }
        }
        // Allowlist: when [atem].envs is non-empty, keep only those, in that
        // order. Names that don't resolve to any environment are skipped.
        if let Some(allow) = self.atem.as_ref().map(|a| &a.envs).filter(|a| !a.is_empty()) {
            let filtered: Vec<EnvDef> = allow.iter()
                .filter_map(|name| envs.iter().find(|e| &e.name == name).cloned())
                .collect();
            if !filtered.is_empty() {
                return filtered;
            }
        }
        envs
    }

    /// The selected environment name: `[atem].env`, else legacy
    /// `[atem].hipaa = true` → "hipaa", else "ga".
    pub fn env_name(&self) -> String {
        let atem = self.atem.as_ref();
        atem.and_then(|a| a.env.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if atem.and_then(|a| a.hipaa).unwrap_or(false) {
                    "hipaa".into()
                } else {
                    "ga".into()
                }
            })
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Agent's RTC uid (the AI agent that joins the channel).
    /// Required (CLI `--agent-user-id` overrides). Forwarded to
    /// ConvoAI's /join as `properties.agent_rtc_uid`. Accepts bare
    /// int or string in TOML — same parsing as `[atem].rtc_user_id`.
    #[serde(deserialize_with = "de_user_id", default)]
    pub user_id: Option<String>,

    /// Server-side safety timeout in seconds. Forwarded as
    /// `properties.idle_timeout`. Default left to Agora when omitted.
    pub idle_timeout_secs: Option<u32>,

    /// Comma-separated preset names. atem splits on `,` to render
    /// checkboxes (all checked by default) on the web page; selected
    /// names are joined back with `,` and forwarded as
    /// `properties.preset` in the /join body. Empty / omitted →
    /// no presets sent (agent runs from `[agent.llm/asr/tts]`).
    pub preset: Option<String>,

    pub llm: Option<LlmConfig>,
    pub asr: Option<ServiceConfig>,
    pub tts: Option<ServiceConfig>,
    /// `[agent.mllm]` — multimodal LLM (OpenAI Realtime, Gemini Live,
    /// etc.). When configured, replaces the ASR + LLM + TTS pipeline:
    /// the model takes audio in and emits audio out end-to-end.
    pub mllm: Option<ServiceConfig>,
    pub avatar: Option<ServiceConfig>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct LlmConfig {
    pub url: Option<String>,
    pub api_key: Option<String>,
    pub greeting_message: Option<String>,
    pub failure_message: Option<String>,
    pub max_history: Option<u32>,
    pub system_messages: Vec<SystemMessage>,
    /// MCP (Model Context Protocol) servers the agent may call tools
    /// from. Forwarded as `properties.llm.mcp_servers`. When any are
    /// configured, atem also sets `advanced_features.enable_tools =
    /// true` unless that field is explicitly set in `[advanced_features]`.
    /// For MLLM mode, the equivalent lives on `ServiceConfig.mcp_servers`
    /// (`[[agent.mllm.mcp_servers]]`).
    pub mcp_servers: Vec<McpServer>,
    pub params: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SystemMessage {
    pub role: String,
    pub content: String,
}

/// One MCP server entry under `[[agent.llm.mcp_servers]]` (cascaded) or
/// `[[agent.mllm.mcp_servers]]` (MLLM). Mirrors Agora's
/// `properties.<llm|mllm>.mcp_servers[]` shape.
#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct McpServer {
    /// Unique id, ≤48 chars, English letters + digits only (Agora's rule).
    pub name: String,
    /// MCP server endpoint URL the agent talks to.
    pub endpoint: String,
    /// Transport protocol. Agora currently accepts `streamable_http`.
    pub transport: Option<String>,
    /// HTTP headers sent on every request to the MCP server (auth, etc.).
    pub headers: BTreeMap<String, String>,
    /// Tool allow-list. Empty → all tools; supports exact names + `*` wildcards.
    pub allowed_tools: Vec<String>,
    /// Per-request timeout (ms) for MCP calls.
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct ServiceConfig {
    pub vendor: Option<String>,
    pub url: Option<String>,
    pub api_key: Option<String>,
    pub greeting_message: Option<String>,
    pub language: Option<String>,
    pub avatar_id: Option<String>,
    /// MCP servers under `[[agent.mllm.mcp_servers]]`. Forwarded as
    /// `properties.mllm.mcp_servers[]` (newer Agora MLLM schema; MCP
    /// moved onto the mllm block since it replaces the LLM). When any
    /// are set in MLLM mode, atem also auto-sets
    /// `advanced_features.enable_tools = true`. Ignored for asr/tts/
    /// avatar blocks (they never carry MCP).
    pub mcp_servers: Vec<McpServer>,
    pub params: BTreeMap<String, toml::Value>,
}

impl ConvoConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        Self::parse(&content).with_context(|| format!("Failed to parse {}", path.display()))
    }

    fn parse(content: &str) -> Result<Self> {
        let mut cfg: ConvoConfig = toml::from_str(content)?;
        collect_references(&toml::from_str(content)?, &mut cfg.references);
        Ok(cfg)
    }
}

/// Every string value under `value` that is a `credential:` reference.
fn collect_references(value: &toml::Value, into: &mut BTreeSet<String>) {
    match value {
        toml::Value::String(text) if crate::creds::agora::reference(text).is_some() => {
            into.insert(text.clone());
        }
        toml::Value::Array(all) => all.iter().for_each(|v| collect_references(v, into)),
        toml::Value::Table(all) => all.values().for_each(|v| collect_references(v, into)),
        _ => {}
    }
}

use serde_json::{Map, Value, json};

pub struct JoinArgs<'a> {
    pub name:           &'a str,
    pub channel:        &'a str,
    pub token:          &'a str,
    pub agent_rtc_uid:  &'a str,
    pub remote_uids:    &'a [String],
    pub include_avatar: bool,
    /// Dedicated RTC uid for the avatar's video stream. Required when
    /// `include_avatar` is true — the Agora ConvoAI backend publishes
    /// the avatar video as this uid (distinct from agent_rtc_uid which
    /// publishes voice). Caller generates a random number so it doesn't
    /// collide with the agent or the user.
    pub avatar_user_id: &'a str,
    /// Fresh RTC channel name for the avatar's own Agora project
    /// (akool etc. run in their own project, not the user's). Injected
    /// as `avatar.params.agora_channel` when the user's TOML didn't
    /// already provide one. Typical shape: "convoai-<uuid>".
    pub avatar_channel: Option<&'a str>,
    /// RTC token minted by atem for (agora_appid, avatar_channel,
    /// avatar_user_id) using `agora_app_cert` from [agent.avatar.params].
    /// Injected as `avatar.params.agora_token`.
    pub avatar_token:   Option<&'a str>,
    /// Runtime override for `properties.preset`. When `Some`, replaces
    /// the config-level `preset` / `presets[0]`. Usually comes from the
    /// browser dropdown selection via /api/convo/start's body.
    pub preset:         Option<&'a str>,
    /// Active pipeline. atem only forwards the matching provider
    /// blocks to ConvoAI's /join: segmented sends `[agent.asr/llm/tts]`,
    /// mllm sends `[agent.mllm]`. The other set stays parked in the
    /// file but is omitted from the request.
    pub pipeline:       Pipeline,
    /// RTC encryption mode (1..=8). See Agora ConvoAI docs for the integer
    /// table. When `encryption_key` is set and `encryption_mode` is `None`,
    /// the agent uses Agora's default (AES_128_GCM).
    pub encryption_mode: Option<u8>,
    /// RTC encryption key. Empty / `None` → no encryption.
    pub encryption_key:  Option<&'a str>,
    /// Base64-encoded 32-byte salt. Required by gcm2 modes (7, 8). Ignored
    /// for other modes by the Agora server.
    pub encryption_salt: Option<&'a str>,
    /// Agora geofence area. Valid values: GLOBAL, NORTH_AMERICA, EUROPE,
    /// ASIA, JAPAN, INDIA. `None` or "GLOBAL" → no `properties.geofence`
    /// emitted (default global behaviour).
    pub geofence_area: Option<&'a str>,
    /// Inject `properties.parameters.enable_dump = true`. Asks Agora
    /// to capture audio frames on the agent side for debugging — the
    /// dump itself is server-side and retrieved via Agora support.
    pub enable_dump: bool,
}

impl ConvoConfig {
    /// Build the Agora Conversational AI `/join` request body from this config.
    ///
    /// Mechanical mapping:
    ///   - top-level scalars go under `properties.*`
    ///   - [agent.llm] / .asr / .tts / .avatar go under `properties.llm` / etc.
    ///   - `params` sub-tables map to `properties.<svc>.params` verbatim.
    ///   - [[agent.llm.system_messages]] → `properties.llm.system_messages[]`
    pub fn build_join_payload(&self, args: JoinArgs<'_>) -> Value {
        let mut props = Map::new();
        props.insert("channel".into(),         json!(args.channel));
        props.insert("token".into(),           json!(args.token));
        props.insert("agent_rtc_uid".into(),   json!(args.agent_rtc_uid));
        props.insert("remote_rtc_uids".into(), json!(args.remote_uids));
        if let Some(t) = self.agent.as_ref().and_then(|a| a.idle_timeout_secs) {
            props.insert("idle_timeout".into(), json!(t));
        }
        // Preset moves to top-level `info.preset` per the current
        // Agora /join contract. Resolution order: runtime (browser
        // dropdown) > [agent].preset (comma-separated string).
        let effective_preset: Option<&str> = args.preset
            .or_else(|| self.agent.as_ref().and_then(|a| a.preset.as_deref()));
        // Emit only the blocks belonging to the active pipeline. The
        // parked pipeline stays in convo.toml but doesn't go to Agora.
        if let Some(agent) = &self.agent {
            match args.pipeline {
                Pipeline::Cascaded => {
                    if let Some(llm) = &agent.llm { props.insert("llm".into(), llm_to_json(llm)); }
                    if let Some(asr) = &agent.asr { props.insert("asr".into(), service_to_json(asr)); }
                    if let Some(tts) = &agent.tts { props.insert("tts".into(), service_to_json(tts)); }
                }
                Pipeline::Mllm => {
                    if let Some(mllm) = &agent.mllm {
                        let mut v = service_to_json(mllm);
                        if let Value::Object(map) = &mut v {
                            map.entry("enable").or_insert(json!(true));
                            map.entry("input_modalities")
                                .or_insert(json!(["audio"]));
                            map.entry("output_modalities")
                                .or_insert(json!(["text", "audio"]));
                        }
                        props.insert("mllm".into(), v);
                    }
                }
            }
        }

        // Avatar emission. The Agora ConvoAI /join endpoint requires a
        // concrete `vendor` when an `avatar` block is present, and will
        // return 400 "unsupported avatar vendor" if vendor is empty.
        // The preset does NOT back-fill the vendor, so the browser
        // "Enable Avatar" checkbox alone is not enough — the user must
        // also have at least `vendor = "..."` in [agent.avatar].
        //
        // Emitted shape (matches Agora's Conversational-AI-Demo):
        //   avatar: {
        //     enable: true,
        //     vendor: <[agent.avatar].vendor — required>,
        //     params: {
        //       agora_uid: <args.avatar_user_id — dedicated RTC uid
        //                   the avatar video publishes to>,
        //       avatar_id: <[agent.avatar].avatar_id if set>,
        //       …any pass-through keys from [agent.avatar.params]
        //     }
        //   }
        //
        // When Enable Avatar is ticked but no vendor configured we skip
        // the avatar block entirely so the /join doesn't error. The
        // browser surfaces a warning in that case (see startAgent()).
        if args.include_avatar {
            // Emit avatar whenever Enable Avatar is ticked. We send
            // whatever atem can compute locally (enable, channel, uid,
            // token); everything else — vendor, avatar_id, api_key,
            // host, etc. — is pulled from [agent.avatar] in TOML when
            // provided, otherwise left for the downstream preset or
            // proxy backend to back-fill.
            //
            // agora_app_cert (when present in TOML) is a secret that
            // atem used internally to mint agora_token — it must NEVER
            // leak to the wire.
            let mut av_obj = Map::new();
            av_obj.insert("enable".into(), json!(true));
            let mut av_params = Map::new();
            if let Some(av) = self.agent.as_ref().and_then(|a| a.avatar.as_ref()) {
                if let Some(vendor) = &av.vendor {
                    av_obj.insert("vendor".into(), json!(vendor));
                }
                if let Some(id) = &av.avatar_id {
                    av_params.insert("avatar_id".into(), json!(id));
                }
                for (k, v) in &av.params {
                    if k == "agora_app_cert" { continue; }
                    av_params.insert(k.clone(), toml_value_to_json(v));
                }
            }
            // Inject computed fields only if not already in TOML — user
            // explicit values win (e.g. pre-minted agora_token).
            av_params
                .entry("agora_uid".to_string())
                .or_insert_with(|| json!(args.avatar_user_id));
            if let Some(ch) = args.avatar_channel {
                av_params
                    .entry("agora_channel".to_string())
                    .or_insert_with(|| json!(ch));
            }
            if let Some(tk) = args.avatar_token {
                av_params
                    .entry("agora_token".to_string())
                    .or_insert_with(|| json!(tk));
            }
            av_obj.insert("params".into(), Value::Object(av_params));
            props.insert("avatar".into(), Value::Object(av_obj));
        }

        // Pass-through top-level properties from convo.toml. Any sub-table
        // (e.g. [parameters.transcript]) is preserved as nested JSON.
        //
        // MCP convenience: when the ACTIVE pipeline's model declares
        // `mcp_servers`, the agent needs `advanced_features.enable_tools
        // = true` or it won't actually call any tools. Auto-set it unless
        // the user pinned the field themselves in [advanced_features].
        // Cascaded → [agent.llm].mcp_servers; MLLM → [agent.mllm].mcp_servers.
        let has_mcp = match args.pipeline {
            Pipeline::Cascaded => self.agent.as_ref()
                .and_then(|a| a.llm.as_ref())
                .map(|l| !l.mcp_servers.is_empty())
                .unwrap_or(false),
            Pipeline::Mllm => self.agent.as_ref()
                .and_then(|a| a.mllm.as_ref())
                .map(|m| !m.mcp_servers.is_empty())
                .unwrap_or(false),
        };
        match (&self.advanced_features, has_mcp) {
            (Some(m), true) => {
                let mut j = match map_to_json(m) {
                    Value::Object(o) => o,
                    _ => Map::new(),
                };
                j.entry("enable_tools").or_insert(json!(true));
                props.insert("advanced_features".into(), Value::Object(j));
            }
            (Some(m), false) => {
                props.insert("advanced_features".into(), map_to_json(m));
            }
            (None, true) => {
                props.insert("advanced_features".into(), json!({ "enable_tools": true }));
            }
            (None, false) => {}
        }
        if let Some(m) = &self.vad {
            props.insert("vad".into(), map_to_json(m));
        }
        if let Some(m) = &self.sal {
            props.insert("sal".into(), map_to_json(m));
        }
        if let Some(m) = &self.parameters {
            props.insert("parameters".into(), map_to_json(m));
        }
        // Inject runtime UI knobs into `properties.parameters`. We may
        // need to create the table if convo.toml didn't declare one.
        if args.enable_dump {
            let entry = props.entry("parameters".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(map) = entry {
                map.insert("enable_dump".into(), json!(true));
            }
        }

        // Geofence — restrict the agent's media routing to a specific
        // Agora region. Skip emission when None or GLOBAL (Agora's default).
        if let Some(area) = args.geofence_area
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("GLOBAL"))
        {
            let mut g = Map::new();
            g.insert("area".into(), json!(area));
            props.insert("geofence".into(), Value::Object(g));
        }

        // RTC encryption (https://docs.agora.io/en/conversational-ai/rest-api/agent/join).
        // Emit `properties.rtc` only when an encryption_key is supplied;
        // omitting the block keeps the call unencrypted, which is the
        // ConvoAI default.
        if let Some(key) = args.encryption_key.filter(|s| !s.is_empty()) {
            let mut rtc = Map::new();
            rtc.insert("encryption_key".into(), json!(key));
            if let Some(mode) = args.encryption_mode {
                rtc.insert("encryption_mode".into(), json!(mode));
            }
            if let Some(salt) = args.encryption_salt.filter(|s| !s.is_empty()) {
                rtc.insert("encryption_salt".into(), json!(salt));
            }
            props.insert("rtc".into(), Value::Object(rtc));
        }

        // Top-level request envelope:
        //   { "name": "...", "preset": "...", "properties": { ... } }
        // `preset` sits at the same level as `properties`, before it.
        let mut envelope = Map::new();
        envelope.insert("name".into(), json!(args.name));
        if let Some(p) = effective_preset {
            if !p.is_empty() {
                envelope.insert("preset".into(), json!(p));
            }
        }
        envelope.insert("properties".into(), Value::Object(props));
        Value::Object(envelope)
    }
}

fn llm_to_json(c: &LlmConfig) -> Value {
    let mut m = Map::new();
    if let Some(v) = &c.url              { m.insert("url".into(), json!(v)); }
    if let Some(v) = &c.api_key          { m.insert("api_key".into(), json!(v)); }
    if let Some(v) = &c.greeting_message { m.insert("greeting_message".into(), json!(v)); }
    if let Some(v) = &c.failure_message  { m.insert("failure_message".into(), json!(v)); }
    if let Some(v) = c.max_history       { m.insert("max_history".into(), json!(v)); }
    if !c.system_messages.is_empty() {
        let arr: Vec<Value> = c.system_messages
            .iter()
            .map(|sm| json!({ "role": sm.role, "content": sm.content }))
            .collect();
        m.insert("system_messages".into(), Value::Array(arr));
    }
    if !c.mcp_servers.is_empty() {
        let arr: Vec<Value> = c.mcp_servers.iter().map(mcp_server_to_json).collect();
        m.insert("mcp_servers".into(), Value::Array(arr));
    }
    if !c.params.is_empty() {
        m.insert("params".into(), toml_map_to_json(&c.params));
    }
    Value::Object(m)
}

fn mcp_server_to_json(s: &McpServer) -> Value {
    let mut m = Map::new();
    m.insert("name".into(),     json!(s.name));
    m.insert("endpoint".into(), json!(s.endpoint));
    if let Some(t) = &s.transport { m.insert("transport".into(), json!(t)); }
    if !s.headers.is_empty() {
        let h: Map<String, Value> = s.headers.iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        m.insert("headers".into(), Value::Object(h));
    }
    if !s.allowed_tools.is_empty() {
        m.insert("allowed_tools".into(), json!(s.allowed_tools));
    }
    if let Some(t) = s.timeout_ms { m.insert("timeout_ms".into(), json!(t)); }
    Value::Object(m)
}

fn service_to_json(c: &ServiceConfig) -> Value {
    let mut m = Map::new();
    if let Some(v) = &c.vendor           { m.insert("vendor".into(), json!(v)); }
    if let Some(v) = &c.url              { m.insert("url".into(), json!(v)); }
    if let Some(v) = &c.api_key          { m.insert("api_key".into(), json!(v)); }
    if let Some(v) = &c.greeting_message { m.insert("greeting_message".into(), json!(v)); }
    if let Some(v) = &c.language         { m.insert("language".into(), json!(v)); }
    if let Some(v) = &c.avatar_id        { m.insert("avatar_id".into(), json!(v)); }
    if !c.mcp_servers.is_empty() {
        let arr: Vec<Value> = c.mcp_servers.iter().map(mcp_server_to_json).collect();
        m.insert("mcp_servers".into(), Value::Array(arr));
    }
    if !c.params.is_empty() {
        m.insert("params".into(), toml_map_to_json(&c.params));
    }
    Value::Object(m)
}

fn toml_map_to_json(m: &BTreeMap<String, toml::Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in m {
        out.insert(k.clone(), toml_value_to_json(v));
    }
    Value::Object(out)
}

/// Convert a BTreeMap<String, toml::Value> (our sub-table shape for
/// pass-through config blocks) into a JSON Object.
fn map_to_json(m: &BTreeMap<String, toml::Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in m {
        out.insert(k.clone(), toml_value_to_json(v));
    }
    Value::Object(out)
}

fn toml_value_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s)   => Value::String(s.clone()),
        toml::Value::Integer(n)  => json!(n),
        toml::Value::Float(f)    => json!(f),
        toml::Value::Boolean(b)  => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a)    => Value::Array(a.iter().map(toml_value_to_json).collect()),
        toml::Value::Table(t)    => {
            let mut m = Map::new();
            for (k, vv) in t {
                m.insert(k.clone(), toml_value_to_json(vv));
            }
            Value::Object(m)
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CliOverrides {
    pub channel:       Option<String>,
    pub rtc_user_id:   Option<String>,
    pub agent_user_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub channel:           String,
    pub rtc_user_id:       String,
    pub agent_user_id:     String,
    pub idle_timeout_secs: Option<u32>,
    /// True iff `[agent.avatar]` is present in convo.toml.
    pub avatar_configured: bool,
    /// Non-secret summary of the `[agent.avatar]` block for display on
    /// the page (vendor + avatar_id). `None` when no avatar block is
    /// configured. Never includes `params` — those may carry secrets.
    pub avatar_summary:    Option<AvatarSummary>,
    /// Non-secret model summary for the active pipeline: LLM/ASR/TTS for
    /// cascaded, or the single MLLM. Shown (vendor/model/voice) in the UI.
    pub models:            Vec<ServiceSummary>,
    /// Selectable preset names for the page checkboxes — derived by
    /// splitting `[agent].preset` on `,`. Empty means no checkboxes.
    /// The page sends back a comma-joined subset as
    /// `properties.preset` in the /join body.
    pub presets:           Vec<String>,
    /// ConvoAI environment (TOML default): "ga" | "eap" | "hipaa". The UI
    /// radio + background mode both honour this; the browser form can still
    /// switch it. Resolved from `[atem].env`, falling back to the legacy
    /// `[atem].hipaa = true` → "hipaa".
    pub env:               String,
    /// All available environments (built-ins merged with
    /// `[[atem.environments]]`). The web UI renders one radio per entry.
    pub environments:      Vec<EnvDef>,
    /// Geofence area (TOML default). Empty / "GLOBAL" → no geofence.
    pub geofence:          String,
    /// Encryption mode 0..=8 (TOML default). 0 = off.
    pub encryption_mode:   u8,
    /// Encryption key (TOML default). Empty when mode = 0.
    pub encryption_key:    String,
    /// Encryption salt base64 (TOML default). Required for gcm2 modes.
    pub encryption_salt:   String,
    /// Whether to enable avatar by default. False unless convo.toml
    /// sets `enable_avatar = true`. Web UI form pre-fills from this;
    /// `--background` uses it directly to gate the avatar block in
    /// the /join body.
    pub enable_avatar:     bool,
    /// Resolved active pipeline: `"cascaded"` (uses `[agent.asr/llm/tts]`)
    /// or `"mllm"` (uses `[agent.mllm]`). Driven by `[atem].pipeline`
    /// when set, otherwise auto-detected from which provider blocks
    /// are present.
    pub pipeline:          Pipeline,
    /// Background-mode status poll cadence in seconds. Default 60,
    /// floored to 5 to avoid hammering the API. Foreground mode
    /// ignores this — there's no poller in that path.
    pub poll_interval_secs: u64,
}

impl ResolvedConfig {
    /// The selected environment (by `env` name). Falls back to the first
    /// available, then to a GA default, if the name matches nothing.
    pub fn active_env(&self) -> EnvDef {
        self.environments
            .iter()
            .find(|e| e.name == self.env)
            .cloned()
            .or_else(|| self.environments.first().cloned())
            .unwrap_or_else(|| EnvDef::new("ga", "https://api.agora.io", "api"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pipeline {
    /// `[agent.asr]` + `[agent.llm]` + `[agent.tts]` (or a preset).
    /// Matches Agora's API-docs term ("cascaded pipeline").
    Cascaded,
    /// `[agent.mllm]` — multimodal end-to-end model.
    Mllm,
}

/// Public display fields from `[agent.avatar]`. Excludes `params`,
/// which can contain API keys or session tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarSummary {
    pub vendor:    Option<String>,
    pub avatar_id: Option<String>,
}

/// Non-secret summary of one active model service, for the web UI. For a
/// cascaded pipeline there's one per LLM/ASR/TTS; for MLLM there's one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSummary {
    /// "LLM" | "ASR" | "TTS" | "MLLM".
    pub role:   String,
    pub vendor: Option<String>,
    pub model:  Option<String>,
    pub voice:  Option<String>,
}

/// Read a top-level string from a params table (e.g. `params.model`).
fn param_string(params: &BTreeMap<String, toml::Value>, key: &str) -> Option<String> {
    params.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

/// Read a string from a nested params sub-table (e.g.
/// `params.voice_setting.voice_id`).
fn nested_param_string(params: &BTreeMap<String, toml::Value>, table: &str, key: &str) -> Option<String> {
    params.get(table)
        .and_then(|v| v.as_table())
        .and_then(|t| t.get(key))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Best-effort voice id across common vendor shapes.
fn extract_voice(params: &BTreeMap<String, toml::Value>) -> Option<String> {
    param_string(params, "voice")
        .or_else(|| param_string(params, "voice_id"))
        .or_else(|| nested_param_string(params, "voice_setting", "voice_id"))
}

fn summarize_service(role: &str, vendor: Option<String>, params: &BTreeMap<String, toml::Value>) -> ServiceSummary {
    ServiceSummary {
        role:   role.to_string(),
        vendor,
        model:  param_string(params, "model"),
        voice:  extract_voice(params),
    }
}

impl ConvoConfig {
    /// Resolve runtime values from CLI overrides + TOML + defaults.
    /// Precedence: CLI > TOML > default/error.
    ///
    /// - `channel`: required (CLI or TOML); errors if missing.
    /// - `rtc_user_id`: optional (CLI > TOML > "0" default).
    /// - `agent_user_id`: required (CLI or TOML); errors if missing.
    /// - `avatar_configured`: true iff `[agent.avatar]` is present in TOML.
    pub fn resolve(&self, cli: &CliOverrides) -> Result<ResolvedConfig> {
        let atem = self.atem.clone().unwrap_or_default();
        let agent = self.agent.as_ref();

        let channel = cli.channel.clone()
            .or(atem.channel.clone())
            .ok_or_else(|| anyhow::anyhow!(
                "channel required (pass --channel or set [atem].channel in convo.toml)"
            ))?;
        let rtc_user_id = cli.rtc_user_id.clone()
            .or(atem.rtc_user_id.clone())
            .unwrap_or_else(|| "0".to_string());
        let agent_user_id = cli.agent_user_id.clone()
            .or_else(|| agent.and_then(|a| a.user_id.clone()))
            .ok_or_else(|| anyhow::anyhow!(
                "agent.user_id required (pass --agent-user-id or set [agent].user_id in convo.toml)"
            ))?;
        let avatar_block = agent.and_then(|a| a.avatar.as_ref());
        let avatar_configured = avatar_block.is_some();
        let avatar_summary = avatar_block.map(|av| AvatarSummary {
            vendor:    av.vendor.clone(),
            avatar_id: av.avatar_id.clone(),
        });
        let enc = atem.encryption.clone().unwrap_or_default();
        // Pipeline resolution:
        //   * explicit [atem].pipeline wins
        //   * otherwise auto-detect by which blocks are configured
        //   * if both segmented and mllm are present without an
        //     explicit pipeline, refuse to guess — error
        let has_seg  = agent.map(|a| a.asr.is_some() || a.llm.is_some() || a.tts.is_some()).unwrap_or(false);
        let has_mllm = agent.and_then(|a| a.mllm.as_ref()).is_some();
        let pipeline = match atem.pipeline.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
            // Accept both "cascaded" (preferred, matches Agora's API
            // docs) and "cascade" / "chained" / "segmented" (synonyms
            // people coming from different docs may type).
            Some(s) if s == "cascaded" || s == "cascade"
                    || s == "chained"  || s == "segmented" => Pipeline::Cascaded,
            Some(s) if s == "mllm" => Pipeline::Mllm,
            Some(other) => anyhow::bail!(
                "[atem].pipeline = {:?} is not one of \"cascaded\", \"mllm\"",
                other,
            ),
            None => match (has_seg, has_mllm) {
                (false, true) => Pipeline::Mllm,
                (true,  false) | (false, false) => Pipeline::Cascaded,
                (true,  true) => anyhow::bail!(
                    "Both [agent.mllm] and [agent.asr/llm/tts] are configured; \
                     set `[atem].pipeline = \"cascaded\"` or `\"mllm\"` to pick \
                     which one is active",
                ),
            },
        };
        // Model summary for the UI — the active pipeline's services.
        let models: Vec<ServiceSummary> = match pipeline {
            Pipeline::Cascaded => {
                let mut v = Vec::new();
                if let Some(a) = agent {
                    if let Some(llm) = &a.llm { v.push(summarize_service("LLM", None, &llm.params)); }
                    if let Some(asr) = &a.asr { v.push(summarize_service("ASR", asr.vendor.clone(), &asr.params)); }
                    if let Some(tts) = &a.tts { v.push(summarize_service("TTS", tts.vendor.clone(), &tts.params)); }
                }
                v
            }
            Pipeline::Mllm => agent
                .and_then(|a| a.mllm.as_ref())
                .map(|m| vec![summarize_service("MLLM", m.vendor.clone(), &m.params)])
                .unwrap_or_default(),
        };
        Ok(ResolvedConfig {
            channel,
            rtc_user_id,
            agent_user_id,
            idle_timeout_secs: agent.and_then(|a| a.idle_timeout_secs),
            avatar_configured,
            avatar_summary,
            models,
            presets: self.preset_list(),
            env: {
                // Clamp the selected env to one that's actually shown (an
                // allowlist may exclude the configured/alias default).
                let environments = self.environments();
                let name = self.env_name();
                if environments.iter().any(|e| e.name == name) {
                    name
                } else {
                    environments.first().map(|e| e.name.clone()).unwrap_or_else(|| "ga".into())
                }
            },
            environments: self.environments(),
            geofence: atem.geofence.unwrap_or_default(),
            encryption_mode: enc.mode,
            encryption_key:  enc.key,
            encryption_salt: enc.salt,
            enable_avatar:   atem.enable_avatar.unwrap_or(false),
            pipeline,
            poll_interval_secs: atem.poll_interval_secs
                .unwrap_or(60)
                .max(5),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixtures() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    #[test]
    fn user_id_fields_accept_bare_int_in_toml() {
        // `rtc_user_id = 42` (no quotes) and `user_id = 1001` should
        // both parse — atem coerces ints to their string form so the
        // same field can also hold non-numeric account names later.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel     = "c"
            rtc_user_id = 42
            [agent]
            user_id = 1001
        "#).unwrap();
        assert_eq!(cfg.atem.as_ref().unwrap().rtc_user_id.as_deref(), Some("42"));
        assert_eq!(cfg.agent.as_ref().unwrap().user_id.as_deref(), Some("1001"));
    }

    #[test]
    fn user_id_fields_accept_quoted_string_in_toml() {
        // The string form still works, including non-numeric accounts.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel     = "c"
            rtc_user_id = "alice2"
            [agent]
            user_id = "s/1232"
        "#).unwrap();
        assert_eq!(cfg.atem.as_ref().unwrap().rtc_user_id.as_deref(), Some("alice2"));
        assert_eq!(cfg.agent.as_ref().unwrap().user_id.as_deref(), Some("s/1232"));
    }

    #[test]
    fn parses_atem_section_hipaa_and_geofence() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel  = "c"
            hipaa    = true
            geofence = "NORTH_AMERICA"
            [agent]
            user_id = "1001"
        "#).unwrap();
        let a = cfg.atem.unwrap();
        assert_eq!(a.hipaa, Some(true));
        assert_eq!(a.geofence.as_deref(), Some("NORTH_AMERICA"));
    }

    #[test]
    fn parses_atem_encryption_subtable() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            [atem.encryption]
            mode = 8
            key  = "hunter2"
            salt = "c2FsdC1iYXNlNjQ="
            [agent]
            user_id = "1001"
        "#).unwrap();
        let enc = cfg.atem.unwrap().encryption.unwrap();
        assert_eq!(enc.mode, 8);
        assert_eq!(enc.key, "hunter2");
        assert_eq!(enc.salt, "c2FsdC1iYXNlNjQ=");
    }

    #[test]
    fn resolve_propagates_atem_section_into_resolved() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel       = "c"
            hipaa         = true
            geofence      = "ASIA"
            enable_avatar = true
            [atem.encryption]
            mode = 7
            key  = "k"
            salt = "s"
            [agent]
            user_id = "1001"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides {
            channel: None, rtc_user_id: None, agent_user_id: None,
        }).unwrap();
        assert_eq!(r.env, "hipaa"); // legacy hipaa = true → env "hipaa"
        assert_eq!(r.geofence, "ASIA");
        assert!(r.enable_avatar);
        assert_eq!(r.encryption_mode, 7);
        assert_eq!(r.encryption_key,  "k");
        assert_eq!(r.encryption_salt, "s");
    }

    #[test]
    fn resolve_defaults_when_atem_section_missing() {
        // Config without an [atem] block — resolution should produce
        // the off/empty/zero defaults (no surprises).
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            [agent]
            user_id = "1001"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides {
            channel: None, rtc_user_id: None, agent_user_id: None,
        }).unwrap();
        assert_eq!(r.env, "ga"); // no env / no hipaa → default "ga"
        assert!(!r.enable_avatar);
        assert_eq!(r.geofence, "");
        assert_eq!(r.encryption_mode, 0);
        assert_eq!(r.encryption_key, "");
        assert_eq!(r.encryption_salt, "");
        assert_eq!(r.poll_interval_secs, 60, "default poll cadence is 60s");
    }

    #[test]
    fn env_selects_named_environment() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            env = "eap"
            [agent]
            user_id = "1"
        "#).unwrap();
        assert_eq!(cfg.env_name(), "eap");
        let eap = cfg.environments().into_iter().find(|e| e.name == "eap").unwrap();
        assert_eq!(eap.host, "https://partner.ai.agora.io");
        assert_eq!(eap.prefix, "preview/api");
        assert_eq!(eap.headers.get("agora-feature").map(String::as_str), Some("live-models"));
    }

    #[test]
    fn env_falls_back_to_ga_then_hipaa_alias() {
        // Neither env nor hipaa → "ga".
        let none: ConvoConfig = toml::from_str("[agent]\nuser_id=\"1\"").unwrap();
        assert_eq!(none.env_name(), "ga");
        // Legacy hipaa = true (no env) → "hipaa".
        let legacy: ConvoConfig = toml::from_str("[atem]\nhipaa = true\n[agent]\nuser_id=\"1\"").unwrap();
        assert_eq!(legacy.env_name(), "hipaa");
    }

    #[test]
    fn environments_merge_overrides_and_adds() {
        // Override "ga" host + add a brand-new "staging" env — no code change.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            [[atem.environments]]
            name   = "ga"
            host   = "https://api-test.agora.io"
            prefix = "api"
            [[atem.environments]]
            name   = "staging"
            host   = "https://stg.example"
            prefix = "api"
            [agent]
            user_id = "1"
        "#).unwrap();
        let envs = cfg.environments();
        let ga = envs.iter().find(|e| e.name == "ga").unwrap();
        assert_eq!(ga.host, "https://api-test.agora.io"); // overridden
        assert!(envs.iter().any(|e| e.name == "staging"));  // added
        assert!(envs.iter().any(|e| e.name == "eap"));      // built-in preserved
        // A custom env is selectable.
        let cfg2: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            env = "staging"
            [[atem.environments]]
            name = "staging"
            host = "https://stg.example"
            prefix = "api"
            [agent]
            user_id = "1"
        "#).unwrap();
        let r = cfg2.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        assert_eq!(r.active_env().host, "https://stg.example");
    }

    #[test]
    fn api_url_override_applies_to_ga_and_hipaa_only() {
        // Pure — no process-env mutation (avoids parallel-test pollution).
        let cfg: ConvoConfig = toml::from_str("[agent]\nuser_id=\"1\"").unwrap();
        let envs = cfg.environments_with(Some("http://127.0.0.1:9999"));
        assert_eq!(envs.iter().find(|e| e.name == "ga").unwrap().host, "http://127.0.0.1:9999");
        assert_eq!(envs.iter().find(|e| e.name == "hipaa").unwrap().host, "http://127.0.0.1:9999");
        // EAP keeps its own host.
        assert_eq!(envs.iter().find(|e| e.name == "eap").unwrap().host, "https://partner.ai.agora.io");
        // No override → built-in defaults.
        let plain = cfg.environments_with(None);
        assert_eq!(plain.iter().find(|e| e.name == "ga").unwrap().host, "https://api.agora.io");
    }

    #[test]
    fn envs_allowlist_filters_and_orders() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            envs = ["eap", "ga"]
            [agent]
            user_id = "1"
        "#).unwrap();
        let envs = cfg.environments();
        let names: Vec<&str> = envs.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["eap", "ga"]);              // only these, in order
        assert!(!envs.iter().any(|e| e.name == "hipaa")); // hidden
    }

    #[test]
    fn env_clamped_to_shown_when_allowlist_excludes_it() {
        // Legacy hipaa=true would select "hipaa", but the allowlist hides it →
        // clamp the default to the first shown env.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            hipaa = true
            envs = ["ga", "eap"]
            [agent]
            user_id = "1"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        assert_eq!(r.env, "ga");
        assert_eq!(r.environments.len(), 2);
    }

    #[test]
    fn resolve_summarizes_cascaded_models() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            pipeline = "cascaded"
            [agent]
            user_id = "1"
            [agent.llm]
            url = "https://x/v1/chat/completions"
            [agent.llm.params]
            model = "gpt-4o"
            [agent.asr]
            vendor = "soniox"
            [agent.asr.params]
            model = "stt-rt-v3"
            [agent.tts]
            vendor = "minimax"
            [agent.tts.params]
            model = "speech-02-turbo"
            [agent.tts.params.voice_setting]
            voice_id = "pamela"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        let roles: Vec<&str> = r.models.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, ["LLM", "ASR", "TTS"]);
        assert_eq!(r.models[0].model.as_deref(), Some("gpt-4o"));
        assert_eq!(r.models[0].vendor, None);              // LLM has no vendor field
        assert_eq!(r.models[1].vendor.as_deref(), Some("soniox"));
        assert_eq!(r.models[2].vendor.as_deref(), Some("minimax"));
        assert_eq!(r.models[2].model.as_deref(), Some("speech-02-turbo"));
        assert_eq!(r.models[2].voice.as_deref(), Some("pamela")); // nested voice_setting.voice_id
    }

    #[test]
    fn resolve_summarizes_mllm_model() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            pipeline = "mllm"
            [agent]
            user_id = "1"
            [agent.mllm]
            vendor = "openai_gpt_live"
            [agent.mllm.params]
            model = "gpt-live-1"
            voice = "marin"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        assert_eq!(r.models.len(), 1);
        assert_eq!(r.models[0].role, "MLLM");
        assert_eq!(r.models[0].vendor.as_deref(), Some("openai_gpt_live"));
        assert_eq!(r.models[0].model.as_deref(), Some("gpt-live-1"));
        assert_eq!(r.models[0].voice.as_deref(), Some("marin"));
    }

    #[test]
    fn resolve_honors_poll_interval_secs_with_floor() {
        // User-set value passes through verbatim above the floor.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            poll_interval_secs = 20
            [agent]
            user_id = "1001"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        assert_eq!(r.poll_interval_secs, 20);

        // Below the floor (5) gets clamped up — no daemon should
        // hammer the API every 1s even if the operator typos that.
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            poll_interval_secs = 1
            [agent]
            user_id = "1001"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides { channel: None, rtc_user_id: None, agent_user_id: None }).unwrap();
        assert_eq!(r.poll_interval_secs, 5, "values below 5 are floored");
    }

    #[test]
    fn parses_full_fixture() {
        let cfg = ConvoConfig::from_file(&fixtures().join("convo_full.toml")).unwrap();
        let atem  = cfg.atem.as_ref().unwrap();
        let agent = cfg.agent.as_ref().unwrap();
        assert_eq!(atem.channel.as_deref(), Some("demo"));
        assert_eq!(atem.rtc_user_id.as_deref(), Some("42"));
        assert_eq!(agent.user_id.as_deref(), Some("1001"));
        assert_eq!(agent.idle_timeout_secs, Some(120));
        assert_eq!(
            agent.preset.as_deref(),
            Some("deepgram_nova_3,openai_gpt_5_mini,minimax_speech_2_6_turbo")
        );

        let llm = agent.llm.as_ref().unwrap();
        assert_eq!(llm.greeting_message.as_deref(), Some("Hi"));
        assert_eq!(llm.system_messages.len(), 1);
        assert_eq!(llm.system_messages[0].role, "system");
        assert_eq!(
            llm.params.get("model").and_then(|v| v.as_str()),
            Some("openai/gpt-oss-120b")
        );

        assert!(agent.asr.is_some());
        assert!(agent.tts.is_some());
        assert!(agent.avatar.is_some());
    }

    #[test]
    fn empty_config_parses_to_all_none() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        assert!(cfg.atem.is_none());
        assert!(cfg.agent.is_none());
    }

    #[test]
    fn nested_params_preserve_tables() {
        let cfg = ConvoConfig::from_file(&fixtures().join("convo_full.toml")).unwrap();
        let tts = cfg.agent.unwrap().tts.unwrap();
        let voice_setting = tts.params.get("voice_setting").unwrap();
        assert!(voice_setting.is_table());
        assert_eq!(
            voice_setting.get("voice_id").and_then(|v| v.as_str()),
            Some("voice_1")
        );
    }

    #[test]
    fn build_join_payload_maps_toml_to_agora_shape() {
        let cfg = ConvoConfig::from_file(&fixtures().join("convo_full.toml")).unwrap();

        let body = cfg.build_join_payload(JoinArgs {
            name:          "atem-convo-1234",
            channel:       "demo",
            token:         "007TOK",
            agent_rtc_uid: "1001",
            remote_uids:   &["42".to_string()],
            include_avatar: true,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset:        None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });

        // Top-level
        assert_eq!(body["name"], "atem-convo-1234");
        let props = &body["properties"];
        assert_eq!(props["channel"], "demo");
        assert_eq!(props["token"], "007TOK");
        assert_eq!(props["agent_rtc_uid"], "1001");
        assert_eq!(props["remote_rtc_uids"][0], "42");
        assert_eq!(props["idle_timeout"], 120);
        assert_eq!(
            body["preset"],
            "deepgram_nova_3,openai_gpt_5_mini,minimax_speech_2_6_turbo"
        );

        // LLM
        assert_eq!(props["llm"]["url"], "https://api.groq.com/openai/v1/chat/completions");
        assert_eq!(props["llm"]["greeting_message"], "Hi");
        assert_eq!(props["llm"]["system_messages"][0]["role"], "system");
        assert_eq!(props["llm"]["params"]["model"], "openai/gpt-oss-120b");

        // ASR
        assert_eq!(props["asr"]["vendor"], "soniox");
        assert_eq!(props["asr"]["language"], "en-US");
        assert_eq!(props["asr"]["params"]["model"], "stt-rt-v3");

        // TTS (nested params sub-table)
        assert_eq!(props["tts"]["vendor"], "minimax");
        assert_eq!(props["tts"]["params"]["model"], "speech-02-turbo");
        assert_eq!(props["tts"]["params"]["voice_setting"]["voice_id"], "voice_1");

        // Avatar included when the flag is true — new shape:
        //   enable: true, vendor at top, avatar_id inside params,
        //   agora_uid auto-injected from caller.
        assert_eq!(props["avatar"]["enable"],            true);
        assert_eq!(props["avatar"]["vendor"],            "heygen");
        assert_eq!(props["avatar"]["params"]["avatar_id"], "a1");
        assert_eq!(props["avatar"]["params"]["agora_uid"], "999");
    }

    #[test]
    fn build_join_payload_omits_avatar_when_flag_false() {
        let cfg = ConvoConfig::from_file(&fixtures().join("convo_full.toml")).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x",
            channel: "c",
            token: "t",
            agent_rtc_uid: "1",
            remote_uids: &["2".to_string()],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert!(body["properties"].get("avatar").is_none());
    }

    #[test]
    fn preset_list_splits_comma_separated_string() {
        let toml_str = r#"
            [agent]
            user_id = "a"
            preset  = "first, second , third"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        // Trims whitespace around each entry.
        assert_eq!(
            cfg.preset_list(),
            vec!["first".to_string(), "second".to_string(), "third".to_string()],
        );
    }

    #[test]
    fn preset_list_returns_single_when_no_comma() {
        let toml_str = r#"
            [agent]
            user_id = "a"
            preset  = "only_one"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.preset_list(), vec!["only_one".to_string()]);
    }

    #[test]
    fn preset_list_empty_when_neither_set() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        assert!(cfg.preset_list().is_empty());
    }

    #[test]
    fn join_payload_emits_rtc_encryption_when_key_set() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: Some(8),
            encryption_key:  Some("hunter2"),
            encryption_salt: Some("c2FsdC1iYXNlNjQ="),
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let rtc = &body["properties"]["rtc"];
        assert_eq!(rtc["encryption_mode"], 8);
        assert_eq!(rtc["encryption_key"], "hunter2");
        assert_eq!(rtc["encryption_salt"], "c2FsdC1iYXNlNjQ=");
    }

    #[test]
    fn join_payload_omits_rtc_encryption_when_key_empty() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        // Empty key behaves like None — no `properties.rtc` block.
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: Some(8),
            encryption_key:  Some(""),
            encryption_salt: Some("c2FsdC1iYXNlNjQ="),
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert!(body["properties"].get("rtc").is_none());
    }

    #[test]
    fn join_payload_injects_enable_dump_into_parameters() {
        // No `[parameters]` in TOML → parameters object is created
        // just to hold enable_dump.
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None,
            enable_dump: true,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["properties"]["parameters"]["enable_dump"], true);
    }

    #[test]
    fn join_payload_merges_enable_dump_with_existing_parameters() {
        // Existing [parameters] from TOML must be preserved when
        // enable_dump is injected.
        let toml_str = r#"
            [atem]
            channel = "c"
            [agent]
            user_id = "a"
            [parameters]
            audio_scenario = "default"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None,
            enable_dump: true,
            pipeline: Pipeline::Cascaded,
        });
        let p = &body["properties"]["parameters"];
        assert_eq!(p["audio_scenario"], "default");
        assert_eq!(p["enable_dump"], true);
    }

    #[test]
    fn mllm_pipeline_emits_only_mllm_block() {
        let toml_str = r#"
            [agent]
            user_id = "1001"

            [agent.mllm]
            vendor = "openai"

            [agent.mllm.params]
            api_key = "sk-x"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        let props = &body["properties"];
        assert_eq!(props["mllm"]["vendor"], "openai");
        assert_eq!(props["mllm"]["enable"], true,
            "mllm block must include `enable: true` so Agora routes to the MLLM validator: {}", body);
        assert_eq!(props["mllm"]["input_modalities"], json!(["audio"]),
            "mllm input_modalities default must include audio so user voice flows in: {}", body);
        assert_eq!(props["mllm"]["output_modalities"], json!(["text", "audio"]),
            "mllm output_modalities default must include audio or the agent goes silent: {}", body);
        assert!(props.get("llm").is_none(), "mllm path should not emit llm: {}", body);
        assert!(props.get("asr").is_none(), "mllm path should not emit asr: {}", body);
        assert!(props.get("tts").is_none(), "mllm path should not emit tts: {}", body);
    }

    #[test]
    fn cascaded_pipeline_does_not_emit_mllm_block() {
        // Counterpart: ensure cascaded mode never accidentally emits
        // the mllm-mode workaround stub (or a real mllm block).
        let toml_str = r#"
            [agent]
            user_id = "1001"
            preset  = "test"

            [agent.mllm]
            vendor = "openai"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,  // ← parked mllm should be ignored
        });
        let props = &body["properties"];
        assert!(props.get("mllm").is_none(), "cascaded path should not emit mllm: {}", body);
    }

    #[test]
    fn join_payload_emits_geofence_when_area_set() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key:  None,
            encryption_salt: None,
            geofence_area:   Some("ASIA"),
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["properties"]["geofence"]["area"], "ASIA");
    }

    #[test]
    fn join_payload_omits_geofence_for_global_or_none() {
        let cfg: ConvoConfig = toml::from_str("").unwrap();
        for area in [None, Some("GLOBAL"), Some("global"), Some("")] {
            let body = cfg.build_join_payload(JoinArgs {
                name: "x", channel: "c", token: "t",
                agent_rtc_uid: "1", remote_uids: &[],
                include_avatar: false,
                avatar_user_id: "999",
                avatar_channel: None,
                avatar_token:   None,
                preset: None,
                encryption_mode: None,
                encryption_key:  None,
                encryption_salt: None,
                geofence_area:   area,
                enable_dump: false,
                pipeline: Pipeline::Cascaded,
            });
            assert!(body["properties"].get("geofence").is_none(),
                "geofence should be absent for area={:?}", area);
        }
    }

    #[test]
    fn join_payload_runtime_preset_overrides_config() {
        let toml_str = r#"
            [agent]
            preset = "from_config"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: Some("from_runtime"),
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["preset"], "from_runtime");
    }

    #[test]
    fn join_payload_avatar_emits_skeleton_without_vendor() {
        // [agent.avatar] empty + include_avatar=true → still emit the
        // block with just enable + agora_uid. vendor/avatar_id/etc.
        // are expected to be back-filled by the downstream preset or
        // proxy backend.
        let toml_str = r#"
[agent.avatar]
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "777",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let av = &body["properties"]["avatar"];
        assert_eq!(av["enable"], true);
        assert_eq!(av["params"]["agora_uid"], "777");
        assert!(av.get("vendor").is_none(),
            "vendor absent from TOML → not emitted (backend/preset back-fills)");
    }

    #[test]
    fn join_payload_avatar_block_overrides_preset_when_fields_present() {
        // [agent.avatar] with concrete fields → explicit override.
        // enable:true + vendor + params.avatar_id + params.api_key +
        // auto-injected params.agora_uid.
        let toml_str = r#"
[agent]
preset = "some_preset"
[agent.avatar]
vendor = "akool"
avatar_id = "abc"
[agent.avatar.params]
api_key = "secret"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "777",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let av = &body["properties"]["avatar"];
        assert_eq!(av["enable"],                 true);
        assert_eq!(av["vendor"],                 "akool");
        assert_eq!(av["params"]["avatar_id"],    "abc");
        assert_eq!(av["params"]["api_key"],      "secret");
        assert_eq!(av["params"]["agora_uid"],    "777");
        assert_eq!(body["preset"], "some_preset");
    }

    #[test]
    fn join_payload_avatar_absent_when_checkbox_unchecked() {
        // include_avatar=false → no avatar key emitted, regardless of
        // whether [agent.avatar] is configured.
        let toml_str = r#"
[agent.avatar]
vendor = "akool"
avatar_id = "abc"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "777",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert!(body["properties"].get("avatar").is_none());
    }

    #[test]
    fn join_payload_avatar_emits_even_without_toml_block() {
        // No [agent.avatar] block at all + include_avatar=true → still
        // emit the avatar skeleton (enable + agora_uid). Downstream
        // preset/proxy is expected to provide vendor + avatar_id +
        // credentials.
        let toml_str = r#"
            [agent]
            preset = "x"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "777",
            avatar_channel: Some("convoai-ch"),
            avatar_token:   Some("007tk"),
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let av = &body["properties"]["avatar"];
        assert_eq!(av["enable"], true);
        assert_eq!(av["params"]["agora_uid"],     "777");
        assert_eq!(av["params"]["agora_channel"], "convoai-ch");
        assert_eq!(av["params"]["agora_token"],   "007tk");
    }

    #[test]
    fn join_payload_avatar_strips_cert_and_injects_channel_token() {
        // agora_app_cert in TOML is secret — must NOT reach the wire.
        // Computed channel + token are injected when not in TOML.
        let toml_str = r#"
[agent.avatar]
vendor = "akool"
avatar_id = "dvp_Sean_agora"
[agent.avatar.params]
api_key        = "pma-test"
host           = "ws://1.2.3.4:8055"
agora_appid    = "54faa34804aa4411a5a1c5f81a2a95b3"
agora_app_cert = "<SECRET>"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "333",
            avatar_channel: Some("convoai-fake-uuid"),
            avatar_token:   Some("007fake"),
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let ap = &body["properties"]["avatar"]["params"];
        assert_eq!(ap["agora_appid"],   "54faa34804aa4411a5a1c5f81a2a95b3");
        assert_eq!(ap["agora_channel"], "convoai-fake-uuid");
        assert_eq!(ap["agora_token"],   "007fake");
        assert_eq!(ap["agora_uid"],     "333");
        assert_eq!(ap["avatar_id"],     "dvp_Sean_agora");
        assert_eq!(ap["api_key"],       "pma-test");
        assert_eq!(ap["host"],          "ws://1.2.3.4:8055");
        // Cert never leaves atem.
        assert!(ap.get("agora_app_cert").is_none(),
            "agora_app_cert is a secret — must be stripped from the outgoing request");
    }

    #[test]
    fn avatar_project_reads_appid_and_cert() {
        let toml_str = r#"
[agent.avatar]
vendor = "akool"
[agent.avatar.params]
agora_appid    = "54fa"
agora_app_cert = "cert-bytes"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.avatar_project(), Some(("54fa", Some("cert-bytes"))));
    }

    /// With no certificate the App ID or reference is a connection's.
    #[test]
    fn avatar_project_needs_only_the_appid() {
        let project = |params: &str| {
            let text = format!("[agent.avatar.params]\n{params}");
            let cfg = ConvoConfig::parse(&text).unwrap();
            cfg.avatar_project()
                .map(|(app_id, cert)| (app_id.to_string(), cert.is_some()))
        };
        assert_eq!(
            project(r#"agora_appid = "credential:Agora:avatar""#),
            Some(("credential:Agora:avatar".into(), false))
        );
        assert_eq!(project(r#"agora_app_cert = "c""#), None);
    }

    /// Every string value may be a reference, wherever it is; they are kept
    /// as the file writes them.
    #[test]
    fn references_are_collected_from_every_value() {
        let cfg = ConvoConfig::parse(
            r#"
[atem]
app_id = "credential:Agora:dev"
[[atem.environments]]
name = "mine"
headers = { x-key = "credential:HEADER" }
[agent.llm]
api_key = "credential:OpenAI"
[[agent.llm.system_messages]]
role = "system"
content = "the word credential: alone names nothing here"
[[agent.llm.mcp_servers]]
headers = { Authorization = "credential:MCP" }
[agent.tts.params.voice_setting]
keys = ["credential:TTS:one", "credential:TTS:one"]
"#,
        )
        .unwrap();
        let found: Vec<&str> = cfg.references.iter().map(String::as_str).collect();
        assert_eq!(
            found,
            [
                "credential:Agora:dev",
                "credential:HEADER",
                "credential:MCP",
                "credential:OpenAI",
                "credential:TTS:one",
            ]
        );
        assert_eq!(cfg.app_id().unwrap(), "credential:Agora:dev");
        let llm = cfg.agent.unwrap().llm.unwrap();
        assert_eq!(llm.api_key.as_deref(), Some("credential:OpenAI"));
    }

    #[test]
    fn the_agora_project_is_required() {
        for text in ["", "[atem]", "[atem]\napp_id = \"\""] {
            let error = ConvoConfig::parse(text).unwrap().app_id().unwrap_err();
            assert!(error.to_string().contains("credential:Agora:<name>"), "{error}");
        }
    }

    /// The channel, the users, the environments and the geofence are read
    /// by Atem itself and shown, and the page needs the encryption key.
    #[test]
    fn a_shown_value_is_no_reference() {
        let refused = |text: &str, page| {
            let refused = ConvoConfig::parse(text).unwrap().check_references(page);
            refused.map_err(|e| e.to_string()).err()
        };
        for (text, name) in [
            ("[atem]\nchannel = \"credential:A\"", "[atem].channel"),
            ("[atem]\nrtc_user_id = \"credential:A\"", "[atem].rtc_user_id"),
            ("[agent]\nuser_id = \"credential:A\"", "[agent].user_id"),
            ("[atem]\nenv = \"credential:A\"", "[atem].env"),
            ("[atem]\nenvs = [\"ga\", \"credential:A\"]", "[atem].envs"),
            ("[atem]\ngeofence = \"credential:A\"", "[atem].geofence"),
            (
                "[[atem.environments]]\nname = \"credential:A\"",
                "[[atem.environments]].name",
            ),
            (
                "[[atem.environments]]\nname = \"a\"\nforce_geofence = \"credential:A\"",
                "[[atem.environments]].force_geofence",
            ),
        ] {
            assert!(refused(text, false).unwrap().starts_with(name));
        }
        let key = "[atem.encryption]\nkey = \"credential:A\"";
        assert_eq!(refused(key, false), None);
        assert!(refused(key, true).unwrap().starts_with("[atem.encryption].key"));
        assert_eq!(refused("[agent.llm]\napi_key = \"credential:A\"", true), None);
        let host = "[[atem.environments]]\nname = \"a\"\nhost = \"credential:A\"";
        assert_eq!(refused(host, true), None);
    }

    #[test]
    fn avatar_has_preset_token_detects_user_supplied_value() {
        let toml_str = r#"
[agent.avatar.params]
agora_token = "007pre-minted"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        assert!(cfg.avatar_has_preset_token());
    }

    #[test]
    fn avatar_user_supplied_token_not_overridden_by_caller() {
        // If the TOML already has agora_token, caller-provided one
        // must NOT overwrite it (user intent wins).
        let toml_str = r#"
[agent.avatar]
vendor = "akool"
avatar_id = "abc"
[agent.avatar.params]
agora_token = "007user"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "333",
            avatar_channel: Some("convoai-caller"),
            avatar_token:   Some("007caller"),
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["properties"]["avatar"]["params"]["agora_token"], "007user");
    }

    #[test]
    fn join_payload_avatar_params_agora_uid_override_wins() {
        // If user explicitly set agora_uid in [agent.avatar.params],
        // it wins over the caller-provided avatar_user_id arg.
        // (vendor + avatar_id both required for avatar block to be emitted)
        let toml_str = r#"
[agent.avatar]
vendor = "akool"
avatar_id = "abc"
[agent.avatar.params]
agora_uid = "explicit_from_toml"
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: true,
            avatar_user_id: "caller_provided",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["properties"]["avatar"]["params"]["agora_uid"],
                   "explicit_from_toml");
    }

    #[test]
    fn join_payload_passes_through_top_level_tables() {
        // Pass-through blocks at the top level of convo.toml land as
        // nested JSON in properties.*, including deeply nested tables.
        let toml_str = r#"
[advanced_features]
enable_rtm  = true
enable_sal  = true
enable_aivad = false

[vad]
silence_duration_ms = 800

[sal]
sal_mode = "locking"

[parameters]
audio_scenario = "default"
data_channel   = "rtm"
enable_dump    = true

[parameters.transcript]
enable_words = true

[parameters.turn_detector]
validate_asr_result_timestamp = false
"#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let props = &body["properties"];
        assert_eq!(props["advanced_features"]["enable_rtm"],  true);
        assert_eq!(props["advanced_features"]["enable_sal"],  true);
        assert_eq!(props["advanced_features"]["enable_aivad"], false);
        assert_eq!(props["vad"]["silence_duration_ms"], 800);
        assert_eq!(props["sal"]["sal_mode"], "locking");
        assert_eq!(props["parameters"]["data_channel"], "rtm");
        assert_eq!(props["parameters"]["transcript"]["enable_words"], true);
        assert_eq!(props["parameters"]["turn_detector"]["validate_asr_result_timestamp"], false);
    }

    #[test]
    fn join_payload_emits_mcp_servers_under_llm_and_auto_enables_tools() {
        let toml_str = r#"
            [agent]
            user_id = "1001"

            [agent.llm]
            url     = "https://api.openai.com/v1/chat/completions"
            api_key = "sk-x"

            [[agent.llm.mcp_servers]]
            name          = "agora"
            endpoint      = "https://mcp.agora.io"
            transport     = "streamable_http"
            allowed_tools = ["get_*", "list_projects"]
            timeout_ms    = 30000

            [agent.llm.mcp_servers.headers]
            Authorization = "Bearer tkn-123"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        let mcp = &body["properties"]["llm"]["mcp_servers"][0];
        assert_eq!(mcp["name"], "agora");
        assert_eq!(mcp["endpoint"], "https://mcp.agora.io");
        assert_eq!(mcp["transport"], "streamable_http");
        assert_eq!(mcp["allowed_tools"], json!(["get_*", "list_projects"]));
        assert_eq!(mcp["timeout_ms"], 30000);
        assert_eq!(mcp["headers"]["Authorization"], "Bearer tkn-123");
        // enable_tools auto-set since no [advanced_features] in the file
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], true);
    }

    #[test]
    fn mcp_auto_enable_tools_does_not_clobber_explicit_value() {
        let toml_str = r#"
            [agent]
            user_id = "1001"
            [agent.llm]
            url     = "https://x/v1/chat/completions"
            api_key = "k"
            [[agent.llm.mcp_servers]]
            name     = "agora"
            endpoint = "https://mcp.agora.io"
            [advanced_features]
            enable_tools = false
            enable_rtm   = true
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        // Explicit false wins; rtm passthrough preserved.
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], false);
        assert_eq!(body["properties"]["advanced_features"]["enable_rtm"], true);
    }

    #[test]
    fn mcp_servers_not_emitted_in_mllm_mode() {
        // mcp_servers parked under [agent.llm] don't leak into an
        // MLLM-mode body (no properties.llm there at all).
        let toml_str = r#"
            [atem]
            pipeline = "mllm"
            [agent]
            user_id = "1001"
            [agent.llm]
            url     = "https://x/v1/chat/completions"
            api_key = "k"
            [[agent.llm.mcp_servers]]
            name     = "agora"
            endpoint = "https://mcp.agora.io"
            [agent.mllm]
            vendor = "openai"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        assert!(body["properties"].get("llm").is_none());
        assert!(body["properties"].get("advanced_features").is_none(),
            "llm-parked mcp_servers must not auto-enable tools in mllm mode: {}", body);
    }

    #[test]
    fn join_payload_emits_mcp_servers_under_mllm_and_auto_enables_tools() {
        let toml_str = r#"
            [atem]
            pipeline = "mllm"
            [agent]
            user_id = "1001"
            [agent.mllm]
            vendor  = "openai"
            url     = "wss://api.openai.com/v1/realtime?model=gpt-realtime-2.1"
            api_key = "sk-x"
            [[agent.mllm.mcp_servers]]
            name          = "kb"
            endpoint      = "https://mcp-kb-test.example/mcp"
            transport     = "streamable_http"
            allowed_tools = ["search_knowledge_base"]
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        let mcp = &body["properties"]["mllm"]["mcp_servers"][0];
        assert_eq!(mcp["name"], "kb");
        assert_eq!(mcp["endpoint"], "https://mcp-kb-test.example/mcp");
        assert_eq!(mcp["transport"], "streamable_http");
        assert_eq!(mcp["allowed_tools"], json!(["search_knowledge_base"]));
        // enable_tools auto-set since no [advanced_features] in the file
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], true);
    }

    // Full real-world MLLM + MCP /join body, mirroring the shape Agora's
    // API expects (auto-injected enable/modalities alongside mcp_servers +
    // top-level advanced_features.enable_tools).
    #[test]
    fn mllm_mcp_full_join_body_matches_agora_shape() {
        let toml_str = r#"
            [atem]
            pipeline = "mllm"
            [agent]
            user_id = "1001"
            [agent.mllm]
            vendor  = "openai"
            url     = "wss://api.openai.com/v1/realtime?model=gpt-realtime-2.1"
            api_key = "sk-x"
            [[agent.mllm.mcp_servers]]
            name          = "kb"
            endpoint      = "https://mcp-kb-test.example/mcp"
            transport     = "streamable_http"
            allowed_tools = ["search_knowledge_base"]
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        let mllm = &body["properties"]["mllm"];
        // Provider fields from TOML.
        assert_eq!(mllm["vendor"], "openai");
        assert_eq!(mllm["url"], "wss://api.openai.com/v1/realtime?model=gpt-realtime-2.1");
        assert_eq!(mllm["api_key"], "sk-x");
        // atem-injected MLLM defaults, sitting next to mcp_servers.
        assert_eq!(mllm["enable"], true);
        assert_eq!(mllm["input_modalities"], json!(["audio"]));
        assert_eq!(mllm["output_modalities"], json!(["text", "audio"]));
        // MCP is on the mllm block, NOT on a (nonexistent) llm block.
        assert!(body["properties"].get("llm").is_none());
        assert_eq!(mllm["mcp_servers"][0]["name"], "kb");
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], true);
    }

    // Multiple MLLM MCP servers keep their order, and headers/timeout_ms
    // pass through per server.
    #[test]
    fn mllm_multiple_mcp_servers_preserved_with_headers() {
        let toml_str = r#"
            [atem]
            pipeline = "mllm"
            [agent]
            user_id = "1001"
            [agent.mllm]
            vendor = "openai"

            [[agent.mllm.mcp_servers]]
            name       = "kb"
            endpoint   = "https://kb.example/mcp"
            transport  = "streamable_http"
            timeout_ms = 30000
            [agent.mllm.mcp_servers.headers]
            Authorization = "Bearer tok-1"

            [[agent.mllm.mcp_servers]]
            name     = "crm"
            endpoint = "https://crm.example/mcp"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        let servers = body["properties"]["mllm"]["mcp_servers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0]["name"], "kb");
        assert_eq!(servers[0]["timeout_ms"], 30000);
        assert_eq!(servers[0]["headers"]["Authorization"], "Bearer tok-1");
        assert_eq!(servers[1]["name"], "crm");
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], true);
    }

    // An explicit enable_tools in [advanced_features] wins over the MLLM
    // MCP auto-set (parity with the cascaded-LLM behavior).
    #[test]
    fn mllm_mcp_explicit_enable_tools_false_is_respected() {
        let toml_str = r#"
            [atem]
            pipeline = "mllm"
            [agent]
            user_id = "1001"
            [agent.mllm]
            vendor = "openai"
            [[agent.mllm.mcp_servers]]
            name     = "kb"
            endpoint = "https://kb.example/mcp"
            [advanced_features]
            enable_tools = false
            enable_rtm   = true
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false, avatar_user_id: "9",
            avatar_channel: None, avatar_token: None,
            preset: None,
            encryption_mode: None, encryption_key: None, encryption_salt: None,
            geofence_area: None, enable_dump: false,
            pipeline: Pipeline::Mllm,
        });
        assert_eq!(body["properties"]["advanced_features"]["enable_tools"], false);
        assert_eq!(body["properties"]["advanced_features"]["enable_rtm"], true);
        // servers still emitted regardless of the tools switch
        assert_eq!(body["properties"]["mllm"]["mcp_servers"][0]["name"], "kb");
    }

    #[test]
    fn join_payload_emits_preset_from_agent_section_when_no_runtime() {
        // [agent].preset is the comma-separated string atem forwards
        // verbatim as `properties.preset` when the page hasn't selected
        // a runtime override.
        let toml_str = r#"
            [agent]
            preset = "first,second"
        "#;
        let cfg: ConvoConfig = toml::from_str(toml_str).unwrap();
        let body = cfg.build_join_payload(JoinArgs {
            name: "x", channel: "c", token: "t",
            agent_rtc_uid: "1", remote_uids: &[],
            include_avatar: false,
            avatar_user_id: "999",
            avatar_channel: None,
            avatar_token:   None,
            preset: None,
            encryption_mode: None,
            encryption_key: None,
            encryption_salt: None,
            geofence_area: None,
            enable_dump: false,
            pipeline: Pipeline::Cascaded,
        });
        assert_eq!(body["preset"], "first,second");
    }

    #[test]
    fn resolve_uses_cli_over_toml() {
        let cfg = ConvoConfig::from_file(&fixtures().join("convo_full.toml")).unwrap();
        let r = cfg.resolve(&CliOverrides {
            channel:       Some("override_channel".into()),
            rtc_user_id:   None,
            agent_user_id: None,
        }).unwrap();
        assert_eq!(r.channel, "override_channel");
        assert_eq!(r.rtc_user_id, "42");         // from TOML
        assert_eq!(r.agent_user_id, "1001");     // from TOML
        assert!(r.avatar_configured);
    }

    #[test]
    fn resolve_errors_when_channel_missing() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            rtc_user_id = "1"
            [agent]
            user_id = "9"
        "#).unwrap();
        let err = cfg.resolve(&CliOverrides::default()).unwrap_err().to_string();
        assert!(err.contains("channel"), "got: {err}");
    }

    #[test]
    fn resolve_errors_when_agent_user_id_missing() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            rtc_user_id = "1"
        "#).unwrap();
        let err = cfg.resolve(&CliOverrides::default()).unwrap_err().to_string();
        assert!(err.contains("user_id"), "got: {err}");
    }

    #[test]
    fn resolve_defaults_rtc_user_id_to_0() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            [agent]
            user_id = "9"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides::default()).unwrap();
        assert_eq!(r.rtc_user_id, "0");
    }

    #[test]
    fn resolve_avatar_configured_false_when_section_absent() {
        let cfg: ConvoConfig = toml::from_str(r#"
            [atem]
            channel = "c"
            [agent]
            user_id = "9"
        "#).unwrap();
        let r = cfg.resolve(&CliOverrides::default()).unwrap();
        assert!(!r.avatar_configured);
    }
}
