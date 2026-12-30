//! atem serv convo — ConvoAI agent test server.
//!
//! Runs an HTTPS server that serves a browser UI for Agora Conversational AI
//! v2, plus a small API for starting/stopping agents against api.agora.io.
//! In --background mode, the HTTPS server is not started; the agent runs
//! headless until the process is killed.

use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use crate::web_server::tunnels::field;

use crate::convo_config::{CliOverrides, ConvoConfig, EnvDef, ResolvedConfig};
use crate::creds::Exit;
use crate::creds::agora::{Project, Values};
use crate::creds::cmd::{Lookups, message};
use crate::creds::read::Failure;
use crate::token::{Role, TokenSpec};

/// Build a ConvoAI REST URL for the given environment. `suffix` is everything
/// after the `.../conversational-ai-agent/` segment (e.g.
/// `v2/projects/<app_id>/join`). The host + path prefix come from the
/// environment definition (built-in `ga`/`eap`/`hipaa` or a custom one).
fn convoai_url(env: &EnvDef, suffix: &str) -> String {
    format!("{}/{}/conversational-ai-agent/{}",
        env.host.trim_end_matches('/'), env.prefix.trim_matches('/'), suffix)
}

/// Attach the standard ConvoAI auth header plus any environment-specific
/// headers (e.g. EAP's `agora-feature: live-models`) to a request.
fn convoai_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    env: &EnvDef,
    token: &str,
) -> reqwest::RequestBuilder {
    let mut rb = client
        .request(method, url)
        .header("Authorization", format!("agora token={}", token));
    for (k, v) in &env.headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    rb
}

/// Generate a unique agent name for this session.
/// Build the session name sent as `name` in /join.
/// Format: `atem-agent-<app_id[..12]>-<unix_ts>-<rand4>`
/// The `agent` prefix keeps this visually distinct from the auto-
/// generated channel (`atem-convo-...`); they would otherwise share
/// the same shape and be hard to tell apart in logs.
fn gen_agent_name(app_id: &str) -> String {
    use rand::RngCore;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rand = rand::thread_rng().next_u32();
    let prefix: String = app_id.chars().take(12).collect();
    format!("atem-agent-{prefix}-{ts}-{:04x}", rand & 0xffff)
}

/// Generate a random RTC uid (as a short decimal string) for the
/// avatar's video stream. Range [10000, 99999] — 5 digits, matching
/// the upstream demo's `avatar_rtc_uid` shape (e.g. "33830"). Short
/// enough to be readable in logs, large enough to avoid common
/// collisions with the human's uid (typically small) or the agent's
/// uid (typically "1001").
fn gen_avatar_uid() -> String {
    use rand::RngCore;
    let n = (rand::thread_rng().next_u32() % 90000) + 10000;
    n.to_string()
}

/// What one `serv convo` runs with.
struct Convo {
    project:  Project,
    lookups:  Arc<Lookups>,
    file:     ConvoConfig,
    resolved: ResolvedConfig,
}

/// What a start request may choose: the page's form, or the file's
/// settings when there is no page.
#[derive(Default)]
struct Choices {
    env:             EnvDef,
    include_avatar:  bool,
    preset:          Option<String>,
    encryption_mode: Option<u8>,
    encryption_key:  Option<String>,
    encryption_salt: Option<String>,
    geofence_area:   Option<String>,
    enable_dump:     bool,
}

impl Choices {
    /// With no page: the file's own.
    fn of_file(resolved: &ResolvedConfig) -> Self {
        let set = |text: &String| (!text.is_empty()).then(|| text.clone());
        let encrypted = resolved.encryption_mode > 0;
        Self {
            env: resolved.active_env(),
            // Avatar is opt-in via convo.toml's `enable_avatar = true`.
            // Configuration alone (i.e. presence of [agent.avatar]) is not
            // enough — fleet daemons would otherwise burn avatar minutes
            // unintentionally. `avatar_configured` is the secondary gate
            // so we don't emit a half-formed avatar block.
            include_avatar: resolved.enable_avatar && resolved.avatar_configured,
            preset: None,
            encryption_mode: encrypted.then_some(resolved.encryption_mode),
            encryption_key: encrypted.then(|| resolved.encryption_key.clone()),
            encryption_salt: set(&resolved.encryption_salt),
            geofence_area: set(&resolved.geofence),
            enable_dump: false,
        }
    }
}

/// A start request ready to send. What convo.toml names by reference is in
/// `body` and in `agent`'s `sent_env` and `values` only; the rest is as the
/// file writes it, and is what the page, the log and the history show.
struct Start {
    name:  String,
    agent: Agent,
    shown: serde_json::Value,
    body:  serde_json::Value,
}

/// What the requests about one agent take, its start's and those that
/// follow, kept while it runs.
struct Agent {
    /// The environment it is started in, as convo.toml writes it and as its
    /// requests use it: all of them go to the one it was started in.
    env:         EnvDef,
    sent_env:    EnvDef,
    /// The start's token, valid until `token_until` (unix seconds).
    token:       String,
    token_until: u64,
    /// Hides the values in every answer that is shown or logged.
    values:      Values,
}

impl Convo {
    /// A new token for the agent's own user on the channel, which Agora's
    /// REST API takes too.
    async fn agent_token(&self, expire_secs: u32) -> Result<String, Failure> {
        let user = &self.resolved.agent_user_id;
        let spec = TokenSpec::RtcRtm {
            channel: self.resolved.channel.clone(),
            rtc_user: user.clone(),
            role: Role::Publisher,
            expire_secs,
            rtm_user: Some(user.clone()),
        };
        Ok(self.project.token(spec).await?.token)
    }

    /// A token for the avatar's video uid on the SAME channel the voice
    /// agent is running in: the avatar needs to publish into the user's
    /// channel for the browser to receive the remote video. Signed for the
    /// Agora project [agent.avatar.params] names (`agora_appid`, with its
    /// `agora_app_cert` unless it is a connection's), else for the main
    /// project. None when the file has its own `agora_token`.
    async fn avatar_token(&self, avatar_uid: &str) -> Result<Option<String>, Failure> {
        if self.file.avatar_has_preset_token() {
            return Ok(None);
        }
        let project = match self.file.avatar_project() {
            Some((app_id, certificate)) => {
                Project::of_setting(&self.lookups, app_id, certificate).await?
            }
            None => self.project.clone(),
        };
        let spec = TokenSpec::Rtc {
            channel: self.resolved.channel.clone(),
            rtc_user: avatar_uid.into(),
            role: Role::Publisher,
            // The avatar is torn down with /leave when the user stops.
            expire_secs: 3600,
            issued_at: 0,
        };
        Ok(Some(project.token(spec).await?.token))
    }

    /// The start request for `choices`, with new tokens and the values of
    /// the references it sends.
    async fn prepare(&self, choices: Choices) -> Result<Start, Failure> {
        let resolved = &self.resolved;
        // Token expiry: at least 2h, or 2× idle_timeout — whichever is longer.
        let expire = resolved
            .idle_timeout_secs
            .unwrap_or(3600)
            .max(3600)
            .saturating_mul(2);
        let token_until = unix_secs() + u64::from(expire);
        let token = self.agent_token(expire).await?;
        let avatar_uid = gen_avatar_uid();
        let avatar_token = match choices.include_avatar {
            true => self.avatar_token(&avatar_uid).await?,
            false => None,
        };
        let name = gen_agent_name(self.project.app_id());
        let shown = self.file.build_join_payload(crate::convo_config::JoinArgs {
            name: &name,
            channel: &resolved.channel,
            token: &token,
            agent_rtc_uid: &resolved.agent_user_id,
            remote_uids: std::slice::from_ref(&resolved.rtc_user_id),
            include_avatar: choices.include_avatar,
            avatar_user_id: &avatar_uid,
            avatar_channel: avatar_token.as_ref().map(|_| resolved.channel.as_str()),
            avatar_token: avatar_token.as_deref(),
            preset: choices.preset.as_deref(),
            pipeline: resolved.pipeline,
            encryption_mode: choices.encryption_mode,
            encryption_key: choices.encryption_key.as_deref(),
            encryption_salt: choices.encryption_salt.as_deref(),
            geofence_area: choices.geofence_area.as_deref(),
            enable_dump: choices.enable_dump,
        });
        let env = choices.env;
        // Only the file's own references: the page's text names none.
        let sent = serde_json::json!([shown, env.host, env.prefix, env.headers]).to_string();
        let used = |r: &&String| sent.contains(&serde_json::json!(r).to_string());
        let references = self.file.references.iter().filter(used);
        let values = Values::read(&self.lookups, references.map(String::as_str)).await?;
        let mut body = shown.clone();
        values.fill(&mut body);
        let of = |text: &String| values.of(text).to_string();
        let sent_env = EnvDef {
            host: of(&env.host),
            prefix: of(&env.prefix),
            headers: env.headers.iter().map(|(k, v)| (k.clone(), of(v))).collect(),
            ..env.clone()
        };
        let agent = Agent { env, sent_env, token, token_until, values };
        Ok(Start { name, agent, shown, body })
    }

    /// The REST path of `suffix` under the project.
    fn path(&self, suffix: &str) -> String {
        format!("v2/projects/{}/{suffix}", self.project.app_id())
    }

    /// Sends `start`; the error is why it couldn't be sent.
    async fn join(&self, start: &Start) -> Result<reqwest::Response, String> {
        let Agent { sent_env: env, token, values, .. } = &start.agent;
        let url = convoai_url(env, &self.path("join"));
        convoai_request(&reqwest::Client::new(), reqwest::Method::POST, &url, env, token)
            .header("Content-Type", "application/json")
            .json(&start.body)
            .send()
            .await
            .map_err(|e| values.hide(&e.to_string()))
    }

    /// Tells the agent `agent_id` to leave: with its start's token while
    /// that is valid, which needs neither the keys nor the Station, then
    /// with a new one. The error is why it couldn't be sent.
    async fn leave(&self, agent: &Agent, agent_id: &str) -> Result<reqwest::Response, String> {
        let Agent { sent_env: env, values, .. } = agent;
        let token = if unix_secs() < agent.token_until {
            agent.token.clone()
        } else {
            self.agent_token(3600).await.map_err(|failure| message(&failure))?
        };
        let url = convoai_url(env, &self.path(&format!("agents/{agent_id}/leave")));
        convoai_request(&reqwest::Client::new(), reqwest::Method::POST, &url, env, &token)
            .send()
            .await
            .map_err(|e| values.hide(&e.to_string()))
    }
}

pub struct ServeConvoConfig {
    pub channel:       Option<String>,
    pub rtc_user_id:   Option<String>,
    pub agent_user_id: Option<String>,
    pub config_path:   Option<PathBuf>,
    pub port:          u16,
    pub no_browser:    bool,
    pub background:    bool,
    pub _daemon:       bool,
    /// Attach mode — page hides "Start Agent". Used by
    /// `atem serv attach <id>` so the user can join a channel that
    /// already has a daemon-owned agent in it.
    pub attach:        bool,
    /// The App ID the attached agent was started with, its registry entry's:
    /// the project to join, whatever this convo.toml names.
    pub app_id:        Option<String>,
}

/// The agent the page started. One at a time.
#[derive(Clone)]
struct Running {
    agent_id:   String,
    name:       String,
    started_at: u64,
    agent:      Arc<Agent>,
}

/// One entry in the ConvoAI REST history log. Captures exactly what
/// atem sent to / received from `api.agora.io` for this process's
/// lifetime. Bounded capacity (oldest evicted) so it can't grow unbounded.
#[derive(Clone, serde::Serialize)]
pub struct HistoryEntry {
    /// Unix epoch milliseconds. Milliseconds give enough precision to
    /// tell request and response apart when they're close together.
    pub ts_ms:    u64,
    /// `"request"` or `"response"`.
    pub kind:     String,
    /// HTTP method (request entries only).
    pub method:   Option<String>,
    pub url:      String,
    /// HTTP status (response entries only).
    pub status:   Option<u16>,
    /// Raw body. JSON-shaped where applicable, otherwise the text.
    pub body:     String,
}

impl HistoryEntry {
    /// This entry with credentials masked in a JSON body (`mask_secrets`);
    /// a body that isn't JSON is kept.
    fn masked(mut self) -> Self {
        if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&self.body) {
            mask_secrets(&mut v);
            self.body = serde_json::to_string_pretty(&v).unwrap_or(self.body);
        }
        self
    }
}

const HISTORY_CAPACITY: usize = 200;

/// Append to the history log, evicting oldest entries past CAPACITY.
async fn history_push(
    log: &Arc<Mutex<std::collections::VecDeque<HistoryEntry>>>,
    entry: HistoryEntry,
) {
    let mut g = log.lock().await;
    if g.len() >= HISTORY_CAPACITY {
        g.pop_front();
    }
    g.push_back(entry);
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn unix_secs() -> u64 {
    unix_ms() / 1000
}

pub async fn run_server(cfg: ServeConvoConfig) -> Result<()> {
    let toml_path = cfg.config_path.clone().unwrap_or_else(default_config_path);
    let convo = if toml_path.exists() {
        ConvoConfig::from_file(&toml_path)?
    } else {
        anyhow::bail!(
            "No config at {}.\n\
             Create one with: atem serv convo --setup   (interactive wizard)\n\
             Or copy & edit:  configs/convo.example.toml from the atem repo.",
            toml_path.display()
        )
    };
    convo.check_references(!cfg.background)?;
    let exit = |failure: Failure| Exit::of("atem serv convo", &failure);
    let lookups = Arc::new(if cfg._daemon { Lookups::handed() } else { Lookups::default() });
    let project = match &cfg.app_id {
        Some(app_id) => Project::of_agent(&lookups, app_id).await,
        None => Project::resolve(&lookups, convo.app_id()?).await,
    }
    .map_err(exit)?;
    let app_id = project.app_id().to_string();

    // Auto-generate channel when neither CLI nor TOML provides one.
    // User-provided channels may use `{appid}`/`{ts}` placeholders so the
    // same template can be reused across many for-loop invocations
    // without needing to compute prefix/timestamp in the shell.
    let cli_channel = cfg.channel.clone()
        .or_else(|| convo.atem.as_ref().and_then(|a| a.channel.clone()))
        .map(|s| crate::web_server::net::expand_channel_template(&s, &app_id))
        .unwrap_or_else(|| crate::web_server::net::gen_channel(&app_id, "convo"));

    let resolved = convo.resolve(&CliOverrides {
        channel:       Some(cli_channel),
        rtc_user_id:   cfg.rtc_user_id.clone(),
        agent_user_id: cfg.agent_user_id.clone(),
    })?;
    let convo = Convo { project, lookups, file: convo, resolved };
    let resolved = &convo.resolved;

    // ── Background mode: re-exec as detached daemon ─────────────────────
    // Parent prints info, spawns a child with --_serv-daemon, registers
    // the child's PID, exits. Child runs run_background which holds the
    // agent and posts /leave on SIGTERM.
    if cfg.background && !cfg._daemon {
        // A forcing env (e.g. HIPAA) requires encryption, but --background
        // can't generate a key headlessly (the web page does that in the
        // browser). Refuse to launch unencrypted rather than silently violate
        // the requirement — the key must be in [atem.encryption].
        if let Some(mode) = resolved.active_env().force_encryption_mode {
            if resolved.encryption_mode == 0 {
                anyhow::bail!(
                    "Environment '{}' requires encryption (mode {}), but no [atem.encryption] \
                     is configured. --background can't generate a key — set [atem.encryption] \
                     with `mode = {}`, `key`, and `salt` in convo.toml (or pick a non-forcing env).",
                    resolved.env, mode, mode,
                );
            }
        }
        // The daemon makes its own request; what it can't send is said here,
        // with the exit code.
        convo.prepare(Choices::of_file(resolved)).await.map_err(exit)?;
        let exe = std::env::current_exe()?;
        let log_dir = crate::rtc_test_server::servers_dir();
        std::fs::create_dir_all(&log_dir)?;
        // For convo, the channel name is unique per agent (auto-gen has
        // ts+rand4, user-provided is deliberate). Use it as the registry
        // id directly — `kind="convo"` already distinguishes it from rtc
        // entries that share the prefixed-with-port `server_id` shape.
        let sid = resolved.channel.clone();
        let log_path = log_dir.join(format!("{}.log", sid));
        let log_file = std::fs::File::create(&log_path)?;

        let mut daemon_args: Vec<String> = vec![
            "serv".into(), "convo".into(),
            "--channel".into(), resolved.channel.clone(),
            "--rtc-user-id".into(), resolved.rtc_user_id.clone(),
            "--agent-user-id".into(), resolved.agent_user_id.clone(),
        ];
        if let Some(p) = &cfg.config_path {
            daemon_args.push("--config".into());
            daemon_args.push(p.display().to_string());
        }
        daemon_args.push("--background".into());
        daemon_args.push("--no-browser".into());
        // Hidden flag — tells the spawned process it's the daemon.
        daemon_args.push("--serv-daemon".into());

        let mut daemon = std::process::Command::new(exe);
        daemon
            .args(&daemon_args)
            .stdin(std::process::Stdio::null())
            .stdout(log_file.try_clone()?)
            .stderr(log_file);
        convo.lookups.hand_to(&mut daemon);
        let child = daemon.spawn()?;

        let entry = crate::rtc_test_server::ServerEntry {
            id: sid.clone(),
            pid: child.id(),
            kind: "convo".to_string(),
            port: 0,
            channel: resolved.channel.clone(),
            local_url: String::new(),
            network_url: String::new(),
            started_at: unix_secs(),
            app_id: Some(app_id.clone()),
            ..Default::default()
        };
        crate::rtc_test_server::register_server(&entry)?;

        println!("atem serv convo");
        println!("  config:    {}", toml_path.display());
        println!("  app id:    {}", app_id);
        if let Some(connection) = convo.project.connection() {
            println!("  connection: {}", connection);
        }
        println!("  channel:   {}", resolved.channel);
        println!("  rtc uid:   {}", resolved.rtc_user_id);
        println!("  agent uid: {}", resolved.agent_user_id);
        println!(
            "  avatar:    {}",
            if resolved.avatar_configured { "configured" } else { "not configured" }
        );
        println!("  ID:        {}", sid);
        println!("  PID:       {}", child.id());
        println!("  Log:       {}", log_path.display());
        println!();
        println!("Use `atem serv list` to see running agents.");
        println!("Use `atem serv kill {}` (or `kill --all`) to /leave + stop.", sid);
        return Ok(());
    }

    // ── Daemon mode: this IS the spawned child ──────────────────────────
    if cfg._daemon {
        println!("atem serv convo (daemon)");
        println!("  config:    {}", toml_path.display());
        println!("  app id:    {}", app_id);
        if let Some(connection) = convo.project.connection() {
            println!("  connection: {}", connection);
        }
        println!("  channel:   {}", resolved.channel);
        println!("  rtc uid:   {}", resolved.rtc_user_id);
        println!("  agent uid: {}", resolved.agent_user_id);
        println!(
            "  avatar:    {}",
            if resolved.avatar_configured { "configured" } else { "not configured" }
        );
        return run_background(&convo).await;
    }

    // Bind and set up TLS. Bind on 0.0.0.0 so the page is reachable from
    // phones/other devices on the LAN — same pattern as `serv rtc`. The
    // self-signed cert covers both loopback and the detected LAN IP
    // (via sslip.io) so browsers on either hostname trust it.
    let lan_ip = crate::web_server::net::get_lan_ip();
    let sslip  = crate::web_server::net::sslip_host(&lan_ip);
    let extra_hostnames = crate::config::AtemConfig::load()
        .map(|c| c.extra_hostnames())
        .unwrap_or_default();
    let (certs, key) =
        crate::web_server::cert::generate_self_signed_cert(&lan_ip, &extra_hostnames)?;

    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let bind_addr = std::net::SocketAddr::from(([0, 0, 0, 0], cfg.port));
    let listener = TcpListener::bind(bind_addr).await?;
    let bound_port = listener.local_addr()?.port();

    // Every page and API needs this server's access code (in its URLs).
    let access = Arc::new(crate::web_server::access::AccessCode::for_server(bound_port, true));
    let local_url   = access.url(&format!("https://localhost:{}/", bound_port));
    let network_url = access.url(&format!("https://{}:{}/", sslip, bound_port));
    let custom_urls: Vec<String> = extra_hostnames
        .iter()
        .map(|h| access.url(&format!("https://{}:{}/", h.trim(), bound_port)))
        .collect();

    println!("Convo AI Engine running:");

    let state: Arc<Mutex<Option<Running>>> = Arc::default();
    let history: Arc<Mutex<std::collections::VecDeque<HistoryEntry>>> =
        Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let convo = Arc::new(convo);
    let resolved = &convo.resolved;

    let attach_mode = cfg.attach;
    let serve = async {
        loop {
            let (stream, _) = listener.accept().await?;
            let acceptor  = acceptor.clone();
            let convo     = convo.clone();
            let state     = state.clone();
            let history   = history.clone();
            let access    = access.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let _ = handle_connection(tls, &access, &convo, state, history, attach_mode).await;
            });
        }
    };
    crate::web_server::tunnels::serve(bound_port, None, serve, |report| {
        report.print_urls(&access, "/", &local_url, &network_url, &custom_urls);
        println!();
        field("App ID", &app_id);
        if let Some(connection) = convo.project.connection() {
            field("Connection", connection);
        }
        field("Channel", &resolved.channel);
        field("Config", toml_path.display());
        field("RTC User", &resolved.rtc_user_id);
        field("Agent", format!("{} (avatar {})", resolved.agent_user_id,
            if resolved.avatar_configured { "configured" } else { "off" }));
        println!();
        report.print_warnings();
        println!("Press Ctrl+C to stop.");
        if !cfg.no_browser {
            let _ = crate::web_server::browser::open_browser(&local_url);
        }
    }).await
}

fn default_config_path() -> PathBuf {
    crate::config::AtemConfig::config_dir().join("convo.toml")
}

/// Headless mode: no HTTPS server, no browser, no local RTC. atem just
/// POSTs /join to the ConvoAI REST API, prints the agent id, and waits
/// for SIGINT/SIGTERM to POST /leave. Useful when an external device
/// (phone, ConvoAI-capable hardware) joins the channel on its own and
/// atem's only role is to keep the agent alive on the other side.
/// Walk a JSON value recursively and mask any field whose key suggests
/// it carries a secret (contains "key", "token", "secret", "cert",
/// "password", or "credential"). The value is replaced with a short
/// "***<N chars>" string so the operator can still tell whether a
/// field was set without exposing its contents in the log file.
fn mask_secrets(v: &mut serde_json::Value) {
    fn looks_secret(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        n.contains("key")
            || n.contains("authorization")
            || n.contains("token")
            || n.contains("secret")
            || n.contains("cert")
            || n.contains("password")
            || n.contains("credential")
    }
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if looks_secret(k) {
                    let len = match val {
                        serde_json::Value::String(s) => s.len(),
                        _ => 0,
                    };
                    *val = serde_json::Value::String(format!("***<{} chars>", len));
                } else {
                    mask_secrets(val);
                }
            }
        }
        serde_json::Value::Array(a) => {
            for x in a.iter_mut() { mask_secrets(x); }
        }
        _ => {}
    }
}

/// Spawn a tokio task that polls Agora's GET /agents/{id} every 60s
/// and writes the result back into the daemon's registry entry. Each
/// successful poll updates `last_status` + `last_checked_at` so
/// `atem serv list` can show STATUS without making any network calls.
/// On error, status becomes "ERR" so the operator notices.
fn spawn_status_poller(
    channel: String,
    app_id: String,
    agent_id: String,
    agent_token: String,
    env: EnvDef,
    interval_secs: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let url = convoai_url(&env, &format!("v2/projects/{}/agents/{}", app_id, agent_id));
        let client = reqwest::Client::new();
        let interval = std::time::Duration::from_secs(interval_secs);
        loop {
            tokio::time::sleep(interval).await;
            let status = match convoai_request(&client, reqwest::Method::GET, &url, &env, &agent_token)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    r.json::<serde_json::Value>().await
                        .ok()
                        .and_then(|v| v["status"].as_str().map(str::to_string))
                        .unwrap_or_else(|| "?".into())
                }
                Ok(r) => format!("HTTP_{}", r.status().as_u16()),
                Err(_) => "ERR".into(),
            };
            crate::rtc_test_server::update_entry(&channel, |entry| {
                entry.last_status = Some(status);
                entry.last_checked_at = Some(unix_secs());
            });
        }
    })
}

async fn run_background(convo: &Convo) -> Result<()> {
    println!("  mode:      background (no HTTPS server)");
    let resolved = &convo.resolved;
    // The ConvoAI environment and the rest come from convo.toml: there is no
    // page to choose on. Both /join and /leave use the same environment or
    // the agent gets stranded on the wrong SD-RTN.
    let start = convo
        .prepare(Choices::of_file(resolved))
        .await
        .map_err(|failure| Exit::of("atem serv convo", &failure))?;
    println!("  env:       {}", start.agent.env.name);
    println!("  /join URL: {}", convoai_url(&start.agent.env, &convo.path("join")));
    // Log the request body with secrets masked. Useful for diagnosing
    // mismatches (encryption_key present? geofence area? avatar shape?).
    {
        let mut masked = start.shown.clone();
        mask_secrets(&mut masked);
        match serde_json::to_string_pretty(&masked) {
            Ok(s)  => println!("  /join body (masked):\n{}", s),
            Err(_) => println!("  /join body: <serialization failed>"),
        }
    }
    let resp = convo.join(&start).await.map_err(anyhow::Error::msg)?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = start.agent.values.hide(&resp.text().await.unwrap_or_default());
        anyhow::bail!("agora /join failed: {} {}", status, body);
    }

    let body: serde_json::Value = resp.json().await?;
    let agent_id = body["agent_id"].as_str().unwrap_or("").to_string();
    println!("  agent_id:  {}", agent_id);
    println!("  name:      {}", start.name);
    println!("\nAgent running. SIGTERM (atem serv kill) or Ctrl+C to stop.");

    // Spawn a status poller that updates the registry JSON. Lets
    // `atem serv list` show whether each agent is RUNNING/IDLE/STOPPED
    // without each list call having to make a network round-trip.
    // Cadence comes from [atem].poll_interval_secs (default 60).
    let poller = spawn_status_poller(
        resolved.channel.clone(),
        convo.project.app_id().to_string(),
        agent_id.clone(),
        start.agent.token.clone(),
        start.agent.sent_env.clone(),
        resolved.poll_interval_secs,
    );

    // Block until SIGINT or SIGTERM. The daemon process is reaped via
    // SIGTERM by `atem serv kill`; tokio::signal::ctrl_c only
    // catches SIGINT on Unix, so listen for both.
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    println!("\nStopping agent...");
    // Its entry is this task's alone from here.
    poller.abort();
    let _ = poller.await;

    let leave_url = convoai_url(&start.agent.env, &convo.path(&format!("agents/{agent_id}/leave")));
    println!("/leave URL: {}", leave_url);
    match convo.leave(&start.agent, &agent_id).await {
        Ok(resp) => {
            println!("/leave:     {}", resp.status());
            // Best-effort cleanup of the registry entry so `atem serv list`
            // doesn't show a dead daemon. Id matches what the parent registered
            // (the channel name itself).
            let _ = crate::rtc_test_server::unregister_server(&resolved.channel);
        }
        // `serv kill` reads it, says it and removes the entry.
        Err(why) => {
            println!("{}", crate::rtc_test_server::not_told(&resolved.channel, &why));
            crate::rtc_test_server::update_entry(&resolved.channel, |entry| {
                entry.not_told = Some(why);
            });
        }
    }

    println!("Stopped.");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    access:     &crate::web_server::access::AccessCode,
    convo:      &Convo,
    state:      Arc<Mutex<Option<Running>>>,
    history:    Arc<Mutex<std::collections::VecDeque<HistoryEntry>>>,
    attach_mode: bool,
) -> Result<()> {
    use crate::web_server::request::{read_full_http_request, send_response};
    let resolved = &convo.resolved;
    let buf = match read_full_http_request(&mut stream).await {
        Ok(Some(b)) => b,
        _ => return Ok(()),
    };
    let request = String::from_utf8_lossy(&buf);
    if !crate::web_server::access::admit(&mut stream, access, &request).await? {
        return Ok(());
    }
    let first = request.lines().next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        send_response(&mut stream, 400, "text/plain", b"Bad Request").await?;
        return Ok(());
    }
    let (method, path) = (parts[0], parts[1]);
    match (method, path) {
        ("GET", "/") => {
            let html = build_html_page(&convo.project, resolved, attach_mode);
            send_response(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes()).await?;
        }
        ("GET", "/favicon.ico") => {
            // No icon yet — return 204 so the browser stops logging 404s.
            send_response(&mut stream, 204, "image/x-icon", b"").await?;
        }
        ("GET", "/vendor/agora-rtm-sdk.js") => {
            const RTM: &str = include_str!("../assets/agora-rtm-sdk.js");
            send_response(&mut stream, 200, "application/javascript; charset=utf-8", RTM.as_bytes()).await?;
        }
        ("GET", "/vendor/conversational-ai-api.js") => {
            const TOOLKIT: &str = include_str!("../assets/convo/conversational-ai-api.js");
            send_response(&mut stream, 200, "application/javascript; charset=utf-8", TOOLKIT.as_bytes()).await?;
        }
        ("POST", "/api/token") => {
            use crate::web_server::{request::extract_body, token_endpoint::handle_token_api};
            let body = extract_body(&request);
            // serv convo always issues RTC+RTM tokens — the ConvoAI toolkit
            // needs RTM for word-by-word transcription.
            handle_token_api(
                &mut stream, &body, &convo.project,
                3600,                                // 1h expiry
                true,                                // with_rtm
                Some(resolved.agent_user_id.as_str()),
            ).await?;
        }
        ("POST", "/api/convo/start") => {
            let body = crate::web_server::request::extract_body(&request);
            let req: serde_json::Value =
                serde_json::from_str(&body).unwrap_or(serde_json::json!({}));
            let include_avatar = req["avatar"].as_bool().unwrap_or(false);
            // Optional preset selected by the browser dropdown. Empty
            // string / missing key falls back to config-level preset.
            let preset_override: Option<String> = req["preset"]
                .as_str()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            // Optional RTC encryption from the page. Browser sends mode (1..=8),
            // key, and salt (base64 32 bytes for gcm2 modes). Empty key →
            // unencrypted (no `properties.rtc` block emitted).
            let enc_key: Option<String> = req["encryption_key"]
                .as_str()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            let enc_mode: Option<u8> = req["encryption_mode"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok());
            let enc_salt: Option<String> = req["encryption_salt"]
                .as_str()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            // Geofence — restrict media routing region. "GLOBAL" / empty
            // → no `properties.geofence` emitted (Agora's default).
            let geo_area: Option<String> = req["geofence_area"]
                .as_str()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("GLOBAL"));
            // ConvoAI environment — the browser sends the selected env name
            // ("ga" | "eap" | "hipaa" | custom); look it up in the resolved
            // environment list (host/prefix/headers/forcing). Unknown → the
            // configured default.
            let env: EnvDef = req["env"].as_str()
                .and_then(|name| resolved.environments.iter().find(|e| e.name == name).cloned())
                .unwrap_or_else(|| resolved.active_env());
            // Audio dump — opt-in debug knob, surfaces as
            // properties.parameters.enable_dump=true. Server-side capture;
            // retrieve via Agora support.
            let enable_dump = req["enable_dump"].as_bool().unwrap_or(false);

            // Only one agent at a time per process.
            {
                let st = state.lock().await;
                if let Some(running) = &*st {
                    let err = serde_json::json!({
                        "error": "agent already running",
                        "agent_id": running.agent_id,
                    });
                    crate::web_server::request::send_response(
                        &mut stream, 409, "application/json", err.to_string().as_bytes()
                    ).await?;
                    return Ok(());
                }
            }

            let start = match convo.prepare(Choices {
                env,
                include_avatar,
                preset: preset_override,
                encryption_mode: enc_mode,
                encryption_key: enc_key,
                encryption_salt: enc_salt,
                geofence_area: geo_area,
                enable_dump,
            }).await {
                Ok(start) => start,
                Err(failure) => {
                    let err = serde_json::json!({ "error": message(&failure) });
                    return send_response(
                        &mut stream, 500, "application/json", err.to_string().as_bytes()
                    ).await;
                }
            };

            let url = convoai_url(&start.agent.env, &convo.path("join"));
            history_push(&history, HistoryEntry {
                ts_ms: unix_ms(), kind: "request".into(),
                method: Some("POST".into()), url: url.clone(), status: None,
                body: serde_json::to_string_pretty(&start.shown)
                    .unwrap_or_else(|_| start.shown.to_string()),
            }).await;
            let resp = convo.join(&start).await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    let status_u16 = r.status().as_u16();
                    let raw = r.text().await.unwrap_or_default();
                    history_push(&history, HistoryEntry {
                        ts_ms: unix_ms(), kind: "response".into(),
                        method: None, url: url.clone(), status: Some(status_u16),
                        body: start.agent.values.hide(&raw),
                    }).await;
                    let body_json: serde_json::Value =
                        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    let agent_id = body_json["agent_id"].as_str().unwrap_or("").to_string();
                    let started = unix_secs();
                    let out = serde_json::json!({
                        "agent_id":   agent_id,
                        "name":       start.name,
                        "started_at": started,
                    });
                    *state.lock().await = Some(Running {
                        agent_id,
                        name: start.name,
                        started_at: started,
                        agent: Arc::new(start.agent),
                    });
                    crate::web_server::request::send_response(
                        &mut stream, 200, "application/json", out.to_string().as_bytes()
                    ).await?;
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let body = start.agent.values.hide(&r.text().await.unwrap_or_default());
                    history_push(&history, HistoryEntry {
                        ts_ms: unix_ms(), kind: "response".into(),
                        method: None, url: url.clone(), status: Some(status),
                        body: body.clone(),
                    }).await;
                    let err = serde_json::json!({
                        "error": format!("agora /join failed: {} {}", status, body),
                    });
                    crate::web_server::request::send_response(
                        &mut stream, status, "application/json", err.to_string().as_bytes()
                    ).await?;
                }
                Err(why) => {
                    let err = serde_json::json!({ "error": format!("request failed: {}", why) });
                    crate::web_server::request::send_response(
                        &mut stream, 502, "application/json", err.to_string().as_bytes()
                    ).await?;
                }
            }
        }

        ("POST", "/api/convo/stop") => {
            let Running { agent_id, agent, .. } = match state.lock().await.clone() {
                Some(running) => running,
                None => {
                    crate::web_server::request::send_response(
                        &mut stream, 200, "application/json",
                        b"{\"stopped\":true,\"note\":\"no agent\"}"
                    ).await?;
                    return Ok(());
                }
            };

            // Not told: it runs on, and Stop can be pressed again.
            let resp = match convo.leave(&agent, &agent_id).await {
                Ok(resp) => resp,
                Err(why) => {
                    let err = serde_json::json!({ "error": why });
                    return send_response(
                        &mut stream, 500, "application/json", err.to_string().as_bytes()
                    ).await;
                }
            };
            let url = convoai_url(&agent.env, &convo.path(&format!("agents/{agent_id}/leave")));
            history_push(&history, HistoryEntry {
                ts_ms: unix_ms(), kind: "request".into(),
                method: Some("POST".into()), url: url.clone(), status: None,
                body: "".into(),
            }).await;
            let status_u16 = resp.status().as_u16();
            let raw = resp.text().await.unwrap_or_default();
            history_push(&history, HistoryEntry {
                ts_ms: unix_ms(), kind: "response".into(),
                method: None, url: url.clone(), status: Some(status_u16),
                body: agent.values.hide(&raw),
            }).await;

            *state.lock().await = None;
            crate::web_server::request::send_response(
                &mut stream, 200, "application/json", b"{\"stopped\":true}"
            ).await?;
        }

        ("GET", "/api/convo/status") => {
            let st = state.lock().await.clone();
            let body = serde_json::json!({
                "running":           st.is_some(),
                "agent_id":          st.as_ref().map(|st| &st.agent_id),
                "name":              st.as_ref().map(|st| &st.name),
                "started_at":        st.as_ref().map(|st| st.started_at),
                "avatar_configured": resolved.avatar_configured,
            });
            crate::web_server::request::send_response(
                &mut stream, 200, "application/json", body.to_string().as_bytes()
            ).await?;
        }

        ("GET", "/api/convo/history") | ("GET", "/api/convo/history?full=1") => {
            // Process-lifetime log of every request/response atem has made
            // against Agora's ConvoAI REST endpoints. Bounded at
            // HISTORY_CAPACITY entries (oldest evicted). Consumed by the
            // "API History" button on the page: credentials masked (a
            // screen share shows none); `?full=1` (the "Copy with full
            // credentials" button) keeps them.
            let full = path.ends_with("?full=1");
            let entries: Vec<HistoryEntry> = history
                .lock()
                .await
                .iter()
                .cloned()
                .map(|e| if full { e } else { e.masked() })
                .collect();
            let body = serde_json::json!({ "entries": entries, "capacity": HISTORY_CAPACITY });
            crate::web_server::request::send_response(
                &mut stream, 200, "application/json", body.to_string().as_bytes()
            ).await?;
        }

        _ => {
            send_response(&mut stream, 404, "text/plain", b"Not Found").await?;
        }
    }
    Ok(())
}

/// Build the HTML for the root `/` page.
///
/// 3 blocks: General / RTC / ConvoAI. The visual style mirrors
/// `rtc_test_server::build_html_page` (same CSS, same slogan list, same
/// status-dot classes), but the RTC+RTM wiring and ConvoAI toolkit init
/// live in Task 14. This function only produces the static structure,
/// inline CSS, and the JS constants + input-seeding the page needs to
/// display correctly.
fn build_html_page(project: &Project, resolved: &ResolvedConfig, attach_mode: bool) -> String {
    let app_id = project.app_id();
    // Show the full App ID — operators frequently need to copy it
    // into Agora Console / SDK params, and the truncated `abc...wxyz`
    // form caused enough "is that the right project?" confusion.
    let app_id_display = app_id.to_string();
    let app_id_label = crate::web_server::html::app_id_label(project.connection());

    let channel   = resolved.channel.as_str();
    let rtc_uid   = resolved.rtc_user_id.as_str();
    let agent_uid = resolved.agent_user_id.as_str();
    // First entry of the comma-split list — used as a fallback display
    // value (e.g. when the page renders a label without checkboxes).
    let preset    = resolved.presets.first().cloned().unwrap_or_default();
    let avatar_ok = if resolved.avatar_configured { "true" } else { "false" };
    // JSON-encode the preset list so it embeds safely as a JS array
    // literal regardless of quotes / odd chars in preset names.
    let presets_js = serde_json::to_string(&resolved.presets)
        .unwrap_or_else(|_| "[]".to_string());
    // JSON-encode the avatar summary as a JS object (or null). Only
    // non-secret fields from [agent.avatar] — never `params`.
    let avatar_info_js = match &resolved.avatar_summary {
        Some(s) => serde_json::to_string(&serde_json::json!({
            "vendor":    s.vendor,
            "avatar_id": s.avatar_id,
        })).unwrap_or_else(|_| "null".to_string()),
        None => "null".to_string(),
    };
    // Environments for the radio group + endpoint preview. Only the fields
    // the page needs (host/prefix for the URL, force_* for locking); headers
    // are applied server-side and not exposed here.
    let environments_js = serde_json::to_string(
        &resolved.environments.iter().map(|e| serde_json::json!({
            "name":   e.name,
            "label":  e.label.clone().unwrap_or_else(|| e.name.to_uppercase()),
            "host":   e.host,
            "prefix": e.prefix,
            "force_geofence": e.force_geofence,
            "force_encryption_mode": e.force_encryption_mode,
        })).collect::<Vec<_>>()
    ).unwrap_or_else(|_| "[]".to_string());
    // Active-pipeline model summary (role/vendor/model/voice) for the UI.
    let models_js = serde_json::to_string(
        &resolved.models.iter().map(|m| serde_json::json!({
            "role":   m.role,
            "vendor": m.vendor,
            "model":  m.model,
            "voice":  m.voice,
        })).collect::<Vec<_>>()
    ).unwrap_or_else(|_| "[]".to_string());

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hello, Agora Convo AI</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #e6edf3; min-height: 100vh; }}
.header {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 12px 20px; display: flex; align-items: center; gap: 12px; }}
.header h1 {{ font-size: 16px; font-weight: 600; }}
.header .app-id {{ font-size: 12px; color: #7d8590; font-family: monospace; }}
.controls {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 12px 20px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.controls input {{ background: #0d1117; border: 1px solid #30363d; color: #e6edf3; padding: 6px 10px; border-radius: 6px; font-size: 14px; width: 180px; }}
#channelInput {{ width: 360px; }}
.controls input:focus {{ border-color: #58a6ff; outline: none; }}
.controls label {{ font-size: 12px; color: #7d8590; }}
.btn {{ padding: 6px 14px; border: 1px solid #30363d; border-radius: 6px; font-size: 13px; cursor: pointer; font-weight: 500; transition: 0.15s; }}
.btn-join {{ background: #238636; border-color: #238636; color: #fff; }}
.btn-join:hover {{ background: #2ea043; }}
.btn-leave {{ background: #da3633; border-color: #da3633; color: #fff; }}
.btn-leave:hover {{ background: #f85149; }}
.btn-mute {{ background: #21262d; color: #e6edf3; }}
.btn-mute:hover {{ background: #30363d; }}
.btn-mute.active {{ background: #da3633; border-color: #da3633; }}
.btn-stats {{ background: #1f6feb; border-color: #1f6feb; color: #fff; }}
.btn-stats:hover {{ background: #388bfd; }}
.btn-stats.active {{ background: #0969da; }}
.stats-panel, .history-panel {{ display: none; background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 10px 14px; margin: 8px 16px; font-size: 11px; font-family: monospace; color: #c9d1d9; line-height: 1.5; max-height: 260px; overflow-y: auto; white-space: pre-wrap; }}
.stats-panel.visible, .history-panel.visible {{ display: block; }}
.token-row {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 8px 20px; display: flex; align-items: center; gap: 10px; }}
.token-row label {{ font-size: 12px; color: #7d8590; white-space: nowrap; }}
.token-row textarea {{ background: #0d1117; border: 1px solid #30363d; color: #e6edf3; padding: 6px 10px; border-radius: 6px; font-size: 12px; font-family: monospace; flex: 1; resize: vertical; min-height: 32px; max-height: 120px; line-height: 1.4; }}
.token-row textarea:focus {{ border-color: #58a6ff; outline: none; }}
.token-row .btn {{ flex-shrink: 0; }}
.video-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 12px; padding: 16px; }}
.video-cell {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; position: relative; aspect-ratio: 16/9; }}
.video-cell > div {{ position: absolute; inset: 0; }}
.video-cell video {{ width: 100%; height: 100%; object-fit: cover; }}
.video-label {{ position: absolute; bottom: 8px; left: 8px; background: rgba(0,0,0,0.7); padding: 3px 8px; border-radius: 4px; font-size: 12px; color: #e6edf3; }}
.status-dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }}
.status-dot.disconnected {{ background: #7d8590; }}
.status-dot.connected {{ background: #3fb950; }}
.status-dot.connecting {{ background: #d29922; }}
.status-dot.idle {{ background: #7d8590; }}
.status-dot.transitioning {{ background: #d29922; }}
.copy-btn {{ background: none; border: 1px solid #555; color: #8b949e; padding: 2px 8px; border-radius: 4px; cursor: pointer; font-size: 12px; margin-left: 6px; }}
.copy-btn:hover {{ border-color: #58a6ff; color: #c9d1d9; }}
/* Block sections — General / RTC / ConvoAI */
.block {{ margin: 16px 20px; border: 1px solid #30363d; border-radius: 8px; background: #161b22; overflow: hidden; }}
.block-title {{ padding: 10px 16px; background: #1c2128; border-bottom: 1px solid #30363d; font-size: 14px; font-weight: 600; color: #c9d1d9; }}
.block .controls, .block .token-row {{ border-bottom: 1px solid #30363d; background: transparent; }}
.block .controls:last-child, .block .token-row:last-child {{ border-bottom: none; }}
.app-id-value {{ font-family: monospace; font-size: 13px; color: #c9d1d9; }}
.read-only-value {{ font-family: monospace; font-size: 13px; color: #c9d1d9; padding: 6px 0; }}
.btn:disabled {{ opacity: 0.5; cursor: not-allowed; }}
#slogan {{ font-size: 13px; font-weight: 400; color: #7d8590; }}
.header [data-atem-copy-link] {{ margin-left: auto; }}
/* ConvoAI transcription + events */
.convo-sub-title {{ padding: 8px 16px; background: #1c2128; border-top: 1px solid #30363d; border-bottom: 1px solid #30363d; font-size: 12px; font-weight: 500; color: #7d8590; text-transform: uppercase; letter-spacing: 0.5px; }}
#transcript {{ max-height: 400px; overflow-y: auto; padding: 8px 16px; font-size: 13px; line-height: 1.5; color: #e6edf3; scroll-behavior: smooth; }}
#transcript div {{ padding: 2px 0; }}
#transcript .user  {{ color: #79c0ff; }}
#transcript .agent {{ color: #3fb950; }}
#events {{ max-height: 160px; overflow-y: auto; padding: 8px 16px; font-size: 11px; font-family: monospace; color: #7d8590; }}
#events div {{ padding: 1px 0; }}
#events .info    {{ color: #7d8590; }}
#events .success {{ color: #3fb950; }}
#events .warning {{ color: #d29922; }}
#events .error   {{ color: #f85149; }}
.avatar-row {{ display: flex; align-items: center; gap: 8px; }}
.avatar-row input[type=checkbox]:disabled + label {{ color: #555; cursor: not-allowed; }}
</style>
<script src="https://download.agora.io/sdk/release/AgoraRTC_N-4.23.4.js"></script>
<script src="/vendor/agora-rtm-sdk.js"></script>
<script src="/vendor/conversational-ai-api.js"></script>
</head>
<body>

<div class="header">
  <h1>Welcome to Agora, <span id="slogan">real-time is the only time</span></h1>
  {copy}
</div>

<!-- ── General ─────────────────────────────────────────────────── -->
<section class="block">
  <h2 class="block-title">General</h2>
  <div class="controls">
    <label>{app_id_label}</label>
    <span class="app-id-value">{app_id_display}</span>
    <button class="copy-btn" onclick="copyText('{app_id}')">Copy</button>
  </div>
  <div class="controls">
    <label>Channel</label>
    <input id="channelInput" type="text" value="{channel}" placeholder="channel name">
  </div>
  <div class="token-row">
    <label>Access Token</label>
    <textarea id="tokenInput" rows="1" placeholder="Click Fetch to mint a token"></textarea>
    <button id="fetchBtn" class="btn btn-mute" onclick="fetchToken()">Fetch</button>
    <button class="copy-btn" onclick="copyText(document.getElementById('tokenInput').value)">Copy</button>
  </div>
  <div class="controls">
    <label>Encryption</label>
    <select id="encModeSelect" style="width:200px">
      <option value="0" selected>None</option>
      <option value="8">AES_256_GCM2</option>
      <option value="7">AES_128_GCM2</option>
      <option value="6">AES_256_GCM</option>
      <option value="5">AES_128_GCM</option>
      <option value="3">AES_256_XTS</option>
      <option value="1">AES_128_XTS</option>
      <option value="2">AES_128_ECB</option>
      <option value="4">SM4_128_ECB</option>
    </select>
    <input id="encKeyInput" type="text" placeholder="Encryption key (empty = unencrypted; same key used for local SDK + agent)" style="flex:1">
  </div>
  <div class="token-row" id="encSaltRow">
    <label>Salt</label>
    <textarea id="encSaltInput" rows="1" placeholder="Base64 32-byte salt (auto-generated; same value sent to agent)"></textarea>
    <button class="btn btn-mute" onclick="regenSalt()">Regen</button>
    <button class="copy-btn" onclick="copyText(document.getElementById('encSaltInput').value)">Copy</button>
  </div>
  <div class="controls">
    <label>Geofence</label>
    <select id="geoAreaSelect" style="width:200px">
      <option value="GLOBAL" selected>Global (no fence)</option>
      <option value="NORTH_AMERICA">North America</option>
      <option value="EUROPE">Europe</option>
      <option value="ASIA">Asia</option>
      <option value="JAPAN">Japan</option>
      <option value="INDIA">India</option>
    </select>
  </div>
</section>

<!-- ── RTC ─────────────────────────────────────────────────────── -->
<section class="block">
  <h2 class="block-title"><span class="status-dot disconnected" id="rtcDot"></span>RTC — <span id="rtcState" style="font-weight:400;color:#7d8590">Disconnected</span></h2>
  <div class="controls">
    <label>RTC User</label>
    <input id="uidInput" type="text" placeholder="auto" value="{rtc_uid}" style="width:100px">
    <button id="joinBtn"    class="btn btn-join"  onclick="doJoin()">Join</button>
    <button id="leaveBtn"   class="btn btn-leave" onclick="doLeave()" style="display:none">Leave</button>
    <button id="muteBtn"    class="btn btn-mute"  onclick="toggleMute()">Mute Mic</button>
    <button id="cameraBtn"  class="btn btn-mute"  onclick="toggleCamera()">Camera Off</button>
    <button id="statsBtn"   class="btn btn-stats" onclick="toggleStats()">Stats</button>
  </div>
  <div id="statsPanel" class="stats-panel"></div>
  <div class="video-grid">
    <!-- Both cells start hidden. #localCell becomes visible when the
         Camera button is ON; #agentCell becomes visible when the agent
         publishes a remote video track (e.g. avatar). -->
    <div class="video-cell" id="localCell" style="display:none">
      <div id="localVideo"></div>
      <span class="video-label">Local</span>
    </div>
    <div class="video-cell" id="agentCell" style="display:none">
      <div id="agentVideo"></div>
      <span class="video-label">Agent (avatar)</span>
    </div>
  </div>
</section>

<!-- ── ConvoAI ─────────────────────────────────────────────────── -->
<section class="block">
  <h2 class="block-title"><span class="status-dot idle" id="agentDot"></span>ConvoAI — <span id="agentState" style="font-weight:400;color:#7d8590">idle</span></h2>
  <div class="controls avatar-row">
    <label>Environment</label>
    <span id="envRadios"></span>
  </div>
  <div class="controls avatar-row">
    <label>Endpoint</label>
    <span id="envUrlPreview" style="font-family:monospace;font-size:12px;color:#7d8590;word-break:break-all"></span>
  </div>
  <div style="font-size:12px;color:#7d8590;padding-left:16px">
    The environment sets the ConvoAI REST endpoint used for the agent's /join, /leave, and
    status calls. Pick one — GA (general availability), EAP (Early Access Preview, for
    live/MLLM models), or HIPAA — and the URL above updates to what atem will call.
  </div>
  <div id="envHint" style="font-size:12px;color:#7d8590;padding-left:16px"></div>
  <div class="controls avatar-row" style="align-items:flex-start">
    <label>Models</label>
    <div id="modelInfo" style="display:inline-flex;flex-direction:column;gap:2px;font-family:monospace;font-size:12px;color:#7d8590"></div>
  </div>
  <div class="controls">
    <label>Agent User</label>
    <span id="agentUidDisplay" class="read-only-value">—</span>
  </div>
  <div class="controls">
    <label>Presets</label>
    <div id="presetCheckboxes"
         style="display:inline-flex;flex-wrap:wrap;gap:10px 14px;align-items:center;font-size:13px;width:fit-content"></div>
  </div>
  <div class="controls avatar-row">
    <label for="avatarCheckbox">Enable Avatar</label>
    <input type="checkbox" id="avatarCheckbox">
  </div>
  <div class="controls avatar-row">
    <label for="audioDumpCheckbox">Audio Dump</label>
    <input type="checkbox" id="audioDumpCheckbox">
    <span style="font-size:12px;color:#7d8590">
      Sends `parameters.enable_dump=true` so Agora captures agent-side audio for debugging.
      Retrieve via Agora Support.
    </span>
  </div>
  <div class="controls" id="avatarInfo"
       style="flex-direction:column;align-items:flex-start;gap:4px;padding-left:16px;color:#7d8590;font-family:monospace;font-size:12px">
    <!-- Filled by JS from AVATAR_INFO. Shows non-secret fields from
         [agent.avatar], or a note when the block is absent. -->
  </div>
  <div class="controls">
    <button id="startAgentBtn" class="btn btn-join" onclick="startAgent()">Start Agent</button>
    <button id="stopAgentBtn"  class="btn btn-leave" onclick="stopAgent()"  style="display:none">Stop Agent</button>
    <button id="historyBtn"    class="btn btn-stats" onclick="toggleHistory()">API History</button>
    <button id="historyCopyBtn" class="btn btn-stats" onclick="copyFullHistory()" style="display:none" title="Credentials are masked on screen; this copies the requests with them">Copy with full credentials</button>
  </div>
  <div id="historyPanel" class="history-panel"></div>
  <div class="convo-sub-title">Live transcription</div>
  <div id="transcript"></div>
  <div class="convo-sub-title">Events</div>
  <div id="events"></div>
</section>

<script>
// Constants populated from the server's ResolvedConfig.
const APP_ID      = "{app_id}";
const CHANNEL     = "{channel}";
const RTC_UID     = "{rtc_uid}";
const AGENT_UID   = "{agent_uid}";
const PRESET      = "{preset}";
const PRESETS     = {presets_js};    // e.g. ["expertise_ai_poc", ...] or []
const AVATAR_OK   = {avatar_ok};     // [agent.avatar] block present in TOML
const AVATAR_INFO = {avatar_info_js};  // {{vendor, avatar_id}} or null

// Defaults from convo.toml. Pre-fill the form fields on load; user
// can still override via the browser controls.
const ENVIRONMENTS     = {environments_js};  // [{{name,label,host,prefix,force_geofence,force_encryption_mode}}]
const MODELS           = {models_js};        // [{{role,vendor,model,voice}}] for the active pipeline
const DEFAULT_ENV      = "{default_env}";     // selected env name
const DEFAULT_GEOFENCE = "{default_geofence}";
const DEFAULT_ENC_MODE = {default_enc_mode};
const DEFAULT_ENC_KEY  = "{default_enc_key}";
const DEFAULT_ENC_SALT = "{default_enc_salt}";
const ATTACH_MODE      = {attach_mode};   // True → daemon owns the agent; UI hides Start/Stop.
const DEFAULT_ENABLE_AVATAR = {default_enable_avatar};  // From convo.toml's `enable_avatar`.

// ── Encryption helpers ───────────────────────────────────────────
// Mode IDs match the Agora ConvoAI REST API integer table; the strings
// are what AgoraRTC.setEncryptionConfig expects. The same key+salt is
// sent to /api/convo/start so the agent joins encrypted with matching
// params; otherwise audio comes back as noise / silence.
const ENC_MODE_NAMES = {{
  1: 'aes-128-xts', 2: 'aes-128-ecb', 3: 'aes-256-xts', 4: 'sm4-128-ecb',
  5: 'aes-128-gcm', 6: 'aes-256-gcm', 7: 'aes-128-gcm2', 8: 'aes-256-gcm2',
}};
function randSalt32() {{
  const a = new Uint8Array(32);
  crypto.getRandomValues(a);
  return a;
}}
function saltBase64(arr) {{
  let s = '';
  for (const b of arr) s += String.fromCharCode(b);
  return btoa(s);
}}
function saltFromBase64(b64) {{
  const bin = atob(b64);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}}
function regenSalt() {{
  document.getElementById('encSaltInput').value = saltBase64(randSalt32());
}}
// Salt only matters for gcm2 modes (7, 8). Hide the row + clear the
// value for any other mode so the UI shows only what's actually used.
function syncSaltRow() {{
  const id = parseInt(document.getElementById('encModeSelect').value, 10);
  const isGcm2 = id === 7 || id === 8;
  const row = document.getElementById('encSaltRow');
  const input = document.getElementById('encSaltInput');
  if (!row || !input) return;
  if (isGcm2) {{
    row.style.display = '';
    if (!input.value) input.value = saltBase64(randSalt32());
  }} else {{
    row.style.display = 'none';
    input.value = '';
  }}
}}
// Pre-fill geofence / encryption controls from convo.toml defaults
// emitted by the server. User can still override. (Env is handled by the
// radio group — see renderEnvRadios/syncEnv.)
function applyTomlDefaults() {{
  if (DEFAULT_ENABLE_AVATAR) document.getElementById('avatarCheckbox').checked = true;
  if (DEFAULT_GEOFENCE) document.getElementById('geoAreaSelect').value = DEFAULT_GEOFENCE;
  // Respect a configured [atem.encryption] (mode>0) on load for ANY env — it's
  // the persistent choice. HIPAA additionally forces + generates a key/salt
  // via syncEnv when nothing is configured.
  if (DEFAULT_ENC_MODE > 0) {{
    document.getElementById('encModeSelect').value = String(DEFAULT_ENC_MODE);
    document.getElementById('encKeyInput').value   = DEFAULT_ENC_KEY;
    document.getElementById('encSaltInput').value  = DEFAULT_ENC_SALT;
  }}
}}

// Attach mode: a background daemon already owns the agent on this
// channel. Hide Start/Stop because /api/convo/start would create a
// SECOND agent on the same channel, which Agora rejects. Also lock
// every agent-creation knob — these are baked into the live agent at
// /join time and cannot be changed mid-flight; leaving them editable
// would just mislead the operator.
function applyAttachMode() {{
  if (!ATTACH_MODE) return;
  const startBtn = document.getElementById('startAgentBtn');
  const stopBtn  = document.getElementById('stopAgentBtn');
  if (startBtn) startBtn.style.display = 'none';
  if (stopBtn)  stopBtn.style.display  = 'none';
  // These are settable only at /join time — the daemon already used
  // whatever convo.toml had when it spawned. Disable so the operator
  // doesn't think toggling them affects the live agent.
  const lockIds = [
    'avatarCheckbox', 'audioDumpCheckbox',
    'geoAreaSelect',  'encModeSelect',
    'encKeyInput',    'encSaltInput',
  ];
  for (const id of lockIds) {{
    const el = document.getElementById(id);
    if (!el) continue;
    if (el.tagName === 'INPUT' && el.type === 'text') el.readOnly = true;
    else el.disabled = true;
  }}
  // Env radios + preset checkboxes are populated dynamically; lock them too.
  document.querySelectorAll('input[name=convoEnv]').forEach((r) => {{ r.disabled = true; }});
  document.querySelectorAll('#presetCheckboxes input[type=checkbox]')
    .forEach((cb) => {{ cb.disabled = true; }});
  setAgentDot('connected', 'attached (daemon owns agent)');
  logEvent('Attach mode: agent is owned by a background daemon. Use `atem serv kill` to /leave.', 'info');
  logEvent('Agent-creation controls (environment, avatar, encryption, presets, geofence, dump) are locked — they were set when the daemon spawned.', 'info');
}}
window.addEventListener('DOMContentLoaded', () => {{
  renderEnvRadios();
  renderModels();
  applyTomlDefaults();
  applyAttachMode();
  document.getElementById('encModeSelect').addEventListener('change', () => {{ syncSaltRow(); updateEnvPreview(); }});
  syncSaltRow();
  // Apply the selected env's forcing on load without clearing any
  // convo.toml-configured encryption (clearOnUnforce=false).
  syncEnv(false);
}});

// Generate a short random encryption key (8 decimal digits) for
// HIPAA mode. Easy to read/share for testing; not cryptographically
// strong — for production use, replace with a 32-byte key.
function genHipaaKey() {{
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(a[0] % 100000000).padStart(8, '0');
}}

// Render one radio per environment (built-in ga/eap/hipaa + any
// [[atem.environments]]). Selecting one drives the endpoint preview and
// forcing (syncEnv). Single-select — one environment at a time.
// Show the active pipeline's model(s): one line per service, each
// "ROLE: vendor · model · voice <id>". Cascaded → LLM/ASR/TTS; MLLM → one.
function renderModels() {{
  const box = document.getElementById('modelInfo');
  if (!box) return;
  box.innerHTML = '';
  if (!MODELS || MODELS.length === 0) {{
    box.textContent = '(no model configured)';
    return;
  }}
  for (const m of MODELS) {{
    const bits = [];
    if (m.vendor) bits.push(m.vendor);
    if (m.model)  bits.push(m.model);
    if (m.voice)  bits.push('voice ' + m.voice);
    const line = document.createElement('div');
    line.textContent = m.role + ': ' + (bits.length ? bits.join(' · ') : '(unset)');
    box.appendChild(line);
  }}
}}

function renderEnvRadios() {{
  const box = document.getElementById('envRadios');
  box.innerHTML = '';
  for (const e of ENVIRONMENTS) {{
    const label = document.createElement('label');
    label.style.marginRight = '14px';
    const radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = 'convoEnv';
    radio.value = e.name;
    if (e.name === DEFAULT_ENV) radio.checked = true;
    radio.addEventListener('change', () => syncEnv(true));
    label.appendChild(radio);
    label.appendChild(document.createTextNode(' ' + (e.label || e.name.toUpperCase())));
    box.appendChild(label);
  }}
  if (!document.querySelector('input[name=convoEnv]:checked')) {{
    const first = document.querySelector('input[name=convoEnv]');
    if (first) first.checked = true;
  }}
}}

function selectedEnvName() {{
  const r = document.querySelector('input[name=convoEnv]:checked');
  return r ? r.value : (ENVIRONMENTS[0] ? ENVIRONMENTS[0].name : 'ga');
}}
function selectedEnv() {{
  const n = selectedEnvName();
  return ENVIRONMENTS.find((e) => e.name === n) || ENVIRONMENTS[0] || {{ host: '', prefix: 'api' }};
}}

// Endpoint preview: host + prefix + .../projects/<APP_ID> (no /join, /leave).
function updateEnvPreview() {{
  const e = selectedEnv();
  const host = (e.host || '').replace(/\/+$/, '');
  const prefix = (e.prefix || '').replace(/^\/+|\/+$/g, '');
  document.getElementById('envUrlPreview').textContent =
    host + '/' + prefix + '/conversational-ai-agent/v2/projects/' + APP_ID;
  const hint = document.getElementById('envHint');
  if (e.force_geofence || e.force_encryption_mode) {{
    hint.textContent = 'This environment forces + locks geofence/encryption below. Contact Agora Support to enable it for your project first.';
  }} else if (e.name === 'eap') {{
    hint.textContent = 'Early Access Preview endpoint — requires project allowlisting; atem sends the `agora-feature: live-models` header.';
  }} else {{
    hint.textContent = '';
  }}
}}

// Apply the selected environment. An env with force_geofence /
// force_encryption_mode (e.g. HIPAA) pins + locks those controls with a
// generated key + fresh salt; others leave them choose-able. On an explicit
// env change (clearOnUnforce = true), switching to a non-forcing env resets
// encryption to None; on initial load (false) convo.toml encryption survives.
function syncEnv(clearOnUnforce) {{
  const e = selectedEnv();
  const geo = document.getElementById('geoAreaSelect');
  const mode = document.getElementById('encModeSelect');
  const key = document.getElementById('encKeyInput');
  const salt = document.getElementById('encSaltInput');
  const forces = !!(e.force_geofence || e.force_encryption_mode);
  if (forces) {{
    if (e.force_geofence) geo.value = e.force_geofence;
    if (e.force_encryption_mode) {{
      mode.value = String(e.force_encryption_mode);
      if (!key.value) key.value = genHipaaKey();
      syncSaltRow();
      if (!salt.value) salt.value = saltBase64(randSalt32());
    }}
    geo.disabled = mode.disabled = key.readOnly = salt.readOnly = true;
  }} else {{
    geo.disabled = mode.disabled = false;
    key.readOnly = salt.readOnly = false;
    if (clearOnUnforce) {{
      // Switching to a non-forcing env: fall back to the convo.toml
      // encryption if configured (respect the persistent choice), else none.
      if (DEFAULT_ENC_MODE > 0) {{
        mode.value = String(DEFAULT_ENC_MODE);
        key.value  = DEFAULT_ENC_KEY;
        salt.value = DEFAULT_ENC_SALT;
      }} else {{
        mode.value = '0'; key.value = ''; salt.value = '';
      }}
    }}
    syncSaltRow();
  }}
  updateEnvPreview();
}}

function copyText(text) {{
  if (!text) return;
  navigator.clipboard.writeText(text).catch(() => {{}});
}}

function logEvent(msg, cls) {{
  const el = document.getElementById('events');
  const d  = document.createElement('div');
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  const ms = String(now.getMilliseconds()).padStart(3, '0');
  d.textContent = hh + ':' + mm + ':' + ss + '.' + ms + '  ' + msg;
  if (cls) d.className = cls;
  el.appendChild(d);
  // Cap at ~200 entries — oldest first.
  while (el.childElementCount > 200) el.removeChild(el.firstChild);
  requestAnimationFrame(() => {{ el.scrollTop = el.scrollHeight; }});
}}

// ── Session state ────────────────────────────────────────────────
let rtcClient  = null;   // AgoraRTC client
let localAudio = null;
let localVideo = null;
let audioMuted = false;
let rtm        = null;   // AgoraRTM.RTM instance
let convoApi   = null;   // ConversationalAIAPI singleton
let rtcJoined  = false;
let agentRunning = false;
let avatarWatchdog = null;   // setTimeout handle; fires if no remote video

// Mirror the server-side RtcAccount::parse rules exactly:
//   - all digits (within u32) → int uid
//   - `s/` prefix             → string account (prefix stripped)
//   - anything else           → string account
// Never silently coerces "423dd" to 423 like parseInt does.
function classifyUid(raw) {{
  if (!raw) return {{ kind: 'int', num: 0, account: '',  tokenArg: '0',   joinArg: null,  label: 'int (auto)' }};
  if (raw.startsWith('s/')) {{
    const stripped = raw.slice(2);
    return {{ kind: 'str', num: 0, account: stripped, tokenArg: raw, joinArg: stripped, label: 'string account' }};
  }}
  if (/^\d+$/.test(raw)) {{
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0 && n <= 4294967295) {{
      return {{ kind: 'int', num: n, account: '', tokenArg: String(n), joinArg: n, label: 'int' }};
    }}
  }}
  return {{ kind: 'str', num: 0, account: raw, tokenArg: raw, joinArg: raw, label: 'string account' }};
}}

// Return the string form of the local uid used for RTM login. The RTM user
// must match the `rtm_user_id` baked into the token, so we pass this value
// to the /api/token endpoint AND to `new AgoraRTM.RTM(appId, uid)`.
function rtmUserIdForLocal() {{
  const k = classifyUid(document.getElementById('uidInput').value.trim() || RTC_UID);
  return k.kind === 'int' ? String(k.num) : k.account;
}}

function setRtcDot(cls, label) {{
  const dot = document.getElementById('rtcDot');
  dot.className = 'status-dot ' + cls;
  document.getElementById('rtcState').textContent = label;
}}
function setAgentDot(cls, label) {{
  const dot = document.getElementById('agentDot');
  dot.className = 'status-dot ' + cls;
  document.getElementById('agentState').textContent = label;
}}

// Toolkit state string → dot class.
function mapState(s) {{
  if (!s || s === 'idle') return 'idle';
  // listening / thinking / speaking / silent → active (connected)
  return 'connected';
}}

async function fetchToken() {{
  const channel  = document.getElementById('channelInput').value.trim() || CHANNEL;
  const uidInput = document.getElementById('uidInput').value.trim();
  const uidKind  = classifyUid(uidInput);

  // We MUST send our own rtm_user_id so the minted token's RTM pin matches
  // the (uid) we'll use to log into RTM from this browser. The server's
  // default_rtm_user is the agent's uid — if we omitted this field, the
  // token would be pinned to the agent, and our RTM login would fail.
  const body = {{
    channel: channel,
    uid: uidKind.tokenArg,
    rtm_user_id: rtmUserIdForLocal(),
  }};

  try {{
    const resp = await fetch('/api/token', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(body),
    }});
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    document.getElementById('tokenInput').value = data.token;
    logEvent('Token fetched (RTC + RTM, rtm_user_id=' + (data.rtm_user_id || '?') + ')', 'success');
  }} catch (err) {{
    logEvent('Fetch token error: ' + err.message, 'error');
  }}
}}

async function doJoin() {{
  if (rtcJoined) {{ logEvent('Already joined', 'warning'); return; }}

  if (!document.getElementById('tokenInput').value.trim()) {{
    await fetchToken();
  }}
  const token = document.getElementById('tokenInput').value.trim();
  if (!token) {{ logEvent('No token — aborting join', 'error'); return; }}

  const channel  = document.getElementById('channelInput').value.trim() || CHANNEL;
  const uidInput = document.getElementById('uidInput').value.trim();
  const uidKind  = classifyUid(uidInput);
  const joinUid  = uidKind.joinArg;

  setRtcDot('connecting', 'Connecting...');
  logEvent('Joining channel ' + channel + ' uid=' + (joinUid === null ? 'auto' : joinUid)
      + ' (' + uidKind.label + ')');

  try {{
    // Toolkit requirement: enable audio-PTS metadata BEFORE creating the client.
    // Old SDKs may not have this parameter — log a warning and keep going.
    try {{
      if (typeof AgoraRTC.setParameter === 'function') {{
        AgoraRTC.setParameter('ENABLE_AUDIO_PTS_METADATA', true);
      }} else {{
        logEvent('AgoraRTC.setParameter not available — ENABLE_AUDIO_PTS_METADATA skipped', 'warning');
      }}
    }} catch (e) {{
      logEvent('setParameter ENABLE_AUDIO_PTS_METADATA failed: ' + e.message, 'warning');
    }}

    // Geofence — restrict local SDK media routing. Must be set BEFORE
    // createClient. The same area is forwarded to /api/convo/start so
    // the agent stays in the same region.
    const geoArea = document.getElementById('geoAreaSelect').value;
    if (geoArea && geoArea !== 'GLOBAL') {{
      AgoraRTC.setArea({{ areaCode: geoArea }});
      logEvent('Geofence: ' + geoArea);
    }}

    rtcClient = AgoraRTC.createClient({{ mode: 'rtc', codec: 'vp8' }});

    rtcClient.on('user-published', async (user, mediaType) => {{
      try {{
        await rtcClient.subscribe(user, mediaType);
      }} catch (e) {{
        logEvent('Subscribe failed for ' + user.uid + ' (' + mediaType + '): ' + e.message, 'error');
        return;
      }}
      logEvent('Subscribed to ' + user.uid + ' (' + mediaType + ')', 'success');
      if (mediaType === 'audio') {{
        user.audioTrack && user.audioTrack.play();
      }}
      if (mediaType === 'video') {{
        const cell = document.getElementById('agentCell');
        cell.style.display = '';
        if (user.videoTrack) user.videoTrack.play('agentVideo');
        if (avatarWatchdog) {{ clearTimeout(avatarWatchdog); avatarWatchdog = null; }}
        logEvent('Avatar video playing', 'success');
      }}
    }});
    rtcClient.on('user-unpublished', (user, mediaType) => {{
      if (mediaType === 'video') {{
        document.getElementById('agentCell').style.display = 'none';
      }}
    }});
    rtcClient.on('user-joined', (user) => {{
      logEvent('Remote uid=' + user.uid + ' joined');
    }});
    rtcClient.on('user-left', (user) => {{
      logEvent('Remote uid=' + user.uid + ' left');
    }});
    // audio-pts counter — the ConversationalAIAPI toolkit relies on
    // this event for word-by-word timing. If the counter stays at 0,
    // PTS metadata isn't flowing from the agent's audio stream and
    // word mode can't reveal words progressively.
    window.__ptsCount = 0;
    rtcClient.on('audio-pts', (pts) => {{
      window.__ptsCount += 1;
      if (window.__ptsCount === 1) {{
        logEvent('audio-pts: first PTS=' + pts + ' — word-by-word sync active', 'success');
      }}
      if (window.__ptsCount % 100 === 0) {{
        logEvent('audio-pts: count=' + window.__ptsCount + ' latest=' + pts);
      }}
    }});
    rtcClient.on('connection-state-change', (cur, prev) => {{
      logEvent('RTC: ' + prev + ' -> ' + cur);
      if (cur === 'CONNECTED') setRtcDot('connected', 'Connected');
      else if (cur === 'RECONNECTING') setRtcDot('connecting', 'Reconnecting...');
      else if (cur === 'DISCONNECTED') setRtcDot('disconnected', 'Disconnected');
    }});

    // Encryption (must be configured BEFORE rtcClient.join). Empty key →
    // no encryption. The same key+salt is sent to /api/convo/start so
    // the agent joins encrypted with matching params.
    const encModeId = parseInt(document.getElementById('encModeSelect').value, 10);
    const encKey    = document.getElementById('encKeyInput').value;
    if (encModeId !== 0 && encKey) {{
      const modeStr = ENC_MODE_NAMES[encModeId];
      const isGcm2  = encModeId === 7 || encModeId === 8;
      if (isGcm2) {{
        const saltB64 = document.getElementById('encSaltInput').value.trim();
        let salt;
        try {{ salt = saltFromBase64(saltB64); }}
        catch (e) {{ logEvent('Salt is not valid base64', 'error'); return; }}
        if (salt.length !== 32) {{
          logEvent('Salt must decode to 32 bytes (got ' + salt.length + ')', 'error');
          return;
        }}
        rtcClient.setEncryptionConfig(modeStr, encKey, salt);
        logEvent('Encryption: ' + modeStr + ' (salt: ' + saltB64.slice(0, 12) + '…)');
      }} else {{
        rtcClient.setEncryptionConfig(modeStr, encKey);
        logEvent('Encryption: ' + modeStr);
      }}
    }}

    const joinedUid = await rtcClient.join(APP_ID, channel, token, joinUid);
    logEvent('Joined as uid ' + joinedUid, 'success');

    // Local mic — best effort. Voice agent doesn't need local video.
    try {{
      localAudio = await AgoraRTC.createMicrophoneAudioTrack();
      await rtcClient.publish([localAudio]);
      logEvent('Published local audio', 'success');
    }} catch (e) {{
      logEvent('No microphone — joined as listener: ' + e.message, 'warning');
    }}

    // RTM v2 login, using OUR stringified uid so it matches the token's RTM pin.
    try {{
      if (!window.AgoraRTM) throw new Error('RTM SDK not loaded');
      const rtmUser = rtmUserIdForLocal();
      // useStringUserId:true matches the working Agora ConvoAI coding-assistant
      // demo. Without it the SDK treats the uid as numeric and message/
      // presence routing misbehaves when our uid doesn't parse as an int.
      rtm = new AgoraRTM.RTM(APP_ID, rtmUser, {{ useStringUserId: true }});
      rtm.addEventListener('status', (evt) => {{
        logEvent('RTM status: ' + evt.state + (evt.reason ? ' (' + evt.reason + ')' : ''));
      }});
      await rtm.login({{ token }});
      logEvent('RTM logged in as ' + rtmUser, 'success');
      // Subscribe to the RTM channel. The ConvoAI toolkit only LISTENS
      // for MESSAGE events; it does NOT issue the subscribe itself.
      // Match the upstream Conversational-AI-Demo's default call
      // (withMessage + withPresence). Projects without Presence enabled
      // log a non-fatal -13001 warning but the subscribe still succeeds.
      try {{
        await rtm.subscribe(channel, {{
          withMessage:  true,
          withPresence: true,
        }});
        logEvent('RTM subscribed to channel ' + channel, 'success');
      }} catch (subErr) {{
        logEvent('RTM subscribe failed: ' + subErr.message, 'error');
      }}
    }} catch (e) {{
      logEvent('RTM login failed: ' + e.message, 'error');
    }}

    rtcJoined = true;
    setRtcDot('connected', 'Connected');
    document.getElementById('joinBtn').style.display  = 'none';
    document.getElementById('leaveBtn').style.display = '';
  }} catch (err) {{
    logEvent('Join error: ' + err.message, 'error');
    setRtcDot('disconnected', 'Error');
  }}
}}

async function doLeave() {{
  if (avatarWatchdog) {{ clearTimeout(avatarWatchdog); avatarWatchdog = null; }}
  try {{
    if (agentRunning) {{
      try {{ await stopAgent(); }} catch (_) {{}}
    }}
    if (convoApi) {{
      try {{ convoApi.destroy(); }} catch (_) {{}}
      convoApi = null;
    }}
    if (rtm) {{
      try {{ await rtm.unsubscribe(CHANNEL); }} catch (_) {{}}
      try {{ await rtm.logout(); }} catch (_) {{}}
      rtm = null;
    }}
    if (localAudio) {{ localAudio.close(); localAudio = null; }}
    if (localVideo) {{ localVideo.close(); localVideo = null; }}
    if (rtcClient) {{
      try {{ await rtcClient.leave(); }} catch (_) {{}}
      rtcClient = null;
    }}
    rtcJoined = false;
    audioMuted = false;
    const muteBtn = document.getElementById('muteBtn');
    muteBtn.classList.remove('active');
    muteBtn.textContent = 'Mute Mic';
    const camBtn = document.getElementById('cameraBtn');
    if (camBtn) {{
      camBtn.classList.remove('active');
      camBtn.textContent = 'Camera Off';
    }}
    const localDiv = document.getElementById('localVideo');
    if (localDiv) localDiv.innerHTML = '';
    document.getElementById('localCell').style.display = 'none';
    document.getElementById('agentCell').style.display = 'none';

    setRtcDot('disconnected', 'Disconnected');
    if (!agentRunning) setAgentDot('idle', 'idle');
    document.getElementById('joinBtn').style.display  = '';
    document.getElementById('leaveBtn').style.display = 'none';
    logEvent('Left channel');
  }} catch (err) {{
    logEvent('Leave error: ' + err.message, 'error');
  }}
}}

async function toggleMute() {{
  if (!rtcClient) return;
  const btn = document.getElementById('muteBtn');
  if (!localAudio) {{
    try {{
      localAudio = await AgoraRTC.createMicrophoneAudioTrack();
      await rtcClient.publish([localAudio]);
      audioMuted = false;
      btn.classList.remove('active');
      btn.textContent = 'Mute Mic';
      logEvent('Microphone enabled', 'success');
    }} catch (e) {{
      logEvent('Cannot access microphone: ' + e.message, 'error');
    }}
    return;
  }}
  audioMuted = !audioMuted;
  await localAudio.setEnabled(!audioMuted);
  btn.classList.toggle('active', audioMuted);
  btn.textContent = audioMuted ? 'Unmute Mic' : 'Mute Mic';
}}

// Local camera toggle. OFF by default — avatar agents publish remote
// video on their side; the user only needs a local camera if they
// want to show themselves (optional). Click to start; click again
// to stop and close the track.
async function toggleCamera() {{
  if (!rtcClient) {{
    logEvent('Join RTC first, then toggle Camera.', 'warning');
    return;
  }}
  const btn = document.getElementById('cameraBtn');
  if (!localVideo) {{
    try {{
      localVideo = await AgoraRTC.createCameraVideoTrack();
      await rtcClient.publish([localVideo]);
      document.getElementById('localCell').style.display = '';
      localVideo.play('localVideo');
      btn.classList.add('active');
      btn.textContent = 'Camera On';
      logEvent('Local camera enabled', 'success');
    }} catch (e) {{
      logEvent('Cannot access camera: ' + e.message, 'error');
      localVideo = null;
    }}
    return;
  }}
  try {{
    await rtcClient.unpublish([localVideo]);
    localVideo.close();
    localVideo = null;
    const inner = document.getElementById('localVideo');
    if (inner) inner.innerHTML = '';
    document.getElementById('localCell').style.display = 'none';
    btn.classList.remove('active');
    btn.textContent = 'Camera Off';
    logEvent('Local camera disabled');
  }} catch (e) {{
    logEvent('Camera toggle error: ' + e.message, 'error');
  }}
}}

// ── Stats panel (RTC side) ──────────────────────────────────────
// Mirrors `serv rtc`'s Stats button: every 1s, pulls rtcClient's
// RTC stats and renders them. Click again to stop + collapse.
let statsInterval = null;
function toggleStats() {{
  const panel = document.getElementById('statsPanel');
  const btn   = document.getElementById('statsBtn');
  const visible = panel.classList.toggle('visible');
  btn.classList.toggle('active', visible);
  if (visible) {{
    updateStats();
    statsInterval = setInterval(updateStats, 1000);
  }} else {{
    clearInterval(statsInterval);
    statsInterval = null;
  }}
}}
async function updateStats() {{
  const panel = document.getElementById('statsPanel');
  if (!rtcClient) {{ panel.textContent = 'Not joined — click Join first.'; return; }}
  try {{
    const r = rtcClient.getRTCStats();
    const la = localAudio ? rtcClient.getLocalAudioStats() : null;
    const lv = localVideo ? rtcClient.getLocalVideoStats() : null;
    let text = '';
    text += 'Duration:      ' + (r.Duration || 0) + ' s\n';
    text += 'Users in room: ' + (r.UserCount || 0) + '\n';
    text += 'Send bitrate:  ' + (((r.SendBitrate || 0) / 1000).toFixed(0)) + ' kbps\n';
    text += 'Recv bitrate:  ' + (((r.RecvBitrate || 0) / 1000).toFixed(0)) + ' kbps\n';
    text += 'RTT:           ' + (r.RTT || 0) + ' ms\n';
    text += 'Packet loss:   tx=' + (r.OutgoingAvailableBandwidth || 0) + ' rx=' + (r.RecvType || '') + '\n';
    if (la) {{
      text += '\n[local audio]\n';
      text += 'codec=' + (la.codecType || '?') + '  sendBitrate=' + ((la.sendBitrate || 0) / 1000).toFixed(0) + ' kbps\n';
      text += 'sendVolumeLevel=' + (la.sendVolumeLevel || 0) + '\n';
    }}
    if (lv) {{
      text += '\n[local video]\n';
      text += (lv.sendResolutionWidth || '?') + 'x' + (lv.sendResolutionHeight || '?')
           + ' @ ' + (lv.sendFrameRate || 0) + 'fps, '
           + ((lv.sendBitrate || 0) / 1000).toFixed(0) + ' kbps\n';
    }}
    panel.textContent = text;
  }} catch (e) {{
    panel.textContent = 'Stats error: ' + e.message;
  }}
}}

// ── API history panel (ConvoAI REST calls) ──────────────────────
// Fetches /api/convo/history (process-lifetime ring buffer) and
// renders each entry. Click again to collapse.
async function toggleHistory() {{
  const panel = document.getElementById('historyPanel');
  const btn   = document.getElementById('historyBtn');
  const visible = panel.classList.toggle('visible');
  btn.classList.toggle('active', visible);
  document.getElementById('historyCopyBtn').style.display = visible ? '' : 'none';
  if (visible) await refreshHistory();
}}
// The history as text, one block per request or response.
function formatHistory(entries) {{
  const fmt = (e) => {{
    const ts = new Date(e.ts_ms).toISOString().slice(11, 23);
    const head = e.kind === 'request'
      ? '→ ' + (e.method || 'POST') + ' ' + e.url
      : '← ' + (e.status || '') + ' ' + e.url;
    let body = e.body || '';
    // Pretty-print JSON bodies that came back as raw strings.
    try {{
      if (body && (body.trim().startsWith('{{') || body.trim().startsWith('['))) {{
        body = JSON.stringify(JSON.parse(body), null, 2);
      }}
    }} catch (_) {{}}
    return '[' + ts + '] ' + head + (body ? '\n' + body : '');
  }};
  return entries.map(fmt).join('\n\n');
}}
// Credentials stay masked on screen; this copies them in full.
async function copyFullHistory() {{
  const btn = document.getElementById('historyCopyBtn');
  try {{
    const r = await fetch('/api/convo/history?full=1');
    const data = await r.json();
    await navigator.clipboard.writeText(formatHistory(data.entries || []));
    btn.textContent = 'Copied';
  }} catch (e) {{
    btn.textContent = 'Copy failed';
  }}
  setTimeout(() => {{ btn.textContent = 'Copy with full credentials'; }}, 2000);
}}
async function refreshHistory() {{
  const panel = document.getElementById('historyPanel');
  try {{
    const r = await fetch('/api/convo/history');
    const data = await r.json();
    const entries = data.entries || [];
    if (entries.length === 0) {{
      panel.textContent = '(no ConvoAI API calls yet — click Start Agent to see /join + /leave request/response bodies)';
      return;
    }}
    panel.textContent = formatHistory(entries);
    panel.scrollTop = panel.scrollHeight;
  }} catch (e) {{
    panel.textContent = 'Could not fetch history: ' + e.message;
  }}
}}

// Extract display text from a toolkit transcript item. Agora's item
// shape varies by render mode and turn status — `text` is the
// accumulated turn text in word/text mode, but in some flows the
// useful field is on `metadata` (partial transcription) or in a
// `words` array. Try the common locations in order.
function extractItemText(item) {{
  if (!item) return '';
  if (typeof item.text === 'string' && item.text) return item.text;
  const md = item.metadata;
  if (md && typeof md === 'object') {{
    if (typeof md.text === 'string' && md.text) return md.text;
    if (typeof md.transcription === 'string' && md.transcription) return md.transcription;
    if (Array.isArray(md.words)) {{
      const joined = md.words.map(w => (w && (w.word ?? w.text ?? '')) || '').join('').trim();
      if (joined) return joined;
    }}
  }}
  if (Array.isArray(item.words)) {{
    const joined = item.words.map(w => (w && (w.word ?? w.text ?? '')) || '').join('').trim();
    if (joined) return joined;
  }}
  return '';
}}

// Status-to-suffix mapping — helps make in-progress vs final visually
// distinct.  0 = IN_PROGRESS, 1 = END, 2 = INTERRUPTED
function turnStatusSuffix(s) {{
  if (s === 1) return '';         // finalised — plain text
  if (s === 2) return ' ⟂';       // interrupted
  return ' …';                    // in progress
}}

function renderTranscript(list) {{
  if (!Array.isArray(list)) return;
  const el = document.getElementById('transcript');
  const agentUidStr = String(AGENT_UID);
  const rows = list.map((item) => {{
    const who   = String(item.userId ?? item.uid ?? '') === agentUidStr ? 'agent' : 'user';
    const text  = extractItemText(item);
    const label = who === 'agent' ? 'agent' : 'user';
    const suffix = turnStatusSuffix(item.status);
    const div   = document.createElement('div');
    div.className = who;
    div.textContent = label + ': ' + text + suffix;
    return div;
  }});
  el.innerHTML = '';
  rows.forEach((r) => el.appendChild(r));
  requestAnimationFrame(() => {{ el.scrollTop = el.scrollHeight; }});
}}

async function startAgent() {{
  if (!rtcJoined) {{ logEvent('Join RTC before starting the agent', 'warning'); return; }}
  if (agentRunning) {{ logEvent('Agent already running', 'warning'); return; }}

  const includeAvatar = document.getElementById('avatarCheckbox').checked;
  // Checked presets, comma-joined (e.g. "expertise_ai_poc,_akool_test_expertise").
  // Empty string → fall back to whatever preset/presets is set in convo.toml.
  const presetName = selectedPresetString();
  setAgentDot('transitioning', 'starting...');

  // STEP 1: Initialize the ConvoAI toolkit and wire all listeners
  // BEFORE firing /api/convo/start. The upstream demo does this same
  // order — if we wire listeners after the agent is already speaking
  // its greeting, we miss the first batch of transcripts.
  const ToolkitClass =
    (ConversationalAIAPI && ConversationalAIAPI.ConversationalAIAPI)
    || ConversationalAIAPI;
  if (ToolkitClass && typeof ToolkitClass.init === 'function') {{
    try {{
      if (!convoApi) {{
        convoApi = ToolkitClass.init({{
          rtcEngine:  rtcClient,
          rtmEngine:  rtm,
          renderMode: 'text',
          enableRenderModeFallback: true,
          enableLog:  true,
        }});
        convoApi.on('transcript-updated', (list) => {{
          // Word-by-word streaming sanity check. For each (uid, turn_id)
          // pair, count how many times the toolkit has emitted an update
          // and remember the longest text length we saw. On turn END
          // (status === 1) we log:
          //   "turn <who>:<turn_id> final: N updates (max text=L chars)"
          // Expected with word mode + "enable_words":true: N should be
          // many (one per word — typically 10-80). If N == 1 the text
          // arrived all at once → word streaming isn't active.
          if (Array.isArray(list)) {{
            const agentUidStr = String(AGENT_UID);
            for (const it of list) {{
              const who = String(it.uid || '') === agentUidStr ? 'agent' : 'user';
              const key = who + ':' + (it.turn_id ?? '?');
              window.__turnUpdates = window.__turnUpdates || {{}};
              const prev = window.__turnUpdates[key] || {{count: 0, maxLen: 0}};
              const txt = extractItemText(it);
              prev.count += 1;
              if (txt.length > prev.maxLen) prev.maxLen = txt.length;
              window.__turnUpdates[key] = prev;
              if (it.status === 1 && !prev.logged) {{
                prev.logged = true;
                const kind = prev.count >= 10 ? 'streamed' : 'single-shot';
                logEvent('turn ' + key + ' final [' + kind + ']: '
                  + prev.count + ' updates, max text=' + prev.maxLen + ' chars');
              }}
            }}
          }}
          renderTranscript(list);
        }});
        convoApi.on('agent-state-changed', (uid, payload) => {{
          // Toolkit emits TWO args: (agent_uid, state_payload). The
          // state lives in the 2nd arg — either a bare string like
          // "listening" or an object with a `.state` field. We accept
          // both, and fall back to the 1st arg only if the 2nd is
          // missing entirely.
          const looksLikeState = s =>
            typeof s === 'string' && s.length > 0 && !/^\d+$/.test(s);
          let state = null;
          if (looksLikeState(payload)) {{
            state = payload;
          }} else if (payload && typeof payload === 'object') {{
            const candidates = [payload.state, payload.newState,
                                payload.agent_state, payload.current,
                                payload.status, payload.name, payload.type];
            for (const c of candidates) {{
              if (looksLikeState(c)) {{ state = c; break; }}
            }}
          }} else if (looksLikeState(uid)) {{
            // Rare shim: some versions emit only one arg (the state).
            state = uid;
          }}
          if (state) {{
            setAgentDot(mapState(state), state);
            logEvent('agent: ' + state + ' (uid=' + uid + ')');
          }} else {{
            let dump;
            try {{ dump = JSON.stringify(payload).slice(0, 200); }}
            catch (_) {{ dump = String(payload); }}
            logEvent('agent-state-changed (uid=' + uid + ', payload=' + dump + ')');
          }}
        }});
        // Keep these event handlers lean — noisy toolkit internals go
        // to the browser console via enableLog:true. Here we surface
        // only the events the user cares about in the #events panel.
        convoApi.on('agent-interrupted', (ev) => {{
          logEvent('agent-interrupted', 'warning');
        }});
        convoApi.on('agent-error', (err) => {{
          logEvent('agent-error: ' + (err?.message || JSON.stringify(err || {{}}).slice(0, 120)), 'error');
        }});
        const ch = document.getElementById('channelInput').value.trim() || CHANNEL;
        await convoApi.subscribeMessage(ch);
        logEvent('Toolkit listeners ready, subscribed to channel ' + ch, 'success');
      }}
    }} catch (e) {{
      logEvent('Toolkit init failed: ' + e.message, 'error');
    }}
  }} else {{
    logEvent('ConversationalAIAPI not loaded — transcripts disabled', 'warning');
  }}

  // STEP 2: Now that the toolkit is listening, fire /api/convo/start
  // (which does the Agora /join). First transcripts from the agent's
  // greeting will land in the already-attached listeners.
  try {{
    const startBody = {{ avatar: includeAvatar }};
    if (presetName) startBody.preset = presetName;
    // Forward encryption to the agent so it joins with matching params.
    // Empty key → no encryption fields sent → unencrypted call. Salt
    // comes from the page's editable Salt field, NOT a per-tab random
    // value, so the agent's salt matches whatever the local SDK used.
    const startEncModeId = parseInt(document.getElementById('encModeSelect').value, 10);
    const startEncKey    = document.getElementById('encKeyInput').value;
    if (startEncModeId !== 0 && startEncKey) {{
      startBody.encryption_mode = startEncModeId;
      startBody.encryption_key  = startEncKey;
      if (startEncModeId === 7 || startEncModeId === 8) {{
        startBody.encryption_salt = document.getElementById('encSaltInput').value.trim();
      }}
    }}
    // Forward geofence area. GLOBAL = default = no field sent.
    const startGeoArea = document.getElementById('geoAreaSelect').value;
    if (startGeoArea && startGeoArea !== 'GLOBAL') {{
      startBody.geofence_area = startGeoArea;
    }}
    // Selected environment — server maps the name to host/prefix/headers.
    startBody.env = selectedEnvName();
    // Audio dump flag — debug knob; server adds parameters.enable_dump.
    if (document.getElementById('audioDumpCheckbox').checked) {{
      startBody.enable_dump = true;
    }}
    const resp = await fetch('/api/convo/start', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(startBody),
    }});
    const data = await resp.json().catch(() => ({{}}));
    if (!resp.ok || data.error) {{
      logEvent('Start failed: ' + (data.error || ('HTTP ' + resp.status)), 'error');
      setAgentDot('idle', 'idle');
      return;
    }}
    const startedChannel = document.getElementById('channelInput').value.trim() || CHANNEL;
    logEvent(
      'Agent started: ' + (data.agent_id || '?')
        + ' (name: ' + (data.name || '?') + ', channel: ' + startedChannel + ')',
      'success'
    );

    agentRunning = true;
    setAgentDot('connected', 'connected');
    document.getElementById('startAgentBtn').style.display = 'none';
    document.getElementById('stopAgentBtn').style.display  = '';
    document.getElementById('stopAgentBtn').disabled       = false;

    // Avatar watchdog: if the user ticked Enable Avatar but no remote
    // video shows up within 10s, tell them plainly so they can debug
    // their preset or [agent.avatar] block instead of staring at an
    // empty agent cell.
    if (includeAvatar) {{
      avatarWatchdog = setTimeout(() => {{
        const agentCellVisible = document.getElementById('agentCell').style.display !== 'none';
        if (!agentCellVisible) {{
          logEvent(
            'Avatar enabled but no remote video received within 10s. '
            + 'Check that [agent.avatar] in convo.toml has a supported '
            + 'vendor + avatar_id + api_key combination that your Agora '
            + 'project actually provisions.',
            'warning'
          );
        }}
      }}, 10000);
    }}
  }} catch (err) {{
    logEvent('Start error: ' + err.message, 'error');
    setAgentDot('idle', 'idle');
  }}
}}

async function stopAgent() {{
  setAgentDot('transitioning', 'stopping...');
  let refused = null;
  try {{
    const resp = await fetch('/api/convo/stop', {{ method: 'POST' }});
    const data = await resp.json().catch(() => ({{}}));
    if (!resp.ok || data.error) refused = data.error || ('HTTP ' + resp.status);
  }} catch (err) {{
    refused = err.message;
  }}
  if (refused) {{
    // The agent runs on: Stop stays, to be pressed again.
    logEvent('Stop failed: ' + refused, 'error');
    setAgentDot('connected', 'connected');
    return;
  }}
  logEvent('Agent stopped', 'success');
  if (avatarWatchdog) {{ clearTimeout(avatarWatchdog); avatarWatchdog = null; }}
  if (convoApi) {{
    try {{ convoApi.destroy(); }} catch (_) {{}}
    convoApi = null;
  }}
  agentRunning = false;
  setAgentDot('idle', 'idle');
  document.getElementById('agentCell').style.display = 'none';
  document.getElementById('startAgentBtn').style.display = '';
  document.getElementById('startAgentBtn').disabled     = !rtcJoined;
  document.getElementById('stopAgentBtn').style.display  = 'none';
}}

// ── Slogan: random per page load, fixed for the session ─────────
const SLOGANS = [
  // real-time / networking
  "real-time is the only time",
  "latency is a suggestion, not a law",
  "every millisecond matters",
  "speed of thought, speed of sound",
  "bits in motion, minds in sync",
  "zero delay, all play",
  "the network is now",
  "ping travels at the speed of light",
  "if it's not real-time, it's history",
  "packets fly, conversations thrive",
  // voice / natural conversation
  "your true voice, heard",
  "nature's voice, zero friction",
  "real conversations, at the speed of speech",
  "voice is better, always",
  "speak naturally, be understood",
  "no keyboards, no clicks — just talk",
  "the fastest interface is your voice",
  "from thought to speech to action",
  "say it once, mean it always",
  "talk like you mean it",
  "conversations that flow",
  "every word in its moment",
  "audio is the new UI",
  "speech was the first API",
  "presence over pixels",
];
document.getElementById('slogan').textContent = SLOGANS[Math.floor(Math.random() * SLOGANS.length)];

// Seed inputs / read-only displays from the constants above.
document.getElementById('channelInput').value = CHANNEL;
document.getElementById('uidInput').value     = RTC_UID;
document.getElementById('agentUidDisplay').textContent = AGENT_UID;

// Avatar checkbox is ALWAYS clickable. An avatar can come from either
// an explicit [agent.avatar] TOML block OR from a selected preset
// (atem can't know which presets imply avatar). If the user checks the
// box without a TOML block we log an informational warning at click
// time but still let Start Agent run.
(function renderAvatarInfo() {{
  const info = document.getElementById('avatarInfo');
  info.innerHTML = '';
  if (AVATAR_INFO && (AVATAR_INFO.vendor || AVATAR_INFO.avatar_id)) {{
    if (AVATAR_INFO.vendor) {{
      const d = document.createElement('div');
      d.textContent = 'vendor:    ' + AVATAR_INFO.vendor;
      info.appendChild(d);
    }}
    if (AVATAR_INFO.avatar_id) {{
      const d = document.createElement('div');
      d.textContent = 'avatar_id: ' + AVATAR_INFO.avatar_id;
      info.appendChild(d);
    }}
  }} else {{
    const d = document.createElement('div');
    d.textContent = '(no [agent.avatar] in convo.toml — only enable if your preset includes avatar)';
    info.appendChild(d);
  }}
}})();

// Warn when user ticks the box with no [agent.avatar] block in TOML.
// Agora's /join requires a concrete `vendor` — the preset alone does
// NOT back-fill it (returns 400 "unsupported avatar vendor"). atem
// will silently skip the avatar block rather than let the /join fail.
document.getElementById('avatarCheckbox').addEventListener('change', (ev) => {{
  if (ev.target.checked && !AVATAR_OK) {{
    logEvent('Enable Avatar is checked but no [agent.avatar] block in convo.toml. '
      + 'Agora requires vendor + avatar_id + api_key to activate avatar — '
      + 'the avatar block will be skipped.', 'warning');
  }}
}});

// Populate the Presets checkboxes from the `presets` list in convo.toml.
// All boxes are CHECKED by default. When Start Agent fires, the checked
// values are joined with commas into a single `preset` string (Agora's
// /join expects `properties.preset` = "id1,id2,…"). Empty list renders
// a placeholder — config-level `preset` (singular) still applies
// server-side in that case.
(function populatePresets() {{
  const box = document.getElementById('presetCheckboxes');
  box.innerHTML = '';
  if (!Array.isArray(PRESETS) || PRESETS.length === 0) {{
    const span = document.createElement('span');
    span.style.color = '#7d8590';
    span.textContent = PRESET ? PRESET + '  (single, config-level)' : '—';
    box.appendChild(span);
    return;
  }}
  for (const p of PRESETS) {{
    const id = 'preset_cb_' + p.replace(/[^a-zA-Z0-9_]/g, '_');
    const wrap = document.createElement('label');
    wrap.style.display       = 'inline-flex';
    wrap.style.alignItems    = 'center';
    wrap.style.gap           = '4px';
    wrap.style.cursor        = 'pointer';
    wrap.style.color         = '#c9d1d9';
    wrap.style.fontFamily    = 'monospace';
    wrap.style.whiteSpace    = 'nowrap';   // each preset stays one line
    wrap.style.flex          = '0 0 auto'; // hug content; don't grow/shrink
    const cb = document.createElement('input');
    cb.type    = 'checkbox';
    cb.value   = p;
    cb.checked = true;                    // all checked by default
    cb.className = 'preset-checkbox';
    cb.id      = id;
    const txt = document.createElement('span');
    txt.textContent = p;
    wrap.appendChild(cb);
    wrap.appendChild(txt);
    box.appendChild(wrap);
  }}
}})();

// Helper: comma-joined list of currently-checked preset names (may be empty).
function selectedPresetString() {{
  return Array.from(document.querySelectorAll('.preset-checkbox'))
    .filter(cb => cb.checked)
    .map(cb => cb.value)
    .join(',');
}}

// On page load:
//   1. Auto-fetch an Access Token so the user doesn't have to click Fetch
//      before Join. (Same UX as `serv rtc`.)
//   2. Query the server for any already-running agent so the UI reflects
//      reality if the user reloads mid-session.
window.addEventListener('load', async () => {{
  try {{ await fetchToken(); }} catch (_) {{ /* ignored — user can click Fetch */ }}

  try {{
    const resp = await fetch('/api/convo/status');
    const st = await resp.json();
    if (st && st.running) {{
      setAgentDot('connected', 'connected (existing)');
      agentRunning = true;
      document.getElementById('startAgentBtn').style.display = 'none';
      document.getElementById('stopAgentBtn').style.display  = '';
      document.getElementById('stopAgentBtn').disabled       = false;
      const existingChannel = document.getElementById('channelInput').value.trim() || CHANNEL;
      logEvent(
        'Existing agent detected: ' + (st.agent_id || '?')
          + ' (name: ' + (st.name || '?') + ', channel: ' + existingChannel + ')',
        'info'
      );
    }}
  }} catch (_) {{ /* ignore */ }}
}});
</script>
{copy_link}
</body>
</html>"##,
        copy           = crate::web_server::access::copy_link_button("copy-btn"),
        copy_link      = crate::web_server::access::COPY_LINK,
        app_id_display = app_id_display,
        app_id_label   = app_id_label,
        app_id         = app_id,
        channel        = channel,
        rtc_uid        = rtc_uid,
        agent_uid      = agent_uid,
        preset         = preset,
        presets_js     = presets_js,
        avatar_ok      = avatar_ok,
        avatar_info_js = avatar_info_js,
        environments_js  = environments_js,
        models_js        = models_js,
        default_env      = resolved.env,
        default_geofence = resolved.geofence,
        default_enc_mode = resolved.encryption_mode,
        default_enc_key  = resolved.encryption_key,
        default_enc_salt = resolved.encryption_salt,
        attach_mode      = if attach_mode { "true" } else { "false" },
        default_enable_avatar = if resolved.enable_avatar { "true" } else { "false" },
    )
}

#[cfg(test)]
mod tests {

    /// The page shows the history with credentials masked (a screen share
    /// shows none); the copy button asks for it in full.
    #[test]
    fn history_bodies_are_masked_unless_asked_in_full() {
        let entry = super::HistoryEntry {
            ts_ms: 1,
            kind: "request".into(),
            method: Some("POST".into()),
            url: "https://api.agora.io/x/join".into(),
            status: None,
            body: serde_json::json!({
                "properties": {
                    "llm": { "api_key": "sk-secret-1", "url": "https://llm",
                             "headers": { "Authorization": "Bearer sk-secret-2" } },
                    "tts": { "params": { "key": "tts-secret-3" } },
                    "channel": "chan"
                }
            })
            .to_string(),
        };
        let masked = entry.clone().masked();
        for secret in ["sk-secret-1", "sk-secret-2", "tts-secret-3"] {
            assert!(!masked.body.contains(secret), "{secret} in {}", masked.body);
            assert!(entry.body.contains(secret));
        }
        assert!(masked.body.contains("\"chan\"") && masked.body.contains("https://llm"));
        let text = super::HistoryEntry { body: "not json".into(), ..entry };
        assert_eq!(text.clone().masked().body, text.body);
    }
    use super::*;

    fn resolved() -> ResolvedConfig {
        ResolvedConfig {
            channel: "c".into(), rtc_user_id: "1".into(), agent_user_id: "2".into(),
            idle_timeout_secs: None, avatar_configured: false, avatar_summary: None,
            models: vec![],
            presets: vec![],
            env: "ga".into(), environments: crate::convo_config::default_environments(),
            geofence: String::new(),
            encryption_mode: 0, encryption_key: String::new(), encryption_salt: String::new(),
            enable_avatar: false,
            pipeline: crate::convo_config::Pipeline::Cascaded,
            poll_interval_secs: 60,
        }
    }

    /// `/leave` goes with the start's token while that is valid, and with a
    /// new one after it.
    #[tokio::test]
    async fn an_agent_leaves_with_its_starts_token_while_it_is_valid() {
        use crate::creds::fake_http::{Answer, FakeHttp};
        let agora = FakeHttp::start(|_| Some(Answer::json(200, "{}")));
        let certificate = "fedcba9876543210fedcba9876543210";
        let convo = Convo {
            project: Project::given("0123456789abcdef0123456789abcdef", certificate),
            lookups: Arc::default(),
            file: ConvoConfig::default(),
            resolved: resolved(),
        };
        let env = EnvDef { host: agora.base.clone(), prefix: "api".into(), ..Default::default() };
        let mut agent = Agent {
            sent_env: env.clone(),
            env,
            token: "the start's".into(),
            token_until: unix_secs() + 3600,
            values: Values::default(),
        };
        convo.leave(&agent, "ag-1").await.unwrap();
        agent.token_until = unix_secs();
        convo.leave(&agent, "ag-1").await.unwrap();
        let sent: Vec<String> = agora.asked().iter()
            .map(|asked| asked.header("authorization").unwrap().to_string())
            .collect();
        assert_eq!(sent[0], "agora token=the start's");
        let new = sent[1].strip_prefix("agora token=").unwrap();
        assert!(atem_core::token::verify_token_signature(new, certificate).unwrap());
    }

    /// A Stop that is refused leaves the page as it was, with Stop on it:
    /// nothing of the agent is given up before the server said it is told.
    #[test]
    fn a_refused_stop_keeps_the_agent_on_the_page() {
        let _profile = crate::test_profile::temp();
        let page = build_html_page(&Project::given("a", ""), &resolved(), false);
        let (_, stop) = page.split_once("async function stopAgent() {").unwrap();
        let (stop, _) = stop.split_once("\n}\n").unwrap();
        let (before, after) = stop.split_once("    return;\n").unwrap();
        assert!(before.contains("if (!resp.ok || data.error) refused ="), "{before}");
        assert!(before.contains("setAgentDot('connected', 'connected');"), "{before}");
        for given_up in ["agentRunning = false", "convoApi.destroy()", "'stopAgentBtn'"] {
            assert!(!before.contains(given_up), "{given_up} in {before}");
            assert!(after.contains(given_up), "{given_up} not in {after}");
        }
    }

    #[test]
    fn html_emits_toml_default_constants() {
        let _profile = crate::test_profile::temp();
        // ResolvedConfig with HIPAA on + geofence + encryption set →
        // page should bake the defaults into JS constants the form
        // pre-fill code reads on DOMContentLoaded.
        let resolved = ResolvedConfig {
            channel:           "c".into(),
            rtc_user_id:       "1".into(),
            agent_user_id:     "2".into(),
            idle_timeout_secs: None,
            avatar_configured: false,
            avatar_summary:    None,
            models:            vec![],
            presets:           vec![],
            env:               "hipaa".into(),
            environments:      crate::convo_config::default_environments(),
            geofence:          "NORTH_AMERICA".into(),
            encryption_mode:   8,
            encryption_key:    "hunter2".into(),
            encryption_salt:   "c2FsdC1iYXNlNjQ=".into(),
            enable_avatar:     true,
            pipeline:          crate::convo_config::Pipeline::Cascaded,
            poll_interval_secs: 60,
        };
        let html = build_html_page(&Project::given("app", ""), &resolved, false);
        assert!(html.contains("data-atem-copy-link"), "Copy link missing");
        assert!(html.contains(crate::web_server::access::LINK_PATH));
        assert!(html.contains(r#"const DEFAULT_ENV      = "hipaa";"#),
            "DEFAULT_ENV should be hipaa");
        assert!(html.contains(r#""name":"eap""#) && html.contains(r#""prefix":"preview/api""#),
            "ENVIRONMENTS should include the eap entry");
        assert!(html.contains(r#"const DEFAULT_GEOFENCE = "NORTH_AMERICA";"#));
        assert!(html.contains("const DEFAULT_ENC_MODE = 8;"));
        assert!(html.contains(r#"const DEFAULT_ENC_KEY  = "hunter2";"#));
        assert!(html.contains(r#"const DEFAULT_ENC_SALT = "c2FsdC1iYXNlNjQ=";"#));
    }

    #[test]
    fn html_attach_mode_flag_propagates() {
        let _profile = crate::test_profile::temp();
        let resolved = resolved();
        let off = build_html_page(&Project::given("a", ""), &resolved, false);
        let on  = build_html_page(&Project::given("a", ""), &resolved, true);
        assert!(off.contains("const ATTACH_MODE      = false;"));
        assert!(on.contains("const ATTACH_MODE      = true;"));
    }

    #[test]
    fn mask_secrets_replaces_sensitive_keys_keeps_others() {
        let mut v = serde_json::json!({
            "channel": "test",
            "token":   "super_secret_token_value",
            "agent_user_id": "1001",
            "rtc": {
                "encryption_key":  "shhhh",
                "encryption_salt": "saltydata=",   // not masked
                "encryption_mode": 8,
            },
            "agent": {
                "llm": {
                    "url":     "https://api.example.com",
                    "api_key": "sk-xxxxx",
                },
                "avatar": {
                    "params": {
                        "agora_app_cert": "private",
                    },
                },
            },
        });
        mask_secrets(&mut v);
        assert!(v["token"].as_str().unwrap().starts_with("***"));
        assert!(v["rtc"]["encryption_key"].as_str().unwrap().starts_with("***"));
        assert!(v["agent"]["llm"]["api_key"].as_str().unwrap().starts_with("***"));
        assert!(v["agent"]["avatar"]["params"]["agora_app_cert"].as_str().unwrap().starts_with("***"));
        // Non-sensitive fields are untouched.
        assert_eq!(v["channel"], "test");
        assert_eq!(v["agent_user_id"], "1001");
        assert_eq!(v["rtc"]["encryption_salt"], "saltydata=");
        assert_eq!(v["rtc"]["encryption_mode"], 8);
        assert_eq!(v["agent"]["llm"]["url"], "https://api.example.com");
    }

    #[test]
    fn default_config_path_ends_with_convo_toml() {
        let _profile = crate::test_profile::temp();
        let p = default_config_path();
        assert!(p.ends_with("convo.toml"));
    }

    // Real /api/token behaviour is exercised in scripts/run-local-dev-tests.sh
    // via a running server. This unit test just checks that the route constant
    // text is present in the source (cheap guard against accidental removal).
    #[test]
    fn source_contains_api_token_route() {
        let src = include_str!("convo_test_server.rs");
        assert!(src.contains("\"/api/token\""), "missing /api/token route");
    }

    #[test]
    fn convoai_url_builds_per_environment() {
        let envs = crate::convo_config::default_environments();
        let ga    = envs.iter().find(|e| e.name == "ga").unwrap();
        let eap   = envs.iter().find(|e| e.name == "eap").unwrap();
        let hipaa = envs.iter().find(|e| e.name == "hipaa").unwrap();
        assert_eq!(convoai_url(ga, "v2/projects/abc/join"),
            "https://api.agora.io/api/conversational-ai-agent/v2/projects/abc/join");
        assert_eq!(convoai_url(eap, "v2/projects/abc/join"),
            "https://partner.ai.agora.io/preview/api/conversational-ai-agent/v2/projects/abc/join");
        assert_eq!(convoai_url(hipaa, "v2/projects/abc/join"),
            "https://api.agora.io/hipaa/api/conversational-ai-agent/v2/projects/abc/join");
    }

    #[test]
    fn eap_env_has_live_models_header_no_forcing_hipaa_forces() {
        let envs = crate::convo_config::default_environments();
        let eap = envs.iter().find(|e| e.name == "eap").unwrap();
        assert_eq!(eap.headers.get("agora-feature").map(String::as_str), Some("live-models"));
        assert!(eap.force_geofence.is_none() && eap.force_encryption_mode.is_none());
        let hipaa = envs.iter().find(|e| e.name == "hipaa").unwrap();
        assert_eq!(hipaa.force_geofence.as_deref(), Some("NORTH_AMERICA"));
        assert_eq!(hipaa.force_encryption_mode, Some(8));
        assert!(hipaa.headers.is_empty());
    }

    #[test]
    fn html_has_expected_ids_and_scripts() {
        let _profile = crate::test_profile::temp();
        let resolved = ResolvedConfig {
            channel:           "chan".into(),
            rtc_user_id:       "42".into(),
            agent_user_id:     "9".into(),
            idle_timeout_secs: Some(120),
            avatar_configured: true,
            avatar_summary:    Some(crate::convo_config::AvatarSummary {
                vendor: Some("heygen".into()), avatar_id: Some("abc".into()),
            }),
            models:            vec![],
            presets:           vec![],
            env:               "ga".into(),
            environments:      crate::convo_config::default_environments(),
            geofence:          String::new(),
            encryption_mode:   0,
            encryption_key:    String::new(),
            encryption_salt:   String::new(),
            enable_avatar:     false,
            pipeline:          crate::convo_config::Pipeline::Cascaded,
            poll_interval_secs: 60,
        };
        let html = build_html_page(&Project::given("app-xx", ""), &resolved, false);
        assert!(html.contains("/vendor/conversational-ai-api.js"));
        assert!(html.contains("id=\"agentUidDisplay\""));
        assert!(html.contains("id=\"avatarCheckbox\""));
        assert!(html.contains("Welcome to Agora"));
        assert!(html.contains("id=\"presetCheckboxes\""));
        assert!(html.contains("id=\"avatarInfo\""));
        // Avatar info block should render the non-secret fields
        assert!(html.contains("heygen"));
        assert!(html.contains("abc"));
    }

    #[test]
    fn html_embeds_preset_list_as_js_array() {
        let _profile = crate::test_profile::temp();
        let resolved = ResolvedConfig {
            channel:           "c".into(),
            rtc_user_id:       "1".into(),
            agent_user_id:     "2".into(),
            idle_timeout_secs: None,
            avatar_configured: false,
            avatar_summary:    None,
            models:            vec![],
            presets:           vec!["expertise_ai_poc".into(), "_akool_test_expertise".into()],
            env:               "ga".into(),
            environments:      crate::convo_config::default_environments(),
            geofence:          String::new(),
            encryption_mode:   0,
            encryption_key:    String::new(),
            encryption_salt:   String::new(),
            enable_avatar:     false,
            pipeline:          crate::convo_config::Pipeline::Cascaded,
            poll_interval_secs: 60,
        };
        let html = build_html_page(&Project::given("app", ""), &resolved, false);
        // JSON-encoded array literal must appear in the page.
        assert!(html.contains(r#"["expertise_ai_poc","_akool_test_expertise"]"#),
            "preset list not embedded — got: {}",
            html.lines().find(|l| l.contains("PRESETS")).unwrap_or(""));
    }

    #[test]
    fn gen_agent_name_has_expected_shape() {
        let n = gen_agent_name("7dcc42cab6404f7b9ea0a36b1500d1f1");
        assert!(n.starts_with("atem-agent-7dcc42cab640-"), "got: {n}");
        // 4-hex suffix after the last dash
        let last = n.rsplit('-').next().unwrap();
        assert_eq!(last.len(), 4);
        assert!(last.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
